//! Streaming encrypted readers and writers for `HPQLBAK5`, `HPQLDIF1`, `HPQLIDX1`,
//! and backward-compatible streaming readers for `HPQLBAK2`–`HPQLBAK4`.
//!
//! All readers and multi-layer diff mergers operate in strictly O(1) memory (bounded by
//! single batch buffers plus one peeked row per layer) and verify every frame and
//! end-to-end `StateHasher` digest fail-closed before finishing.

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use hpql_core::{TableDef, Value};
use hpql_crypto::{ArchiveDecryptor, ArchiveEncryptor, MasterKey};
use hpql_engine::{Catalog, RowMap};

use super::format::{
    BATCH_BYTES, BATCH_ROWS, DIFF_DOMAIN, DIFF_MAGIC, DiffFooter, DiffOp, INDEX_BATCH_ENTRIES,
    INDEX_DOMAIN, INDEX_MAGIC, IndexEntry, IndexEntryRef, IndexFooter, LEGACY_ARCHIVE_ID,
    LEGACY_MAGIC, MAGIC, MAX_CODEC_SEALED_FRAME, MAX_FRAME, MasterFooter, StateHasher, TAG_BYTES,
    TableDeltaMode, V2_MAGIC, V3_MAGIC, V4_MAGIC, V5_DOMAIN, decode, decode_canonical_row_values,
    decode_frame_payload, diff_aad, encode_canonical_row, encode_frame_payload_into,
    extract_pk_bytes, index_aad, pk_col_index, read_frame_limited_into, row_digest,
    same_row_layout, v5_aad, write_frame_limited,
};
use super::legacy;

/// One decoded row in canonical positional form alongside its sorted PK bytes and digest.
#[derive(Debug)]
pub(super) struct CanonicalRow {
    pub(super) pk: Vec<u8>,
    pub(super) bytes: Vec<u8>,
    pub(super) digest: [u8; 32],
}

pub(super) struct StreamWriter<W: Write> {
    out: W,
    stream: ArchiveEncryptor,
    aad: Vec<u8>,
    compress: bool,
    buf: Vec<u8>,
}

impl<W: Write> StreamWriter<W> {
    pub(super) fn new(out: W, stream: ArchiveEncryptor, aad: Vec<u8>, compress: bool) -> Self {
        Self {
            out,
            stream,
            aad,
            compress,
            buf: Vec::new(),
        }
    }

    pub(super) fn write_next(&mut self, plain: &[u8]) -> Result<()> {
        encode_frame_payload_into(plain, self.compress, &mut self.buf)?;
        self.stream
            .encrypt_next_in_place(&self.aad, &mut self.buf)
            .map_err(|_| anyhow::anyhow!("backup encryption failed"))?;
        write_frame_limited(&mut self.out, &self.buf, MAX_CODEC_SEALED_FRAME)
    }

    pub(super) fn finish(mut self, plain_footer: &[u8]) -> Result<W> {
        encode_frame_payload_into(plain_footer, self.compress, &mut self.buf)?;
        self.stream
            .encrypt_last_in_place(&self.aad, &mut self.buf)
            .map_err(|_| anyhow::anyhow!("backup finalization failed"))?;
        write_frame_limited(&mut self.out, &self.buf, MAX_CODEC_SEALED_FRAME)?;
        Ok(self.out)
    }
}

pub(super) struct StreamReader<R: Read> {
    reader: R,
    stream: ArchiveDecryptor,
    aad: Vec<u8>,
    has_codec: bool,
    buf: Vec<u8>,
}

impl<R: Read> StreamReader<R> {
    pub(super) fn new(reader: R, stream: ArchiveDecryptor, aad: Vec<u8>, has_codec: bool) -> Self {
        Self {
            reader,
            stream,
            aad,
            has_codec,
            buf: Vec::new(),
        }
    }

    fn max_sealed(&self) -> usize {
        if self.has_codec {
            MAX_CODEC_SEALED_FRAME
        } else {
            MAX_FRAME + TAG_BYTES
        }
    }

    pub(super) fn read_next(&mut self) -> Result<Vec<u8>> {
        let max_sealed = self.max_sealed();
        read_frame_limited_into(&mut self.reader, max_sealed, &mut self.buf)?;
        self.stream
            .decrypt_next_in_place(&self.aad, &mut self.buf)
            .map_err(|_| {
                anyhow::anyhow!("backup authentication failed (incorrect key or damaged archive)")
            })?;
        if self.has_codec {
            decode_frame_payload(&self.buf)
        } else {
            Ok(std::mem::take(&mut self.buf))
        }
    }

    pub(super) fn finish(mut self) -> Result<Vec<u8>> {
        let max_sealed = self.max_sealed();
        read_frame_limited_into(&mut self.reader, max_sealed, &mut self.buf)?;
        self.stream
            .decrypt_last_in_place(&self.aad, &mut self.buf)
            .map_err(|_| anyhow::anyhow!("invalid backup footer"))?;
        ensure!(
            self.reader.read(&mut [0])? == 0,
            "trailing bytes after backup"
        );
        if self.has_codec {
            decode_frame_payload(&self.buf)
        } else {
            Ok(self.buf)
        }
    }
}

/// Streams a compact encrypted `HPQLIDX1` snapshot index in one pass alongside a backup.
pub(super) struct IndexWriter<W: Write> {
    writer: StreamWriter<W>,
    batch: Vec<u8>,
    entry_buf: Vec<u8>,
    batch_count: usize,
    tables: usize,
    rows: usize,
}

impl<W: Write> IndexWriter<W> {
    pub(super) fn create(
        mut out: W,
        key: &MasterKey,
        archive_id: [u8; 16],
        catalog_json: &[u8],
        compress: bool,
    ) -> Result<Self> {
        ensure!(
            archive_id != LEGACY_ARCHIVE_ID,
            "index requires a non-zero archive_id"
        );
        let (nonce, stream) = key.archive_encryptor_with_domain(INDEX_DOMAIN)?;
        out.write_all(INDEX_MAGIC)?;
        out.write_all(&archive_id)?;
        out.write_all(&nonce)?;
        let mut writer = StreamWriter::new(out, stream, index_aad(&archive_id).to_vec(), compress);
        writer.write_next(catalog_json)?;
        Ok(Self {
            writer,
            batch: Vec::with_capacity(BATCH_BYTES.min(64 * 1024)),
            entry_buf: Vec::with_capacity(64),
            batch_count: 0,
            tables: 0,
            rows: 0,
        })
    }

    pub(super) fn begin_table(&mut self) {
        self.batch.clear();
        self.batch_count = 0;
    }

    pub(super) fn push(&mut self, pk: &[u8], digest: [u8; 32]) -> Result<()> {
        let entry = IndexEntryRef { pk, digest };
        self.entry_buf.clear();
        let buf = std::mem::take(&mut self.entry_buf);
        self.entry_buf =
            postcard::to_extend(&entry, buf).context("failed to encode index entry")?;
        if self.batch_count > 0
            && (self.batch_count == INDEX_BATCH_ENTRIES
                || self.batch.len() + self.entry_buf.len() > BATCH_BYTES)
        {
            self.writer.write_next(&self.batch)?;
            self.batch.clear();
            self.batch_count = 0;
        }
        self.batch.extend_from_slice(&self.entry_buf);
        self.batch_count += 1;
        self.rows += 1;
        Ok(())
    }

    pub(super) fn end_table(&mut self) -> Result<()> {
        if !self.batch.is_empty() {
            self.writer.write_next(&self.batch)?;
            self.batch.clear();
            self.batch_count = 0;
        }
        self.writer.write_next(&[])?;
        self.tables += 1;
        Ok(())
    }

    pub(super) fn finish(self, state_hash: [u8; 32]) -> Result<W> {
        let footer = postcard::to_allocvec(&IndexFooter {
            tables: self.tables,
            rows: self.rows,
            state_hash,
        })?;
        self.writer.finish(&footer)
    }
}

pub(super) fn collect_table_order(catalog: &Catalog) -> Vec<(String, String)> {
    let mut order = Vec::new();
    for (db, meta) in &catalog.databases {
        for table in meta.tables.keys() {
            order.push((db.clone(), table.clone()));
        }
    }
    order
}

fn open_regular_file(path: &Path, label: &str) -> Result<BufReader<File>> {
    let file =
        File::open(path).with_context(|| format!("failed to open {label} `{}`", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "expected a regular {label} file `{}`",
        path.display()
    );
    Ok(BufReader::new(file))
}

fn lookup_table<'a>(catalog: &'a Catalog, db: &str, table: &str) -> Result<&'a TableDef> {
    catalog
        .databases
        .get(db)
        .and_then(|d| d.tables.get(table))
        .with_context(|| format!("table `{db}.{table}` missing from archive catalog"))
}

/// Pull-based streaming reader for full master archives (`HPQLBAK5`, `HPQLBAK4`, `HPQLBAK3`, `HPQLBAK2`).
pub(super) struct MasterReader {
    stream: StreamReader<Box<dyn Read>>,
    is_v5: bool,
    archive_id: [u8; 16],
    catalog: Catalog,
    catalog_json: Vec<u8>,
    tables_order: Vec<(String, String)>,
    table_pos: usize,
    in_table: bool,
    current_pk_idx: usize,
    buf: VecDeque<CanonicalRow>,
    hasher: StateHasher,
    tables_read: usize,
    rows_read: usize,
}

impl MasterReader {
    pub(super) fn open_path(path: &Path, key: &MasterKey) -> Result<Self> {
        let mut reader = open_regular_file(path, "backup")?;
        let mut magic = [0u8; 8];
        reader
            .read_exact(&mut magic)
            .context("truncated backup header")?;
        Self::from_reader(Box::new(reader), magic, key)
    }

    pub(super) fn from_reader(
        mut reader: Box<dyn Read>,
        magic: [u8; 8],
        key: &MasterKey,
    ) -> Result<Self> {
        match &magic {
            DIFF_MAGIC => bail!(
                "cannot use a diff archive (`HPQLDIF1`) as a master; pass the master archive and `--apply <diff>`"
            ),
            INDEX_MAGIC => bail!(
                "cannot restore or merge from a snapshot index (`HPQLIDX1`); pass the master backup archive"
            ),
            LEGACY_MAGIC => bail!(
                "legacy `HPQLBAK1` archives cannot be used with diff or merge commands; convert by restoring and taking a new backup"
            ),
            _ => {}
        }

        let (is_v5, archive_id, mut stream) = if &magic == MAGIC {
            let mut archive_id = [0u8; 16];
            reader
                .read_exact(&mut archive_id)
                .context("truncated HPQLBAK5 archive id")?;
            ensure!(
                archive_id != LEGACY_ARCHIVE_ID,
                "invalid zero archive id in HPQLBAK5 header"
            );
            let mut nonce = [0u8; 19];
            reader
                .read_exact(&mut nonce)
                .context("truncated HPQLBAK5 nonce")?;
            let decryptor = key.archive_decryptor_with_domain(V5_DOMAIN, &nonce);
            (
                true,
                archive_id,
                StreamReader::new(reader, decryptor, v5_aad(&archive_id).to_vec(), true),
            )
        } else if &magic == V4_MAGIC || &magic == V3_MAGIC || &magic == V2_MAGIC {
            let mut nonce = [0u8; 19];
            reader
                .read_exact(&mut nonce)
                .context("truncated backup nonce")?;
            let decryptor = if &magic == V4_MAGIC {
                key.archive_decryptor_v4(&nonce)
            } else {
                key.archive_decryptor(&nonce)
            };
            (
                false,
                LEGACY_ARCHIVE_ID,
                StreamReader::new(reader, decryptor, magic.to_vec(), false),
            )
        } else {
            bail!("invalid backup header");
        };

        let first = stream.read_next()?;
        let (catalog, catalog_json) = if &magic == V2_MAGIC {
            let catalog: Catalog = decode::<legacy::OldCatalog>(&first)?.into();
            let catalog_json = serde_json::to_vec(&catalog)?;
            (catalog, catalog_json)
        } else {
            let catalog: Catalog =
                serde_json::from_slice(&first).context("invalid backup catalog")?;
            catalog
                .validate_open(false)
                .context("backup catalog requires a newer HPQL version")?;
            let catalog_json = if is_v5 {
                first
            } else {
                serde_json::to_vec(&catalog)?
            };
            (catalog, catalog_json)
        };

        let tables_order = collect_table_order(&catalog);
        let hasher = StateHasher::new(&catalog_json);
        Ok(Self {
            stream,
            is_v5,
            archive_id,
            catalog,
            catalog_json,
            tables_order,
            table_pos: 0,
            in_table: false,
            current_pk_idx: 0,
            buf: VecDeque::new(),
            hasher,
            tables_read: 0,
            rows_read: 0,
        })
    }

    pub(super) fn archive_id(&self) -> [u8; 16] {
        self.archive_id
    }

    pub(super) fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub(super) fn catalog_json(&self) -> &[u8] {
        &self.catalog_json
    }

    fn begin_current_table(&mut self) -> Result<()> {
        ensure!(
            !self.in_table,
            "master reader already positioned in a table"
        );
        let (db, table) = self
            .tables_order
            .get(self.table_pos)
            .context("master reader table index out of bounds")?;
        let def = lookup_table(&self.catalog, db, table)?;
        self.current_pk_idx = pk_col_index(def)?;
        self.hasher.begin_table(db, table)?;
        self.in_table = true;
        Ok(())
    }

    fn drain_active_table(&mut self) -> Result<()> {
        while self.in_table {
            if self.next_row()?.is_none() {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn skip_to_table(&mut self, db: &str, table: &str) -> Result<bool> {
        self.drain_active_table()?;
        if !self
            .catalog
            .databases
            .get(db)
            .is_some_and(|d| d.tables.contains_key(table))
        {
            return Ok(false);
        }
        while self.table_pos < self.tables_order.len() {
            let (cur_db, cur_tbl) = &self.tables_order[self.table_pos];
            match (cur_db.as_str(), cur_tbl.as_str()).cmp(&(db, table)) {
                Ordering::Less => {
                    self.begin_current_table()?;
                    self.drain_active_table()?;
                }
                Ordering::Equal => {
                    self.begin_current_table()?;
                    return Ok(true);
                }
                Ordering::Greater => {
                    bail!("master archive table `{db}.{table}` requested out of catalog order");
                }
            }
        }
        Ok(false)
    }

    pub(super) fn next_row(&mut self) -> Result<Option<CanonicalRow>> {
        if let Some(row) = self.buf.pop_front() {
            return Ok(Some(row));
        }
        if !self.in_table {
            return Ok(None);
        }
        let frame = self.stream.read_next()?;
        if frame.is_empty() {
            self.hasher.end_table()?;
            self.in_table = false;
            self.table_pos += 1;
            self.tables_read += 1;
            return Ok(None);
        }

        let (db, table) = &self.tables_order[self.table_pos];
        let def = lookup_table(&self.catalog, db, table)?;
        let mut rest = frame.as_slice();
        let mut count = 0usize;
        while !rest.is_empty() {
            ensure!(count < BATCH_ROWS, "too many rows in backup frame");
            let (pk, bytes) = if self.is_v5 {
                let (vals, tail) = postcard::take_from_bytes::<Vec<Value>>(rest)
                    .context("invalid positional backup row")?;
                let consumed = rest.len() - tail.len();
                ensure!(
                    vals.len() == def.columns.len(),
                    "positional row column count mismatch in `{db}.{table}`"
                );
                let pk = extract_pk_bytes(def, self.current_pk_idx, &vals)?;
                let canonical = rest[..consumed].to_vec();
                rest = tail;
                (pk, canonical)
            } else {
                let (row, tail) = postcard::take_from_bytes::<RowMap>(rest)
                    .context("invalid legacy backup row")?;
                let canonical = encode_canonical_row(def, &row)?;
                let pk_col = &def.columns[self.current_pk_idx].name;
                let pk_val = row
                    .get(pk_col)
                    .with_context(|| format!("missing primary key `{pk_col}` in `{db}.{table}`"))?;
                let pk = hpql_engine::eval::encode_key_value(pk_val);
                rest = tail;
                (pk, canonical)
            };
            let digest = row_digest(&bytes);
            self.hasher.feed_row(&pk, &digest)?;
            self.rows_read += 1;
            count += 1;
            self.buf.push_back(CanonicalRow { pk, bytes, digest });
        }
        Ok(self.buf.pop_front())
    }

    pub(super) fn finish(mut self) -> Result<[u8; 32]> {
        self.drain_active_table()?;
        while self.table_pos < self.tables_order.len() {
            self.begin_current_table()?;
            self.drain_active_table()?;
        }
        let footer_bytes = self.stream.finish()?;
        let computed_hash = self.hasher.finish()?;
        if self.is_v5 {
            let footer: MasterFooter = decode(&footer_bytes)?;
            ensure!(
                (footer.tables, footer.rows) == (self.tables_read, self.rows_read),
                "backup counts do not match"
            );
            ensure!(
                footer.state_hash == computed_hash,
                "backup state hash mismatch"
            );
        } else {
            let counts: (usize, usize) = decode(&footer_bytes)?;
            ensure!(
                counts == (self.tables_read, self.rows_read),
                "backup counts do not match"
            );
        }
        Ok(computed_hash)
    }
}

/// Pull-based streaming reader for compact encrypted `HPQLIDX1` snapshot indexes.
pub(super) struct IndexReader {
    stream: StreamReader<Box<dyn Read>>,
    archive_id: [u8; 16],
    catalog: Catalog,
    tables_order: Vec<(String, String)>,
    table_pos: usize,
    in_table: bool,
    buf: VecDeque<(Vec<u8>, [u8; 32])>,
    hasher: StateHasher,
    tables_read: usize,
    rows_read: usize,
}

impl IndexReader {
    pub(super) fn from_reader(mut reader: Box<dyn Read>, key: &MasterKey) -> Result<Self> {
        let mut archive_id = [0u8; 16];
        reader
            .read_exact(&mut archive_id)
            .context("truncated HPQLIDX1 archive id")?;
        ensure!(
            archive_id != LEGACY_ARCHIVE_ID,
            "invalid zero archive id in HPQLIDX1 header"
        );
        let mut nonce = [0u8; 19];
        reader
            .read_exact(&mut nonce)
            .context("truncated HPQLIDX1 nonce")?;
        let decryptor = key.archive_decryptor_with_domain(INDEX_DOMAIN, &nonce);
        let mut stream =
            StreamReader::new(reader, decryptor, index_aad(&archive_id).to_vec(), true);
        let catalog_json = stream.read_next()?;
        let catalog: Catalog =
            serde_json::from_slice(&catalog_json).context("invalid index catalog")?;
        catalog
            .validate_open(false)
            .context("index catalog requires a newer HPQL version")?;
        let tables_order = collect_table_order(&catalog);
        let hasher = StateHasher::new(&catalog_json);
        Ok(Self {
            stream,
            archive_id,
            catalog,
            tables_order,
            table_pos: 0,
            in_table: false,
            buf: VecDeque::new(),
            hasher,
            tables_read: 0,
            rows_read: 0,
        })
    }

    pub(super) fn archive_id(&self) -> [u8; 16] {
        self.archive_id
    }

    pub(super) fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    fn begin_current_table(&mut self) -> Result<()> {
        ensure!(!self.in_table, "index reader already positioned in a table");
        let (db, table) = self
            .tables_order
            .get(self.table_pos)
            .context("index reader table index out of bounds")?;
        self.hasher.begin_table(db, table)?;
        self.in_table = true;
        Ok(())
    }

    fn drain_active_table(&mut self) -> Result<()> {
        while self.in_table {
            if self.next_entry()?.is_none() {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn skip_to_table(&mut self, db: &str, table: &str) -> Result<bool> {
        self.drain_active_table()?;
        if !self
            .catalog
            .databases
            .get(db)
            .is_some_and(|d| d.tables.contains_key(table))
        {
            return Ok(false);
        }
        while self.table_pos < self.tables_order.len() {
            let (cur_db, cur_tbl) = &self.tables_order[self.table_pos];
            match (cur_db.as_str(), cur_tbl.as_str()).cmp(&(db, table)) {
                Ordering::Less => {
                    self.begin_current_table()?;
                    self.drain_active_table()?;
                }
                Ordering::Equal => {
                    self.begin_current_table()?;
                    return Ok(true);
                }
                Ordering::Greater => {
                    bail!("index table `{db}.{table}` requested out of catalog order");
                }
            }
        }
        Ok(false)
    }

    pub(super) fn next_entry(&mut self) -> Result<Option<(Vec<u8>, [u8; 32])>> {
        if let Some(entry) = self.buf.pop_front() {
            return Ok(Some(entry));
        }
        if !self.in_table {
            return Ok(None);
        }
        let frame = self.stream.read_next()?;
        if frame.is_empty() {
            self.hasher.end_table()?;
            self.in_table = false;
            self.table_pos += 1;
            self.tables_read += 1;
            return Ok(None);
        }

        let mut rest = frame.as_slice();
        let mut count = 0usize;
        while !rest.is_empty() {
            ensure!(
                count < INDEX_BATCH_ENTRIES,
                "too many entries in index frame"
            );
            let (entry, tail) =
                postcard::take_from_bytes::<IndexEntry>(rest).context("invalid index entry")?;
            self.hasher.feed_row(&entry.pk, &entry.digest)?;
            self.rows_read += 1;
            count += 1;
            self.buf.push_back((entry.pk, entry.digest));
            rest = tail;
        }
        Ok(self.buf.pop_front())
    }

    pub(super) fn finish(mut self) -> Result<[u8; 32]> {
        self.drain_active_table()?;
        while self.table_pos < self.tables_order.len() {
            self.begin_current_table()?;
            self.drain_active_table()?;
        }
        let footer_bytes = self.stream.finish()?;
        let footer: IndexFooter = decode(&footer_bytes)?;
        let computed_hash = self.hasher.finish()?;
        ensure!(
            (footer.tables, footer.rows) == (self.tables_read, self.rows_read),
            "index counts do not match"
        );
        ensure!(
            footer.state_hash == computed_hash,
            "index state hash mismatch"
        );
        Ok(computed_hash)
    }
}

/// Pull-based streaming reader for `HPQLDIF1` differential/incremental archives.
pub(super) struct DiffReader {
    stream: StreamReader<Box<dyn Read>>,
    archive_id: [u8; 16],
    base_archive_id: [u8; 16],
    catalog: Catalog,
    catalog_json: Vec<u8>,
    tables_order: Vec<(String, String)>,
    table_pos: usize,
    active_mode: Option<TableDeltaMode>,
    current_pk_idx: usize,
    prev_pk: Option<Vec<u8>>,
    op_buf: VecDeque<DiffOp>,
    row_buf: VecDeque<CanonicalRow>,
    table_upserts: usize,
    table_deletes: usize,
    tables_read: usize,
    unchanged_tables: usize,
    replaced_tables: usize,
    patched_tables: usize,
    total_upserts: usize,
    total_deletes: usize,
}

impl DiffReader {
    pub(super) fn open_path(path: &Path, key: &MasterKey) -> Result<Self> {
        let mut reader = open_regular_file(path, "diff archive")?;
        let mut magic = [0u8; 8];
        reader
            .read_exact(&mut magic)
            .context("truncated diff archive header")?;
        ensure!(
            &magic == DIFF_MAGIC,
            "expected an `HPQLDIF1` diff archive at `{}`",
            path.display()
        );
        Self::from_reader(Box::new(reader), key)
    }

    pub(super) fn from_reader(mut reader: Box<dyn Read>, key: &MasterKey) -> Result<Self> {
        let mut archive_id = [0u8; 16];
        reader
            .read_exact(&mut archive_id)
            .context("truncated HPQLDIF1 archive id")?;
        ensure!(
            archive_id != LEGACY_ARCHIVE_ID,
            "invalid zero archive id in HPQLDIF1 header"
        );
        let mut base_archive_id = [0u8; 16];
        reader
            .read_exact(&mut base_archive_id)
            .context("truncated HPQLDIF1 base archive id")?;
        let mut nonce = [0u8; 19];
        reader
            .read_exact(&mut nonce)
            .context("truncated HPQLDIF1 nonce")?;
        let decryptor = key.archive_decryptor_with_domain(DIFF_DOMAIN, &nonce);
        let mut stream = StreamReader::new(
            reader,
            decryptor,
            diff_aad(&archive_id, &base_archive_id).to_vec(),
            true,
        );
        let catalog_json = stream.read_next()?;
        let catalog: Catalog =
            serde_json::from_slice(&catalog_json).context("invalid diff catalog")?;
        catalog
            .validate_open(false)
            .context("diff catalog requires a newer HPQL version")?;
        let tables_order = collect_table_order(&catalog);
        Ok(Self {
            stream,
            archive_id,
            base_archive_id,
            catalog,
            catalog_json,
            tables_order,
            table_pos: 0,
            active_mode: None,
            current_pk_idx: 0,
            prev_pk: None,
            op_buf: VecDeque::new(),
            row_buf: VecDeque::new(),
            table_upserts: 0,
            table_deletes: 0,
            tables_read: 0,
            unchanged_tables: 0,
            replaced_tables: 0,
            patched_tables: 0,
            total_upserts: 0,
            total_deletes: 0,
        })
    }

    pub(super) fn archive_id(&self) -> [u8; 16] {
        self.archive_id
    }

    pub(super) fn base_archive_id(&self) -> [u8; 16] {
        self.base_archive_id
    }

    pub(super) fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub(super) fn catalog_json(&self) -> &[u8] {
        &self.catalog_json
    }

    pub(super) fn begin_table(&mut self, db: &str, table: &str) -> Result<TableDeltaMode> {
        ensure!(self.active_mode.is_none(), "previous diff table not closed");
        let (expected_db, expected_table) = self
            .tables_order
            .get(self.table_pos)
            .context("diff archive has no more tables")?;
        ensure!(
            expected_db == db && expected_table == table,
            "diff archive table order mismatch (expected `{expected_db}.{expected_table}`, got `{db}.{table}`)"
        );
        let def = lookup_table(&self.catalog, db, table)?;
        self.current_pk_idx = pk_col_index(def)?;
        let mode_frame = self.stream.read_next()?;
        let mode: TableDeltaMode = decode(&mode_frame)?;
        self.active_mode = Some(mode);
        self.prev_pk = None;
        self.table_upserts = 0;
        self.table_deletes = 0;
        Ok(mode)
    }

    fn record_pk_order(prev_pk: &mut Option<Vec<u8>>, pk: &[u8]) -> Result<()> {
        ensure!(!pk.is_empty(), "empty primary key in diff archive");
        if let Some(prev) = prev_pk.as_ref() {
            ensure!(
                prev.as_slice() < pk,
                "diff archive primary keys are out of order or duplicated"
            );
        }
        match prev_pk {
            Some(prev) => {
                prev.clear();
                prev.extend_from_slice(pk);
            }
            None => *prev_pk = Some(pk.to_vec()),
        }
        Ok(())
    }

    pub(super) fn next_patch_op(&mut self) -> Result<Option<DiffOp>> {
        if let Some(op) = self.op_buf.pop_front() {
            return Ok(Some(op));
        }
        if self.active_mode != Some(TableDeltaMode::Patch) {
            return Ok(None);
        }
        let frame = self.stream.read_next()?;
        if frame.is_empty() {
            self.active_mode = None;
            self.table_pos += 1;
            self.tables_read += 1;
            if self.table_upserts == 0 && self.table_deletes == 0 {
                self.unchanged_tables += 1;
            } else {
                self.patched_tables += 1;
            }
            return Ok(None);
        }

        let (db, table) = &self.tables_order[self.table_pos];
        let def = lookup_table(&self.catalog, db, table)?;
        let pk_idx = self.current_pk_idx;
        let mut rest = frame.as_slice();
        let mut count = 0usize;
        while !rest.is_empty() {
            ensure!(count < BATCH_ROWS, "too many diff ops in backup frame");
            let (op, tail) =
                postcard::take_from_bytes::<DiffOp>(rest).context("invalid diff record")?;
            Self::record_pk_order(&mut self.prev_pk, op.pk())?;
            match &op {
                DiffOp::Upsert { pk, row } => {
                    let vals = decode_canonical_row_values(def, row)?;
                    ensure!(
                        extract_pk_bytes(def, pk_idx, &vals)? == *pk,
                        "diff upsert primary key mismatch"
                    );
                    self.table_upserts += 1;
                    self.total_upserts += 1;
                }
                DiffOp::Delete { .. } => {
                    self.table_deletes += 1;
                    self.total_deletes += 1;
                }
            }
            self.op_buf.push_back(op);
            count += 1;
            rest = tail;
        }
        Ok(self.op_buf.pop_front())
    }

    pub(super) fn next_replace_row(&mut self) -> Result<Option<CanonicalRow>> {
        if let Some(row) = self.row_buf.pop_front() {
            return Ok(Some(row));
        }
        if self.active_mode != Some(TableDeltaMode::Replace) {
            return Ok(None);
        }
        let frame = self.stream.read_next()?;
        if frame.is_empty() {
            self.active_mode = None;
            self.table_pos += 1;
            self.tables_read += 1;
            self.replaced_tables += 1;
            return Ok(None);
        }

        let (db, table) = &self.tables_order[self.table_pos];
        let def = lookup_table(&self.catalog, db, table)?;
        let pk_idx = self.current_pk_idx;
        let mut rest = frame.as_slice();
        let mut count = 0usize;
        while !rest.is_empty() {
            ensure!(count < BATCH_ROWS, "too many rows in diff replace frame");
            let (vals, tail) = postcard::take_from_bytes::<Vec<Value>>(rest)
                .context("invalid positional row in diff replace frame")?;
            let consumed = rest.len() - tail.len();
            ensure!(
                vals.len() == def.columns.len(),
                "positional row column count mismatch in diff replace frame"
            );
            let pk = extract_pk_bytes(def, pk_idx, &vals)?;
            Self::record_pk_order(&mut self.prev_pk, &pk)?;
            let bytes = rest[..consumed].to_vec();
            let digest = row_digest(&bytes);
            self.table_upserts += 1;
            self.total_upserts += 1;
            self.row_buf.push_back(CanonicalRow { pk, bytes, digest });
            count += 1;
            rest = tail;
        }
        Ok(self.row_buf.pop_front())
    }

    pub(super) fn finish(
        self,
        expected_base_state_hash: [u8; 32],
        computed_target_state_hash: [u8; 32],
        total_rows: usize,
    ) -> Result<DiffFooter> {
        ensure!(
            self.active_mode.is_none() && self.table_pos == self.tables_order.len(),
            "diff archive finalized with unread tables"
        );
        let footer_bytes = self.stream.finish()?;
        let footer: DiffFooter = decode(&footer_bytes)?;
        ensure!(
            footer.base_state_hash == expected_base_state_hash,
            "diff base state hash mismatch (wrong master or corrupted base)"
        );
        ensure!(
            footer.target_state_hash == computed_target_state_hash,
            "diff target state hash mismatch (reconstructed state does not match archive)"
        );
        ensure!(
            footer.tables == self.tables_read
                && footer.unchanged_tables == self.unchanged_tables
                && footer.replaced_tables == self.replaced_tables
                && footer.patched_tables == self.patched_tables
                && footer.upserts == self.total_upserts
                && footer.deletes == self.total_deletes
                && footer.total_rows == total_rows,
            "diff archive counts do not match"
        );
        Ok(footer)
    }
}

enum ActiveMerge {
    Patch {
        pending_base: Option<CanonicalRow>,
        pending_op: Option<DiffOp>,
    },
    Replace,
}

/// Composes a base [`ArchiveCursor`] with one `HPQLDIF1` [`DiffReader`] in O(1) memory.
pub(super) struct PatchedCursor {
    base: ArchiveCursor,
    diff: DiffReader,
    tables_order: Vec<(String, String)>,
    table_pos: usize,
    active: Option<ActiveMerge>,
    hasher: StateHasher,
    total_rows: usize,
}

impl PatchedCursor {
    fn new(base: ArchiveCursor, diff: DiffReader) -> Result<Self> {
        ensure!(
            diff.base_archive_id() == base.archive_id(),
            "diff archive does not match base archive id (wrong master or out-of-order diff chain)"
        );
        let tables_order = collect_table_order(diff.catalog());
        let hasher = StateHasher::new(diff.catalog_json());
        Ok(Self {
            base,
            diff,
            tables_order,
            table_pos: 0,
            active: None,
            hasher,
            total_rows: 0,
        })
    }

    fn begin_current_table(&mut self) -> Result<()> {
        ensure!(self.active.is_none(), "patched cursor already in a table");
        let (db, table) = self
            .tables_order
            .get(self.table_pos)
            .context("patched cursor table index out of bounds")?
            .clone();
        let mode = self.diff.begin_table(&db, &table)?;
        self.hasher.begin_table(&db, &table)?;
        match mode {
            TableDeltaMode::Patch => {
                let base_tbl = self
                    .base
                    .catalog()
                    .databases
                    .get(&db)
                    .and_then(|d| d.tables.get(&table))
                    .with_context(|| {
                        format!("diff patches table `{db}.{table}` absent from base archive")
                    })?;
                let diff_tbl = lookup_table(self.diff.catalog(), &db, &table)?;
                ensure!(
                    same_row_layout(base_tbl, diff_tbl),
                    "diff patches table `{db}.{table}` across incompatible column layouts"
                );
                ensure!(
                    self.base.skip_to_table(&db, &table)?,
                    "failed to align base archive on table `{db}.{table}`"
                );
                let pending_base = self.base.next_row()?;
                let pending_op = self.diff.next_patch_op()?;
                self.active = Some(ActiveMerge::Patch {
                    pending_base,
                    pending_op,
                });
            }
            TableDeltaMode::Replace => {
                // Drain any prior version of this table in `base` so every frame of `base`
                // remains authenticated and hashed.
                if self.base.skip_to_table(&db, &table)? {
                    while self.base.next_row()?.is_some() {}
                }
                self.active = Some(ActiveMerge::Replace);
            }
        }
        Ok(())
    }

    fn drain_active_table(&mut self) -> Result<()> {
        while self.active.is_some() {
            if self.next_row()?.is_none() {
                break;
            }
        }
        Ok(())
    }

    fn skip_to_table(&mut self, db: &str, table: &str) -> Result<bool> {
        self.drain_active_table()?;
        if !self
            .diff
            .catalog()
            .databases
            .get(db)
            .is_some_and(|d| d.tables.contains_key(table))
        {
            return Ok(false);
        }
        while self.table_pos < self.tables_order.len() {
            let (cur_db, cur_tbl) = &self.tables_order[self.table_pos];
            match (cur_db.as_str(), cur_tbl.as_str()).cmp(&(db, table)) {
                Ordering::Less => {
                    self.begin_current_table()?;
                    self.drain_active_table()?;
                }
                Ordering::Equal => {
                    self.begin_current_table()?;
                    return Ok(true);
                }
                Ordering::Greater => {
                    bail!("patched archive table `{db}.{table}` requested out of catalog order");
                }
            }
        }
        Ok(false)
    }

    fn next_row(&mut self) -> Result<Option<CanonicalRow>> {
        loop {
            let Some(active) = self.active.as_mut() else {
                return Ok(None);
            };
            let emitted = match active {
                ActiveMerge::Replace => self.diff.next_replace_row()?,
                ActiveMerge::Patch {
                    pending_base,
                    pending_op,
                } => match (pending_base.as_ref(), pending_op.as_ref()) {
                    (Some(b), Some(op)) => match b.pk.as_slice().cmp(op.pk()) {
                        Ordering::Less => {
                            let row = pending_base.take();
                            *pending_base = self.base.next_row()?;
                            row
                        }
                        Ordering::Equal => {
                            let _old = pending_base.take();
                            let op = pending_op.take().expect("checked Some");
                            *pending_base = self.base.next_row()?;
                            *pending_op = self.diff.next_patch_op()?;
                            match op {
                                DiffOp::Upsert { pk, row } => {
                                    let digest = row_digest(&row);
                                    Some(CanonicalRow {
                                        pk,
                                        bytes: row,
                                        digest,
                                    })
                                }
                                DiffOp::Delete { .. } => continue,
                            }
                        }
                        Ordering::Greater => {
                            let op = pending_op.take().expect("checked Some");
                            *pending_op = self.diff.next_patch_op()?;
                            match op {
                                DiffOp::Upsert { pk, row } => {
                                    let digest = row_digest(&row);
                                    Some(CanonicalRow {
                                        pk,
                                        bytes: row,
                                        digest,
                                    })
                                }
                                DiffOp::Delete { .. } => {
                                    bail!("diff archive deletes a primary key absent from base");
                                }
                            }
                        }
                    },
                    (Some(_), None) => {
                        let row = pending_base.take();
                        *pending_base = self.base.next_row()?;
                        row
                    }
                    (None, Some(_)) => {
                        let op = pending_op.take().expect("checked Some");
                        *pending_op = self.diff.next_patch_op()?;
                        match op {
                            DiffOp::Upsert { pk, row } => {
                                let digest = row_digest(&row);
                                Some(CanonicalRow {
                                    pk,
                                    bytes: row,
                                    digest,
                                })
                            }
                            DiffOp::Delete { .. } => {
                                bail!("diff archive deletes a primary key absent from base");
                            }
                        }
                    }
                    (None, None) => None,
                },
            };

            if let Some(row) = emitted {
                self.hasher.feed_row(&row.pk, &row.digest)?;
                self.total_rows += 1;
                return Ok(Some(row));
            }

            self.hasher.end_table()?;
            self.active = None;
            self.table_pos += 1;
            return Ok(None);
        }
    }

    fn finish(mut self) -> Result<[u8; 32]> {
        self.drain_active_table()?;
        while self.table_pos < self.tables_order.len() {
            self.begin_current_table()?;
            self.drain_active_table()?;
        }
        let base_state_hash = self.base.finish()?;
        let target_state_hash = self.hasher.finish()?;
        let _footer = self
            .diff
            .finish(base_state_hash, target_state_hash, self.total_rows)?;
        Ok(target_state_hash)
    }
}

/// Pull-based streaming cursor over either a master archive or a `master + diff1 + ... + diffN` chain.
pub(super) enum ArchiveCursor {
    Master(Box<MasterReader>),
    Patched(Box<PatchedCursor>),
}

impl ArchiveCursor {
    pub(super) fn open_chain(
        master: &Path,
        diffs: &[impl AsRef<Path>],
        key: &MasterKey,
    ) -> Result<Self> {
        let mut cursor = Self::Master(Box::new(MasterReader::open_path(master, key)?));
        for diff_path in diffs {
            let diff = DiffReader::open_path(diff_path.as_ref(), key)?;
            cursor = cursor.apply_diff(diff)?;
        }
        Ok(cursor)
    }

    pub(super) fn apply_diff(self, diff: DiffReader) -> Result<Self> {
        Ok(Self::Patched(Box::new(PatchedCursor::new(self, diff)?)))
    }

    pub(super) fn archive_id(&self) -> [u8; 16] {
        match self {
            Self::Master(m) => m.archive_id(),
            Self::Patched(p) => p.diff.archive_id(),
        }
    }

    pub(super) fn catalog(&self) -> &Catalog {
        match self {
            Self::Master(m) => m.catalog(),
            Self::Patched(p) => p.diff.catalog(),
        }
    }

    pub(super) fn catalog_json(&self) -> &[u8] {
        match self {
            Self::Master(m) => m.catalog_json(),
            Self::Patched(p) => p.diff.catalog_json(),
        }
    }

    pub(super) fn skip_to_table(&mut self, db: &str, table: &str) -> Result<bool> {
        match self {
            Self::Master(m) => m.skip_to_table(db, table),
            Self::Patched(p) => p.skip_to_table(db, table),
        }
    }

    pub(super) fn next_row(&mut self) -> Result<Option<CanonicalRow>> {
        match self {
            Self::Master(m) => m.next_row(),
            Self::Patched(p) => p.next_row(),
        }
    }

    pub(super) fn finish(self) -> Result<[u8; 32]> {
        match self {
            Self::Master(m) => m.finish(),
            Self::Patched(p) => p.finish(),
        }
    }
}

/// Unified digest-only view over either an archive/chain or a compact `.hpqlidx` file,
/// used as the left-hand side of [`super::diff::create_diff_backup`].
pub(super) enum BaseDigestSource {
    Archive(ArchiveCursor),
    Index(Box<IndexReader>),
}

impl BaseDigestSource {
    pub(super) fn open(
        base: &Path,
        base_apply: &[impl AsRef<Path>],
        key: &MasterKey,
    ) -> Result<Self> {
        let mut reader = open_regular_file(base, "base archive")?;
        let mut magic = [0u8; 8];
        reader
            .read_exact(&mut magic)
            .context("truncated base archive header")?;
        if &magic == INDEX_MAGIC {
            ensure!(
                base_apply.is_empty(),
                "`--base-apply` cannot be combined with an `.hpqlidx` index base (use the latest index directly)"
            );
            return Ok(Self::Index(Box::new(IndexReader::from_reader(
                Box::new(reader),
                key,
            )?)));
        }
        let mut cursor = ArchiveCursor::Master(Box::new(MasterReader::from_reader(
            Box::new(reader),
            magic,
            key,
        )?));
        for diff_path in base_apply {
            let diff = DiffReader::open_path(diff_path.as_ref(), key)?;
            cursor = cursor.apply_diff(diff)?;
        }
        Ok(Self::Archive(cursor))
    }

    pub(super) fn archive_id(&self) -> [u8; 16] {
        match self {
            Self::Archive(a) => a.archive_id(),
            Self::Index(i) => i.archive_id(),
        }
    }

    pub(super) fn catalog(&self) -> &Catalog {
        match self {
            Self::Archive(a) => a.catalog(),
            Self::Index(i) => i.catalog(),
        }
    }

    pub(super) fn skip_to_table(&mut self, db: &str, table: &str) -> Result<bool> {
        match self {
            Self::Archive(a) => a.skip_to_table(db, table),
            Self::Index(i) => i.skip_to_table(db, table),
        }
    }

    pub(super) fn next_digest(&mut self) -> Result<Option<(Vec<u8>, [u8; 32])>> {
        match self {
            Self::Archive(a) => Ok(a.next_row()?.map(|r| (r.pk, r.digest))),
            Self::Index(i) => i.next_entry(),
        }
    }

    pub(super) fn finish(self) -> Result<[u8; 32]> {
        match self {
            Self::Archive(a) => a.finish(),
            Self::Index(i) => i.finish(),
        }
    }
}

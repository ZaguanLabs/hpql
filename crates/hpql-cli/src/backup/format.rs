//! Binary framing, canonical row encoding, LZ4 frame compression, and state hashing
//! for `HPQLBAK5` (master), `HPQLDIF1` (diff), and `HPQLIDX1` (compact snapshot index).

use std::io::{Read, Write};

use anyhow::{Context, Result, bail, ensure};
use blake2::{Blake2b, Digest, digest::consts::U32};
use hpql_core::{TableDef, Value};
use hpql_engine::{RowMap, eval::encode_key_value};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub(super) const MAGIC: &[u8; 8] = b"HPQLBAK5";
pub(super) const V4_MAGIC: &[u8; 8] = b"HPQLBAK4";
pub(super) const V3_MAGIC: &[u8; 8] = b"HPQLBAK3";
pub(super) const V2_MAGIC: &[u8; 8] = b"HPQLBAK2";
pub(super) const LEGACY_MAGIC: &[u8; 8] = b"HPQLBAK1";
pub(super) const DIFF_MAGIC: &[u8; 8] = b"HPQLDIF1";
pub(super) const INDEX_MAGIC: &[u8; 8] = b"HPQLIDX1";

pub(super) const V5_DOMAIN: &[u8] = b"hpql-backup-v5";
pub(super) const DIFF_DOMAIN: &[u8] = b"hpql-backup-diff-v1";
pub(super) const INDEX_DOMAIN: &[u8] = b"hpql-backup-idx-v1";

pub(super) const LEGACY_ARCHIVE_ID: [u8; 16] = [0u8; 16];
pub(super) const BACKUP_AAD_ID: u64 = 0x4241_434B_5550_0001;
pub(super) const TAG_BYTES: usize = 16;
pub(super) const MAX_FRAME: usize = 64 * 1024 * 1024;
/// Maximum sealed frame size for v5/diff/index frames (1-byte codec + 64 MiB payload + 16-byte AEAD tag).
pub(super) const MAX_CODEC_SEALED_FRAME: usize = MAX_FRAME + 1 + TAG_BYTES;
pub(super) const BATCH_BYTES: usize = 1024 * 1024;
pub(super) const BATCH_ROWS: usize = 1024;
pub(super) const INDEX_BATCH_ENTRIES: usize = 4096;

const FRAME_CODEC_RAW: u8 = 0x00;
const FRAME_CODEC_LZ4: u8 = 0x01;
const LZ4_MIN_FRAME_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct MasterFooter {
    pub(super) tables: usize,
    pub(super) rows: usize,
    pub(super) state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct IndexEntry {
    pub(super) pk: Vec<u8>,
    pub(super) digest: [u8; 32],
}

#[derive(Serialize)]
pub(super) struct IndexEntryRef<'a> {
    pub(super) pk: &'a [u8],
    pub(super) digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct IndexFooter {
    pub(super) tables: usize,
    pub(super) rows: usize,
    pub(super) state_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum TableDeltaMode {
    Patch,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum DiffOp {
    Upsert { pk: Vec<u8>, row: Vec<u8> },
    Delete { pk: Vec<u8> },
}

#[derive(Serialize)]
pub(super) enum DiffOpRef<'a> {
    Upsert { pk: &'a [u8], row: &'a [u8] },
    Delete { pk: &'a [u8] },
}

impl DiffOp {
    pub(super) fn pk(&self) -> &[u8] {
        match self {
            Self::Upsert { pk, .. } | Self::Delete { pk } => pk,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DiffFooter {
    pub(super) tables: usize,
    pub(super) unchanged_tables: usize,
    pub(super) replaced_tables: usize,
    pub(super) patched_tables: usize,
    pub(super) upserts: usize,
    pub(super) deletes: usize,
    pub(super) total_rows: usize,
    pub(super) base_state_hash: [u8; 32],
    pub(super) target_state_hash: [u8; 32],
}

pub(super) fn v5_aad(archive_id: &[u8; 16]) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..8].copy_from_slice(MAGIC);
    aad[8..24].copy_from_slice(archive_id);
    aad
}

pub(super) fn index_aad(archive_id: &[u8; 16]) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..8].copy_from_slice(INDEX_MAGIC);
    aad[8..24].copy_from_slice(archive_id);
    aad
}

pub(super) fn diff_aad(archive_id: &[u8; 16], base_archive_id: &[u8; 16]) -> [u8; 40] {
    let mut aad = [0u8; 40];
    aad[..8].copy_from_slice(DIFF_MAGIC);
    aad[8..24].copy_from_slice(archive_id);
    aad[24..40].copy_from_slice(base_archive_id);
    aad
}

pub(super) fn write_frame_limited(
    out: &mut impl Write,
    sealed: &[u8],
    max_sealed: usize,
) -> Result<()> {
    ensure!(sealed.len() <= max_sealed, "backup record exceeds 64 MiB");
    out.write_all(&u32::try_from(sealed.len())?.to_le_bytes())?;
    out.write_all(sealed)?;
    Ok(())
}

pub(super) fn read_frame_limited_into(
    reader: &mut impl Read,
    max_sealed: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    let mut len = [0; 4];
    reader
        .read_exact(&mut len)
        .context("missing or truncated backup frame")?;
    let len = u32::from_le_bytes(len) as usize;
    ensure!(
        (TAG_BYTES..=max_sealed).contains(&len),
        "invalid backup frame length"
    );
    out.clear();
    out.reserve(len);
    reader.take(len as u64).read_to_end(out)?;
    ensure!(out.len() == len, "truncated backup record");
    Ok(())
}

pub(super) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let (value, rest) = postcard::take_from_bytes(bytes).context("invalid backup record")?;
    ensure!(rest.is_empty(), "trailing bytes in backup record");
    Ok(value)
}

pub(super) fn encode_frame_payload_into(
    plain: &[u8],
    compress: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    ensure!(
        plain.len() <= MAX_FRAME,
        "backup frame payload exceeds 64 MiB"
    );
    out.clear();
    if compress && plain.len() >= LZ4_MIN_FRAME_BYTES {
        let max_len = lz4_flex::block::get_maximum_output_size(plain.len());
        out.reserve(1 + 4 + max_len + TAG_BYTES);
        out.resize(5 + max_len, 0);
        if let Ok(written) = lz4_flex::block::compress_into(plain, &mut out[5..])
            && 4 + written < plain.len()
        {
            out[0] = FRAME_CODEC_LZ4;
            let len_u32 = u32::try_from(plain.len())?;
            out[1..5].copy_from_slice(&len_u32.to_le_bytes());
            out.truncate(5 + written);
            return Ok(());
        }
        out.clear();
    }
    out.reserve(1 + plain.len() + TAG_BYTES);
    out.push(FRAME_CODEC_RAW);
    out.extend_from_slice(plain);
    Ok(())
}

pub(super) fn decode_frame_payload(framed: &[u8]) -> Result<Vec<u8>> {
    let (&codec, rest) = framed
        .split_first()
        .context("missing backup frame codec tag")?;
    match codec {
        FRAME_CODEC_RAW => {
            ensure!(rest.len() <= MAX_FRAME, "backup frame exceeds 64 MiB");
            Ok(rest.to_vec())
        }
        FRAME_CODEC_LZ4 => {
            let len_bytes = rest
                .first_chunk::<4>()
                .context("truncated lz4 backup frame header")?;
            let uncompressed = u32::from_le_bytes(*len_bytes) as usize;
            ensure!(
                uncompressed <= MAX_FRAME,
                "decompressed backup frame exceeds 64 MiB"
            );
            let plain = lz4_flex::decompress_size_prepended(rest)
                .map_err(|e| anyhow::anyhow!("backup frame decompression failed: {e}"))?;
            ensure!(
                plain.len() == uncompressed,
                "decompressed backup frame length mismatch"
            );
            Ok(plain)
        }
        other => bail!("unsupported backup frame codec 0x{other:02x}"),
    }
}

pub(super) fn pk_col_index(table: &TableDef) -> Result<usize> {
    let mut found = None;
    for (idx, col) in table.columns.iter().enumerate() {
        if col.primary_key {
            ensure!(
                found.is_none(),
                "table `{}` declares multiple primary keys",
                table.name
            );
            found = Some(idx);
        }
    }
    found.with_context(|| format!("table `{}` has no primary key", table.name))
}

/// Returns `true` when two table definitions share the exact same positional column layout
/// and primary key encoding, making row-level diffing (`TableDeltaMode::Patch`) sound.
pub(super) fn same_row_layout(a: &TableDef, b: &TableDef) -> bool {
    a.columns.len() == b.columns.len()
        && a.pk_column_names() == b.pk_column_names()
        && a.columns.iter().zip(&b.columns).all(|(x, y)| {
            x.name == y.name && x.col_type == y.col_type && x.primary_key == y.primary_key
        })
}

/// Encodes a row positionally in `table.columns` order into `out` with `postcard`,
/// reusing `out`'s allocation across rows.
pub(super) fn encode_canonical_row_into(
    table: &TableDef,
    row: &RowMap,
    out: &mut Vec<u8>,
) -> Result<()> {
    ensure!(
        row.len() == table.columns.len(),
        "row column count does not match table `{}`",
        table.name
    );
    let mut values = Vec::with_capacity(table.columns.len());
    for col in &table.columns {
        let val = row.get(&col.name).with_context(|| {
            format!(
                "row missing column `{}` on table `{}`",
                col.name, table.name
            )
        })?;
        values.push(val);
    }
    out.clear();
    let buf = std::mem::take(out);
    *out = postcard::to_extend(&values, buf).context("failed to encode canonical row")?;
    Ok(())
}

/// Encodes a row positionally in `table.columns` order with `postcard`, omitting repeated
/// column names. Produces a deterministic canonical representation shared by `HPQLBAK5`,
/// `HPQLDIF1`, `HPQLIDX1`, and `StateHasher`.
pub(super) fn encode_canonical_row(table: &TableDef, row: &RowMap) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    encode_canonical_row_into(table, row, &mut out)?;
    Ok(out)
}

pub(super) fn decode_canonical_row_values(table: &TableDef, bytes: &[u8]) -> Result<Vec<Value>> {
    let values: Vec<Value> = decode(bytes)?;
    ensure!(
        values.len() == table.columns.len(),
        "positional row column count does not match table `{}`",
        table.name
    );
    Ok(values)
}

pub(super) fn values_to_row_map(table: &TableDef, values: Vec<Value>) -> Result<RowMap> {
    ensure!(
        values.len() == table.columns.len(),
        "positional row column count does not match table `{}`",
        table.name
    );
    let mut map = RowMap::new();
    for (col, val) in table.columns.iter().zip(values) {
        map.insert(col.name.clone(), val);
    }
    Ok(map)
}

pub(super) fn extract_pk_bytes(
    table: &TableDef,
    pk_idx: usize,
    values: &[Value],
) -> Result<Vec<u8>> {
    let val = values
        .get(pk_idx)
        .with_context(|| format!("missing primary key value on table `{}`", table.name))?;
    Ok(encode_key_value(val))
}

/// Domain-separated `BLAKE2b-256` digest of canonical positional row bytes.
pub(super) fn row_digest(canonical_row: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(b"hpql-row-v1\0");
    hasher.update(canonical_row);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Deterministic `BLAKE2b-256` accumulator over an entire logical snapshot
/// (`catalog_json` + every table's rows in strictly ascending `(db, table, pk_bytes)` order).
///
/// Feeds per-row [`row_digest`] values rather than raw payloads so compact `HPQLIDX1`
/// indexes produce and verify the exact same state hash as full archives and merged chains.
pub(super) struct StateHasher {
    hasher: Blake2b<U32>,
    prev_pk: Option<Vec<u8>>,
    in_table: bool,
}

impl StateHasher {
    pub(super) fn new(catalog_json: &[u8]) -> Self {
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(b"hpql-state-v1\0");
        let len = u64::try_from(catalog_json.len()).unwrap_or(u64::MAX);
        hasher.update(len.to_le_bytes());
        hasher.update(catalog_json);
        Self {
            hasher,
            prev_pk: None,
            in_table: false,
        }
    }

    pub(super) fn begin_table(&mut self, db: &str, table: &str) -> Result<()> {
        ensure!(!self.in_table, "nested table state hashing");
        self.hasher.update([0x01]);
        self.hasher.update(u32::try_from(db.len())?.to_le_bytes());
        self.hasher.update(db.as_bytes());
        self.hasher
            .update(u32::try_from(table.len())?.to_le_bytes());
        self.hasher.update(table.as_bytes());
        self.prev_pk = None;
        self.in_table = true;
        Ok(())
    }

    pub(super) fn feed_row(&mut self, pk: &[u8], digest: &[u8; 32]) -> Result<()> {
        ensure!(self.in_table, "row hashed outside active table");
        if let Some(prev) = &self.prev_pk {
            ensure!(
                prev.as_slice() < pk,
                "backup rows are out of primary key order or duplicated"
            );
        }
        self.hasher.update([0x02]);
        self.hasher.update(u32::try_from(pk.len())?.to_le_bytes());
        self.hasher.update(pk);
        self.hasher.update(digest);
        match &mut self.prev_pk {
            Some(prev) => {
                prev.clear();
                prev.extend_from_slice(pk);
            }
            None => self.prev_pk = Some(pk.to_vec()),
        }
        Ok(())
    }

    pub(super) fn end_table(&mut self) -> Result<()> {
        ensure!(self.in_table, "table ended without begin_table");
        self.hasher.update([0x03]);
        self.prev_pk = None;
        self.in_table = false;
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<[u8; 32]> {
        ensure!(!self.in_table, "state hasher finalized with open table");
        self.hasher.update([0x04]);
        let digest = self.hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }
}

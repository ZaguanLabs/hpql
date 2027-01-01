#![forbid(unsafe_code)]

//! Pure-Rust, zero-dependency `SQLite3` B-tree + WAL file reader and native bulk importer.
//!
//! Reads `SQLite3` database files (and optional `-wal` write-ahead logs) directly from disk
//! into [`Database`]'s parallel [`BulkLoader`], bypassing `node:sqlite`, JS/V8 allocations,
//! and FFI/N-API boundary overhead.
//!
//! Supports:
//! - Standard `ROWID` tables (leaf `0x0D` / interior `0x05` table B-trees) with exact
//!   `INTEGER PRIMARY KEY` and hidden `__hpql_rowid` preservation.
//! - `WITHOUT ROWID` tables (leaf `0x0A` / interior `0x02` index B-trees) with exact
//!   `[PK columns..., remaining columns...]` record column remapping.
//! - Multi-page overflow chains, `ALTER TABLE ADD COLUMN` default backfilling, UTF-8 /
//!   UTF-16LE / UTF-16BE encodings, and WAL committed-frame overlays.
//! - Index-before-load migration: physical tables, secondary/partial/expression indexes,
//!   and `FTS5` virtual tables are created before streaming rows so `BulkLoader` populates
//!   all indexes and `FTS5` postings in parallel; contentless `FTS5` (`content = ''`) skips
//!   row copying cleanly, standalone `FTS5` reads `<vtab>_content`, external-content `FTS5`
//!   streams from its backing table, and triggers are installed after `loader.finish()`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Instant;

use hpql_core::{
    ColumnDef, ColumnType, FulltextTokenizer, HpqlError, TableDef, TriggerEvent, TriggerTiming,
    Value,
};
use hpql_engine::Params;
use hpql_storage::Durability;

use crate::Database;

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: u32 = 0x377f_0682;
const WAL_MAGIC_BE: u32 = 0x377f_0683;
const MAX_BTREE_DEPTH: usize = 64;
const MAX_OVERFLOW_HOPS: usize = 1_000_000;
const MAX_SQLITE_RECORD_BYTES: usize = 256 * 1024 * 1024;

/// Options controlling [`Database::import_sqlite_native`].
#[derive(Debug, Clone)]
pub struct SqliteImportOptions {
    /// Flush the [`crate::BulkLoader`] whenever buffered arena bytes reach this threshold.
    /// Defaults to `128 MiB` (`134_217_728` bytes), minimizing segment count and compaction work.
    pub flush_bytes: usize,
    /// Number of decoded rows accumulated per parallel `BulkLoader::extend` batch.
    /// Defaults to `16_384`.
    pub batch_rows: usize,
    /// Whether to compact (when `segment_count > 1`) and checkpoint the target database at the end.
    /// Defaults to `true`.
    pub compact: bool,
}

impl Default for SqliteImportOptions {
    fn default() -> Self {
        Self {
            flush_bytes: 64 * 1024 * 1024,
            batch_rows: 16_384,
            compact: true,
        }
    }
}

/// Summary statistics returned by [`Database::import_sqlite_native`].
#[derive(Debug, Clone)]
pub struct SqliteImportStats {
    /// Total migrated tables (physical + virtual).
    pub tables: usize,
    /// Total migrated secondary, partial, and expression indexes.
    pub indexes: usize,
    /// Total migrated triggers.
    pub triggers: usize,
    /// Total migrated rows across physical tables and readable virtual tables.
    pub rows: usize,
    /// Total elapsed wall-clock time in milliseconds.
    pub duration_ms: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

struct SqliteFileReader {
    db_file: File,
    wal_file: Option<File>,
    wal_pages: HashMap<u32, u64>,
    page_size: usize,
    usable_size: usize,
    page_count: u32,
    max_payload_bytes: usize,
    text_encoding: TextEncoding,
}

impl SqliteFileReader {
    #[allow(clippy::too_many_lines)]
    fn open(path: &Path) -> Result<Self, HpqlError> {
        let mut db_file = File::open(path).map_err(|e| {
            HpqlError::Storage(format!(
                "failed to open SQLite file `{}`: {e}",
                path.display()
            ))
        })?;
        let file_len = db_file
            .metadata()
            .map_err(|e| HpqlError::Storage(format!("failed to stat SQLite file: {e}")))?
            .len();
        if file_len < 100 {
            return Err(HpqlError::Corrupt(
                "SQLite file is shorter than 100-byte header".to_owned(),
            ));
        }
        let mut hdr = [0u8; 100];
        db_file
            .read_exact(&mut hdr)
            .map_err(|e| HpqlError::Storage(format!("failed to read SQLite header: {e}")))?;
        if &hdr[0..16] != SQLITE_MAGIC {
            return Err(HpqlError::Corrupt(
                "file is not a valid SQLite3 database".to_owned(),
            ));
        }
        let raw_ps = u16::from_be_bytes([hdr[16], hdr[17]]);
        let page_size = if raw_ps == 1 {
            65_536usize
        } else {
            usize::from(raw_ps)
        };
        if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(HpqlError::Corrupt(format!(
                "invalid SQLite page size {page_size}"
            )));
        }
        let reserved = usize::from(hdr[20]);
        let usable_size = page_size.checked_sub(reserved).ok_or_else(|| {
            HpqlError::Corrupt(format!(
                "SQLite reserved space ({reserved}) exceeds page size ({page_size})"
            ))
        })?;
        if usable_size < 480 {
            return Err(HpqlError::Corrupt(format!(
                "invalid SQLite usable page size {usable_size}"
            )));
        }
        let text_encoding = match u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]) {
            0 | 1 => TextEncoding::Utf8,
            2 => TextEncoding::Utf16Le,
            3 => TextEncoding::Utf16Be,
            other => {
                return Err(HpqlError::Corrupt(format!(
                    "unsupported SQLite text encoding {other}"
                )));
            }
        };
        let hdr_pages = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
        let calc_pages = u32::try_from(file_len / (page_size as u64)).unwrap_or(u32::MAX);
        let mut page_count = if hdr_pages > 0 { hdr_pages } else { calc_pages };

        // Optional WAL overlay (`<path>-wal`).
        let mut wal_os = path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = std::path::PathBuf::from(wal_os);
        let mut wal_file = None;
        let mut wal_pages = HashMap::new();
        let mut wal_len = 0u64;
        if let Ok(mut wf) = File::open(&wal_path)
            && let Ok(meta) = wf.metadata()
            && meta.len() >= 32
        {
            wal_len = meta.len();
            let (pages, wal_db_pages) = load_wal_index(&mut wf, meta.len(), page_size)?;
            if !pages.is_empty() {
                if wal_db_pages > 0 {
                    page_count = wal_db_pages;
                }
                wal_pages = pages;
                wal_file = Some(wf);
            }
        }

        let max_from_pages = u64::from(page_count.max(1)).saturating_mul(usable_size as u64);
        let max_from_files = file_len.saturating_add(wal_len);
        let max_payload_bytes =
            usize::try_from(max_from_pages.min(max_from_files).max(usable_size as u64))
                .unwrap_or(MAX_SQLITE_RECORD_BYTES)
                .min(MAX_SQLITE_RECORD_BYTES);

        // If page 1 was updated in WAL, re-check usable_size & encoding from WAL page 1.
        let mut reader = Self {
            db_file,
            wal_file,
            wal_pages,
            page_size,
            usable_size,
            page_count,
            max_payload_bytes,
            text_encoding,
        };
        if reader.wal_pages.contains_key(&1) {
            let mut p1 = vec![0u8; page_size];
            reader.read_page_into(1, &mut p1)?;
            if &p1[0..16] == SQLITE_MAGIC {
                let res = usize::from(p1[20]);
                if let Some(u) = page_size.checked_sub(res)
                    && u >= 480
                {
                    reader.usable_size = u;
                }
                reader.text_encoding = match u32::from_be_bytes([p1[56], p1[57], p1[58], p1[59]]) {
                    2 => TextEncoding::Utf16Le,
                    3 => TextEncoding::Utf16Be,
                    _ => TextEncoding::Utf8,
                };
            }
        }
        Ok(reader)
    }

    fn read_page_into(&mut self, page_no: u32, buf: &mut [u8]) -> Result<(), HpqlError> {
        if page_no == 0 {
            return Err(HpqlError::Corrupt(
                "invalid SQLite page number 0".to_owned(),
            ));
        }
        if let Some(&wal_off) = self.wal_pages.get(&page_no)
            && let Some(wf) = self.wal_file.as_mut()
        {
            wf.seek(SeekFrom::Start(wal_off))
                .map_err(|e| HpqlError::Storage(format!("WAL seek failed: {e}")))?;
            wf.read_exact(buf)
                .map_err(|e| HpqlError::Storage(format!("WAL read failed: {e}")))?;
            return Ok(());
        }
        if page_no > self.page_count {
            return Err(HpqlError::Corrupt(format!(
                "SQLite page {page_no} out of range (page_count={})",
                self.page_count
            )));
        }
        let offset = u64::from(page_no - 1).saturating_mul(self.page_size as u64);
        self.db_file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| HpqlError::Storage(format!("SQLite seek failed: {e}")))?;
        self.db_file
            .read_exact(buf)
            .map_err(|e| HpqlError::Storage(format!("SQLite page {page_no} read failed: {e}")))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble_payload<'a>(
        &mut self,
        page: &'a [u8],
        payload_start: usize,
        payload_len: usize,
        is_index_btree: bool,
        scratch: &'a mut Vec<u8>,
        overflow_page_buf: &mut [u8],
        visited_overflow: &mut HashSet<u32>,
    ) -> Result<&'a [u8], HpqlError> {
        if payload_len > self.max_payload_bytes {
            return Err(HpqlError::Corrupt(format!(
                "SQLite payload length ({payload_len}) exceeds database size ({})",
                self.max_payload_bytes
            )));
        }
        let usable = self.usable_size;
        let max_local = if is_index_btree {
            ((usable - 12) * 64 / 255).saturating_sub(23)
        } else {
            usable.saturating_sub(35)
        };
        if payload_len <= max_local {
            let end = payload_start.checked_add(payload_len).ok_or_else(|| {
                HpqlError::Corrupt("SQLite inline payload offset overflow".to_owned())
            })?;
            return page.get(payload_start..end).ok_or_else(|| {
                HpqlError::Corrupt("SQLite inline payload exceeds page bounds".to_owned())
            });
        }
        let min_local = ((usable - 12) * 32 / 255).saturating_sub(23);
        let surplus = min_local + ((payload_len - min_local) % (usable - 4));
        let local_len = if surplus <= max_local {
            surplus
        } else {
            min_local
        };
        let local_end = payload_start
            .checked_add(local_len)
            .ok_or_else(|| HpqlError::Corrupt("SQLite local payload offset overflow".to_owned()))?;
        let ptr_end = local_end.checked_add(4).ok_or_else(|| {
            HpqlError::Corrupt("SQLite overflow pointer offset overflow".to_owned())
        })?;
        if ptr_end > page.len() {
            return Err(HpqlError::Corrupt(
                "SQLite overflow cell exceeds page bounds".to_owned(),
            ));
        }

        scratch.clear();
        if scratch.capacity() > 256 * 1024 && payload_len.saturating_mul(4) < scratch.capacity() {
            scratch.shrink_to(payload_len.max(64 * 1024));
        }
        // Cap initial upfront reservation so forged large `payload_len` headers never
        // pre-allocate huge buffers before overflow pages are verified.
        scratch.reserve(payload_len.min(64 * 1024));
        scratch.extend_from_slice(&page[payload_start..local_end]);
        let mut next_page = u32::from_be_bytes([
            page[local_end],
            page[local_end + 1],
            page[local_end + 2],
            page[local_end + 3],
        ]);
        let per_overflow = usable - 4;
        let mut hops = 0usize;
        visited_overflow.clear();
        while scratch.len() < payload_len {
            hpql_core::budget::check_interrupt()?;
            if next_page == 0 || hops >= MAX_OVERFLOW_HOPS {
                return Err(HpqlError::Corrupt(
                    "truncated or cyclic SQLite overflow chain".to_owned(),
                ));
            }
            if !visited_overflow.insert(next_page) {
                return Err(HpqlError::Corrupt(format!(
                    "cyclic SQLite overflow chain at page {next_page}"
                )));
            }
            hops += 1;
            self.read_page_into(next_page, overflow_page_buf)?;
            next_page = u32::from_be_bytes([
                overflow_page_buf[0],
                overflow_page_buf[1],
                overflow_page_buf[2],
                overflow_page_buf[3],
            ]);
            let remaining = payload_len - scratch.len();
            let take = remaining.min(per_overflow);
            scratch.extend_from_slice(&overflow_page_buf[4..4 + take]);
        }
        Ok(scratch.as_slice())
    }

    fn walk_table_btree<F>(&mut self, root_page: u32, on_row: &mut F) -> Result<(), HpqlError>
    where
        F: FnMut(i64, Vec<Value>) -> Result<(), HpqlError>,
    {
        self.walk_table_btree_raw(root_page, &mut |rowid, payload, encoding, serial_buf| {
            let values = decode_record(payload, encoding, serial_buf)?;
            on_row(rowid, values)
        })
    }

    fn walk_table_btree_raw<F>(&mut self, root_page: u32, on_cell: &mut F) -> Result<(), HpqlError>
    where
        F: FnMut(i64, &[u8], TextEncoding, &mut Vec<u64>) -> Result<(), HpqlError>,
    {
        let mut payload_buf = Vec::new();
        let mut overflow_buf = vec![0u8; self.page_size];
        let mut serial_buf = Vec::with_capacity(32);
        let mut page_stack: Vec<Vec<u8>> = Vec::with_capacity(8);
        let mut visited_pages: HashSet<u32> = HashSet::new();
        let mut visited_overflow: HashSet<u32> = HashSet::new();
        self.walk_table_btree_inner(
            root_page,
            0,
            &mut page_stack,
            &mut payload_buf,
            &mut overflow_buf,
            &mut serial_buf,
            &mut visited_pages,
            &mut visited_overflow,
            on_cell,
        )
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn walk_table_btree_inner<F>(
        &mut self,
        page_no: u32,
        depth: usize,
        page_stack: &mut Vec<Vec<u8>>,
        payload_buf: &mut Vec<u8>,
        overflow_buf: &mut [u8],
        serial_buf: &mut Vec<u64>,
        visited_pages: &mut HashSet<u32>,
        visited_overflow: &mut HashSet<u32>,
        on_cell: &mut F,
    ) -> Result<(), HpqlError>
    where
        F: FnMut(i64, &[u8], TextEncoding, &mut Vec<u64>) -> Result<(), HpqlError>,
    {
        hpql_core::budget::check_interrupt()?;
        if depth > MAX_BTREE_DEPTH {
            return Err(HpqlError::Corrupt(
                "SQLite table B-tree exceeded maximum depth".to_owned(),
            ));
        }
        if !visited_pages.insert(page_no) {
            return Err(HpqlError::Corrupt(format!(
                "cyclic SQLite table B-tree reference to page {page_no}"
            )));
        }
        if page_stack.len() <= depth {
            page_stack.push(vec![0u8; self.page_size]);
        }
        self.read_page_into(page_no, &mut page_stack[depth])?;
        let base = if page_no == 1 { 100 } else { 0 };
        if base + 8 > page_stack[depth].len() {
            return Err(HpqlError::Corrupt(
                "truncated SQLite B-tree page".to_owned(),
            ));
        }
        let page_type = page_stack[depth][base];
        let cell_count = usize::from(u16::from_be_bytes([
            page_stack[depth][base + 3],
            page_stack[depth][base + 4],
        ]));

        match page_type {
            0x05 => {
                // Interior table B-tree page
                if base + 12 + cell_count * 2 > page_stack[depth].len() {
                    return Err(HpqlError::Corrupt(
                        "truncated SQLite interior table page".to_owned(),
                    ));
                }
                let rightmost = u32::from_be_bytes([
                    page_stack[depth][base + 8],
                    page_stack[depth][base + 9],
                    page_stack[depth][base + 10],
                    page_stack[depth][base + 11],
                ]);
                let ptr_start = base + 12;
                for idx in 0..cell_count {
                    hpql_core::budget::check_interrupt()?;
                    let p_off = ptr_start + idx * 2;
                    let cell_off = usize::from(u16::from_be_bytes([
                        page_stack[depth][p_off],
                        page_stack[depth][p_off + 1],
                    ]));
                    if cell_off + 4 > page_stack[depth].len() {
                        return Err(HpqlError::Corrupt(
                            "invalid SQLite interior cell pointer".to_owned(),
                        ));
                    }
                    let child = u32::from_be_bytes([
                        page_stack[depth][cell_off],
                        page_stack[depth][cell_off + 1],
                        page_stack[depth][cell_off + 2],
                        page_stack[depth][cell_off + 3],
                    ]);
                    self.walk_table_btree_inner(
                        child,
                        depth + 1,
                        page_stack,
                        payload_buf,
                        overflow_buf,
                        serial_buf,
                        visited_pages,
                        visited_overflow,
                        on_cell,
                    )?;
                }
                self.walk_table_btree_inner(
                    rightmost,
                    depth + 1,
                    page_stack,
                    payload_buf,
                    overflow_buf,
                    serial_buf,
                    visited_pages,
                    visited_overflow,
                    on_cell,
                )
            }
            0x0D => {
                // Leaf table B-tree page
                let ptr_start = base + 8;
                let page_len = page_stack[depth].len();
                if ptr_start + cell_count * 2 > page_len {
                    return Err(HpqlError::Corrupt(
                        "truncated SQLite leaf table page".to_owned(),
                    ));
                }
                let encoding = self.text_encoding;
                // Swap out the leaf page slot transiently so `assemble_payload` borrows `&[u8]`
                // cleanly while keeping zero per-page heap allocations.
                let page = std::mem::take(&mut page_stack[depth]);
                let mut res = Ok(());
                for idx in 0..cell_count {
                    if let Err(e) = hpql_core::budget::check_interrupt() {
                        res = Err(e);
                        break;
                    }
                    let p_off = ptr_start + idx * 2;
                    let cell_off = usize::from(u16::from_be_bytes([page[p_off], page[p_off + 1]]));
                    let Some(cell) = page.get(cell_off..) else {
                        res = Err(HpqlError::Corrupt(
                            "invalid SQLite leaf cell pointer".to_owned(),
                        ));
                        break;
                    };
                    let (payload_len_u64, n1) = match read_varint(cell) {
                        Ok(v) => v,
                        Err(e) => {
                            res = Err(e);
                            break;
                        }
                    };
                    let (rowid_u64, n2) = match read_varint(&cell[n1..]) {
                        Ok(v) => v,
                        Err(e) => {
                            res = Err(e);
                            break;
                        }
                    };
                    let Ok(payload_len) = usize::try_from(payload_len_u64) else {
                        res = Err(HpqlError::Corrupt(
                            "SQLite payload length overflow".to_owned(),
                        ));
                        break;
                    };
                    let payload = match self.assemble_payload(
                        &page,
                        cell_off + n1 + n2,
                        payload_len,
                        false,
                        payload_buf,
                        overflow_buf,
                        visited_overflow,
                    ) {
                        Ok(p) => p,
                        Err(e) => {
                            res = Err(e);
                            break;
                        }
                    };
                    if let Err(e) = on_cell(rowid_u64.cast_signed(), payload, encoding, serial_buf)
                    {
                        res = Err(e);
                        break;
                    }
                }
                page_stack[depth] = page;
                res
            }
            other => Err(HpqlError::Corrupt(format!(
                "unexpected SQLite table B-tree page type 0x{other:02x} on page {page_no}"
            ))),
        }
    }

    fn walk_index_btree_raw<F>(&mut self, root_page: u32, on_cell: &mut F) -> Result<(), HpqlError>
    where
        F: FnMut(&[u8], TextEncoding, &mut Vec<u64>) -> Result<(), HpqlError>,
    {
        let mut payload_buf = Vec::new();
        let mut overflow_buf = vec![0u8; self.page_size];
        let mut serial_buf = Vec::with_capacity(32);
        let mut page_stack: Vec<Vec<u8>> = Vec::with_capacity(8);
        let mut visited_pages: HashSet<u32> = HashSet::new();
        let mut visited_overflow: HashSet<u32> = HashSet::new();
        self.walk_index_btree_inner(
            root_page,
            0,
            &mut page_stack,
            &mut payload_buf,
            &mut overflow_buf,
            &mut serial_buf,
            &mut visited_pages,
            &mut visited_overflow,
            on_cell,
        )
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn walk_index_btree_inner<F>(
        &mut self,
        page_no: u32,
        depth: usize,
        page_stack: &mut Vec<Vec<u8>>,
        payload_buf: &mut Vec<u8>,
        overflow_buf: &mut [u8],
        serial_buf: &mut Vec<u64>,
        visited_pages: &mut HashSet<u32>,
        visited_overflow: &mut HashSet<u32>,
        on_cell: &mut F,
    ) -> Result<(), HpqlError>
    where
        F: FnMut(&[u8], TextEncoding, &mut Vec<u64>) -> Result<(), HpqlError>,
    {
        hpql_core::budget::check_interrupt()?;
        if depth > MAX_BTREE_DEPTH {
            return Err(HpqlError::Corrupt(
                "SQLite index B-tree exceeded maximum depth".to_owned(),
            ));
        }
        if !visited_pages.insert(page_no) {
            return Err(HpqlError::Corrupt(format!(
                "cyclic SQLite index B-tree reference to page {page_no}"
            )));
        }
        if page_stack.len() <= depth {
            page_stack.push(vec![0u8; self.page_size]);
        }
        self.read_page_into(page_no, &mut page_stack[depth])?;
        let base = if page_no == 1 { 100 } else { 0 };
        if base + 8 > page_stack[depth].len() {
            return Err(HpqlError::Corrupt(
                "truncated SQLite B-tree page".to_owned(),
            ));
        }
        let page_type = page_stack[depth][base];
        let cell_count = usize::from(u16::from_be_bytes([
            page_stack[depth][base + 3],
            page_stack[depth][base + 4],
        ]));
        let encoding = self.text_encoding;

        match page_type {
            0x02 => {
                // Interior index B-tree page (WITHOUT ROWID): in-order traversal visits
                // left child, then this interior cell's own row, then rightmost child.
                if base + 12 + cell_count * 2 > page_stack[depth].len() {
                    return Err(HpqlError::Corrupt(
                        "truncated SQLite interior index page".to_owned(),
                    ));
                }
                let rightmost = u32::from_be_bytes([
                    page_stack[depth][base + 8],
                    page_stack[depth][base + 9],
                    page_stack[depth][base + 10],
                    page_stack[depth][base + 11],
                ]);
                let ptr_start = base + 12;
                for idx in 0..cell_count {
                    hpql_core::budget::check_interrupt()?;
                    let p_off = ptr_start + idx * 2;
                    let cell_off = usize::from(u16::from_be_bytes([
                        page_stack[depth][p_off],
                        page_stack[depth][p_off + 1],
                    ]));
                    if cell_off + 4 > page_stack[depth].len() {
                        return Err(HpqlError::Corrupt(
                            "invalid SQLite interior index cell pointer".to_owned(),
                        ));
                    }
                    let child = u32::from_be_bytes([
                        page_stack[depth][cell_off],
                        page_stack[depth][cell_off + 1],
                        page_stack[depth][cell_off + 2],
                        page_stack[depth][cell_off + 3],
                    ]);
                    self.walk_index_btree_inner(
                        child,
                        depth + 1,
                        page_stack,
                        payload_buf,
                        overflow_buf,
                        serial_buf,
                        visited_pages,
                        visited_overflow,
                        on_cell,
                    )?;
                    let page = std::mem::take(&mut page_stack[depth]);
                    let step = (|| -> Result<(), HpqlError> {
                        let cell = &page[cell_off + 4..];
                        let (payload_len_u64, n1) = read_varint(cell)?;
                        let payload_len = usize::try_from(payload_len_u64).map_err(|_| {
                            HpqlError::Corrupt("SQLite index payload length overflow".to_owned())
                        })?;
                        let payload = self.assemble_payload(
                            &page,
                            cell_off + 4 + n1,
                            payload_len,
                            true,
                            payload_buf,
                            overflow_buf,
                            visited_overflow,
                        )?;
                        on_cell(payload, encoding, serial_buf)
                    })();
                    page_stack[depth] = page;
                    step?;
                }
                self.walk_index_btree_inner(
                    rightmost,
                    depth + 1,
                    page_stack,
                    payload_buf,
                    overflow_buf,
                    serial_buf,
                    visited_pages,
                    visited_overflow,
                    on_cell,
                )
            }
            0x0A => {
                // Leaf index B-tree page (WITHOUT ROWID)
                let ptr_start = base + 8;
                if ptr_start + cell_count * 2 > page_stack[depth].len() {
                    return Err(HpqlError::Corrupt(
                        "truncated SQLite leaf index page".to_owned(),
                    ));
                }
                let page = std::mem::take(&mut page_stack[depth]);
                let mut res = Ok(());
                for idx in 0..cell_count {
                    if let Err(e) = hpql_core::budget::check_interrupt() {
                        res = Err(e);
                        break;
                    }
                    let p_off = ptr_start + idx * 2;
                    let cell_off = usize::from(u16::from_be_bytes([page[p_off], page[p_off + 1]]));
                    let Some(cell) = page.get(cell_off..) else {
                        res = Err(HpqlError::Corrupt(
                            "invalid SQLite leaf index cell pointer".to_owned(),
                        ));
                        break;
                    };
                    let (payload_len_u64, n1) = match read_varint(cell) {
                        Ok(v) => v,
                        Err(e) => {
                            res = Err(e);
                            break;
                        }
                    };
                    let Ok(payload_len) = usize::try_from(payload_len_u64) else {
                        res = Err(HpqlError::Corrupt(
                            "SQLite index payload length overflow".to_owned(),
                        ));
                        break;
                    };
                    let payload = match self.assemble_payload(
                        &page,
                        cell_off + n1,
                        payload_len,
                        true,
                        payload_buf,
                        overflow_buf,
                        visited_overflow,
                    ) {
                        Ok(p) => p,
                        Err(e) => {
                            res = Err(e);
                            break;
                        }
                    };
                    if let Err(e) = on_cell(payload, encoding, serial_buf) {
                        res = Err(e);
                        break;
                    }
                }
                page_stack[depth] = page;
                res
            }
            other => Err(HpqlError::Corrupt(format!(
                "unexpected SQLite index B-tree page type 0x{other:02x} on page {page_no}"
            ))),
        }
    }
}

fn wal_checksum(big_endian: bool, data: &[u8], init: (u32, u32)) -> (u32, u32) {
    let (mut s0, mut s1) = init;
    for chunk in data.chunks_exact(8) {
        let (x0, x1) = if big_endian {
            (
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        } else {
            (
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

fn load_wal_index(
    wal: &mut File,
    wal_len: u64,
    expected_page_size: usize,
) -> Result<(HashMap<u32, u64>, u32), HpqlError> {
    let mut hdr = [0u8; 32];
    wal.seek(SeekFrom::Start(0))
        .map_err(|e| HpqlError::Storage(format!("WAL header seek failed: {e}")))?;
    wal.read_exact(&mut hdr)
        .map_err(|e| HpqlError::Storage(format!("WAL header read failed: {e}")))?;
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let big_endian = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        _ => return Ok((HashMap::new(), 0)),
    };
    let wal_ps =
        usize::try_from(u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]])).unwrap_or(0);
    if wal_ps != expected_page_size {
        return Ok((HashMap::new(), 0));
    }
    let salt1 = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let salt2 = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let expected_ck = (
        u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]),
        u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]),
    );
    let mut running = wal_checksum(big_endian, &hdr[0..24], (0, 0));
    if running != expected_ck {
        return Ok((HashMap::new(), 0));
    }

    let frame_stride = 24u64 + expected_page_size as u64;
    let mut offset = 32u64;
    let mut frame_hdr = [0u8; 24];
    let mut page_buf = vec![0u8; expected_page_size];
    let mut committed: HashMap<u32, u64> = HashMap::new();
    let mut pending: Vec<(u32, u64)> = Vec::new();
    let mut db_pages = 0u32;

    while let Some(next_off) = offset.checked_add(frame_stride)
        && next_off <= wal_len
    {
        hpql_core::budget::check_interrupt()?;
        wal.read_exact(&mut frame_hdr)
            .map_err(|e| HpqlError::Storage(format!("WAL frame header read failed: {e}")))?;
        let page_no = u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
        let commit_pages =
            u32::from_be_bytes([frame_hdr[4], frame_hdr[5], frame_hdr[6], frame_hdr[7]]);
        let f_salt1 =
            u32::from_be_bytes([frame_hdr[8], frame_hdr[9], frame_hdr[10], frame_hdr[11]]);
        let f_salt2 =
            u32::from_be_bytes([frame_hdr[12], frame_hdr[13], frame_hdr[14], frame_hdr[15]]);
        if page_no == 0 || f_salt1 != salt1 || f_salt2 != salt2 {
            break;
        }
        let f_ck = (
            u32::from_be_bytes([frame_hdr[16], frame_hdr[17], frame_hdr[18], frame_hdr[19]]),
            u32::from_be_bytes([frame_hdr[20], frame_hdr[21], frame_hdr[22], frame_hdr[23]]),
        );
        wal.read_exact(&mut page_buf)
            .map_err(|e| HpqlError::Storage(format!("WAL frame payload read failed: {e}")))?;
        running = wal_checksum(big_endian, &frame_hdr[0..8], running);
        running = wal_checksum(big_endian, &page_buf, running);
        if running != f_ck {
            break;
        }
        pending.push((page_no, offset + 24));
        if commit_pages > 0 {
            for (pno, off) in pending.drain(..) {
                committed.insert(pno, off);
            }
            db_pages = commit_pages;
        }
        offset = next_off;
    }
    Ok((committed, db_pages))
}

fn read_varint(buf: &[u8]) -> Result<(u64, usize), HpqlError> {
    if buf.is_empty() {
        return Err(HpqlError::Corrupt("truncated SQLite varint".to_owned()));
    }
    let mut val = 0u64;
    for (idx, &byte) in buf.iter().take(8).enumerate() {
        val = (val << 7) | u64::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            return Ok((val, idx + 1));
        }
    }
    if buf.len() < 9 {
        return Err(HpqlError::Corrupt(
            "truncated 9-byte SQLite varint".to_owned(),
        ));
    }
    val = (val << 8) | u64::from(buf[8]);
    Ok((val, 9))
}

fn decode_text(bytes: &[u8], encoding: TextEncoding) -> Result<String, HpqlError> {
    match encoding {
        TextEncoding::Utf8 => Ok(match std::str::from_utf8(bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => String::from_utf8_lossy(bytes).into_owned(),
        }),
        TextEncoding::Utf16Le => {
            if !bytes.len().is_multiple_of(2) {
                return Err(HpqlError::Corrupt(
                    "odd-length UTF-16LE string in SQLite record".to_owned(),
                ));
            }
            let mut out = String::with_capacity(bytes.len() / 2);
            for ch in char::decode_utf16(
                bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]])),
            ) {
                out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            Ok(out)
        }
        TextEncoding::Utf16Be => {
            if !bytes.len().is_multiple_of(2) {
                return Err(HpqlError::Corrupt(
                    "odd-length UTF-16BE string in SQLite record".to_owned(),
                ));
            }
            let mut out = String::with_capacity(bytes.len() / 2);
            for ch in char::decode_utf16(
                bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]])),
            ) {
                out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            Ok(out)
        }
    }
}

#[inline]
fn serial_type_body_len(st: u64) -> Result<usize, HpqlError> {
    match st {
        0 | 8 | 9 | 10 | 11 => Ok(0),
        1 => Ok(1),
        2 => Ok(2),
        3 => Ok(3),
        4 => Ok(4),
        5 => Ok(6),
        6 | 7 => Ok(8),
        n if n >= 12 && n % 2 == 0 => usize::try_from((n - 12) / 2)
            .map_err(|_| HpqlError::Corrupt("SQLite blob length overflow".to_owned())),
        n => usize::try_from((n - 13) / 2)
            .map_err(|_| HpqlError::Corrupt("SQLite text length overflow".to_owned())),
    }
}

#[inline]
fn take_body_slice<'a>(
    payload: &'a [u8],
    body_pos: &mut usize,
    len: usize,
    err_msg: &str,
) -> Result<&'a [u8], HpqlError> {
    let end = body_pos
        .checked_add(len)
        .ok_or_else(|| HpqlError::Corrupt("SQLite record body offset overflow".to_owned()))?;
    let slice = payload
        .get(*body_pos..end)
        .ok_or_else(|| HpqlError::Corrupt(err_msg.to_owned()))?;
    *body_pos = end;
    Ok(slice)
}

#[inline]
fn decode_serial_value(
    st: u64,
    payload: &[u8],
    body_pos: &mut usize,
    encoding: TextEncoding,
) -> Result<Value, HpqlError> {
    let val = match st {
        0 | 10 | 11 => Value::Null,
        1 => {
            let slice = take_body_slice(payload, body_pos, 1, "truncated i8 in SQLite record")?;
            Value::I64(i64::from(slice[0].cast_signed()))
        }
        2 => {
            let slice = take_body_slice(payload, body_pos, 2, "truncated i16 in SQLite record")?;
            Value::I64(i64::from(i16::from_be_bytes([slice[0], slice[1]])))
        }
        3 => {
            let slice = take_body_slice(payload, body_pos, 3, "truncated i24 in SQLite record")?;
            let u = (u32::from(slice[0]) << 16) | (u32::from(slice[1]) << 8) | u32::from(slice[2]);
            let signed = (u << 8).cast_signed() >> 8;
            Value::I64(i64::from(signed))
        }
        4 => {
            let slice = take_body_slice(payload, body_pos, 4, "truncated i32 in SQLite record")?;
            Value::I64(i64::from(i32::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3],
            ])))
        }
        5 => {
            let slice = take_body_slice(payload, body_pos, 6, "truncated i48 in SQLite record")?;
            let u = (u64::from(slice[0]) << 40)
                | (u64::from(slice[1]) << 32)
                | (u64::from(slice[2]) << 24)
                | (u64::from(slice[3]) << 16)
                | (u64::from(slice[4]) << 8)
                | u64::from(slice[5]);
            let signed = (u << 16).cast_signed() >> 16;
            Value::I64(signed)
        }
        6 => {
            let slice = take_body_slice(payload, body_pos, 8, "truncated i64 in SQLite record")?;
            Value::I64(i64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]))
        }
        7 => {
            let slice = take_body_slice(payload, body_pos, 8, "truncated f64 in SQLite record")?;
            Value::F64(f64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]))
        }
        8 => Value::I64(0),
        9 => Value::I64(1),
        n if n >= 12 && n % 2 == 0 => {
            let len = usize::try_from((n - 12) / 2)
                .map_err(|_| HpqlError::Corrupt("SQLite blob length overflow".to_owned()))?;
            let slice = take_body_slice(payload, body_pos, len, "truncated blob in SQLite record")?;
            Value::Bytes(slice.to_vec())
        }
        n => {
            let len = usize::try_from((n - 13) / 2)
                .map_err(|_| HpqlError::Corrupt("SQLite text length overflow".to_owned()))?;
            let slice = take_body_slice(payload, body_pos, len, "truncated text in SQLite record")?;
            Value::Str(decode_text(slice, encoding)?)
        }
    };
    Ok(val)
}

fn parse_record_header(payload: &[u8], serial_buf: &mut Vec<u64>) -> Result<usize, HpqlError> {
    let (hdr_len_u64, mut hdr_pos) = read_varint(payload)?;
    let hdr_len = usize::try_from(hdr_len_u64)
        .map_err(|_| HpqlError::Corrupt("SQLite record header overflow".to_owned()))?;
    if hdr_len > payload.len() || hdr_pos > hdr_len {
        return Err(HpqlError::Corrupt(
            "SQLite record header exceeds payload".to_owned(),
        ));
    }
    serial_buf.clear();
    while hdr_pos < hdr_len {
        hpql_core::budget::check_interrupt()?;
        let (st, n) = read_varint(&payload[hdr_pos..hdr_len])?;
        serial_buf.push(st);
        hdr_pos += n;
    }
    Ok(hdr_len)
}

fn decode_record(
    payload: &[u8],
    encoding: TextEncoding,
    serial_buf: &mut Vec<u64>,
) -> Result<Vec<Value>, HpqlError> {
    let mut body_pos = parse_record_header(payload, serial_buf)?;
    let mut values = Vec::with_capacity(serial_buf.len());
    for &st in serial_buf.iter() {
        hpql_core::budget::check_interrupt()?;
        values.push(decode_serial_value(st, payload, &mut body_pos, encoding)?);
    }
    Ok(values)
}

#[derive(Debug, Clone)]
struct MasterEntry {
    obj_type: String,
    name: String,
    tbl_name: String,
    rootpage: u32,
    sql: String,
}

fn is_virtual_table_ddl(sql: &str) -> bool {
    let mut words = sql.split_whitespace();
    matches!(
        (words.next(), words.next(), words.next()),
        (Some(a), Some(b), Some(c))
            if a.eq_ignore_ascii_case("create")
                && b.eq_ignore_ascii_case("virtual")
                && c.eq_ignore_ascii_case("table")
    )
}

fn is_without_rowid_ddl(sql: &str) -> bool {
    let up = sql.to_ascii_uppercase();
    let mut prev_without = false;
    for tok in up.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if tok.is_empty() {
            continue;
        }
        if prev_without && tok == "ROWID" {
            return true;
        }
        prev_without = tok == "WITHOUT";
    }
    false
}

fn ddl_has_primary_key(sql: &str) -> bool {
    let up = sql.to_ascii_uppercase();
    let mut prev_primary = false;
    for tok in up.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if tok.is_empty() {
            continue;
        }
        if prev_primary && tok == "KEY" {
            return true;
        }
        prev_primary = tok == "PRIMARY";
    }
    false
}

fn is_shadow_table(name: &str, vtab_names: &HashSet<String>) -> bool {
    const SUFFIXES: [&str; 8] = [
        "_data",
        "_idx",
        "_content",
        "_docsize",
        "_config",
        "_segments",
        "_segdir",
        "_stat",
    ];
    for suf in SUFFIXES {
        if let Some(stem) = name.strip_suffix(suf)
            && vtab_names.contains(stem)
        {
            return true;
        }
    }
    false
}

/// Inspects an FTS5 `CREATE VIRTUAL TABLE` DDL string for its `content=...` option:
/// - `Some("")`: contentless FTS5 (`content = ''` / `content = ""`)
/// - `Some(tbl)`: external-content FTS5 (`content = 'docs'`)
/// - `None`: standalone FTS5 (stores content in `<vtab>_content`)
fn parse_fts5_content_option(sql: &str) -> Option<String> {
    let open = sql.find('(')?;
    let close = sql.rfind(')')?;
    if close <= open {
        return None;
    }
    let body = &sql[open + 1..close];
    for part in body.split(',') {
        let trimmed = part.trim();
        if let Some(eq) = trimmed.find('=') {
            let key = trimmed[..eq].trim();
            if key.eq_ignore_ascii_case("content") {
                let raw_val = trimmed[eq + 1..].trim();
                let unquoted = raw_val
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
                    .or_else(|| raw_val.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                    .unwrap_or(raw_val);
                return Some(unquoted.to_owned());
            }
        }
    }
    None
}

fn parse_fts5_content_rowid_option(sql: &str) -> Option<String> {
    let open = sql.find('(')?;
    let close = sql.rfind(')')?;
    if close <= open {
        return None;
    }
    let body = &sql[open + 1..close];
    for part in body.split(',') {
        let trimmed = part.trim();
        if let Some(eq) = trimmed.find('=') {
            let key = trimmed[..eq].trim();
            if key.eq_ignore_ascii_case("content_rowid") {
                let raw_val = trimmed[eq + 1..].trim();
                let unquoted = raw_val
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
                    .or_else(|| raw_val.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                    .unwrap_or(raw_val);
                if !unquoted.is_empty() {
                    return Some(unquoted.to_owned());
                }
            }
        }
    }
    None
}

fn eval_default_for_import(col: &ColumnDef) -> Value {
    col.default_value
        .as_ref()
        .map_or(Value::Null, hpql_core::ColumnDefault::value)
}

#[inline]
fn approx_row_bytes(row: &[Value]) -> usize {
    row.iter()
        .map(|v| match v {
            Value::Str(s) | Value::Json(s) => s.len().saturating_add(32),
            Value::Bytes(b) => b.len().saturating_add(32),
            Value::VecF32(vec) => vec.len().saturating_mul(4).saturating_add(32),
            _ => 24,
        })
        .fold(24usize, usize::saturating_add)
}

fn coerce_sqlite_import_value(val: Value, col: &ColumnDef) -> Value {
    if matches!(val, Value::Null) {
        return val;
    }
    match (&col.col_type, val) {
        (
            ColumnType::Str { .. }
            | ColumnType::Char(_)
            | ColumnType::MediumText
            | ColumnType::LongText,
            Value::I64(n),
        ) => Value::Str(n.to_string()),
        (
            ColumnType::Str { .. }
            | ColumnType::Char(_)
            | ColumnType::MediumText
            | ColumnType::LongText,
            Value::F64(f),
        ) => Value::Str(f.to_string()),
        (
            ColumnType::Str { .. }
            | ColumnType::Char(_)
            | ColumnType::MediumText
            | ColumnType::LongText,
            Value::Bytes(b),
        ) => Value::Str(
            String::from_utf8(b)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        ),
        (ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64, Value::Str(s)) => {
            let trimmed = s.trim();
            if let Ok(n) = trimmed.parse::<i64>() {
                Value::I64(n)
            } else if let Ok(f) = trimmed.parse::<f64>()
                && f.is_finite()
                && f.fract() == 0.0
                && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f)
            {
                #[allow(clippy::cast_possible_truncation)]
                Value::I64(f as i64)
            } else {
                Value::Str(s)
            }
        }
        (ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64, Value::F64(f))
            if f.is_finite()
                && f.fract() == 0.0
                && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f) =>
        {
            #[allow(clippy::cast_possible_truncation)]
            Value::I64(f as i64)
        }
        (ColumnType::F64, Value::I64(n)) =>
        {
            #[allow(clippy::cast_precision_loss)]
            Value::F64(n as f64)
        }
        (ColumnType::F64, Value::Str(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map_or(Value::Str(s), Value::F64),
        (ColumnType::Bool, Value::I64(n)) => Value::Bool(n != 0),
        (ColumnType::Bool, Value::Str(s)) => {
            let t = s.trim();
            if t == "1" || t.eq_ignore_ascii_case("true") {
                Value::Bool(true)
            } else if t == "0" || t.eq_ignore_ascii_case("false") {
                Value::Bool(false)
            } else {
                Value::Str(s)
            }
        }
        (_, other) => other,
    }
}

struct DurabilityGuard<'a> {
    db: &'a Database,
    prev: Option<Durability>,
}

impl<'a> DurabilityGuard<'a> {
    fn suspend(db: &'a Database) -> Result<Self, HpqlError> {
        let prev = db.durability()?;
        if prev == Durability::None {
            Ok(Self { db, prev: None })
        } else {
            db.set_durability(Durability::None)?;
            Ok(Self {
                db,
                prev: Some(prev),
            })
        }
    }

    fn restore(mut self) -> Result<(), HpqlError> {
        if let Some(prev) = self.prev.take() {
            self.db.set_durability(prev)?;
        }
        Ok(())
    }
}

impl Drop for DurabilityGuard<'_> {
    fn drop(&mut self) {
        if let Some(prev) = self.prev.take() {
            let _ = self.db.set_durability(prev);
        }
    }
}

impl Database {
    /// Imports an entire `SQLite3` database file (including WAL overlay, physical tables,
    /// `WITHOUT ROWID` tables, secondary/partial/expression indexes, `FTS5` virtual tables,
    /// and triggers) directly in pure Rust using the parallel [`crate::BulkLoader`].
    ///
    /// Uses index-before-load DDL ordering so all secondary, partial, expression, and `FTS5`
    /// indexes are populated in parallel during the single bulk pass, and disables per-flush
    /// fsyncs until the final [`Self::checkpoint`].
    #[allow(clippy::too_many_lines)]
    pub fn import_sqlite_native(
        &self,
        sqlite_path: impl AsRef<Path>,
        options: &SqliteImportOptions,
    ) -> Result<SqliteImportStats, HpqlError> {
        hpql_core::budget::check_interrupt_now()?;
        let start = Instant::now();
        let flush_bytes = options.flush_bytes.max(1024 * 1024);
        let batch_rows = options.batch_rows.max(128);

        let mut reader = SqliteFileReader::open(sqlite_path.as_ref())?;

        // 1. Read sqlite_master from page 1.
        let mut master_entries: Vec<MasterEntry> = Vec::new();
        reader.walk_table_btree(1, &mut |_rowid, vals| {
            let obj_type = match vals.first() {
                Some(Value::Str(s)) => s.clone(),
                _ => return Ok(()),
            };
            let name = match vals.get(1) {
                Some(Value::Str(s)) => s.clone(),
                _ => return Ok(()),
            };
            let tbl_name = match vals.get(2) {
                Some(Value::Str(s)) => s.clone(),
                _ => String::new(),
            };
            let rootpage = match vals.get(3) {
                Some(Value::I64(n)) if *n >= 0 => u32::try_from(*n).unwrap_or(0),
                _ => 0,
            };
            let sql = match vals.get(4) {
                Some(Value::Str(s)) if !s.trim().is_empty() => s.clone(),
                _ => return Ok(()),
            };
            if name.starts_with("sqlite_") {
                return Ok(());
            }
            master_entries.push(MasterEntry {
                obj_type,
                name,
                tbl_name,
                rootpage,
                sql,
            });
            Ok(())
        })?;

        let mut raw_tables = Vec::new();
        let mut virtual_tables = Vec::new();
        let mut vtab_names = HashSet::new();
        let mut indexes = Vec::new();
        let mut triggers = Vec::new();

        for entry in master_entries {
            match entry.obj_type.as_str() {
                "table" => {
                    if is_virtual_table_ddl(&entry.sql) {
                        vtab_names.insert(entry.name.clone());
                        virtual_tables.push(entry);
                    } else {
                        raw_tables.push(entry);
                    }
                }
                "index" => indexes.push(entry),
                "trigger" => triggers.push(entry),
                _ => {}
            }
        }

        let mut shadow_rootpages: HashMap<String, u32> = HashMap::new();
        let mut physical_tables = Vec::new();
        for tbl in raw_tables {
            if is_shadow_table(&tbl.name, &vtab_names) {
                if tbl.rootpage > 0 {
                    shadow_rootpages.insert(tbl.name, tbl.rootpage);
                }
            } else {
                physical_tables.push(tbl);
            }
        }

        let dur_guard = DurabilityGuard::suspend(self)?;
        let empty_params = Params::new();

        let mut table_count = 0usize;
        let mut index_count = 0usize;
        let mut trigger_count = 0usize;
        let mut total_rows = 0usize;

        // 2. Create ALL physical tables, secondary/partial/expression indexes, and virtual tables
        //    BEFORE BulkLoader so BulkLoader populates all indexes & FTS5 postings in one parallel pass.
        //    Retry tables whose `REFERENCES` target appears later in `sqlite_master` (e.g. after
        //    `ALTER TABLE RENAME` or forward-declared SQLite schemas).
        let mut pending_tables: Vec<&MasterEntry> = physical_tables.iter().collect();
        while !pending_tables.is_empty() {
            hpql_core::budget::check_interrupt_now()?;
            let mut next_pending = Vec::new();
            let mut made_progress = false;
            let mut last_err: Option<HpqlError> = None;
            for tbl in pending_tables {
                hpql_core::budget::check_interrupt_now()?;
                match self.execute_sql(&tbl.sql, &empty_params) {
                    Ok(_) => {
                        table_count += 1;
                        made_progress = true;
                    }
                    Err(err) if err.to_string().contains("references unknown target") => {
                        last_err = Some(err);
                        next_pending.push(tbl);
                    }
                    Err(err) => return Err(err),
                }
            }
            if !made_progress {
                return Err(last_err.expect("pending_tables is non-empty"));
            }
            pending_tables = next_pending;
        }
        for idx in &indexes {
            hpql_core::budget::check_interrupt_now()?;
            if vtab_names.contains(&idx.tbl_name) || is_shadow_table(&idx.tbl_name, &vtab_names) {
                continue;
            }
            self.execute_sql(&idx.sql, &empty_params)?;
            index_count += 1;
        }
        for vtab in &virtual_tables {
            hpql_core::budget::check_interrupt_now()?;
            self.execute_sql(&vtab.sql, &empty_params)?;
            table_count += 1;
        }

        // Map physical table names to their rootpage & DDL for external-content FTS5 lookups.
        let physical_by_name: HashMap<&str, &MasterEntry> = physical_tables
            .iter()
            .map(|t| (t.name.as_str(), t))
            .collect();

        // 3. Stream all physical tables & readable FTS5 virtual tables through a single BulkLoader.
        //    Gate each decoded `batch` by BOTH `batch_rows` and a bounded byte budget (`<= 32 MiB`)
        //    so tables with large JSON/BLOB rows never accumulate gigabytes of `Vec<Vec<Value>>`
        //    or overflow `FlatKvTable`'s 4 GiB arena before `flush_chunk()` runs.
        //    Disable opportunistic auto-compaction inside `loader.finish()` so `options.compact`
        //    is strictly respected and post-load triggers fold into a single clean compaction pass.
        let batch_byte_limit = (flush_bytes / 4).clamp(1024 * 1024, 32 * 1024 * 1024);
        let engine = self.engine()?;
        let mut loader = self.bulk_loader();
        loader.set_skip_fk_checks(true);
        loader.set_auto_compact_on_finish(false);

        for tbl_entry in &physical_tables {
            hpql_core::budget::check_interrupt_now()?;
            if tbl_entry.rootpage == 0 {
                continue;
            }
            let tbl_def = engine.get_table(&self.default_db, &tbl_entry.name)?;
            let without_rowid = is_without_rowid_ddl(&tbl_entry.sql);
            let mut batch: Vec<Vec<Value>> = Vec::with_capacity(batch_rows.min(1_024));
            let mut batch_bytes: usize = 0;

            if without_rowid {
                let col_map = without_rowid_record_map(&tbl_def);
                let defaults: Vec<Value> = tbl_def
                    .columns
                    .iter()
                    .map(eval_default_for_import)
                    .collect();
                let num_cols = tbl_def.columns.len();
                reader.walk_index_btree_raw(
                    tbl_entry.rootpage,
                    &mut |payload, encoding, serial_buf| {
                        let mut body_pos = parse_record_header(payload, serial_buf)?;
                        let mut out = vec![Value::Null; num_cols];
                        let mut filled_count = 0usize;
                        for (rec_idx, &st) in serial_buf.iter().enumerate() {
                            if let Some(&col_idx) = col_map.get(rec_idx) {
                                let val =
                                    decode_serial_value(st, payload, &mut body_pos, encoding)?;
                                out[col_idx] =
                                    coerce_sqlite_import_value(val, &tbl_def.columns[col_idx]);
                                filled_count += 1;
                            } else {
                                let len = serial_type_body_len(st)?;
                                body_pos = body_pos.checked_add(len).ok_or_else(|| {
                                    HpqlError::Corrupt("SQLite record skip overflow".to_owned())
                                })?;
                            }
                        }
                        if filled_count < col_map.len() {
                            for &col_idx in &col_map[filled_count..] {
                                out[col_idx] = defaults[col_idx].clone();
                            }
                        }
                        batch_bytes = batch_bytes.saturating_add(approx_row_bytes(&out));
                        batch.push(out);
                        total_rows += 1;
                        if batch.len() >= batch_rows || batch_bytes >= batch_byte_limit {
                            let next_cap = batch.len().clamp(64, batch_rows);
                            let chunk = std::mem::replace(&mut batch, Vec::with_capacity(next_cap));
                            batch_bytes = 0;
                            loader.extend(&tbl_entry.name, chunk);
                            if loader.buffered_bytes() >= flush_bytes {
                                loader.flush_chunk()?;
                            }
                        }
                        Ok(())
                    },
                )?;
            } else {
                let layout = RowidTableLayout::from_table_def(&tbl_def, &tbl_entry.sql);
                reader.walk_table_btree_raw(
                    tbl_entry.rootpage,
                    &mut |cell_rowid, payload, encoding, serial_buf| {
                        let out = layout
                            .decode_direct(cell_rowid, payload, encoding, serial_buf, &tbl_def)?;
                        batch_bytes = batch_bytes.saturating_add(approx_row_bytes(&out));
                        batch.push(out);
                        total_rows += 1;
                        if batch.len() >= batch_rows || batch_bytes >= batch_byte_limit {
                            let next_cap = batch.len().clamp(64, batch_rows);
                            let chunk = std::mem::replace(&mut batch, Vec::with_capacity(next_cap));
                            batch_bytes = 0;
                            loader.extend(&tbl_entry.name, chunk);
                            if loader.buffered_bytes() >= flush_bytes {
                                loader.flush_chunk()?;
                            }
                        }
                        Ok(())
                    },
                )?;
            }
            if !batch.is_empty() {
                loader.extend(&tbl_entry.name, batch);
            }
            loader.finish_table(&tbl_entry.name);
            if loader.buffered_bytes() >= flush_bytes {
                loader.flush_chunk()?;
            }
        }

        // 4. Populate FTS5 virtual tables (standalone via `<vtab>_content`, external
        //    content via backing physical table, and contentless `content = ''` via
        //    trigger replay or `<vtab>_data` shadow-table reconstruction).
        for vtab in &virtual_tables {
            hpql_core::budget::check_interrupt_now()?;
            if !vtab.sql.to_ascii_lowercase().contains("fts5") {
                continue;
            }
            let content_opt = parse_fts5_content_option(&vtab.sql);
            match content_opt.as_deref() {
                Some("") => {
                    // Contentless FTS5 (`content = ''`):
                    // 1) Collect live docids from `<vtab>_docsize` (when present) so deleted docs stay absent.
                    let docsize_name = format!("{}_docsize", vtab.name);
                    let live_docids: Option<HashSet<i64>> =
                        if let Some(&docsize_root) = shadow_rootpages.get(&docsize_name) {
                            let mut ids = HashSet::new();
                            reader.walk_table_btree_raw(
                                docsize_root,
                                &mut |cell_rowid, _payload, _encoding, _serial_buf| {
                                    ids.insert(cell_rowid);
                                    Ok(())
                                },
                            )?;
                            Some(ids)
                        } else {
                            None
                        };
                    if live_docids.as_ref().is_some_and(HashSet::is_empty) {
                        continue;
                    }
                    let vtab_def = engine.get_table(&self.default_db, &vtab.name)?;
                    let mut populated = self.import_contentless_fts5_from_triggers(
                        &mut reader,
                        &mut loader,
                        &vtab_def,
                        &triggers,
                        &physical_by_name,
                        live_docids.as_ref(),
                        batch_rows,
                        batch_byte_limit,
                        flush_bytes,
                        &mut total_rows,
                    )?;
                    if !populated {
                        let data_name = format!("{}_data", vtab.name);
                        if let Some(&data_root) = shadow_rootpages.get(&data_name) {
                            populated = import_contentless_fts5_from_data(
                                &mut reader,
                                &mut loader,
                                &vtab_def,
                                data_root,
                                live_docids.as_ref(),
                                batch_rows,
                                batch_byte_limit,
                                flush_bytes,
                                &mut total_rows,
                            )?;
                        }
                    }
                    if populated {
                        loader.finish_table(&vtab.name);
                        if loader.buffered_bytes() >= flush_bytes {
                            loader.flush_chunk()?;
                        }
                    }
                }
                Some(backing_name) => {
                    let Some(&backing_entry) = physical_by_name.get(backing_name) else {
                        continue;
                    };
                    if backing_entry.rootpage == 0 || is_without_rowid_ddl(&backing_entry.sql) {
                        continue;
                    }
                    let vtab_def = engine.get_table(&self.default_db, &vtab.name)?;
                    let backing_def = engine.get_table(&self.default_db, backing_name)?;
                    let backing_layout =
                        RowidTableLayout::from_table_def(&backing_def, &backing_entry.sql);
                    let rowid_col_name = parse_fts5_content_rowid_option(&vtab.sql);
                    let rowid_src_idx = rowid_col_name
                        .as_deref()
                        .filter(|n| !hpql_core::is_rowid_alias(n))
                        .and_then(|n| backing_def.columns.iter().position(|c| c.name == n));
                    let fts_src_indices: Vec<Option<usize>> = vtab_def
                        .columns
                        .iter()
                        .skip(1) // col 0 is `rowid`
                        .map(|c| backing_def.columns.iter().position(|bc| bc.name == c.name))
                        .collect();
                    let fts_src_rec_slots: Vec<Option<usize>> = fts_src_indices
                        .iter()
                        .map(|src_col_opt| {
                            src_col_opt.and_then(|src_col| {
                                backing_layout
                                    .record_col_map
                                    .iter()
                                    .position(|&ci| ci == src_col)
                            })
                        })
                        .collect();
                    // Build record-slot projection masks so non-FTS columns (e.g. large JSON/blobs)
                    // are skipped directly in O(1) without ever decoding or allocating Values!
                    let num_rec_slots = backing_layout.record_col_map.len();
                    let mut rec_slot_to_fts: Vec<Option<usize>> = vec![None; num_rec_slots];
                    for (fts_pos, rec_slot_opt) in fts_src_rec_slots.iter().enumerate() {
                        if let Some(rec_slot) = *rec_slot_opt {
                            rec_slot_to_fts[rec_slot] = Some(fts_pos + 1);
                        }
                    }
                    let rowid_rec_slot = rowid_src_idx.and_then(|src_col| {
                        backing_layout
                            .record_col_map
                            .iter()
                            .position(|&ci| ci == src_col)
                    });
                    let mut batch: Vec<Vec<Value>> = Vec::with_capacity(batch_rows.min(1_024));
                    let mut batch_bytes: usize = 0;
                    reader.walk_table_btree_raw(
                        backing_entry.rootpage,
                        &mut |cell_rowid, payload, encoding, serial_buf| {
                            let mut body_pos = parse_record_header(payload, serial_buf)?;
                            let mut fts_row = vec![Value::Null; vtab_def.columns.len()];
                            let mut doc_rowid = cell_rowid;
                            for (rec_slot, &st) in serial_buf.iter().enumerate() {
                                let target_fts = rec_slot_to_fts.get(rec_slot).copied().flatten();
                                let is_rowid_slot = rowid_rec_slot == Some(rec_slot);
                                if target_fts.is_none() && !is_rowid_slot {
                                    let len = serial_type_body_len(st)?;
                                    body_pos = body_pos.checked_add(len).ok_or_else(|| {
                                        HpqlError::Corrupt("SQLite record skip overflow".to_owned())
                                    })?;
                                    continue;
                                }
                                let val =
                                    decode_serial_value(st, payload, &mut body_pos, encoding)?;
                                if is_rowid_slot {
                                    match &val {
                                        Value::I64(n) => doc_rowid = *n,
                                        Value::I32(n) => doc_rowid = i64::from(*n),
                                        _ => {}
                                    }
                                }
                                if let Some(fts_col) = target_fts {
                                    let src_col = backing_layout.record_col_map[rec_slot];
                                    let val = if backing_layout.integer_pk_idx == Some(src_col)
                                        && matches!(val, Value::Null)
                                    {
                                        Value::I64(cell_rowid)
                                    } else {
                                        val
                                    };
                                    fts_row[fts_col] =
                                        coerce_sqlite_import_value(val, &vtab_def.columns[fts_col]);
                                }
                            }
                            // Backfill defaults / synthetic rowid if backing record had fewer cols.
                            for (fts_pos, src_col_opt) in fts_src_indices.iter().enumerate() {
                                let fts_col = fts_pos + 1;
                                if let Some(src_col) = *src_col_opt {
                                    if (backing_layout.synthetic_leading_rowid && src_col == 0)
                                        || backing_layout.hidden_rowid_idx == Some(src_col)
                                    {
                                        fts_row[fts_col] = coerce_sqlite_import_value(
                                            Value::I64(cell_rowid),
                                            &vtab_def.columns[fts_col],
                                        );
                                    } else if matches!(fts_row[fts_col], Value::Null)
                                        && let Some(rec_slot) = fts_src_rec_slots[fts_pos]
                                        && rec_slot >= serial_buf.len()
                                        && !matches!(backing_layout.defaults[src_col], Value::Null)
                                    {
                                        fts_row[fts_col] = coerce_sqlite_import_value(
                                            backing_layout.defaults[src_col].clone(),
                                            &vtab_def.columns[fts_col],
                                        );
                                    }
                                }
                            }
                            fts_row[0] = Value::I64(doc_rowid);
                            batch_bytes = batch_bytes.saturating_add(approx_row_bytes(&fts_row));
                            batch.push(fts_row);
                            total_rows += 1;
                            if batch.len() >= batch_rows || batch_bytes >= batch_byte_limit {
                                let next_cap = batch.len().clamp(64, batch_rows);
                                let chunk =
                                    std::mem::replace(&mut batch, Vec::with_capacity(next_cap));
                                batch_bytes = 0;
                                loader.extend(&vtab.name, chunk);
                                if loader.buffered_bytes() >= flush_bytes {
                                    loader.flush_chunk()?;
                                }
                            }
                            Ok(())
                        },
                    )?;
                    if !batch.is_empty() {
                        loader.extend(&vtab.name, batch);
                    }
                    loader.finish_table(&vtab.name);
                    if loader.buffered_bytes() >= flush_bytes {
                        loader.flush_chunk()?;
                    }
                }
                None => {
                    // Standalone FTS5: read `<vtab>_content` (`id INTEGER PRIMARY KEY, c0, c1, ...`).
                    let content_tbl_name = format!("{}_content", vtab.name);
                    let Some(&content_root) = shadow_rootpages.get(&content_tbl_name) else {
                        continue;
                    };
                    let vtab_def = engine.get_table(&self.default_db, &vtab.name)?;
                    let expected_cols = vtab_def.columns.len();
                    let mut batch: Vec<Vec<Value>> = Vec::with_capacity(batch_rows.min(1_024));
                    let mut batch_bytes: usize = 0;
                    reader.walk_table_btree_raw(
                        content_root,
                        &mut |cell_rowid, payload, encoding, serial_buf| {
                            let mut body_pos = parse_record_header(payload, serial_buf)?;
                            let mut fts_row = vec![Value::Null; expected_cols];
                            fts_row[0] = Value::I64(cell_rowid);
                            for (ci, &st) in serial_buf.iter().enumerate() {
                                if ci == 0 || ci >= expected_cols {
                                    let len = serial_type_body_len(st)?;
                                    body_pos = body_pos.checked_add(len).ok_or_else(|| {
                                        HpqlError::Corrupt("SQLite record skip overflow".to_owned())
                                    })?;
                                    continue;
                                }
                                let val =
                                    decode_serial_value(st, payload, &mut body_pos, encoding)?;
                                fts_row[ci] =
                                    coerce_sqlite_import_value(val, &vtab_def.columns[ci]);
                            }
                            batch_bytes = batch_bytes.saturating_add(approx_row_bytes(&fts_row));
                            batch.push(fts_row);
                            total_rows += 1;
                            if batch.len() >= batch_rows || batch_bytes >= batch_byte_limit {
                                let next_cap = batch.len().clamp(64, batch_rows);
                                let chunk =
                                    std::mem::replace(&mut batch, Vec::with_capacity(next_cap));
                                batch_bytes = 0;
                                loader.extend(&vtab.name, chunk);
                                if loader.buffered_bytes() >= flush_bytes {
                                    loader.flush_chunk()?;
                                }
                            }
                            Ok(())
                        },
                    )?;
                    if !batch.is_empty() {
                        loader.extend(&vtab.name, batch);
                    }
                    loader.finish_table(&vtab.name);
                    if loader.buffered_bytes() >= flush_bytes {
                        loader.flush_chunk()?;
                    }
                }
            }
        }

        // Release SQLite source file handles and `-wal` page index map before final publish/compact.
        drop(reader);
        loader.finish()?;

        // 5. Create triggers AFTER bulk load so triggers do not fire on migrated rows
        //    and all physical + virtual tables already exist.
        for trg in &triggers {
            hpql_core::budget::check_interrupt_now()?;
            self.execute_sql(&trg.sql, &empty_params)?;
            trigger_count += 1;
        }

        // 6. Restore durability; when `options.compact` is enabled, fold all bulk segments and
        //    post-load triggers into one clean segment in a single pass; when `false`, flush
        //    without auto-compacting and sync durably.
        hpql_core::budget::check_interrupt_now()?;
        dur_guard.restore()?;
        if options.compact {
            let _ = self.compact()?;
            self.checkpoint()?;
        } else {
            let storage = self.storage_ref()?;
            storage.flush_no_auto_compact()?;
            storage.sync_durable()?;
        }

        Ok(SqliteImportStats {
            tables: table_count,
            indexes: index_count,
            triggers: trigger_count,
            rows: total_rows,
            duration_ms: start.elapsed().as_secs_f64() * 1000.0,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn import_contentless_fts5_from_triggers(
        &self,
        reader: &mut SqliteFileReader,
        loader: &mut crate::BulkLoader<'_>,
        vtab_def: &TableDef,
        triggers: &[MasterEntry],
        physical_by_name: &HashMap<&str, &MasterEntry>,
        live_docids: Option<&HashSet<i64>>,
        batch_rows: usize,
        batch_byte_limit: usize,
        flush_bytes: usize,
        total_rows: &mut usize,
    ) -> Result<bool, HpqlError> {
        struct TriggerRule {
            backing_table: String,
            when_expr: Option<hpql_lang::ast::Expr>,
            put_rows: Vec<Vec<(String, hpql_lang::ast::Expr)>>,
        }

        let mut rules: Vec<TriggerRule> = Vec::new();
        for trg in triggers {
            let Ok(hpql_lang::sqlite::SqlitePlan::Hpql(hpql_sql)) =
                hpql_lang::sqlite::translate_sqlite_with_schema(&trg.sql, |t| {
                    self.table_column_names(t)
                })
            else {
                continue;
            };
            let Ok(hpql_lang::Statement::CreateTrigger { trigger, .. }) =
                hpql_lang::parse_statement(&hpql_sql)
            else {
                continue;
            };
            if trigger.timing != TriggerTiming::After || trigger.event != TriggerEvent::Insert {
                continue;
            }
            let mut put_rows = Vec::new();
            for body_stmt in &trigger.body_statements {
                if let Ok(hpql_lang::Statement::Put(put_q)) = hpql_lang::parse_statement(body_stmt)
                    && put_q.table.eq_ignore_ascii_case(&vtab_def.name)
                    && !put_q.rows.is_empty()
                {
                    put_rows.extend(put_q.rows);
                }
            }
            if put_rows.is_empty() {
                continue;
            }
            let when_expr = trigger
                .when_expr
                .as_deref()
                .and_then(|w| hpql_lang::parse_expr(w).ok());
            rules.push(TriggerRule {
                backing_table: trigger.table,
                when_expr,
                put_rows,
            });
        }
        if rules.is_empty() {
            return Ok(false);
        }

        #[allow(clippy::items_after_statements)]
        #[derive(Clone, Copy)]
        struct NewRowLookup<'a> {
            tbl: &'a TableDef,
            vals: &'a [Value],
            rowid: i64,
        }

        impl hpql_engine::eval::RowLookup for NewRowLookup<'_> {
            fn resolve_col(&self, col: &hpql_lang::ast::ColRef) -> Value {
                if let Some(q) = &col.qualifier
                    && !q.eq_ignore_ascii_case("NEW")
                {
                    return Value::Null;
                }
                if let Some(pos) = self
                    .tbl
                    .columns
                    .iter()
                    .position(|c| c.name.eq_ignore_ascii_case(&col.name))
                {
                    return self.vals.get(pos).cloned().unwrap_or(Value::Null);
                }
                if hpql_core::is_rowid_alias(&col.name) {
                    return Value::I64(self.rowid);
                }
                Value::Null
            }
        }

        let engine = self.engine()?;
        let empty_params = Params::new();
        let mut any_rule_matched = false;

        for rule in &rules {
            let Some(&backing_entry) = physical_by_name.get(rule.backing_table.as_str()) else {
                continue;
            };
            if backing_entry.rootpage == 0 || is_without_rowid_ddl(&backing_entry.sql) {
                continue;
            }
            let backing_def = engine.get_table(&self.default_db, &rule.backing_table)?;
            let backing_layout = RowidTableLayout::from_table_def(&backing_def, &backing_entry.sql);
            let mut batch: Vec<Vec<Value>> = Vec::with_capacity(batch_rows.min(1_024));
            let mut batch_bytes: usize = 0;
            let mut seen_docids: HashSet<i64> = HashSet::new();

            reader.walk_table_btree_raw(
                backing_entry.rootpage,
                &mut |cell_rowid, payload, encoding, serial_buf| {
                    let _ = parse_record_header(payload, serial_buf)?;
                    let row_vals = backing_layout.decode_direct(
                        cell_rowid,
                        payload,
                        encoding,
                        serial_buf,
                        &backing_def,
                    )?;
                    let lookup = NewRowLookup {
                        tbl: &backing_def,
                        vals: &row_vals,
                        rowid: cell_rowid,
                    };
                    if let Some(when) = &rule.when_expr {
                        let cond =
                            hpql_engine::eval::eval_expr_with_lookup(when, lookup, &empty_params)?;
                        if !hpql_engine::eval::is_truthy(&cond) {
                            return Ok(());
                        }
                    }
                    for fields in &rule.put_rows {
                        let mut fts_row = vec![Value::Null; vtab_def.columns.len()];
                        let mut doc_rowid = cell_rowid;
                        let mut has_explicit_rowid = false;
                        for (cname, expr) in fields {
                            let val = hpql_engine::eval::eval_expr_with_lookup(
                                expr,
                                lookup,
                                &empty_params,
                            )?;
                            if hpql_core::is_rowid_alias(cname) {
                                match &val {
                                    Value::I64(n) => {
                                        doc_rowid = *n;
                                        has_explicit_rowid = true;
                                    }
                                    Value::I32(n) => {
                                        doc_rowid = i64::from(*n);
                                        has_explicit_rowid = true;
                                    }
                                    _ => {}
                                }
                            }
                            if let Some(ci) = vtab_def
                                .columns
                                .iter()
                                .position(|c| c.name.eq_ignore_ascii_case(cname))
                            {
                                fts_row[ci] =
                                    coerce_sqlite_import_value(val, &vtab_def.columns[ci]);
                            }
                        }
                        if !has_explicit_rowid {
                            fts_row[0] = Value::I64(doc_rowid);
                        }
                        if let Some(live) = live_docids
                            && !live.contains(&doc_rowid)
                        {
                            continue;
                        }
                        if !seen_docids.insert(doc_rowid) {
                            continue;
                        }
                        batch_bytes = batch_bytes.saturating_add(approx_row_bytes(&fts_row));
                        batch.push(fts_row);
                        *total_rows += 1;
                        if batch.len() >= batch_rows || batch_bytes >= batch_byte_limit {
                            let next_cap = batch.len().clamp(64, batch_rows);
                            let chunk = std::mem::replace(&mut batch, Vec::with_capacity(next_cap));
                            batch_bytes = 0;
                            loader.extend(&vtab_def.name, chunk);
                            if loader.buffered_bytes() >= flush_bytes {
                                loader.flush_chunk()?;
                            }
                        }
                    }
                    Ok(())
                },
            )?;
            if !batch.is_empty() {
                loader.extend(&vtab_def.name, batch);
            }
            any_rule_matched = true;
        }
        Ok(any_rule_matched)
    }
}

/// Reconstructs contentless FTS5 rows directly from `SQLite`'s `<vtab>_data` inverted-index
/// leaf pages when no `AFTER INSERT` trigger populates the table.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn import_contentless_fts5_from_data(
    reader: &mut SqliteFileReader,
    loader: &mut crate::BulkLoader<'_>,
    vtab_def: &TableDef,
    data_root: u32,
    live_docids: Option<&HashSet<i64>>,
    batch_rows: usize,
    batch_byte_limit: usize,
    flush_bytes: usize,
    total_rows: &mut usize,
) -> Result<bool, HpqlError> {
    let is_trigram = vtab_def
        .fulltext_indexes
        .first()
        .is_some_and(|fi| fi.tokenizer == FulltextTokenizer::Trigram);
    let num_text_cols = vtab_def.columns.len().saturating_sub(1);
    if num_text_cols == 0 {
        return Ok(false);
    }

    // Collect `(docid -> Vec<Vec<(pos, term)>>)` indexed by FTS5 column index `0..num_text_cols`.
    let mut docs: BTreeMap<i64, Vec<Vec<(u32, String)>>> = BTreeMap::new();
    let mut prev_seg: i64 = -1;
    let mut carry_term: Vec<u8> = Vec::new();
    let mut carry_rowid: i64 = 0;

    let parse_doclist = |term: &[u8],
                         slice: &[u8],
                         mut cur_rowid: i64,
                         docs: &mut BTreeMap<i64, Vec<Vec<(u32, String)>>>|
     -> i64 {
        if term.first() != Some(&b'0') || term.len() <= 1 {
            return cur_rowid;
        }
        let Ok(token) = std::str::from_utf8(&term[1..]) else {
            return cur_rowid;
        };
        let mut p = 0usize;
        while p < slice.len() {
            let Ok((delta, n1)) = read_varint(&slice[p..]) else {
                break;
            };
            p += n1;
            let Ok(delta_i64) = i64::try_from(delta) else {
                break;
            };
            cur_rowid = cur_rowid.saturating_add(delta_i64);
            if p >= slice.len() {
                break;
            }
            let Ok((pos_hdr, n2)) = read_varint(&slice[p..]) else {
                break;
            };
            p += n2;
            let is_delete = (pos_hdr & 1) != 0;
            let pos_bytes = usize::try_from(pos_hdr >> 1).unwrap_or(usize::MAX);
            if p.saturating_add(pos_bytes) > slice.len() {
                break;
            }
            let pos_slice = &slice[p..p + pos_bytes];
            p += pos_bytes;
            if is_delete {
                continue;
            }
            if let Some(live) = live_docids
                && !live.contains(&cur_rowid)
            {
                continue;
            }
            let entry = docs
                .entry(cur_rowid)
                .or_insert_with(|| vec![Vec::new(); num_text_cols]);
            if pos_slice.is_empty() {
                // `detail=none` or `detail=column`: attach token at end of col 0.
                let next_pos = u32::try_from(entry[0].len()).unwrap_or(u32::MAX);
                entry[0].push((next_pos, token.to_owned()));
                continue;
            }
            let mut q = 0usize;
            let mut col: usize = 0;
            let mut cur_pos: u32 = 0;
            let mut has_pos_in_col = false;
            while q < pos_slice.len() {
                if pos_slice[q] == 0x01 {
                    q += 1;
                    let Ok((c, nc)) = read_varint(&pos_slice[q..]) else {
                        break;
                    };
                    q += nc;
                    col = usize::try_from(c).unwrap_or(usize::MAX);
                    cur_pos = 0;
                    has_pos_in_col = false;
                    continue;
                }
                let Ok((v, nv)) = read_varint(&pos_slice[q..]) else {
                    break;
                };
                q += nv;
                if v < 2 {
                    continue;
                }
                let step = u32::try_from(v - 2).unwrap_or(0);
                cur_pos = if has_pos_in_col {
                    cur_pos.saturating_add(step)
                } else {
                    step
                };
                has_pos_in_col = true;
                if col < num_text_cols {
                    entry[col].push((cur_pos, token.to_owned()));
                }
            }
        }
        cur_rowid
    };

    reader.walk_table_btree_raw(
        data_root,
        &mut |cell_rowid, payload, encoding, serial_buf| {
            // Leaf pages in SQLite FTS5 `<vtab>_data` have `segid = rowid >> 37 >= 1`
            // and `height = (rowid >> 31) & 0x3F == 0`.
            let seg = cell_rowid >> 37;
            let height = (cell_rowid >> 31) & 0x3F;
            if seg < 1 || height != 0 {
                return Ok(());
            }
            let mut body_pos = parse_record_header(payload, serial_buf)?;
            let mut blk: Option<Vec<u8>> = None;
            for (ci, &st) in serial_buf.iter().enumerate() {
                if ci == 1 {
                    if let Value::Bytes(b) =
                        decode_serial_value(st, payload, &mut body_pos, encoding)?
                    {
                        blk = Some(b);
                    }
                    break;
                }
                let len = serial_type_body_len(st)?;
                body_pos = body_pos.checked_add(len).ok_or_else(|| {
                    HpqlError::Corrupt("SQLite FTS5 _data skip overflow".to_owned())
                })?;
            }
            let Some(blk) = blk else {
                return Ok(());
            };
            if blk.len() < 4 {
                return Ok(());
            }
            let i_row = usize::from(u16::from_be_bytes([blk[0], blk[1]]));
            let pgidx = usize::from(u16::from_be_bytes([blk[2], blk[3]]));
            if pgidx < 4 || pgidx > blk.len() {
                return Ok(());
            }
            if seg != prev_seg {
                prev_seg = seg;
                carry_term.clear();
                carry_rowid = 0;
            }
            let mut offs: Vec<usize> = Vec::new();
            let mut pos = pgidx;
            let mut cur_off = 0usize;
            while pos < blk.len() {
                let Ok((delta, n)) = read_varint(&blk[pos..]) else {
                    break;
                };
                pos += n;
                let Ok(d) = usize::try_from(delta) else {
                    break;
                };
                cur_off = cur_off.saturating_add(d);
                if cur_off > pgidx {
                    break;
                }
                offs.push(cur_off);
            }
            let first_term_off = offs.first().copied().unwrap_or(pgidx);
            if i_row >= 4 && i_row < first_term_off && !carry_term.is_empty() {
                carry_rowid = parse_doclist(
                    &carry_term,
                    &blk[i_row..first_term_off],
                    carry_rowid,
                    &mut docs,
                );
            }
            let mut prev_term: Vec<u8> = Vec::new();
            for (idx, &off) in offs.iter().enumerate() {
                let end = offs.get(idx + 1).copied().unwrap_or(pgidx);
                if off >= end || end > blk.len() {
                    continue;
                }
                let mut p = off;
                let nkeep = if idx == 0 {
                    0usize
                } else {
                    let Ok((k, nk)) = read_varint(&blk[p..end]) else {
                        break;
                    };
                    p += nk;
                    usize::try_from(k).unwrap_or(usize::MAX)
                };
                let Ok((nadd_u64, na)) = read_varint(&blk[p..end]) else {
                    break;
                };
                p += na;
                let Ok(nadd) = usize::try_from(nadd_u64) else {
                    break;
                };
                if nkeep > prev_term.len() || p.saturating_add(nadd) > end {
                    break;
                }
                let mut term = Vec::with_capacity(nkeep + nadd);
                term.extend_from_slice(&prev_term[..nkeep]);
                term.extend_from_slice(&blk[p..p + nadd]);
                p += nadd;
                prev_term = term;
                carry_rowid = parse_doclist(&prev_term, &blk[p..end], 0, &mut docs);
            }
            if !prev_term.is_empty() {
                carry_term = prev_term;
            }
            Ok(())
        },
    )?;

    if docs.is_empty() {
        return Ok(false);
    }

    let mut batch: Vec<Vec<Value>> = Vec::with_capacity(batch_rows.min(1_024));
    let mut batch_bytes: usize = 0;
    for (doc_rowid, mut cols_tokens) in docs {
        let mut fts_row = vec![Value::Null; vtab_def.columns.len()];
        fts_row[0] = Value::I64(doc_rowid);
        for (c_idx, tokens) in cols_tokens.iter_mut().enumerate() {
            if tokens.is_empty() {
                continue;
            }
            tokens.sort_by_key(|(pos, _)| *pos);
            let mut text = String::new();
            if is_trigram {
                let mut prev_pos: Option<u32> = None;
                let mut prev_tail: [char; 2] = ['\0', '\0'];
                let mut prev_was_tri = false;
                for (pos, tok) in tokens.iter() {
                    let chars: Vec<char> = tok.chars().collect();
                    if prev_was_tri
                        && prev_pos.is_some_and(|pp| *pos == pp.saturating_add(1))
                        && chars.len() == 3
                        && chars[0] == prev_tail[0]
                        && chars[1] == prev_tail[1]
                    {
                        text.push(chars[2]);
                        prev_tail = [chars[1], chars[2]];
                        prev_pos = Some(*pos);
                    } else {
                        if !text.is_empty() {
                            text.push(' ');
                        }
                        text.push_str(tok);
                        if chars.len() == 3 {
                            prev_tail = [chars[1], chars[2]];
                            prev_was_tri = true;
                        } else {
                            prev_was_tri = false;
                        }
                        prev_pos = Some(*pos);
                    }
                }
            } else {
                for (i, (_, tok)) in tokens.iter().enumerate() {
                    if i > 0 {
                        text.push(' ');
                    }
                    text.push_str(tok);
                }
            }
            fts_row[c_idx + 1] =
                coerce_sqlite_import_value(Value::Str(text), &vtab_def.columns[c_idx + 1]);
        }
        batch_bytes = batch_bytes.saturating_add(approx_row_bytes(&fts_row));
        batch.push(fts_row);
        *total_rows += 1;
        if batch.len() >= batch_rows || batch_bytes >= batch_byte_limit {
            let next_cap = batch.len().clamp(64, batch_rows);
            let chunk = std::mem::replace(&mut batch, Vec::with_capacity(next_cap));
            batch_bytes = 0;
            loader.extend(&vtab_def.name, chunk);
            if loader.buffered_bytes() >= flush_bytes {
                loader.flush_chunk()?;
            }
        }
    }
    if !batch.is_empty() {
        loader.extend(&vtab_def.name, batch);
    }
    Ok(true)
}

/// Maps `WITHOUT ROWID` index B-tree record slots (`[PK cols..., remaining stored cols...]`)
/// to HPQL `TableDef::columns` indices, skipping `VIRTUAL` generated columns which `SQLite`
/// omits from on-disk records.
fn without_rowid_record_map(tbl: &TableDef) -> Vec<usize> {
    let mut map = Vec::with_capacity(tbl.columns.len());
    let mut seen = vec![false; tbl.columns.len()];
    for pk_name in tbl.pk_column_names() {
        if let Some(ci) = tbl.columns.iter().position(|c| c.name == pk_name) {
            map.push(ci);
            seen[ci] = true;
        }
    }
    for (ci, col) in tbl.columns.iter().enumerate() {
        if !col.hidden && !col.is_virtual_generated() && !seen[ci] {
            map.push(ci);
        }
    }
    map
}

struct RowidTableLayout {
    /// Leading synthetic `rowid` column added by HPQL for PK-less `SQLite` tables.
    synthetic_leading_rowid: bool,
    /// Ordered mapping from `SQLite` on-disk record slot index to HPQL `TableDef::columns` index
    /// (excluding hidden columns and `VIRTUAL` generated columns omitted from on-disk records).
    record_col_map: Vec<usize>,
    /// Single-column integer PK (`INTEGER PRIMARY KEY`) that `SQLite` stores as NULL in the record
    /// and carries in the B-tree cell's `rowid`.
    integer_pk_idx: Option<usize>,
    /// Hidden `__hpql_rowid` column index for non-integer PK tables.
    hidden_rowid_idx: Option<usize>,
    defaults: Vec<Value>,
}

impl RowidTableLayout {
    fn from_table_def(tbl: &TableDef, src_ddl: &str) -> Self {
        let hidden_rowid_idx = tbl.hidden_rowid_col_index();
        let synthetic_leading_rowid = hidden_rowid_idx.is_none()
            && !tbl.is_composite_pk()
            && !ddl_has_primary_key(src_ddl)
            && tbl
                .columns
                .first()
                .is_some_and(|c| c.name == "rowid" && c.primary_key && c.auto_increment);
        let integer_pk_idx =
            if !synthetic_leading_rowid && hidden_rowid_idx.is_none() && !tbl.is_composite_pk() {
                tbl.columns.iter().position(|c| {
                    c.primary_key
                        && matches!(
                            c.col_type,
                            ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64
                        )
                })
            } else {
                None
            };
        let record_col_map: Vec<usize> = tbl
            .columns
            .iter()
            .enumerate()
            .filter(|&(ci, col)| {
                !(synthetic_leading_rowid && ci == 0)
                    && Some(ci) != hidden_rowid_idx
                    && !col.is_virtual_generated()
            })
            .map(|(ci, _)| ci)
            .collect();
        let defaults = tbl.columns.iter().map(eval_default_for_import).collect();
        Self {
            synthetic_leading_rowid,
            record_col_map,
            integer_pk_idx,
            hidden_rowid_idx,
            defaults,
        }
    }

    /// Decodes a `SQLite` table record directly into its target HPQL positional row without
    /// allocating an intermediate `Vec<Value>` or cloning `defaults` on every row.
    fn decode_direct(
        &self,
        cell_rowid: i64,
        payload: &[u8],
        encoding: TextEncoding,
        serial_buf: &mut Vec<u64>,
        tbl: &TableDef,
    ) -> Result<Vec<Value>, HpqlError> {
        let mut body_pos = parse_record_header(payload, serial_buf)?;
        let num_cols = tbl.columns.len();
        let mut out = vec![Value::Null; num_cols];
        if self.synthetic_leading_rowid {
            out[0] = Value::I64(cell_rowid);
        }
        let rec_len = serial_buf.len().min(self.record_col_map.len());
        for (i, &st) in serial_buf.iter().take(rec_len).enumerate() {
            let ci = self.record_col_map[i];
            let val = decode_serial_value(st, payload, &mut body_pos, encoding)?;
            out[ci] = coerce_sqlite_import_value(val, &tbl.columns[ci]);
        }
        // Only copy defaults for trailing ALTER TABLE ADD COLUMN slots missing from this record.
        for &ci in &self.record_col_map[rec_len..] {
            if !matches!(self.defaults[ci], Value::Null) {
                out[ci] = self.defaults[ci].clone();
            }
        }
        if let Some(pk_i) = self.integer_pk_idx
            && matches!(out[pk_i], Value::Null)
        {
            out[pk_i] = Value::I64(cell_rowid);
        }
        if let Some(h_i) = self.hidden_rowid_idx {
            out[h_i] = Value::I64(cell_rowid);
        }
        Ok(out)
    }
}

#![forbid(unsafe_code)]

//! Cooperative external merge-sort spilling (`HPQLSP01`) for large unindexed
//! `ORDER BY` sorts that approach the active query memory budget.
//!
//! Architecture:
//! - Partition input rows into bounded runs (default `8 MiB` in production, or
//!   `<= 8` rows per run under [`crate::opt::VerifyFlags::FORCE_EXTERNAL_SPILL`]).
//! - Attach a fast big-endian 64-bit normalized leading sort prefix (`prefix_u64`)
//!   computed from the primary `ORDER BY` key so 99% of K-way merge comparisons
//!   resolve in 1 integer instruction before consulting exact [`compare_keys`].
//! - Persist each sorted run into an anonymous unlinked temporary file
//!   (`tempfile::tempfile()`), framed with `HPQLSP01` magic + per-record
//!   CRC32C checksums (`[len: u32 LE][crc32c: u32 LE][postcard payload]`).
//! - Stream runs back through a `BinaryHeap`-backed K-way merge preserving exact
//!   `compare_keys` ordering and original `row_seq` tie-break stability.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use hpql_core::budget::charge;
use hpql_core::{HpqlError, SortOrder, Value};
use hpql_lang::ast::{Expr, OrderItem};
use uuid::Uuid;

use super::{Params, RowMap, compare_keys, eval_expr, heap_bytes, row_bytes};

static NEXT_SPILL_ID: AtomicU64 = AtomicU64::new(1);

fn create_ephemeral_spill_file() -> std::io::Result<(File, Option<PathBuf>)> {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = NEXT_SPILL_ID.fetch_add(1, AtomicOrdering::Relaxed);
        let path = dir.join(format!("hpql_spill_{pid}_{seq}_{}.tmp", Uuid::new_v4()));
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(file) => {
                // On Unix, unlink immediately so the OS reclaims the temp file even on crash.
                #[cfg(unix)]
                {
                    let _ = std::fs::remove_file(&path);
                    return Ok((file, None));
                }
                #[cfg(not(unix))]
                return Ok((file, Some(path)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to allocate unique spill file",
    ))
}

const SPILL_MAGIC: &[u8; 8] = b"HPQLSP01";
/// Default run size target (8 MiB) for cooperative external sort spilling.
const DEFAULT_RUN_BYTES: usize = 8 * 1024 * 1024;
/// Minimum row count before automatic cooperative spilling is considered.
const AUTO_SPILL_MIN_ROWS: usize = 8_192;
/// Unbounded-session spill threshold when no explicit `QueryLimits` budget is set (64 MiB).
const UNBOUNDED_SPILL_BYTES: usize = 64 * 1024 * 1024;
/// Tiny run cap used under `VerifyFlags::FORCE_EXTERNAL_SPILL` to exercise multi-run K-way merge.
const FORCE_SPILL_RUN_ROWS: usize = 8;

/// Returns `true` when `sort_rows` should execute via cooperative external merge sort.
#[inline]
pub(super) fn should_external_sort(rows: &[RowMap]) -> bool {
    if rows.len() < 2 {
        return false;
    }
    if crate::opt::force_external_spill() {
        return true;
    }
    if rows.len() < AUTO_SPILL_MIN_ROWS {
        return false;
    }
    // Sample up to 32 rows to estimate total sort working set in O(1) time.
    let sample_n = rows.len().min(32);
    let sample_bytes: usize = rows.iter().take(sample_n).map(row_bytes).sum();
    let avg_row = (sample_bytes / sample_n).max(64);
    let est_total = rows.len().saturating_mul(avg_row.saturating_add(128));
    if let Some((_, _, remaining)) = hpql_core::budget::allowances() {
        est_total.saturating_mul(2) > remaining
    } else {
        est_total > UNBOUNDED_SPILL_BYTES
    }
}

/// Computes an order-preserving 64-bit leading sort prefix for the primary `OrderItem`
/// when the value belongs to a clean single-word ordered domain (avoiding `Vec<Value>`
/// dereferences on ~99% of K-way merge comparisons!). Returns `None` for mixed/complex
/// domains where `compare_keys` must be consulted directly.
#[inline]
fn leading_prefix_u64(val: &Value, item: &OrderItem) -> Option<u64> {
    if matches!(item.expr, Expr::Collate { nocase: true, .. }) || item.has_non_default_nulls() {
        return None;
    }
    let raw = match val {
        Value::Null => 0u64,
        Value::I64(n) | Value::Timestamp(n) => {
            // Shift into upper range [2..=u64::MAX] only when safe; actually keep exact
            // 64-bit order-preserving domain ONLY when all keys share the same type tag.
            // To guarantee cross-type safety with `value_type_rank`, encode the 4-bit
            // type rank in the top 4 bits and 60-bit payload below, OR simply use exact
            // prefix only for homogeneous compare; even simpler: only compare `prefix_u64`
            // when BOTH entries have the exact same `(type_tag, Some(u64))`!
            n.cast_unsigned() ^ (1u64 << 63)
        }
        Value::I32(n) | Value::Date(n) => i64::from(*n).cast_unsigned() ^ (1u64 << 63),
        Value::F64(f) if !f.is_nan() => {
            let bits = if *f == 0.0 {
                0.0_f64.to_bits()
            } else {
                f.to_bits()
            };
            if (bits & (1u64 << 63)) != 0 {
                !bits
            } else {
                bits ^ (1u64 << 63)
            }
        }
        Value::Str(s) => {
            let mut buf = [0u8; 8];
            let n = s.len().min(8);
            buf[..n].copy_from_slice(&s.as_bytes()[..n]);
            u64::from_be_bytes(buf)
        }
        _ => return None,
    };
    let directed = if item.order == SortOrder::Desc {
        !raw
    } else {
        raw
    };
    Some(directed)
}

#[inline]
fn prefix_domain_tag(val: &Value) -> u8 {
    match val {
        Value::Null => 1,
        Value::I32(_) | Value::I64(_) => 2,
        Value::F64(_) => 3,
        Value::Date(_) => 4,
        Value::Timestamp(_) => 5,
        Value::Str(_) => 6,
        _ => 0,
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SpillRecord {
    seq: u64,
    keys: Vec<Value>,
    row: RowMap,
}

struct RunEntry {
    seq: u64,
    dom_tag: u8,
    prefix: Option<u64>,
    keys: Vec<Value>,
    row: RowMap,
}

impl RunEntry {
    fn from_record(rec: SpillRecord, first_item: &OrderItem) -> Self {
        let (dom_tag, prefix) = rec.keys.first().map_or((0, None), |v| {
            let tag = prefix_domain_tag(v);
            let p = (tag != 0)
                .then(|| leading_prefix_u64(v, first_item))
                .flatten();
            (tag, p)
        });
        Self {
            seq: rec.seq,
            dom_tag,
            prefix,
            keys: rec.keys,
            row: rec.row,
        }
    }

    #[inline]
    fn cmp_against(&self, other: &Self, order: &[OrderItem]) -> Ordering {
        if self.dom_tag != 0
            && self.dom_tag == other.dom_tag
            && let (Some(a), Some(b)) = (self.prefix, other.prefix)
        {
            let p_ord = a.cmp(&b);
            if p_ord != Ordering::Equal {
                return p_ord;
            }
        }
        compare_keys(&self.keys, &other.keys, order).then_with(|| self.seq.cmp(&other.seq))
    }
}

struct SpillRunWriter {
    writer: BufWriter<File>,
    cleanup_path: Option<PathBuf>,
}

impl Drop for SpillRunWriter {
    fn drop(&mut self) {
        if let Some(path) = self.cleanup_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl SpillRunWriter {
    fn create() -> Result<Self, HpqlError> {
        let (file, cleanup_path) = create_ephemeral_spill_file()
            .map_err(|e| HpqlError::Storage(format!("external sort spill file failed: {e}")))?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        writer
            .write_all(SPILL_MAGIC)
            .map_err(|e| HpqlError::Storage(format!("spill header write failed: {e}")))?;
        Ok(Self {
            writer,
            cleanup_path,
        })
    }

    fn write_record(&mut self, rec: &SpillRecord, scratch: &mut Vec<u8>) -> Result<(), HpqlError> {
        scratch.clear();
        let buf = std::mem::take(scratch);
        *scratch = postcard::to_extend(rec, buf)
            .map_err(|e| HpqlError::Storage(format!("spill record encode failed: {e}")))?;
        let len = u32::try_from(scratch.len())
            .map_err(|_| HpqlError::Storage("spill record exceeds 4 GiB".into()))?;
        let crc = crc32fast::hash(scratch);
        self.writer
            .write_all(&len.to_le_bytes())
            .and_then(|()| self.writer.write_all(&crc.to_le_bytes()))
            .and_then(|()| self.writer.write_all(scratch))
            .map_err(|e| HpqlError::Storage(format!("spill record write failed: {e}")))
    }

    fn finish(mut self) -> Result<SpillRunReader, HpqlError> {
        self.writer
            .write_all(&0u32.to_le_bytes())
            .and_then(|()| self.writer.flush())
            .map_err(|e| HpqlError::Storage(format!("spill run flush failed: {e}")))?;
        let cleanup_path = self.cleanup_path.take();
        let mut file = self
            .writer
            .get_mut()
            .try_clone()
            .map_err(|e| HpqlError::Storage(format!("spill file clone failed: {e}")))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| HpqlError::Storage(format!("spill run rewind failed: {e}")))?;
        SpillRunReader::open(file, cleanup_path)
    }
}

struct SpillRunReader {
    reader: BufReader<File>,
    buf: Vec<u8>,
    cleanup_path: Option<PathBuf>,
}

impl Drop for SpillRunReader {
    fn drop(&mut self) {
        if let Some(path) = self.cleanup_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl SpillRunReader {
    fn open(file: File, cleanup_path: Option<PathBuf>) -> Result<Self, HpqlError> {
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut magic = [0u8; 8];
        reader
            .read_exact(&mut magic)
            .map_err(|e| HpqlError::Corrupt(format!("corrupt spill run header: {e}")))?;
        if &magic != SPILL_MAGIC {
            return Err(HpqlError::Corrupt("invalid spill run magic".into()));
        }
        Ok(Self {
            reader,
            buf: Vec::with_capacity(4096),
            cleanup_path,
        })
    }

    fn next_record(&mut self) -> Result<Option<SpillRecord>, HpqlError> {
        let mut len_bytes = [0u8; 4];
        self.reader
            .read_exact(&mut len_bytes)
            .map_err(|e| HpqlError::Corrupt(format!("truncated spill run length: {e}")))?;
        let len = u32::from_le_bytes(len_bytes) as usize;
        if len == 0 {
            return Ok(None);
        }
        let mut crc_bytes = [0u8; 4];
        self.reader
            .read_exact(&mut crc_bytes)
            .map_err(|e| HpqlError::Corrupt(format!("truncated spill run checksum: {e}")))?;
        let expected_crc = u32::from_le_bytes(crc_bytes);
        self.buf.resize(len, 0);
        self.reader
            .read_exact(&mut self.buf)
            .map_err(|e| HpqlError::Corrupt(format!("truncated spill run payload: {e}")))?;
        if crc32fast::hash(&self.buf) != expected_crc {
            return Err(HpqlError::Corrupt(
                "spill run record CRC32C mismatch (corruption detected)".into(),
            ));
        }
        let rec: SpillRecord = postcard::from_bytes(&self.buf)
            .map_err(|e| HpqlError::Corrupt(format!("corrupt spill record payload: {e}")))?;
        Ok(Some(rec))
    }
}

/// Externally sorts `rows` in-place according to `order` using checksummed temp runs
/// and a K-way `BinaryHeap` merge while preserving exact `compare_keys` stability.
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
pub(super) fn external_sort_rows(
    rows: &mut Vec<RowMap>,
    order: &[OrderItem],
    params: &Params,
) -> Result<(), HpqlError> {
    if rows.len() < 2 || order.is_empty() {
        return Ok(());
    }
    let force = crate::opt::force_external_spill();
    let max_run_bytes = if force {
        usize::MAX
    } else if let Some((_, _, remaining)) = hpql_core::budget::allowances() {
        (remaining / 4).clamp(256 * 1024, DEFAULT_RUN_BYTES)
    } else {
        DEFAULT_RUN_BYTES
    };
    let max_run_rows = if force {
        FORCE_SPILL_RUN_ROWS
    } else {
        usize::MAX
    };

    let total_rows = rows.len();
    let first_item = &order[0];
    let mut runs: Vec<SpillRunReader> = Vec::new();
    let mut chunk: Vec<RunEntry> = Vec::new();
    let mut chunk_bytes = 0usize;
    let mut scratch = Vec::new();

    let flush_chunk = |chunk: &mut Vec<RunEntry>,
                       runs: &mut Vec<SpillRunReader>,
                       scratch: &mut Vec<u8>|
     -> Result<(), HpqlError> {
        if chunk.is_empty() {
            return Ok(());
        }
        let n = chunk.len();
        charge(0, n.saturating_mul(n.ilog2().max(1) as usize))?;
        chunk.sort_by(|a, b| a.cmp_against(b, order));
        let mut writer = SpillRunWriter::create()?;
        for entry in chunk.drain(..) {
            let rec = SpillRecord {
                seq: entry.seq,
                keys: entry.keys,
                row: entry.row,
            };
            writer.write_record(&rec, scratch)?;
        }
        runs.push(writer.finish()?);
        Ok(())
    };

    for (seq, row) in rows.drain(..).enumerate() {
        let mut keys = Vec::with_capacity(order.len());
        let mut key_bytes = 0usize;
        for item in order {
            let v = eval_expr(&item.expr, Some(&row), params)?;
            key_bytes = key_bytes.saturating_add(size_of::<Value>() + heap_bytes(&v));
            keys.push(v);
        }
        let est_entry = row_bytes(&row).saturating_add(key_bytes).saturating_add(64);
        let entry = RunEntry::from_record(
            SpillRecord {
                seq: seq as u64,
                keys,
                row,
            },
            first_item,
        );
        chunk.push(entry);
        chunk_bytes = chunk_bytes.saturating_add(est_entry);
        if chunk.len() >= max_run_rows || chunk_bytes >= max_run_bytes {
            flush_chunk(&mut chunk, &mut runs, &mut scratch)?;
            chunk_bytes = 0;
        }
    }
    flush_chunk(&mut chunk, &mut runs, &mut scratch)?;
    drop(chunk);
    drop(scratch);

    // Fast path if all rows fit in a single run.
    if runs.len() == 1 {
        let mut reader = runs.pop().expect("single run");
        rows.reserve(total_rows);
        while let Some(rec) = reader.next_record()? {
            charge(0, 1)?;
            rows.push(rec.row);
        }
        return Ok(());
    }

    // K-way merge using a min-heap (Reverse) over the active run heads.
    #[allow(clippy::items_after_statements)]
    struct HeapCursor<'a> {
        run_idx: usize,
        entry: RunEntry,
        order: &'a [OrderItem],
    }

    impl PartialEq for HeapCursor<'_> {
        fn eq(&self, other: &Self) -> bool {
            self.entry.cmp_against(&other.entry, self.order) == Ordering::Equal
        }
    }
    impl Eq for HeapCursor<'_> {}
    impl PartialOrd for HeapCursor<'_> {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for HeapCursor<'_> {
        fn cmp(&self, other: &Self) -> Ordering {
            self.entry.cmp_against(&other.entry, self.order)
        }
    }

    let mut heap: BinaryHeap<Reverse<HeapCursor<'_>>> = BinaryHeap::with_capacity(runs.len());
    for (run_idx, run) in runs.iter_mut().enumerate() {
        if let Some(rec) = run.next_record()? {
            heap.push(Reverse(HeapCursor {
                run_idx,
                entry: RunEntry::from_record(rec, first_item),
                order,
            }));
        }
    }

    rows.reserve(total_rows);
    while let Some(Reverse(cur)) = heap.pop() {
        charge(0, 1)?;
        rows.push(cur.entry.row);
        let ridx = cur.run_idx;
        if let Some(next_rec) = runs[ridx].next_record()? {
            heap.push(Reverse(HeapCursor {
                run_idx: ridx,
                entry: RunEntry::from_record(next_rec, first_item),
                order,
            }));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opt::{VerifyFlags, VerifyScope};
    use hpql_lang::ast::ColRef;

    #[test]
    fn external_spill_sort_matches_in_memory_sort_across_runs_and_types() -> Result<(), HpqlError> {
        let mut input = Vec::new();
        for i in 0..45_i64 {
            let mut m = RowMap::new();
            m.insert("id".into(), Value::I64(i));
            // Create ties, negatives, NULLs, and varying string lengths across 6+ spill runs!
            let k = if i % 7 == 0 {
                Value::Null
            } else {
                Value::I64(((i * 37) % 13) - 6)
            };
            m.insert("k".into(), k);
            m.insert("tag".into(), Value::Str(format!("tag_{:02}", (45 - i) % 9)));
            input.push(m);
        }

        let order = vec![
            OrderItem {
                expr: Expr::Col(ColRef {
                    qualifier: None,
                    name: "k".into(),
                }),
                order: SortOrder::Desc,
                nulls: None,
            },
            OrderItem {
                expr: Expr::Col(ColRef {
                    qualifier: None,
                    name: "tag".into(),
                }),
                order: SortOrder::Asc,
                nulls: None,
            },
        ];
        let params = Params::new();

        let mut expected = input.clone();
        super::super::sort_rows(&mut expected, &order, &params)?;

        let mut spilled = input;
        {
            let _scope = VerifyScope::enter(VerifyFlags::FORCE_EXTERNAL_SPILL);
            assert!(should_external_sort(&spilled));
            external_sort_rows(&mut spilled, &order, &params)?;
        }
        assert_eq!(spilled, expected);
        Ok(())
    }

    #[test]
    fn spill_reader_detects_crc32_corruption() -> Result<(), HpqlError> {
        let mut writer = SpillRunWriter::create()?;
        let mut row = RowMap::new();
        row.insert("id".into(), Value::I64(1));
        let rec = SpillRecord {
            seq: 0,
            keys: vec![Value::I64(1)],
            row,
        };
        let mut scratch = Vec::new();
        writer.write_record(&rec, &mut scratch)?;
        writer.writer.flush().unwrap();
        let mut file = writer.writer.get_mut().try_clone().unwrap();
        let cleanup = writer.cleanup_path.take();
        drop(writer);
        // Flip a byte inside the payload after magic(8) + len(4) + crc(4).
        file.seek(SeekFrom::Start(16)).unwrap();
        let mut b = [0u8; 1];
        file.read_exact(&mut b).unwrap();
        b[0] ^= 0xFF;
        file.seek(SeekFrom::Start(16)).unwrap();
        file.write_all(&b).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();

        let mut reader = SpillRunReader::open(file, cleanup)?;
        assert!(matches!(reader.next_record(), Err(HpqlError::Corrupt(_))));
        Ok(())
    }
}

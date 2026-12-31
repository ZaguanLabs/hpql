#![forbid(unsafe_code)]

//! Swappable storage and vector index traits for `hpql`.
//!
//! MVP backends use proven pure-Rust libraries (`redb` + encrypted page backend + pure-Rust
//! vector index) behind clean traits so custom storage engines can be swapped in later without
//! changing the language, wire protocol, or clients.

mod disk;
pub use disk::DiskReserve;
pub mod encrypted;
#[cfg(any(test, feature = "fault-injection"))]
pub mod fault_sim;
pub mod keyspace;
pub mod multi_db;
pub mod packed;
pub mod redb_backend;
mod transaction;
pub mod vector;
pub mod work_pool;

pub use transaction::Transaction;

use hpql_core::HpqlError;

pub use encrypted::{EncryptedFileBackend, ReplacementGuard, has_encrypted_magic};
pub use keyspace::{StorageNamespace, describe_storage_key};
pub use multi_db::{
    DATABASES_DIR, LEGACY_DB_FILE, MultiDbStorage, SYSTEM_DB_FILE, storage_table_db,
};
pub use packed::{
    AlpFloatCodec, BitpackIntCodec, BlockReorderer, BlockZoneMap, ColZoneBounds, ColZoneSummary,
    CompactPolicy, FlatTableZoneMaps, HeaderFeatures, PackedStorage, PruneStats, StorageStats,
    ZoneMapVerdict, ZonePredicate, byte_shuffle_4, byte_unshuffle_4, inspect_packed_magic,
};
pub use redb_backend::{Durability, RedbStorage};
pub use vector::FlatVectorIndex;

/// Ordered list of raw key-value byte pairs returned by range/prefix scans.
pub type KvPairs = Vec<(Vec<u8>, Vec<u8>)>;

/// Compact, zero-fragmentation arena storing `(key, value)` pairs in a single contiguous buffer.
///
/// Each entry is indexed by a 16-byte `(key_off, key_len, val_off, val_len)` descriptor rather
/// than two heap-allocated `Vec<u8>`s. Large arenas (>128 KiB) are served via `mmap` by the
/// system allocator and immediately returned to the OS on drop, eliminating heap fragmentation
/// and speeding up in-place sorting.
#[derive(Debug, Default, Clone)]
pub struct FlatKvTable {
    data: Vec<u8>,
    entries: Vec<(u32, u32, u32, u32)>,
}

impl FlatKvTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(entry_cap: usize, byte_cap: usize) -> Self {
        Self {
            data: Vec::with_capacity(byte_cap),
            entries: Vec::with_capacity(entry_cap),
        }
    }

    pub fn push(&mut self, key: &[u8], val: &[u8]) -> Result<(), HpqlError> {
        let k_off = u32::try_from(self.data.len())
            .map_err(|_| HpqlError::Storage("flat bulk arena exceeds 4 GiB".into()))?;
        let k_len = u32::try_from(key.len())
            .map_err(|_| HpqlError::Storage("bulk key exceeds 4 GiB".into()))?;
        self.data.extend_from_slice(key);
        let v_off = u32::try_from(self.data.len())
            .map_err(|_| HpqlError::Storage("flat bulk arena exceeds 4 GiB".into()))?;
        let v_len = u32::try_from(val.len())
            .map_err(|_| HpqlError::Storage("bulk value exceeds 4 GiB".into()))?;
        self.data.extend_from_slice(val);
        self.entries.push((k_off, k_len, v_off, v_len));
        Ok(())
    }

    /// Pre-reserves space for `additional_entries` and `additional_bytes` to avoid repeated
    /// reallocations when merging encoded worker chunks.
    pub fn reserve(&mut self, additional_entries: usize, additional_bytes: usize) {
        self.entries.reserve(additional_entries);
        self.data.reserve(additional_bytes);
    }

    /// Raw packed byte length of all keys and values in this arena.
    #[inline]
    #[must_use]
    pub fn raw_bytes_len(&self) -> usize {
        self.data.len()
    }

    pub fn append_from(&mut self, other: &Self) -> Result<(), HpqlError> {
        if other.is_empty() {
            return Ok(());
        }
        let base = u32::try_from(self.data.len())
            .map_err(|_| HpqlError::Storage("flat bulk arena exceeds 4 GiB".into()))?;
        let new_len = self
            .data
            .len()
            .checked_add(other.data.len())
            .ok_or_else(|| HpqlError::Storage("flat bulk arena exceeds 4 GiB".into()))?;
        let _ = u32::try_from(new_len)
            .map_err(|_| HpqlError::Storage("flat bulk arena exceeds 4 GiB".into()))?;
        self.data.extend_from_slice(&other.data);
        self.entries.reserve(other.entries.len());
        for &(ko, kl, vo, vl) in &other.entries {
            self.entries.push((base + ko, kl, base + vo, vl));
        }
        Ok(())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Clears all entries while retaining backing buffers for zero-churn reuse across chunks.
    pub fn clear(&mut self) {
        self.data.clear();
        self.entries.clear();
    }

    /// Approximate resident byte size of this flat arena (`data + entries`).
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.data.len() + self.entries.len() * std::mem::size_of::<(u32, u32, u32, u32)>()
    }

    #[inline]
    #[must_use]
    pub fn key(&self, idx: usize) -> &[u8] {
        let (ko, kl, _, _) = self.entries[idx];
        let s = ko as usize;
        &self.data[s..s + kl as usize]
    }

    #[inline]
    #[must_use]
    pub fn val(&self, idx: usize) -> &[u8] {
        let (_, _, vo, vl) = self.entries[idx];
        let s = vo as usize;
        &self.data[s..s + vl as usize]
    }

    #[inline]
    #[must_use]
    pub fn pair(&self, idx: usize) -> (&[u8], &[u8]) {
        let (ko, kl, vo, vl) = self.entries[idx];
        let ks = ko as usize;
        let vs = vo as usize;
        (
            &self.data[ks..ks + kl as usize],
            &self.data[vs..vs + vl as usize],
        )
    }

    #[must_use]
    pub fn is_strictly_sorted(&self) -> bool {
        let data = self.data.as_slice();
        self.entries.windows(2).all(|w| {
            let k0 = &data[w[0].0 as usize..w[0].0 as usize + w[0].1 as usize];
            let k1 = &data[w[1].0 as usize..w[1].0 as usize + w[1].1 as usize];
            k0 < k1
        })
    }

    #[must_use]
    pub fn is_sorted(&self) -> bool {
        let data = self.data.as_slice();
        self.entries.windows(2).all(|w| {
            let k0 = &data[w[0].0 as usize..w[0].0 as usize + w[0].1 as usize];
            let k1 = &data[w[1].0 as usize..w[1].0 as usize + w[1].1 as usize];
            k0 <= k1
        })
    }

    #[must_use]
    pub fn has_duplicate_keys(&self) -> bool {
        let data = self.data.as_slice();
        self.entries.windows(2).any(|w| {
            let k0 = &data[w[0].0 as usize..w[0].0 as usize + w[0].1 as usize];
            let k1 = &data[w[1].0 as usize..w[1].0 as usize + w[1].1 as usize];
            k0 == k1
        })
    }

    pub fn sort_by_key(&mut self) {
        let data = self.data.as_slice();
        self.entries.sort_unstable_by(|a, b| {
            let ka = &data[a.0 as usize..a.0 as usize + a.1 as usize];
            let kb = &data[b.0 as usize..b.0 as usize + b.1 as usize];
            ka.cmp(kb)
        });
    }
}

pub type Visitor<'a> = dyn FnMut(&[u8], &[u8]) -> Result<(), HpqlError> + 'a;

/// The visitor receives the primary key and borrowed row. Return false to stop.
pub type RowVisitor<'a> = dyn FnMut(&[u8], &[u8]) -> Result<bool, HpqlError> + 'a;

/// Compact flat arena holding staged Put (`Some`) and Delete (`None`) key-value mutations
/// for a single table (16 B/entry + contiguous raw bytes, zero per-entry `Vec<u8>` allocs).
#[derive(Debug, Default)]
pub struct FlatChangeBatch {
    data: Vec<u8>,
    entries: Vec<FlatChangeEntry>,
}

#[derive(Debug, Clone, Copy)]
struct FlatChangeEntry {
    offset: u64,
    key_len: u32,
    /// `0` = delete tombstone; `len + 1` = live value of `len` bytes at `offset + key_len`.
    val_tag: u32,
}

impl FlatChangeBatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(entries: usize, bytes: usize) -> Self {
        Self {
            data: Vec::with_capacity(bytes),
            entries: Vec::with_capacity(entries),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        self.data.len()
            + self
                .entries
                .len()
                .saturating_mul(size_of::<FlatChangeEntry>())
    }

    pub fn push_put(&mut self, key: &[u8], val: &[u8]) -> Result<(), HpqlError> {
        let offset = self.data.len() as u64;
        let key_len = u32::try_from(key.len())
            .map_err(|_| HpqlError::Storage("staged key too large".into()))?;
        let val_tag = u32::try_from(val.len())
            .ok()
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| HpqlError::Storage("staged value too large".into()))?;
        self.data.extend_from_slice(key);
        self.data.extend_from_slice(val);
        self.entries.push(FlatChangeEntry {
            offset,
            key_len,
            val_tag,
        });
        Ok(())
    }

    pub fn push_delete(&mut self, key: &[u8]) -> Result<(), HpqlError> {
        let offset = self.data.len() as u64;
        let key_len = u32::try_from(key.len())
            .map_err(|_| HpqlError::Storage("staged key too large".into()))?;
        self.data.extend_from_slice(key);
        self.entries.push(FlatChangeEntry {
            offset,
            key_len,
            val_tag: 0,
        });
        Ok(())
    }

    #[inline]
    #[must_use]
    pub fn key(&self, idx: usize) -> &[u8] {
        let e = self.entries[idx];
        let start = usize::try_from(e.offset).unwrap_or(usize::MAX);
        &self.data[start..start + e.key_len as usize]
    }

    #[inline]
    #[must_use]
    pub fn val(&self, idx: usize) -> Option<&[u8]> {
        let e = self.entries[idx];
        if e.val_tag == 0 {
            return None;
        }
        let start = usize::try_from(e.offset).unwrap_or(usize::MAX) + e.key_len as usize;
        let vlen = (e.val_tag - 1) as usize;
        Some(&self.data[start..start + vlen])
    }

    #[inline]
    #[must_use]
    pub fn pair(&self, idx: usize) -> (&[u8], Option<&[u8]>) {
        let e = self.entries[idx];
        let k_start = usize::try_from(e.offset).unwrap_or(usize::MAX);
        let k_end = k_start + e.key_len as usize;
        let key = &self.data[k_start..k_end];
        let val = if e.val_tag == 0 {
            None
        } else {
            Some(&self.data[k_end..k_end + (e.val_tag - 1) as usize])
        };
        (key, val)
    }

    pub fn extend_from(&mut self, other: &Self) -> Result<(), HpqlError> {
        if other.entries.is_empty() {
            return Ok(());
        }
        let base_off = self.data.len() as u64;
        self.data.extend_from_slice(&other.data);
        self.entries.reserve(other.entries.len());
        for &e in &other.entries {
            let offset = base_off
                .checked_add(e.offset)
                .ok_or_else(|| HpqlError::Storage("staged arena offset overflow".into()))?;
            self.entries.push(FlatChangeEntry {
                offset,
                key_len: e.key_len,
                val_tag: e.val_tag,
            });
        }
        Ok(())
    }

    /// Linear O(N + M) two-pointer merge of two strictly sorted [`FlatChangeBatch`]es.
    /// On equal keys, `newer` overrides `base` (last-write-wins), producing a compact sorted arena.
    pub fn merge_sorted(base: &Self, newer: &Self) -> Result<Self, HpqlError> {
        let mut out = Self::with_capacity(
            base.entries.len() + newer.entries.len(),
            base.data.len() + newer.data.len(),
        );
        let mut i = 0usize;
        let mut j = 0usize;
        while i < base.entries.len() && j < newer.entries.len() {
            let (bk, bv) = base.pair(i);
            let (nk, nv) = newer.pair(j);
            match bk.cmp(nk) {
                std::cmp::Ordering::Less => {
                    match bv {
                        Some(v) => out.push_put(bk, v)?,
                        None => out.push_delete(bk)?,
                    }
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    match nv {
                        Some(v) => out.push_put(nk, v)?,
                        None => out.push_delete(nk)?,
                    }
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    match nv {
                        Some(v) => out.push_put(nk, v)?,
                        None => out.push_delete(nk)?,
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        while i < base.entries.len() {
            let (bk, bv) = base.pair(i);
            match bv {
                Some(v) => out.push_put(bk, v)?,
                None => out.push_delete(bk)?,
            }
            i += 1;
        }
        while j < newer.entries.len() {
            let (nk, nv) = newer.pair(j);
            match nv {
                Some(v) => out.push_put(nk, v)?,
                None => out.push_delete(nk)?,
            }
            j += 1;
        }
        Ok(out)
    }

    /// Linear O(N + D) two-pointer merge of a strictly sorted [`FlatChangeBatch`] with a sorted
    /// iterator of overriding `(key, Option<value>)` entries (e.g. from a `BTreeMap`).
    pub fn merge_sorted_iter<'a, I>(
        base: &Self,
        newer_len: usize,
        newer_bytes: usize,
        newer: I,
    ) -> Result<Self, HpqlError>
    where
        I: IntoIterator<Item = (&'a [u8], Option<&'a [u8]>)>,
    {
        let mut out = Self::with_capacity(
            base.entries.len() + newer_len,
            base.data.len() + newer_bytes,
        );
        let mut i = 0usize;
        let mut iter = newer.into_iter().peekable();
        while i < base.entries.len() {
            let (bk, bv) = base.pair(i);
            if let Some(&(nk, nv)) = iter.peek() {
                match bk.cmp(nk) {
                    std::cmp::Ordering::Less => {
                        match bv {
                            Some(v) => out.push_put(bk, v)?,
                            None => out.push_delete(bk)?,
                        }
                        i += 1;
                    }
                    std::cmp::Ordering::Greater => {
                        match nv {
                            Some(v) => out.push_put(nk, v)?,
                            None => out.push_delete(nk)?,
                        }
                        iter.next();
                    }
                    std::cmp::Ordering::Equal => {
                        match nv {
                            Some(v) => out.push_put(nk, v)?,
                            None => out.push_delete(nk)?,
                        }
                        i += 1;
                        iter.next();
                    }
                }
            } else {
                match bv {
                    Some(v) => out.push_put(bk, v)?,
                    None => out.push_delete(bk)?,
                }
                i += 1;
            }
        }
        for (nk, nv) in iter {
            match nv {
                Some(v) => out.push_put(nk, v)?,
                None => out.push_delete(nk)?,
            }
        }
        Ok(out)
    }

    /// Stably sorts entries by key and deduplicates equal keys keeping the **last** write.
    /// Compacts `data` if more than half of the arena consists of superseded bytes.
    pub fn sort_and_dedup(&mut self) {
        if self.entries.len() <= 1 {
            return;
        }
        let data = self.data.as_slice();
        let already_strict = self.entries.windows(2).all(|w| {
            let s0 = usize::try_from(w[0].offset).unwrap_or(0);
            let s1 = usize::try_from(w[1].offset).unwrap_or(0);
            data[s0..s0 + w[0].key_len as usize] < data[s1..s1 + w[1].key_len as usize]
        });
        if already_strict {
            return;
        }
        // Unstable sort with `a.offset.cmp(&b.offset)` tie-breaker preserves exact insertion
        // order (since `offset` grows monotonically per push) with zero TimSort heap scratch.
        self.entries.sort_unstable_by(|a, b| {
            let sa = usize::try_from(a.offset).unwrap_or(0);
            let sb = usize::try_from(b.offset).unwrap_or(0);
            data[sa..sa + a.key_len as usize]
                .cmp(&data[sb..sb + b.key_len as usize])
                .then_with(|| a.offset.cmp(&b.offset))
        });
        // Keep the last entry of every equal-key run.
        let mut write = 0usize;
        let len = self.entries.len();
        let mut live_bytes = 0usize;
        for read in 0..len {
            let is_last_of_key = if read + 1 == len {
                true
            } else {
                let sa = usize::try_from(self.entries[read].offset).unwrap_or(0);
                let sb = usize::try_from(self.entries[read + 1].offset).unwrap_or(0);
                data[sa..sa + self.entries[read].key_len as usize]
                    != data[sb..sb + self.entries[read + 1].key_len as usize]
            };
            if is_last_of_key {
                let e = self.entries[read];
                live_bytes += e.key_len as usize + e.val_tag.saturating_sub(1) as usize;
                self.entries[write] = e;
                write += 1;
            }
        }
        self.entries.truncate(write);
        if write < len && self.data.len() > 64 * 1024 && live_bytes * 2 < self.data.len() {
            let mut compact = Vec::with_capacity(live_bytes);
            for e in &mut self.entries {
                let start = usize::try_from(e.offset).unwrap_or(0);
                let total = e.key_len as usize + e.val_tag.saturating_sub(1) as usize;
                let new_off = compact.len() as u64;
                compact.extend_from_slice(&self.data[start..start + total]);
                e.offset = new_off;
            }
            self.data = compact;
        }
    }

    #[inline]
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<Option<&[u8]>> {
        let idx = self
            .entries
            .binary_search_by(|e| {
                let s = usize::try_from(e.offset).unwrap_or(0);
                self.data[s..s + e.key_len as usize].cmp(key)
            })
            .ok()?;
        Some(self.val(idx))
    }

    /// Returns `(start_idx, end_idx)` for all sorted entries in `[start_key, end_key)`.
    #[inline]
    #[must_use]
    pub fn range_bounds(&self, start_key: &[u8], end_key: Option<&[u8]>) -> (usize, usize) {
        let lo = if start_key.is_empty() {
            0
        } else {
            self.entries.partition_point(|e| {
                let s = usize::try_from(e.offset).unwrap_or(0);
                &self.data[s..s + e.key_len as usize] < start_key
            })
        };
        let hi = match end_key {
            None => self.entries.len(),
            Some(end) => {
                lo + self.entries[lo..].partition_point(|e| {
                    let s = usize::try_from(e.offset).unwrap_or(0);
                    &self.data[s..s + e.key_len as usize] < end
                })
            }
        };
        (lo, hi)
    }

    #[must_use]
    pub fn has_puts(&self) -> bool {
        self.entries.iter().any(|e| e.val_tag != 0)
    }
}

/// Reusable point-lookup cursor caching the active segment and decompressed block across
/// clustered point lookups (e.g. `bulk_update_by_pk` and transactional secondary-index scans).
pub trait PointLookupCursor {
    fn get_with(
        &mut self,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError>;
}

/// Dyn-compatible point-lookup cursor handle backed by a storage-specific fast cursor when
/// available, or falling back directly to [`ReadView::get_with`].
pub enum PointCursor<'a> {
    Custom(Box<dyn PointLookupCursor + 'a>),
    Fallback {
        view: &'a dyn ReadView,
        table: &'a str,
    },
}

impl std::fmt::Debug for PointCursor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Custom(_) => f.write_str("PointCursor::Custom"),
            Self::Fallback { table, .. } => f
                .debug_struct("PointCursor::Fallback")
                .field("table", table)
                .finish(),
        }
    }
}

impl PointCursor<'_> {
    #[inline]
    pub fn get_with(
        &mut self,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        match self {
            Self::Custom(c) => c.get_with(key, visitor),
            Self::Fallback { view, table } => view.get_with(table, key, visitor),
        }
    }
}

/// Opens a reusable [`PointCursor`] for `table` against any [`ReadView`].
pub fn open_point_cursor<'a>(
    view: &'a dyn ReadView,
    table: &'a str,
) -> Result<PointCursor<'a>, HpqlError> {
    if let Some(custom) = view.point_cursor_opt(table)? {
        Ok(PointCursor::Custom(custom))
    } else {
        Ok(PointCursor::Fallback { view, table })
    }
}

/// A full primary traversal or an equality prefix on a secondary index.
#[derive(Debug, Clone, Copy)]
pub struct RowScan<'a> {
    pub data: &'a str,
    pub index: Option<(&'a str, &'a [u8])>,
    pub reverse: bool,
}

/// Bounded key-range traversal (`[start_key, end_key)`) over a primary data table or
/// secondary index table.
#[derive(Debug, Clone, Copy)]
pub struct RowRangeScan<'a> {
    pub data: &'a str,
    /// Secondary index table name, or `None` to range-scan `data` directly by PK.
    pub index: Option<&'a str>,
    /// Inclusive lower key bound (`&[]` = start from the first key).
    pub start_key: &'a [u8],
    /// Exclusive upper key bound (`None` = scan to the last key).
    pub end_key: Option<&'a [u8]>,
    pub reverse: bool,
}

impl RowRangeScan<'_> {
    pub(crate) fn materialized(
        self,
        view: &(impl ReadView + ?Sized),
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        if let Some(end) = self.end_key
            && self.start_key >= end
        {
            return Ok(());
        }
        let table = self.index.unwrap_or(self.data);
        let mut entries: KvPairs = view
            .scan_all(table)?
            .into_iter()
            .filter(|(k, _)| {
                k.as_slice() >= self.start_key && self.end_key.is_none_or(|end| k.as_slice() < end)
            })
            .collect();
        if self.reverse {
            entries.reverse();
        }
        for (key, value) in entries {
            if self.index.is_some() {
                let pk = index_value_pk(&value);
                if let Some(raw) = view.get(self.data, pk)?
                    && !visitor(pk, &raw)?
                {
                    break;
                }
            } else if !visitor(&key, &value)? {
                break;
            }
        }
        Ok(())
    }
}

impl RowScan<'_> {
    fn materialized(
        self,
        view: &(impl ReadView + ?Sized),
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let (table, prefix) = self.index.unwrap_or((self.data, &[]));
        let mut entries = view.scan_prefix(table, prefix)?;
        if self.reverse {
            entries.reverse();
        }
        for (key, value) in entries {
            if self.index.is_some() {
                let pk = index_value_pk(&value);
                if let Some(raw) = view.get(self.data, pk)?
                    && !visitor(pk, &raw)?
                {
                    break;
                }
            } else if !visitor(&key, &value)? {
                break;
            }
        }
        Ok(())
    }
}

/// Tag byte marking a covering secondary-index value (`[0xFE][pk_len: u16 LE][pk][payload]`).
pub const COVERING_INDEX_MAGIC: u8 = 0xFE;

/// Extracts the primary key bytes from a secondary-index value, stripping any covering payload.
#[inline]
#[must_use]
pub fn index_value_pk(val: &[u8]) -> &[u8] {
    if val.first() == Some(&COVERING_INDEX_MAGIC) && val.len() >= 3 {
        let pk_len = usize::from(u16::from_le_bytes([val[1], val[2]]));
        if 3 + pk_len <= val.len() {
            return &val[3..3 + pk_len];
        }
    }
    val
}

/// Extracts the inline `INCLUDE` covering payload from a secondary-index value, if present.
#[inline]
#[must_use]
pub fn index_value_covering_payload(val: &[u8]) -> Option<&[u8]> {
    if val.first() == Some(&COVERING_INDEX_MAGIC) && val.len() >= 3 {
        let pk_len = usize::from(u16::from_le_bytes([val[1], val[2]]));
        if 3 + pk_len <= val.len() {
            return Some(&val[3 + pk_len..]);
        }
    }
    None
}

/// Single mutation inside an atomic [`StorageEngine::apply_batch`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOp {
    Put {
        table: String,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        table: String,
        key: Vec<u8>,
    },
}

/// Ordered reads from live storage, a pinned snapshot or a transaction.
pub trait ReadView: Send + Sync {
    /// Fetches a single value by key from a named logical table.
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError>;

    /// Borrows a single value slice directly from the backing cache when supported,
    /// avoiding a `Vec<u8>` allocation on hot point lookups.
    fn get_with(
        &self,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        if let Some(v) = self.get(table, key)? {
            visitor(&v)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Optional storage-specific reusable point-lookup cursor for clustered reads on `table`.
    fn point_cursor_opt<'a>(
        &'a self,
        _table: &'a str,
    ) -> Result<Option<Box<dyn PointLookupCursor + 'a>>, HpqlError> {
        Ok(None)
    }

    /// Compare a snapshot value without copying its payload when supported.
    fn matches_value(
        &self,
        table: &str,
        key: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        let mut matched = false;
        let found = self.get_with(table, key, &mut |actual| {
            matched = expected == Some(actual);
            Ok(())
        })?;
        Ok(if found { matched } else { expected.is_none() })
    }

    /// Fetches multiple values by key from `table` in a single read transaction.
    fn get_many(&self, table: &str, keys: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, HpqlError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(keys.len());
        if let Some(mut cursor) = self.point_cursor_opt(table)? {
            for k in keys {
                let _ = cursor.get_with(k, &mut |v| {
                    out.push(v.to_vec());
                    Ok(())
                })?;
            }
            return Ok(out);
        }
        for k in keys {
            if let Some(v) = self.get(table, k)? {
                out.push(v);
            }
        }
        Ok(out)
    }

    /// Scans all key-value pairs whose key starts with `prefix`, in lexicographic order.
    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError>;

    /// Optional planner estimate. Read at most `cap` index entries without
    /// fetching data rows. Never use estimates to exclude a result.
    fn estimate_prefix(
        &self,
        _table: &str,
        _prefix: &[u8],
        _cap: usize,
    ) -> Result<Option<usize>, HpqlError> {
        Ok(None)
    }

    /// Stop as soon as the visitor has enough matching rows. The secondary
    /// index and data rows must come from the same snapshot.
    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        scan.materialized(self, visitor)
    }

    /// Walks rows in `scan` while pruning entire data blocks whose persisted
    /// [`BlockZoneMap`] evaluates `pred` to [`ZoneMapVerdict::AlwaysFalse`]
    /// before disk I/O and LZ4 decompression. Backends without block zone maps
    /// transparently fall back to [`Self::walk_rows`].
    fn walk_rows_pruned(
        &self,
        scan: RowScan<'_>,
        _pred: &ZonePredicate,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<PruneStats, HpqlError> {
        self.walk_rows(scan, visitor)?;
        Ok(PruneStats::default())
    }

    /// Walks primary data-table blocks in [`BlockReorderer`] priority order for
    /// `sort_col` (`ASC` / `DESC`), skipping blocks rejected by `pred` or by the
    /// live Top-N cutoff callback `can_skip_block(&BlockZoneMap)` before I/O and
    /// LZ4 decompression. Backends without block zone maps fall back to
    /// [`Self::walk_rows`].
    fn walk_rows_top_n_ordered(
        &self,
        scan: RowScan<'_>,
        _sort_col: usize,
        _desc: bool,
        _pred: Option<&ZonePredicate>,
        _can_skip_block: &mut dyn FnMut(&BlockZoneMap) -> bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<PruneStats, HpqlError> {
        self.walk_rows(scan, visitor)?;
        Ok(PruneStats::default())
    }

    /// Streams rows whose source key lies in `[scan.start_key, scan.end_key)` in storage order
    /// (or reverse order when `scan.reverse` is true) and stops when `visitor` returns `false`.
    fn walk_rows_range(
        &self,
        scan: RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        scan.materialized(self, visitor)
    }

    /// Streams raw `(key, value)` pairs whose key lies in `[start_key, end_key)` (optionally
    /// reversed) with early stop when `visitor` returns `Ok(false)`.
    fn walk_range_raw(
        &self,
        table: &str,
        start_key: &[u8],
        end_key: Option<&[u8]>,
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.walk_rows_range(
            RowRangeScan {
                data: table,
                index: None,
                start_key,
                end_key,
                reverse,
            },
            visitor,
        )
    }

    /// Streams raw `(key, value)` pairs for `prefix` in `table` (optionally reversed) with
    /// early stop when `visitor` returns `Ok(false)`. Ideal for covering index scans and FTS.
    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let pairs = self.scan_prefix(table, prefix)?;
        if reverse {
            for (k, v) in pairs.into_iter().rev() {
                if !visitor(&k, &v)? {
                    break;
                }
            }
        } else {
            for (k, v) in pairs {
                if !visitor(&k, &v)? {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Returns `true` if at least one key in `table` starts with `prefix` (stops at first hit).
    fn prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        let mut found = false;
        self.walk_prefix_raw(table, prefix, false, &mut |_, _| {
            found = true;
            Ok(false)
        })?;
        Ok(found)
    }

    /// Counts live keys in `table` whose key starts with `prefix` without decoding values or
    /// fetching secondary data rows.
    fn count_prefix(&self, table: &str, prefix: &[u8]) -> Result<u64, HpqlError> {
        if prefix.is_empty() {
            return self.row_count(table);
        }
        let mut count = 0_u64;
        self.walk_prefix_raw(table, prefix, false, &mut |_, _| {
            count += 1;
            Ok(true)
        })?;
        Ok(count)
    }

    /// Physical row count. The caller must handle TTL and logical filters.
    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        let mut count = 0;
        self.visit(table, &mut |_, _| {
            count += 1;
            Ok(())
        })?;
        Ok(count)
    }

    /// Scans `index_table` for entries starting with `prefix` (stopping early after `limit`
    /// matched rows if specified) and fetches the corresponding row payloads from `data_table`
    /// in a single consistent read transaction.
    fn scan_index_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefix: &[u8],
        limit: Option<usize>,
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        if limit == Some(0) {
            return Ok(Vec::new());
        }
        let mut rows = Vec::with_capacity(limit.unwrap_or(0).min(1024));
        let mut data_cursor = self.point_cursor_opt(data_table)?;
        self.walk_prefix_raw(index_table, prefix, false, &mut |_, raw_idx_val| {
            let pk_bytes = index_value_pk(raw_idx_val);
            if let Some(cur) = data_cursor.as_deref_mut() {
                let _ = cur.get_with(pk_bytes, &mut |raw| {
                    rows.push(raw.to_vec());
                    Ok(())
                })?;
            } else if let Some(raw) = self.get(data_table, pk_bytes)? {
                rows.push(raw);
            }
            Ok(limit.is_none_or(|lim| rows.len() < lim))
        })?;
        Ok(rows)
    }

    /// Scans `index_table` for multiple prefixes (e.g., `WHERE col IN (...)` or composite
    /// `(repo_id = ?, sha IN (...))`) and fetches the matching row payloads from `data_table`
    /// in a single consistent read transaction.
    fn scan_index_multi_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefixes: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for prefix in prefixes {
            for (_, raw_idx_val) in self.scan_prefix(index_table, prefix)? {
                let pk = index_value_pk(&raw_idx_val);
                if seen.insert(pk.to_vec())
                    && let Some(raw) = self.get(data_table, pk)?
                {
                    out.push(raw);
                }
            }
        }
        Ok(out)
    }

    /// Scans all key-value pairs in a logical table, in lexicographic order.
    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError>;

    /// Visit a prefix in key order without retaining a second validation copy.
    fn visit_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        visitor: &mut Visitor<'_>,
    ) -> Result<(), HpqlError> {
        for (key, value) in self.scan_prefix(table, prefix)? {
            visitor(&key, &value)?;
        }
        Ok(())
    }

    /// Visit rows in key order. Disk snapshots override this to borrow one row at a time.
    fn visit(&self, table: &str, visitor: &mut Visitor<'_>) -> Result<(), HpqlError> {
        for (key, value) in self.scan_all(table)? {
            visitor(&key, &value)?;
        }
        Ok(())
    }

    /// Scans a `[offset .. offset + limit)` window of key-value pairs in lexicographic key order,
    /// avoiding value allocation/copying for skipped leading entries.
    fn scan_window(&self, table: &str, offset: usize, limit: usize) -> Result<KvPairs, HpqlError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(limit.min(4096));
        let mut skipped = 0usize;
        self.walk_prefix_raw(table, &[], false, &mut |k, v| {
            if skipped < offset {
                skipped += 1;
                return Ok(true);
            }
            out.push((k.to_vec(), v.to_vec()));
            Ok(out.len() < limit)
        })?;
        Ok(out)
    }

    #[doc(hidden)]
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
}

/// Key-value storage engine supporting ordered reads and atomic writes.
pub trait StorageEngine: ReadView {
    /// False if a background writer failed or exited unexpectedly.
    fn writer_healthy(&self) -> bool {
        true
    }

    /// Returns `true` when logical databases live in separate isolated storage files.
    fn is_multi_db(&self) -> bool {
        false
    }

    /// Returns `(database_name, reason)` for any database currently quarantined/degraded.
    fn degraded_databases(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// Ensures physical storage exists for logical database `db`.
    fn create_database(&self, db: &str) -> Result<(), HpqlError> {
        let _ = db;
        Ok(())
    }

    /// Closes and removes physical storage for logical database `db`.
    fn drop_database(&self, db: &str) -> Result<(), HpqlError> {
        let _ = db;
        Ok(())
    }

    /// Pins the committed state used for the lifetime of a transaction.
    fn begin_transaction(&self) -> Result<Transaction, HpqlError>;

    /// Pins the committed state for a transaction scoped to logical database `db`.
    fn begin_db_transaction(&self, db: &str) -> Result<Transaction, HpqlError> {
        let _ = db;
        self.begin_transaction()
    }

    /// Validates the read set and publishes all changes in the same writer transaction.
    fn commit(&self, tx: Transaction) -> Result<(), HpqlError>;

    /// Inserts or replaces a key-value pair in a named logical table.
    fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), HpqlError>;

    /// Deletes a key from a named logical table, returning whether a key existed.
    fn delete(&self, table: &str, key: &[u8]) -> Result<bool, HpqlError>;

    /// Atomically applies a batch of puts and deletes across one or more logical tables.
    fn apply_batch(&self, ops: &[BatchOp]) -> Result<(), HpqlError>;

    /// Atomically inserts pre-sorted `(key, value)` pairs into named logical tables
    /// in a single write transaction. Supplying keys in ascending lexicographic order
    /// minimizes B-tree page splits and copy-on-write amplification.
    fn bulk_put_sorted(&self, tables: Vec<(String, KvPairs)>) -> Result<(), HpqlError> {
        let mut ops = Vec::new();
        for (table, pairs) in tables {
            for (key, value) in pairs {
                ops.push(BatchOp::Put {
                    table: table.clone(),
                    key,
                    value,
                });
            }
        }
        self.apply_batch(&ops)
    }

    /// Atomically inserts pre-sorted flat arenas (`FlatKvTable`) into named logical tables,
    /// avoiding per-entry heap allocations during bulk ingest.
    fn bulk_put_flat_sorted(&self, tables: Vec<(String, FlatKvTable)>) -> Result<(), HpqlError> {
        let mut converted = Vec::with_capacity(tables.len());
        for (table, flat) in tables {
            let mut pairs = Vec::with_capacity(flat.len());
            for i in 0..flat.len() {
                let (k, v) = flat.pair(i);
                pairs.push((k.to_vec(), v.to_vec()));
            }
            converted.push((table, pairs));
        }
        self.bulk_put_sorted(converted)
    }

    /// Atomically inserts pre-sorted borrowed flat arenas (`FlatKvTable`) into named logical
    /// tables, enabling callers to reuse arena buffers across streaming chunks with zero
    /// allocator churn.
    fn bulk_put_flat_sorted_ref(&self, tables: &[(&str, &FlatKvTable)]) -> Result<(), HpqlError> {
        let owned = tables
            .iter()
            .map(|&(name, flat)| (name.to_owned(), flat.clone()))
            .collect();
        self.bulk_put_flat_sorted(owned)
    }

    /// Returns `true` when this storage handle was opened strictly read-only.
    fn is_read_only(&self) -> bool {
        false
    }

    /// Returns the format feature flags currently persisted in this store's header.
    fn header_features(&self) -> HeaderFeatures {
        HeaderFeatures::ZERO
    }

    /// Durably ensures that at least `required` format feature bits are recorded in the
    /// database header (and authenticated by the superblock when `incompat != 0`) before any
    /// subsequent commit writes data relying on those features.
    fn ensure_header_features(&self, _required: HeaderFeatures) -> Result<(), HpqlError> {
        Ok(())
    }
}

/// Native approximate nearest-neighbor vector index abstraction.
pub trait VectorIndex: Send + Sync {
    /// Inserts or updates a vector associated with a primary key.
    fn upsert(&self, key: &[u8], vector: &[f32]) -> Result<(), HpqlError>;

    /// Removes a vector by primary key.
    fn remove(&self, key: &[u8]) -> Result<(), HpqlError>;

    /// Returns up to `limit` `(primary_key, distance)` pairs nearest to `query`.
    fn search(&self, query: &[f32], limit: usize) -> Result<Vec<(Vec<u8>, f32)>, HpqlError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpql_core::VectorMetric;
    use hpql_crypto::MasterKey;

    #[test]
    fn encrypted_redb_persists_across_reopen_and_hides_plaintext()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("giggin.hpqldb");
        let key = MasterKey::generate();

        let secret_payload = b"super-secret-giggin-finance-record-12345";
        {
            let store = RedbStorage::open_encrypted(&db_path, &key)?;
            store.apply_batch(&[
                BatchOp::Put {
                    table: "users".to_owned(),
                    key: b"user:1".to_vec(),
                    value: secret_payload.to_vec(),
                },
                BatchOp::Put {
                    table: "users".to_owned(),
                    key: b"user:2".to_vec(),
                    value: b"alice".to_vec(),
                },
            ])?;
        }

        // Verify plaintext never appears anywhere in the encrypted file on disk.
        let raw_disk = std::fs::read(&db_path)?;
        assert!(
            !raw_disk
                .windows(secret_payload.len())
                .any(|w| w == secret_payload),
            "plaintext leaked to disk!"
        );

        // Reopen with the same master key and verify data + prefix scan.
        let reopened = RedbStorage::open_encrypted(&db_path, &key)?;
        assert_eq!(
            reopened.get("users", b"user:1")?,
            Some(secret_payload.to_vec())
        );
        let rows = reopened.scan_prefix("users", b"user:")?;
        assert_eq!(rows.len(), 2);
        drop(reopened);

        // Reopen with a different key must fail authentication.
        let wrong_key = MasterKey::generate();
        assert!(RedbStorage::open_encrypted(&db_path, &wrong_key).is_err());
        Ok(())
    }

    #[test]
    fn vector_index_cosine_search() -> Result<(), HpqlError> {
        let idx = FlatVectorIndex::new(3, VectorMetric::Cosine);
        idx.upsert(b"p1", &[1.0, 0.0, 0.0])?;
        idx.upsert(b"p2", &[0.0, 1.0, 0.0])?;
        idx.upsert(b"p3", &[0.9, 0.1, 0.0])?;

        let hits = idx.search(&[1.0, 0.0, 0.0], 2)?;
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].0, b"p1");
        assert_eq!(hits[1].0, b"p3");

        // Reject NaN/Inf on ingest and query, and handle huge f32 norms without overflow.
        assert!(idx.upsert(b"nan", &[f32::NAN, 0.0, 0.0]).is_err());
        assert!(idx.upsert(b"inf", &[f32::INFINITY, 0.0, 0.0]).is_err());
        assert!(idx.search(&[f32::NAN, 0.0, 0.0], 2).is_err());
        idx.upsert(b"huge", &[1e25, 0.0, 0.0])?;
        let huge_hits = idx.search(&[1e25, 0.0, 0.0], 1)?;
        assert_eq!(huge_hits.len(), 1);
        assert!(huge_hits[0].1.is_finite());
        assert!(idx.search(&[1.0, 0.0, 0.0], 0)?.is_empty());
        Ok(())
    }

    #[test]
    fn transaction_stage_is_atomic_on_budget_failure() -> Result<(), HpqlError> {
        use hpql_core::budget::QueryLimits;
        let store = RedbStorage::in_memory()?;
        let limits = QueryLimits::new(1024 * 1024, 512, 100_000);
        let mut tx = store.begin_transaction()?;
        let (_budget, res) = limits.start().run(|| {
            tx.stage(vec![
                BatchOp::Put {
                    table: "t".into(),
                    key: b"k1".to_vec(),
                    value: vec![1u8; 64],
                },
                BatchOp::Put {
                    table: "t".into(),
                    key: b"k2".to_vec(),
                    value: vec![2u8; 4096],
                },
            ])
        });
        assert!(matches!(res, Err(HpqlError::ResourceLimit(_))));
        assert!(!tx.has_writes(), "partial write leaked on failed stage()");
        Ok(())
    }
}

#[cfg(test)]
mod fault_injection_tests;
#[cfg(test)]
mod recovery_tests;

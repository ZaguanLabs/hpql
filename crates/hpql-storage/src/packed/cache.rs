#![forbid(unsafe_code)]

//! Sharded byte-bounded Clock (second-chance) block cache for [`super::PackedStorage`].
//!
//! Splits cached decompressed blocks across 16 shards so concurrent readers rarely
//! contend, uses an atomic reference bit so hits never take a write lock, and strictly
//! bounds total cached bytes to keep RSS tiny.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use super::block::BlockData;

const SHARDS: usize = 4;
const ENTRY_OVERHEAD_BYTES: usize = 96;

struct CachedEntry {
    block: Arc<BlockData>,
    referenced: AtomicBool,
}

struct Shard {
    entries: HashMap<(u64, u64), CachedEntry>,
    order: VecDeque<(u64, u64)>,
    bytes: usize,
    limit: usize,
}

impl Shard {
    fn new(limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            limit,
        }
    }

    fn insert(&mut self, key: (u64, u64), block: Arc<BlockData>) {
        if self.limit == 0 {
            return;
        }
        let cost = block.heap_bytes() + ENTRY_OVERHEAD_BYTES;
        if cost > self.limit {
            return;
        }
        if let Some(prev) = self.entries.insert(
            key,
            CachedEntry {
                block,
                referenced: AtomicBool::new(true),
            },
        ) {
            self.bytes = self
                .bytes
                .saturating_sub(prev.block.heap_bytes() + ENTRY_OVERHEAD_BYTES);
        } else {
            self.order.push_back(key);
        }
        self.bytes = self.bytes.saturating_add(cost);
        // Second-chance (Clock) eviction: give recently hit blocks one extra pass before evicting.
        let max_scans = self.order.len().saturating_mul(2).max(1);
        let mut scanned = 0usize;
        while self.bytes > self.limit && scanned < max_scans {
            scanned += 1;
            let Some(candidate) = self.order.pop_front() else {
                break;
            };
            if let Some(entry) = self.entries.get(&candidate)
                && entry.referenced.swap(false, Ordering::Relaxed)
            {
                self.order.push_back(candidate);
                continue;
            }
            if let Some(old) = self.entries.remove(&candidate) {
                self.bytes = self
                    .bytes
                    .saturating_sub(old.block.heap_bytes() + ENTRY_OVERHEAD_BYTES);
            }
        }
    }
}

/// Bounded concurrent cache mapping physical block file offsets to decompressed [`BlockData`].
pub(crate) struct BlockCache {
    shards: Box<[RwLock<Shard>]>,
    limit_bytes: usize,
    approx_bytes: AtomicUsize,
}

impl std::fmt::Debug for BlockCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockCache")
            .field("shards", &self.shards.len())
            .field("limit_bytes", &self.limit_bytes)
            .finish_non_exhaustive()
    }
}

impl BlockCache {
    pub(crate) fn new(limit_bytes: usize) -> Self {
        let per_shard = limit_bytes / SHARDS;
        let shards = (0..SHARDS)
            .map(|_| RwLock::new(Shard::new(per_shard)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            limit_bytes: per_shard * SHARDS,
            approx_bytes: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn max_bytes(&self) -> usize {
        self.limit_bytes
    }

    #[inline]
    pub(crate) fn is_nearly_full(&self) -> bool {
        let lim = self.limit_bytes;
        lim == 0 || self.approx_bytes.load(Ordering::Relaxed) >= (lim.saturating_mul(7) / 8)
    }

    #[inline]
    fn shard_idx(offset: u64) -> usize {
        // Mix offset bits so page-aligned offsets spread evenly across shards.
        #[allow(clippy::cast_possible_truncation)]
        let mixed = ((offset >> 6) ^ (offset >> 13)) as usize;
        mixed & (SHARDS - 1)
    }

    #[inline]
    pub(crate) fn get(&self, epoch: u64, offset: u64) -> Option<Arc<BlockData>> {
        if self.limit_bytes == 0 {
            return None;
        }
        let shard = self.shards[Self::shard_idx(offset)].read().ok()?;
        let entry = shard.entries.get(&(epoch, offset))?;
        if !entry.referenced.load(Ordering::Relaxed) {
            entry.referenced.store(true, Ordering::Relaxed);
        }
        Some(Arc::clone(&entry.block))
    }

    pub(crate) fn insert(&self, epoch: u64, offset: u64, block: Arc<BlockData>) {
        if self.limit_bytes == 0 {
            return;
        }
        if let Ok(mut shard) = self.shards[Self::shard_idx(offset)].write() {
            let before = shard.bytes;
            shard.insert((epoch, offset), block);
            let after = shard.bytes;
            if after >= before {
                self.approx_bytes
                    .fetch_add(after - before, Ordering::Relaxed);
            } else {
                let delta = before - after;
                let _ = self
                    .approx_bytes
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        Some(cur.saturating_sub(delta))
                    });
            }
        }
    }

    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            if let Ok(mut g) = shard.write() {
                g.entries.clear();
                g.entries.shrink_to_fit();
                g.order.clear();
                g.order.shrink_to_fit();
                g.bytes = 0;
            }
        }
        self.approx_bytes.store(0, Ordering::Relaxed);
    }
}

/// Compact 4-shard slot-indexed Clock point-row cache keyed by `(top_seg_id, table_hash, key)`.
///
/// Packs `[top_seg_id: 8][table_h1: 8][table_h2: 8][key_len: 2][key...][value...]` into a
/// single [`Arc<[u8]>`] per cached row shared between the hash index and slot array (1 heap
/// allocation per cached row instead of 3, zero duplicate key storage, and zero `VecDeque`
/// churn), while staying 100% MVCC-safe because segments are immutable and `mem` is always
/// checked before `RowCache`.
pub(crate) struct RowCache {
    shards: Box<[RwLock<RowShard>]>,
    enabled: bool,
}

const PACKED_ROW_HDR: usize = 26; // 8 + 8 + 8 + 2

#[derive(Clone)]
struct PackedRowEntry(Arc<[u8]>);

impl PackedRowEntry {
    fn new(top_seg_id: u64, table_h1: u64, table_h2: u64, key: &[u8], value: &[u8]) -> Self {
        let klen = u16::try_from(key.len()).expect("row cache key exceeds u16::MAX");
        let mut buf = Vec::with_capacity(PACKED_ROW_HDR + key.len() + value.len());
        buf.extend_from_slice(&top_seg_id.to_le_bytes());
        buf.extend_from_slice(&table_h1.to_le_bytes());
        buf.extend_from_slice(&table_h2.to_le_bytes());
        buf.extend_from_slice(&klen.to_le_bytes());
        buf.extend_from_slice(key);
        buf.extend_from_slice(value);
        Self(Arc::<[u8]>::from(buf))
    }

    #[inline]
    fn key_parts(&self) -> (u64, u64, u64, &[u8]) {
        let b = self.0.as_ref();
        let top_seg_id = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let table_h1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let table_h2 =
            u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let klen = u16::from_le_bytes([b[24], b[25]]) as usize;
        (
            top_seg_id,
            table_h1,
            table_h2,
            &b[PACKED_ROW_HDR..PACKED_ROW_HDR + klen],
        )
    }

    #[inline]
    fn value(&self) -> &[u8] {
        let b = self.0.as_ref();
        let klen = u16::from_le_bytes([b[24], b[25]]) as usize;
        &b[PACKED_ROW_HDR + klen..]
    }

    #[inline]
    fn payload_len(&self) -> usize {
        self.0.len() - PACKED_ROW_HDR
    }
}

impl PartialEq for PackedRowEntry {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for PackedRowEntry {}

impl std::hash::Hash for PackedRowEntry {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (a, b, c, d) = self.key_parts();
        a.hash(state);
        b.hash(state);
        c.hash(state);
        d.hash(state);
    }
}

struct RowSlot {
    entry: PackedRowEntry,
    referenced: AtomicBool,
}

struct RowShard {
    index: HashMap<PackedRowEntry, usize>,
    slots: Vec<Option<RowSlot>>,
    free: Vec<usize>,
    clock: usize,
    bytes: usize,
    limit: usize,
}

#[inline]
fn hash_table_128(table: &str) -> (u64, u64) {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x9e37_79b9_7f4a_7c15;
    for &b in table.as_bytes() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 = h2.wrapping_mul(0x517c_c1b7_2722_0a95) ^ u64::from(b);
    }
    (h1, h2)
}

#[inline]
fn hash_row_shard(table_h1: u64, key: &[u8]) -> usize {
    let mut h = table_h1;
    for &b in key {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    #[allow(clippy::cast_possible_truncation)]
    let idx = ((h ^ (h >> 16)) as usize) & (SHARDS - 1);
    idx
}

// Borrowed lookup key avoiding heap allocation on `RowCache::get_with`!
struct BorrowedRowKey<'a> {
    top_seg_id: u64,
    table_h1: u64,
    table_h2: u64,
    key: &'a [u8],
}

impl std::fmt::Debug for RowCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RowCache")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl RowCache {
    const ROW_OVERHEAD: usize = 64;

    pub(crate) fn new(limit_bytes: usize) -> Self {
        let per_shard = limit_bytes / SHARDS;
        let enabled = per_shard >= 1024;
        let shards = (0..SHARDS)
            .map(|_| {
                RwLock::new(RowShard {
                    index: HashMap::new(),
                    slots: Vec::new(),
                    free: Vec::new(),
                    clock: 0,
                    bytes: 0,
                    limit: per_shard,
                })
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { shards, enabled }
    }

    #[inline]
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            if let Ok(mut g) = shard.write() {
                g.index.clear();
                g.index.shrink_to_fit();
                g.slots.clear();
                g.slots.shrink_to_fit();
                g.free.clear();
                g.free.shrink_to_fit();
                g.clock = 0;
                g.bytes = 0;
            }
        }
    }

    /// Zero-copy read-lock probe releasing the shard read lock BEFORE invoking `visitor`,
    /// preventing re-entrant self-deadlocks on nested lookups or writes.
    pub(crate) fn get_with<R>(
        &self,
        top_seg_id: u64,
        table: &str,
        key: &[u8],
        visitor: impl FnOnce(&[u8]) -> R,
    ) -> Option<R> {
        if !self.enabled {
            return None;
        }
        let (table_h1, table_h2) = hash_table_128(table);
        let shard_idx = hash_row_shard(table_h1, key);
        let entry = {
            let shard = self.shards[shard_idx].read().ok()?;
            let probe = BorrowedRowKey {
                top_seg_id,
                table_h1,
                table_h2,
                key,
            };
            let slot_idx = shard.get_slot_borrowed(&probe)?;
            let slot = shard.slots.get(slot_idx)?.as_ref()?;
            if !slot.referenced.load(Ordering::Relaxed) {
                slot.referenced.store(true, Ordering::Relaxed);
            }
            slot.entry.clone()
        };
        Some(visitor(entry.value()))
    }

    pub(crate) fn insert(&self, top_seg_id: u64, table: &str, key: &[u8], value: &[u8]) {
        if !self.enabled || value.len() > 4096 || key.len() > 128 {
            return;
        }
        let (table_h1, table_h2) = hash_table_128(table);
        let shard_idx = hash_row_shard(table_h1, key);
        let Ok(mut shard) = self.shards[shard_idx].write() else {
            return;
        };
        let cost = key.len() + value.len() + Self::ROW_OVERHEAD;
        if cost > shard.limit {
            return;
        }
        let probe = BorrowedRowKey {
            top_seg_id,
            table_h1,
            table_h2,
            key,
        };
        if let Some(slot_idx) = shard.get_slot_borrowed(&probe) {
            let packed = PackedRowEntry::new(top_seg_id, table_h1, table_h2, key, value);
            let old_entry = shard.slots[slot_idx].as_mut().map(|slot| {
                slot.referenced.store(true, Ordering::Relaxed);
                std::mem::replace(&mut slot.entry, packed.clone())
            });
            if let Some(old) = old_entry {
                let old_cost = old.payload_len() + Self::ROW_OVERHEAD;
                shard.index.remove(&old);
                shard.index.insert(packed, slot_idx);
                shard.bytes = shard.bytes.saturating_sub(old_cost).saturating_add(cost);
            }
            // Evict other entries via Clock if an in-place update grew past `shard.limit`.
            let nslots = shard.slots.len();
            if shard.bytes > shard.limit && nslots > 1 {
                let max_scans = nslots.saturating_mul(2);
                let mut scanned = 0usize;
                while shard.bytes > shard.limit && scanned < max_scans {
                    scanned += 1;
                    let idx = shard.clock % nslots;
                    shard.clock = idx + 1;
                    if idx == slot_idx {
                        continue;
                    }
                    let should_evict = match shard.slots[idx].as_ref() {
                        Some(s) => !s.referenced.swap(false, Ordering::Relaxed),
                        None => false,
                    };
                    if should_evict && let Some(evicted) = shard.slots[idx].take() {
                        let ev_cost = evicted.entry.payload_len() + Self::ROW_OVERHEAD;
                        shard.index.remove(&evicted.entry);
                        shard.bytes = shard.bytes.saturating_sub(ev_cost);
                        shard.free.push(idx);
                    }
                }
            }
        } else {
            // Evict with second-chance Clock BEFORE inserting so we never exceed shard.limit.
            let nslots = shard.slots.len();
            if nslots > 0 {
                let max_scans = nslots.saturating_mul(2).max(1);
                let mut scanned = 0usize;
                while shard.bytes.saturating_add(cost) > shard.limit && scanned < max_scans {
                    scanned += 1;
                    let idx = shard.clock % nslots;
                    shard.clock = idx + 1;
                    let should_evict = match shard.slots[idx].as_ref() {
                        Some(slot) => !slot.referenced.swap(false, Ordering::Relaxed),
                        None => false,
                    };
                    if should_evict && let Some(evicted) = shard.slots[idx].take() {
                        let ev_cost = evicted.entry.payload_len() + Self::ROW_OVERHEAD;
                        shard.index.remove(&evicted.entry);
                        shard.bytes = shard.bytes.saturating_sub(ev_cost);
                        shard.free.push(idx);
                    }
                }
            }
            let packed = PackedRowEntry::new(top_seg_id, table_h1, table_h2, key, value);
            let slot_idx = if let Some(free_idx) = shard.free.pop() {
                shard.slots[free_idx] = Some(RowSlot {
                    entry: packed.clone(),
                    referenced: AtomicBool::new(true),
                });
                free_idx
            } else {
                let idx = shard.slots.len();
                shard.slots.push(Some(RowSlot {
                    entry: packed.clone(),
                    referenced: AtomicBool::new(true),
                }));
                idx
            };
            shard.index.insert(packed, slot_idx);
            shard.bytes = shard.bytes.saturating_add(cost);
        }
    }
}

trait RowKeyRef {
    fn parts(&self) -> (u64, u64, u64, &[u8]);
}

impl RowKeyRef for PackedRowEntry {
    #[inline]
    fn parts(&self) -> (u64, u64, u64, &[u8]) {
        self.key_parts()
    }
}

impl RowKeyRef for BorrowedRowKey<'_> {
    #[inline]
    fn parts(&self) -> (u64, u64, u64, &[u8]) {
        (self.top_seg_id, self.table_h1, self.table_h2, self.key)
    }
}

impl<'a> std::borrow::Borrow<dyn RowKeyRef + 'a> for PackedRowEntry {
    #[inline]
    fn borrow(&self) -> &(dyn RowKeyRef + 'a) {
        self
    }
}

impl PartialEq for dyn RowKeyRef + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn RowKeyRef + '_ {}

impl std::hash::Hash for dyn RowKeyRef + '_ {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (a, b, c, d) = self.parts();
        a.hash(state);
        b.hash(state);
        c.hash(state);
        d.hash(state);
    }
}

impl RowShard {
    #[inline]
    fn get_slot_borrowed(&self, probe: &BorrowedRowKey<'_>) -> Option<usize> {
        let dyn_ref: &dyn RowKeyRef = probe;
        self.index.get(dyn_ref).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_cache_hits_and_evicts_cleanly() {
        let cache = RowCache::new(1_200_000);
        let payload = vec![0xABu8; 320];
        for i in 0..2000u64 {
            let k = i.to_be_bytes();
            cache.insert(1, "db:default:tbl:symbols", &k, &payload);
        }
        let mut hits = 0usize;
        for i in 0..2000u64 {
            let k = i.to_be_bytes();
            if let Some(len) = cache.get_with(1, "db:default:tbl:symbols", &k, <[u8]>::len) {
                assert_eq!(len, 320);
                hits += 1;
            }
        }
        assert_eq!(hits, 2000, "all 2000 hot rows should fit and hit 100%");
    }

    #[test]
    fn row_cache_reentrant_get_with_and_in_place_growth_eviction() {
        let cache = RowCache::new(16 * 1024); // 4 KiB per shard
        let small = vec![0x11u8; 32];
        for i in 0..80u64 {
            cache.insert(1, "t", &i.to_be_bytes(), &small);
        }
        // Re-entrant `insert` on the exact same shard inside `get_with` must never deadlock.
        let mut called = false;
        let _ = cache.get_with(1, "t", &79u64.to_be_bytes(), |v| {
            assert_eq!(v.len(), 32);
            cache.insert(1, "t", &79u64.to_be_bytes(), &vec![0x22u8; 2048]);
            called = true;
        });
        assert!(called);
        // Growing existing entries in place must still respect each shard's byte limit.
        let big = vec![0x33u8; 1024];
        for i in 0..80u64 {
            cache.insert(1, "t", &i.to_be_bytes(), &big);
        }
        for shard in &cache.shards {
            let g = shard.read().unwrap();
            assert!(
                g.bytes <= g.limit,
                "shard bytes {} exceeded limit {}",
                g.bytes,
                g.limit
            );
        }
    }
}

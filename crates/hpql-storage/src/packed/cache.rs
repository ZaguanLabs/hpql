#![forbid(unsafe_code)]

//! Sharded byte-bounded Clock (second-chance) block cache for [`super::PackedStorage`].
//!
//! Splits cached decompressed blocks across 16 shards so concurrent readers rarely
//! contend, uses an atomic reference bit so hits never take a write lock, and strictly
//! bounds total cached bytes to keep RSS tiny.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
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
}

impl std::fmt::Debug for BlockCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockCache")
            .field("shards", &self.shards.len())
            .finish()
    }
}

impl BlockCache {
    pub(crate) fn new(limit_bytes: usize) -> Self {
        let per_shard = limit_bytes / SHARDS;
        let shards = (0..SHARDS)
            .map(|_| RwLock::new(Shard::new(per_shard)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { shards }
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
        let shard = self.shards[Self::shard_idx(offset)].read().ok()?;
        let entry = shard.entries.get(&(epoch, offset))?;
        if !entry.referenced.load(Ordering::Relaxed) {
            entry.referenced.store(true, Ordering::Relaxed);
        }
        Some(Arc::clone(&entry.block))
    }

    pub(crate) fn insert(&self, epoch: u64, offset: u64, block: Arc<BlockData>) {
        if let Ok(mut shard) = self.shards[Self::shard_idx(offset)].write() {
            shard.insert((epoch, offset), block);
        }
    }

    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            if let Ok(mut g) = shard.write() {
                g.entries.clear();
                g.order.clear();
                g.bytes = 0;
            }
        }
    }
}

/// Compact 4-shard slot-indexed Clock point-row cache keyed by `(top_seg_id, table_hash, key)`.
///
/// Caches hot individual rows (~150-450 B) with zero duplicate key storage and zero
/// `VecDeque` allocation churn, while staying 100% MVCC-safe because segments are immutable
/// and `mem` is always checked before `RowCache`.
pub(crate) struct RowCache {
    shards: Box<[RwLock<RowShard>]>,
    enabled: bool,
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct RowKey {
    top_seg_id: u64,
    table_h1: u64,
    table_h2: u64,
    key: Box<[u8]>,
}

struct RowSlot {
    key: RowKey,
    value: Arc<[u8]>,
    referenced: AtomicBool,
}

struct RowShard {
    index: HashMap<RowKey, usize>,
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
                g.slots.clear();
                g.free.clear();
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
        let value = {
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
            Arc::clone(&slot.value)
        };
        Some(visitor(&value))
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
        if let Some(slot_idx) = shard.get_slot_borrowed(&probe)
            && let Some(slot) = shard.slots[slot_idx].as_mut()
        {
            let old_cost = slot.key.key.len() + slot.value.len() + Self::ROW_OVERHEAD;
            slot.value = Arc::<[u8]>::from(value);
            slot.referenced.store(true, Ordering::Relaxed);
            shard.bytes = shard.bytes.saturating_sub(old_cost).saturating_add(cost);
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
                        let ev_cost =
                            evicted.key.key.len() + evicted.value.len() + Self::ROW_OVERHEAD;
                        shard.index.remove(&evicted.key);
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
                        let ev_cost =
                            evicted.key.key.len() + evicted.value.len() + Self::ROW_OVERHEAD;
                        shard.index.remove(&evicted.key);
                        shard.bytes = shard.bytes.saturating_sub(ev_cost);
                        shard.free.push(idx);
                    }
                }
            }
            let rk = RowKey {
                top_seg_id,
                table_h1,
                table_h2,
                key: Box::<[u8]>::from(key),
            };
            let slot_idx = if let Some(free_idx) = shard.free.pop() {
                shard.slots[free_idx] = Some(RowSlot {
                    key: rk.clone(),
                    value: Arc::<[u8]>::from(value),
                    referenced: AtomicBool::new(true),
                });
                free_idx
            } else {
                let idx = shard.slots.len();
                shard.slots.push(Some(RowSlot {
                    key: rk.clone(),
                    value: Arc::<[u8]>::from(value),
                    referenced: AtomicBool::new(true),
                }));
                idx
            };
            shard.index.insert(rk, slot_idx);
            shard.bytes = shard.bytes.saturating_add(cost);
        }
    }
}

trait RowKeyRef {
    fn parts(&self) -> (u64, u64, u64, &[u8]);
}

impl RowKeyRef for RowKey {
    #[inline]
    fn parts(&self) -> (u64, u64, u64, &[u8]) {
        (self.top_seg_id, self.table_h1, self.table_h2, &self.key)
    }
}

impl RowKeyRef for BorrowedRowKey<'_> {
    #[inline]
    fn parts(&self) -> (u64, u64, u64, &[u8]) {
        (self.top_seg_id, self.table_h1, self.table_h2, self.key)
    }
}

impl<'a> std::borrow::Borrow<dyn RowKeyRef + 'a> for RowKey {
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

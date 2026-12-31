//! Persistent, continuity-cached HNSW over immutable packed vector slots.
//!
//! Performance & durability highlights:
//! - **Zero-allocation generation-stamped `VisitedTable`**: replaces per-layer
//!   `HashSet<usize>` allocations with an O(1) flat `Vec<u32>` generation table.
//! - **CRC32C-authenticated binary persistence (`HPQLHN01`)**: persists built HNSW
//!   adjacency graphs to `StorageEngine` and reloads them across restarts without
//!   rebuilding, guarded by a slot-key fingerprint.
//! - **`HnswContinuity` delta caching**: preserves an existing built `Arc<Graph>`
//!   across small append/update batches (up to `max(64, indexed_len / 16)` slots)
//!   by scoring dirty base blocks and appended tail slots exactly alongside the
//!   HNSW shortlist before merging to top-`k`.
//! - A failed or interrupted build never replaces a usable graph.

use std::cell::RefCell;
use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrder};
use std::sync::{Arc, Mutex};

use crate::{BatchOp, ReadView, StorageEngine};

use super::{BLOCK, HpqlError, Scorer, VectorSnapshot, charge, poisoned};

const HNSW_MAGIC: &[u8; 8] = b"HPQLHN01";

/// Maximum drift ratio (`1 / 16` = 6.25%, floor `2 * BLOCK` = 256 slots so a single
/// modified 128-slot block plus small appends never triggers an eager cold rebuild).
const CONTINUITY_MIN_DELTA: usize = BLOCK * 2;

#[derive(Debug, Default)]
pub(super) struct Cache {
    graph: Mutex<Option<Arc<Graph>>>,
    building: Mutex<()>,
    built: AtomicUsize,
}

#[derive(Debug)]
struct Graph {
    layer0_stride: usize,
    layer0_links: Box<[u32]>,
    layer0_lens: Box<[u8]>,
    node_levels: Box<[u8]>,
    upper_node_off: Box<[u32]>,
    upper_offsets: Box<[u32]>,
    upper_links: Box<[u32]>,
    entry: usize,
    degree: usize,
    effort: usize,
    bytes: usize,
    /// Number of prefix slots `0..indexed_len` covered by this graph.
    indexed_len: usize,
    /// Block revisions of `blocks[0..indexed_len.div_ceil(BLOCK)]` when built,
    /// enabling `HnswContinuity` to detect modified base blocks in O(blocks).
    base_block_revs: Vec<u64>,
}

impl Graph {
    #[inline]
    fn num_layers(&self, node: usize) -> usize {
        usize::from(self.node_levels[node])
    }

    #[inline]
    fn neighbors(&self, node: usize, level: usize) -> &[u32] {
        if level == 0 {
            let base = node * self.layer0_stride;
            let len = usize::from(self.layer0_lens[node]);
            &self.layer0_links[base..base + len]
        } else {
            let off = self.upper_node_off[node] as usize;
            let slot = off + (level - 1);
            let start = self.upper_offsets[slot] as usize;
            let end = self.upper_offsets[slot + 1] as usize;
            &self.upper_links[start..end]
        }
    }

    /// Returns `true` if `self` can answer ANN queries against `snapshot` using
    /// `HnswContinuity` (graph over `0..indexed_len` + exact scan of dirty blocks
    /// and appended tail `indexed_len..snapshot.len`).
    fn supports_continuity(&self, snapshot: &VectorSnapshot) -> bool {
        if self.indexed_len == 0 || snapshot.len < self.indexed_len {
            return false;
        }
        let appended = snapshot.len - self.indexed_len;
        let max_drift = (self.indexed_len / 16).max(CONTINUITY_MIN_DELTA);
        if appended > max_drift {
            return false;
        }
        let mut dirty_slots = appended;
        let base_blocks = self.base_block_revs.len().min(snapshot.blocks.len());
        for (bi, &expected_rev) in self.base_block_revs.iter().take(base_blocks).enumerate() {
            if snapshot.blocks[bi].revision != expected_rev {
                let block_end = ((bi + 1) * BLOCK).min(self.indexed_len);
                dirty_slots += block_end.saturating_sub(bi * BLOCK);
                if dirty_slots > max_drift {
                    return false;
                }
            }
        }
        true
    }
}

#[derive(Debug, Default)]
pub struct GraphResult {
    pub hits: Vec<(Vec<u8>, f64)>,
    pub comparisons: usize,
    pub build_comparisons: usize,
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug)]
struct Neighbor(f64, usize);
impl PartialEq for Neighbor {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Neighbor {}
impl PartialOrd for Neighbor {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Neighbor {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0).then(self.1.cmp(&other.1))
    }
}

/// Reusable O(1) generation-stamped visited bit-table eliminating per-layer
/// `HashSet<usize>` heap allocations during HNSW build and search.
struct VisitedTable {
    stamps: Vec<u32>,
    epoch: u32,
}

impl VisitedTable {
    fn new(capacity: usize) -> Self {
        Self {
            stamps: vec![0u32; capacity],
            epoch: 0,
        }
    }

    #[inline]
    fn begin(&mut self, len: usize) {
        if self.stamps.len() < len {
            self.stamps.resize(len, 0);
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.stamps.fill(0);
            self.epoch = 1;
        }
    }

    /// Marks `slot` visited for the current epoch; returns `true` if newly visited.
    #[inline]
    fn mark(&mut self, slot: usize) -> bool {
        if self.stamps[slot] == self.epoch {
            false
        } else {
            self.stamps[slot] = self.epoch;
            true
        }
    }
}

const MAX_POOLED_VISITED_CAP: usize = 1_048_576;

/// Reusable scratch buffers pooled across HNSW build iterations and ANN queries,
/// eliminating per-query `VisitedTable` and per-layer `BinaryHeap` heap allocations.
struct SearchScratch {
    visited: VisitedTable,
    frontier: BinaryHeap<Reverse<Neighbor>>,
    best: BinaryHeap<Neighbor>,
    out: Vec<Neighbor>,
}

impl SearchScratch {
    fn new(capacity: usize) -> Self {
        Self {
            visited: VisitedTable::new(capacity),
            frontier: BinaryHeap::with_capacity(64),
            best: BinaryHeap::with_capacity(64),
            out: Vec::with_capacity(64),
        }
    }

    fn trim_oversized(&mut self) {
        if self.visited.stamps.capacity() > MAX_POOLED_VISITED_CAP {
            self.visited = VisitedTable::new(0);
        }
        self.frontier.clear();
        self.best.clear();
        self.out.clear();
    }
}

thread_local! {
    static HNSW_SCRATCH: RefCell<SearchScratch> = RefCell::new(SearchScratch::new(0));
}

struct GraphBuilder {
    layer0_stride: usize,
    layer0_links: Vec<u32>,
    layer0_lens: Vec<u8>,
    node_levels: Vec<u8>,
    upper: HashMap<usize, Vec<Vec<u32>>>,
    built_len: usize,
}

impl GraphBuilder {
    fn new(total_nodes: usize, degree: usize) -> Self {
        let layer0_stride = degree * 2;
        Self {
            layer0_stride,
            layer0_links: vec![0u32; total_nodes * layer0_stride],
            layer0_lens: vec![0u8; total_nodes],
            node_levels: vec![1u8; total_nodes],
            upper: HashMap::new(),
            built_len: 0,
        }
    }

    #[inline]
    fn neighbors(&self, node: usize, level: usize) -> &[u32] {
        if level == 0 {
            let base = node * self.layer0_stride;
            let len = usize::from(self.layer0_lens[node]);
            &self.layer0_links[base..base + len]
        } else {
            self.upper
                .get(&node)
                .and_then(|lvls| lvls.get(level - 1))
                .map_or(&[], Vec::as_slice)
        }
    }

    fn freeze(
        self,
        entry: usize,
        degree: usize,
        effort: usize,
        bytes: usize,
        base_block_revs: Vec<u64>,
    ) -> Graph {
        let total = self.built_len;
        let mut upper_node_off = vec![u32::MAX; total];
        let mut upper_offsets: Vec<u32> = Vec::new();
        let mut upper_links: Vec<u32> = Vec::new();
        for (id, slot_off) in upper_node_off.iter_mut().enumerate().take(total) {
            if let Some(lvls) = self.upper.get(&id) {
                *slot_off = u32::try_from(upper_offsets.len()).unwrap_or(u32::MAX);
                for links in lvls {
                    upper_offsets.push(u32::try_from(upper_links.len()).unwrap_or(u32::MAX));
                    upper_links.extend_from_slice(links);
                }
            }
        }
        upper_offsets.push(u32::try_from(upper_links.len()).unwrap_or(u32::MAX));
        Graph {
            layer0_stride: self.layer0_stride,
            layer0_links: self.layer0_links.into_boxed_slice(),
            layer0_lens: self.layer0_lens.into_boxed_slice(),
            node_levels: self.node_levels.into_boxed_slice(),
            upper_node_off: upper_node_off.into_boxed_slice(),
            upper_offsets: upper_offsets.into_boxed_slice(),
            upper_links: upper_links.into_boxed_slice(),
            entry,
            degree,
            effort,
            bytes,
            indexed_len: total,
            base_block_revs,
        }
    }
}

struct Probe<'a> {
    index: &'a VectorSnapshot,
    scorer: Scorer<'a>,
    count: usize,
}

impl<'a> Probe<'a> {
    fn new(index: &'a VectorSnapshot, q: &'a [f32]) -> Result<Self, HpqlError> {
        Ok(Self {
            index,
            scorer: index.scorer(q)?,
            count: 0,
        })
    }

    #[inline]
    fn distance(&mut self, slot: usize) -> Result<Neighbor, HpqlError> {
        charge(0, self.index.dim)?;
        self.count += 1;
        let (_, v) = self
            .index
            .get(slot)
            .expect("graph slot belongs to snapshot");
        let n = self.index.blocks[slot / BLOCK].norms[slot % BLOCK];
        Ok(Neighbor(self.scorer.score_cached(v, n)?, slot))
    }

    // Greedy descent alone can repeatedly enter the same tight cluster.
    // Probe one reproducible slot per stratum before searching the base
    // layer. During insertion, only sample already connected vertices.
    fn entry(&mut self, start: usize, len: usize, effort: usize) -> Result<usize, HpqlError> {
        let count = (effort * 4).min(512).min(len / 2);
        let mut best = self.distance(start)?;
        let mut random = 0xd1b5_4a32_d192_ed03u64 ^ len as u64;
        for i in 0..count {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let left = i * len / count;
            let width = (i + 1) * len / count - left;
            let slot = left + usize::try_from(random % width as u64).expect("bounded slot");
            best = best.min(self.distance(slot)?);
        }
        Ok(best.1)
    }

    fn layer_with<'g>(
        &mut self,
        num_nodes: usize,
        neighbors: impl Fn(usize, usize) -> &'g [u32],
        scratch: &mut SearchScratch,
        from: usize,
        level: usize,
        ef: usize,
    ) -> Result<(), HpqlError> {
        scratch.visited.begin(num_nodes);
        scratch.visited.mark(from);
        let start = self.distance(from)?;
        scratch.frontier.clear();
        scratch.best.clear();
        scratch.frontier.push(Reverse(start));
        scratch.best.push(start);
        while let Some(Reverse(head)) = scratch.frontier.pop() {
            if scratch.best.len() == ef && scratch.best.peek().is_some_and(|last| head > *last) {
                break;
            }
            for &slot_u32 in neighbors(head.1, level) {
                let slot = slot_u32 as usize;
                if !scratch.visited.mark(slot) {
                    continue;
                }
                let item = self.distance(slot)?;
                if scratch.best.len() < ef || scratch.best.peek().is_some_and(|last| item < *last)
                {
                    scratch.frontier.push(Reverse(item));
                    scratch.best.push(item);
                    if scratch.best.len() > ef {
                        scratch.best.pop();
                    }
                }
            }
        }
        scratch.out.clear();
        scratch.out.extend(scratch.best.drain());
        scratch.out.sort_unstable();
        Ok(())
    }
}

/// Fast deterministic 64-bit fingerprint over `(len, dim, slot_keys...)` used to
/// verify that a persisted `HPQLHN01` graph matches the current snapshot layout.
fn snapshot_key_fingerprint(index: &VectorSnapshot) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (index.len as u64) ^ ((index.dim as u64) << 32);
    for block in index.blocks.iter() {
        for key in &block.keys {
            h ^= key.len() as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
            for &b in key.iter() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    h
}

impl Graph {
    #[allow(clippy::too_many_lines)]
    fn build(
        index: &VectorSnapshot,
        degree: usize,
        effort: usize,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<(Self, usize), HpqlError> {
        let bytes = index.len.saturating_mul(24 + 8 * degree);
        charge(bytes, index.len)?;
        let base_block_revs = index.blocks.iter().map(|b| b.revision).collect();
        let mut gb = GraphBuilder::new(index.len, degree);
        let mut entry_node = 0usize;
        let mut scratch = SearchScratch::new(index.len);
        let mut comparisons = 0;
        // Reproducible, geometrically distributed levels from a fixed PRNG.
        let mut random = 0x9e37_79b9_7f4a_7c15u64;
        for id in 0..index.len {
            if id % 32 == 0 {
                index.graph.built.store(id, AtomicOrder::Relaxed);
                check()?;
                std::thread::yield_now();
            }
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let level = (random.trailing_zeros() / degree.ilog2()).min(16) as usize;
            #[allow(clippy::cast_possible_truncation)]
            {
                gb.node_levels[id] = (level + 1) as u8;
            }
            if level > 0 {
                gb.upper.insert(id, vec![Vec::new(); level]);
            }
            gb.built_len = id + 1;
            if id == 0 {
                continue;
            }
            let id_u32 = u32::try_from(id)
                .map_err(|_| HpqlError::Storage("HNSW node count exceeds u32::MAX".into()))?;
            let mut probe = Probe::new(index, index.get(id).expect("slot").1)?;
            let mut entry = entry_node;
            let highest = usize::from(gb.node_levels[entry]) - 1;
            for l in (0..=highest).rev() {
                if l == 0 {
                    entry = probe.entry(entry, id, effort)?;
                }
                probe.layer_with(
                    gb.built_len,
                    |n, lv| gb.neighbors(n, lv),
                    &mut scratch,
                    entry,
                    l,
                    if l > level { 1 } else { effort },
                )?;
                entry = scratch.out[0].1;
                if l > level {
                    continue;
                }
                let m = if l == 0 { degree * 2 } else { degree };
                let take_n = scratch.out.len().min(m);
                if l == 0 {
                    let id_base = id * gb.layer0_stride;
                    for ni in 0..take_n {
                        let other = scratch.out[ni].1;
                        let other_u32 = u32::try_from(other).unwrap_or(u32::MAX);
                        let id_len = usize::from(gb.layer0_lens[id]);
                        gb.layer0_links[id_base + id_len] = other_u32;
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            gb.layer0_lens[id] = (id_len + 1) as u8;
                        }

                        let other_base = other * gb.layer0_stride;
                        let other_len = usize::from(gb.layer0_lens[other]);
                        if other_len < m {
                            gb.layer0_links[other_base + other_len] = id_u32;
                            #[allow(clippy::cast_possible_truncation)]
                            {
                                gb.layer0_lens[other] = (other_len + 1) as u8;
                            }
                        } else {
                            let mut reverse =
                                Probe::new(index, index.get(other).expect("neighbor").1)?;
                            let mut worst = (0usize, Neighbor(f64::NEG_INFINITY, 0));
                            for i in 0..other_len {
                                let slot = gb.layer0_links[other_base + i] as usize;
                                let item = reverse.distance(slot)?;
                                if item > worst.1 {
                                    worst = (i, item);
                                }
                            }
                            let id_item = reverse.distance(id)?;
                            if id_item <= worst.1 {
                                gb.layer0_links[other_base + worst.0] = id_u32;
                            }
                            comparisons += reverse.count;
                        }
                    }
                } else {
                    for ni in 0..take_n {
                        let other = scratch.out[ni].1;
                        let other_u32 = u32::try_from(other).unwrap_or(u32::MAX);
                        gb.upper.get_mut(&id).expect("upper id")[l - 1].push(other_u32);
                        let links = &mut gb.upper.get_mut(&other).expect("upper other")[l - 1];
                        links.push(id_u32);
                        if links.len() > m {
                            let mut reverse =
                                Probe::new(index, index.get(other).expect("neighbor").1)?;
                            let mut worst = (0usize, Neighbor(f64::NEG_INFINITY, 0));
                            for (i, &slot_u32) in links.iter().enumerate() {
                                let item = reverse.distance(slot_u32 as usize)?;
                                if item > worst.1 {
                                    worst = (i, item);
                                }
                            }
                            links.swap_remove(worst.0);
                            comparisons += reverse.count;
                        }
                    }
                }
            }
            if level > highest {
                entry_node = id;
            }
            comparisons += probe.count;
        }
        // A nearest-only prune can leave a whole cluster unreachable
        // once its internal degree exceeds M. Reserve two base-layer
        // neighbors for a deterministic, bidirectional spanning cycle.
        // Shuffle independently of slot order to bridge clustered imports.
        let mut cycle: Vec<usize> = (0..index.len).collect();
        for i in (1..cycle.len()).rev() {
            if i.is_multiple_of(1024) {
                check()?;
            }
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let j = usize::try_from(random % (i as u64 + 1)).expect("bounded slot");
            cycle.swap(i, j);
        }
        let max_keep = (degree * 2).saturating_sub(2);
        for (i, &id) in cycle.iter().enumerate() {
            if i.is_multiple_of(1024) {
                check()?;
            }
            let prev = cycle[(i + cycle.len() - 1) % cycle.len()];
            let next = cycle[(i + 1) % cycle.len()];
            let prev_u32 = u32::try_from(prev).unwrap_or(u32::MAX);
            let next_u32 = u32::try_from(next).unwrap_or(u32::MAX);
            let base = id * gb.layer0_stride;
            let cur_len = usize::from(gb.layer0_lens[id]);
            let mut write = 0usize;
            for r in 0..cur_len {
                let s = gb.layer0_links[base + r];
                if s != prev_u32 && s != next_u32 {
                    gb.layer0_links[base + write] = s;
                    write += 1;
                }
            }
            let mut new_len = write.min(max_keep);
            if prev != id {
                gb.layer0_links[base + new_len] = prev_u32;
                new_len += 1;
            }
            if next != prev {
                gb.layer0_links[base + new_len] = next_u32;
                new_len += 1;
            }
            #[allow(clippy::cast_possible_truncation)]
            {
                gb.layer0_lens[id] = new_len as u8;
            }
        }
        check()?;
        let graph = gb.freeze(entry_node, degree, effort, bytes, base_block_revs);
        Ok((graph, comparisons))
    }

    /// Serializes this graph into a CRC32C-authenticated `HPQLHN01` binary payload.
    fn encode_bytes(&self, index: &VectorSnapshot) -> Result<Vec<u8>, HpqlError> {
        let len_u32 = u32::try_from(self.indexed_len)
            .map_err(|_| HpqlError::Storage("HNSW node count exceeds u32::MAX".into()))?;
        let dim_u32 = u32::try_from(index.dim)
            .map_err(|_| HpqlError::Storage("HNSW dimension exceeds u32::MAX".into()))?;
        let entry_u32 = u32::try_from(self.entry)
            .map_err(|_| HpqlError::Storage("HNSW entry slot exceeds u32::MAX".into()))?;
        let deg_u32 = u32::try_from(self.degree)
            .map_err(|_| HpqlError::Storage("HNSW degree exceeds u32::MAX".into()))?;
        let eff_u32 = u32::try_from(self.effort)
            .map_err(|_| HpqlError::Storage("HNSW effort exceeds u32::MAX".into()))?;
        let fp = snapshot_key_fingerprint(index);

        let mut body = Vec::with_capacity(32 + self.indexed_len * (4 + self.degree * 4));
        body.extend_from_slice(&len_u32.to_le_bytes());
        body.extend_from_slice(&dim_u32.to_le_bytes());
        body.extend_from_slice(&entry_u32.to_le_bytes());
        body.extend_from_slice(&deg_u32.to_le_bytes());
        body.extend_from_slice(&eff_u32.to_le_bytes());
        body.extend_from_slice(&fp.to_le_bytes());

        for id in 0..self.indexed_len {
            let nl = self.node_levels[id];
            body.push(nl);
            for lv in 0..usize::from(nl) {
                let links = self.neighbors(id, lv);
                let d = u16::try_from(links.len())
                    .map_err(|_| HpqlError::Storage("HNSW link count exceeds u16::MAX".into()))?;
                body.extend_from_slice(&d.to_le_bytes());
                for &nbr_u32 in links {
                    body.extend_from_slice(&nbr_u32.to_le_bytes());
                }
            }
        }

        let crc = crc32fast::hash(&body);
        let mut out = Vec::with_capacity(12 + body.len());
        out.extend_from_slice(HNSW_MAGIC);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decodes and validates a persisted `HPQLHN01` graph against `index`.
    /// Returns `Ok(None)` if the graph is valid but stale (different key fingerprint / length / dim),
    /// or `Err(HpqlError::Corrupt)` if the magic, CRC32C, or slot bounds are corrupt.
    #[allow(clippy::too_many_lines)]
    fn decode_bytes(bytes: &[u8], index: &VectorSnapshot) -> Result<Option<Self>, HpqlError> {
        let err = || HpqlError::Corrupt("corrupt persisted HNSW graph payload".into());
        if bytes.len() < 12 + 28 || &bytes[0..8] != HNSW_MAGIC {
            return Err(err());
        }
        let expected_crc = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let body = &bytes[12..];
        if crc32fast::hash(body) != expected_crc {
            return Err(HpqlError::Corrupt(
                "persisted HNSW graph CRC32C mismatch (corruption detected)".into(),
            ));
        }

        let indexed_len = u32::from_le_bytes(body[0..4].try_into().map_err(|_| err())?) as usize;
        let dim = u32::from_le_bytes(body[4..8].try_into().map_err(|_| err())?) as usize;
        let entry = u32::from_le_bytes(body[8..12].try_into().map_err(|_| err())?) as usize;
        let degree = u32::from_le_bytes(body[12..16].try_into().map_err(|_| err())?) as usize;
        let effort = u32::from_le_bytes(body[16..20].try_into().map_err(|_| err())?) as usize;
        let fp = u64::from_le_bytes(body[20..28].try_into().map_err(|_| err())?);

        if indexed_len != index.len || dim != index.dim || fp != snapshot_key_fingerprint(index) {
            return Ok(None);
        }
        if (indexed_len > 0 && entry >= indexed_len) || !(2..=48).contains(&degree) {
            return Err(err());
        }

        let layer0_stride = degree * 2;
        let mut layer0_links = vec![0u32; indexed_len * layer0_stride];
        let mut layer0_lens = vec![0u8; indexed_len];
        let mut node_levels = vec![1u8; indexed_len];
        let mut upper_node_off = vec![u32::MAX; indexed_len];
        let mut upper_offsets: Vec<u32> = Vec::new();
        let mut upper_links: Vec<u32> = Vec::new();

        let mut pos = 28usize;
        for id in 0..indexed_len {
            let nl = usize::from(*body.get(pos).ok_or_else(err)?);
            pos += 1;
            if nl == 0 || nl > 32 {
                return Err(err());
            }
            #[allow(clippy::cast_possible_truncation)]
            {
                node_levels[id] = nl as u8;
            }
            if nl > 1 {
                upper_node_off[id] = u32::try_from(upper_offsets.len()).map_err(|_| err())?;
            }
            for lv in 0..nl {
                let d_slice = body.get(pos..pos + 2).ok_or_else(err)?;
                let d = usize::from(u16::from_le_bytes([d_slice[0], d_slice[1]]));
                pos += 2;
                if lv == 0 {
                    if d > layer0_stride {
                        return Err(err());
                    }
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        layer0_lens[id] = d as u8;
                    }
                    let base = id * layer0_stride;
                    for i in 0..d {
                        let n_slice = body.get(pos..pos + 4).ok_or_else(err)?;
                        let nbr =
                            u32::from_le_bytes([n_slice[0], n_slice[1], n_slice[2], n_slice[3]]);
                        pos += 4;
                        if (nbr as usize) >= indexed_len {
                            return Err(err());
                        }
                        layer0_links[base + i] = nbr;
                    }
                } else {
                    upper_offsets.push(u32::try_from(upper_links.len()).map_err(|_| err())?);
                    for _ in 0..d {
                        let n_slice = body.get(pos..pos + 4).ok_or_else(err)?;
                        let nbr =
                            u32::from_le_bytes([n_slice[0], n_slice[1], n_slice[2], n_slice[3]]);
                        pos += 4;
                        if (nbr as usize) >= indexed_len {
                            return Err(err());
                        }
                        upper_links.push(nbr);
                    }
                }
            }
        }
        if pos != body.len() {
            return Err(err());
        }
        upper_offsets.push(u32::try_from(upper_links.len()).map_err(|_| err())?);
        let bytes_est = indexed_len.saturating_mul(24 + 8 * degree);
        let base_block_revs = index.blocks.iter().map(|b| b.revision).collect();
        Ok(Some(Self {
            layer0_stride,
            layer0_links: layer0_links.into_boxed_slice(),
            layer0_lens: layer0_lens.into_boxed_slice(),
            node_levels: node_levels.into_boxed_slice(),
            upper_node_off: upper_node_off.into_boxed_slice(),
            upper_offsets: upper_offsets.into_boxed_slice(),
            upper_links: upper_links.into_boxed_slice(),
            entry,
            degree,
            effort,
            bytes: bytes_est,
            indexed_len,
            base_block_revs,
        }))
    }
}

impl VectorSnapshot {
    /// Report resident graph bytes and progress, without waiting for a builder.
    pub fn graph_status(&self) -> Result<(usize, Option<usize>), HpqlError> {
        let bytes = self
            .graph
            .graph
            .lock()
            .map_err(poisoned)?
            .as_ref()
            .map_or(0, |g| g.bytes);
        let building = self.graph.building.try_lock().is_err();
        Ok((
            bytes,
            building.then(|| self.graph.built.load(AtomicOrder::Relaxed)),
        ))
    }

    /// Exports the currently cached HNSW graph as a CRC32C-authenticated `HPQLHN01`
    /// byte payload, returning `Ok(None)` if no exact-length graph is resident.
    pub fn export_graph_bytes(&self) -> Result<Option<Vec<u8>>, HpqlError> {
        let guard = self.graph.graph.lock().map_err(poisoned)?;
        let Some(ref g) = *guard else {
            return Ok(None);
        };
        if g.indexed_len != self.len {
            return Ok(None);
        }
        g.encode_bytes(self).map(Some)
    }

    /// Validates and installs a previously exported `HPQLHN01` HNSW graph into this
    /// snapshot's cache, avoiding a cold rebuild on restart. Returns `Ok(true)` if
    /// installed, `Ok(false)` if stale, or `Err(HpqlError::Corrupt)` on tampering.
    pub fn import_graph_bytes(&self, bytes: &[u8]) -> Result<bool, HpqlError> {
        let Some(decoded) = Graph::decode_bytes(bytes, self)? else {
            return Ok(false);
        };
        *self.graph.graph.lock().map_err(poisoned)? = Some(Arc::new(decoded));
        Ok(true)
    }

    /// Persists the cached HNSW graph to `storage` under `(table, key)`.
    pub fn persist_graph(
        &self,
        storage: &dyn StorageEngine,
        table: &str,
        key: &[u8],
    ) -> Result<bool, HpqlError> {
        let Some(encoded) = self.export_graph_bytes()? else {
            return Ok(false);
        };
        let mut tx = storage.begin_transaction()?;
        tx.stage(vec![BatchOp::Put {
            table: table.to_owned(),
            key: key.to_vec(),
            value: encoded,
        }])?;
        storage.commit(tx)?;
        Ok(true)
    }

    /// Attempts to load a persisted `HPQLHN01` HNSW graph from `view` at `(table, key)`.
    pub fn load_persisted_graph(
        &self,
        view: &dyn ReadView,
        table: &str,
        key: &[u8],
    ) -> Result<bool, HpqlError> {
        let Some(raw) = view.get(table, key)? else {
            return Ok(false);
        };
        self.import_graph_bytes(&raw)
    }

    /// Keep a ready graph pinned for automatic planning. A concurrent change
    /// of build parameters must never start a cold build on the auto path.
    pub fn with_ready_graph(&self, degree: usize, effort: usize) -> Option<Self> {
        let graph = self.graph.graph.lock().ok()?.clone()?;
        if graph.degree != degree || graph.effort != effort || !graph.supports_continuity(self) {
            return None;
        }
        Some(Self {
            graph: Arc::new(Cache {
                graph: Mutex::new(Some(graph)),
                ..Cache::default()
            }),
            ..self.clone()
        })
    }

    /// Search an immutable HNSW generation (or a `HnswContinuity`-compatible delta
    /// generation, scoring dirty base blocks + appended tail slots alongside the graph).
    /// A fresh generation is built on demand; only one builder per snapshot runs at a time.
    #[allow(clippy::too_many_lines)]
    pub fn approximate(
        &self,
        query: &[f32],
        k: usize,
        ef: usize,
        degree: usize,
        build_effort: usize,
        check: impl Fn() -> Result<(), HpqlError>,
    ) -> Result<GraphResult, HpqlError> {
        let mut probe = Probe::new(self, query)?;
        if !(2..=48).contains(&degree)
            || !(degree..=512).contains(&build_effort)
            || !(k..=4096).contains(&ef)
        {
            return Err(HpqlError::ResourceLimit(
                "invalid HNSW degree or effort".into(),
            ));
        }
        let mut out = GraphResult::default();
        if self.is_empty() || k == 0 {
            return Ok(out);
        }
        charge((ef + build_effort) * degree * 192, 1)?;
        let existing = self.graph.graph.lock().map_err(poisoned)?.clone();
        let graph = if let Some(g) = existing.filter(|g| {
            g.degree == degree && g.effort == build_effort && g.supports_continuity(self)
        }) {
            g
        } else {
            let _builder = self
                .graph
                .building
                .try_lock()
                .map_err(|_| HpqlError::ResourceLimit("HNSW build in progress".into()))?;
            let (g, n) = Graph::build(self, degree, build_effort, &check)?;
            out.build_comparisons = n;
            let g = Arc::new(g);
            *self.graph.graph.lock().map_err(poisoned)? = Some(Arc::clone(&g));
            g
        };

        let hits = HNSW_SCRATCH.with(|cell| -> Result<Vec<(Vec<u8>, f64)>, HpqlError> {
            let mut scratch = cell.borrow_mut();
            let res = (|| -> Result<Vec<(Vec<u8>, f64)>, HpqlError> {
                let mut entry = graph.entry;
                for layer in (1..graph.num_layers(entry)).rev() {
                    check()?;
                    probe.layer_with(
                        graph.indexed_len,
                        |n, lv| graph.neighbors(n, lv),
                        &mut scratch,
                        entry,
                        layer,
                        ef.min(16),
                    )?;
                    entry = scratch.out[0].1;
                }
                entry = probe.entry(entry, graph.indexed_len, ef)?;
                probe.layer_with(
                    graph.indexed_len,
                    |n, lv| graph.neighbors(n, lv),
                    &mut scratch,
                    entry,
                    0,
                    ef,
                )?;

                let has_dirty_block = graph
                    .base_block_revs
                    .iter()
                    .enumerate()
                    .any(|(bi, &rev)| self.blocks[bi].revision != rev);
                let has_tail = self.len > graph.indexed_len;

                if !has_dirty_block && !has_tail {
                    let take_n = scratch.out.len().min(k);
                    let mut hits = Vec::with_capacity(take_n);
                    for &Neighbor(dist, slot) in &scratch.out[..take_n] {
                        let key = self.get(slot).expect("finalist").0;
                        charge(key.len() + 32, 1)?;
                        hits.push((key.to_vec(), dist));
                    }
                    hits.sort_unstable_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                    return Ok(hits);
                }

                // Merge base shortlist + HnswContinuity dirty blocks & tail as cheap `(f64, usize)`
                // pairs, selecting top-k BEFORE cloning any key bytes!
                let SearchScratch { visited, out, .. } = &mut *scratch;
                visited.begin(self.len);
                let mut candidates: Vec<Neighbor> =
                    Vec::with_capacity(out.len() + (self.len - graph.indexed_len));
                for &nbr in out.iter() {
                    if visited.mark(nbr.1) {
                        candidates.push(nbr);
                    }
                }
                if has_dirty_block {
                    for (bi, &expected_rev) in graph.base_block_revs.iter().enumerate() {
                        if self.blocks[bi].revision != expected_rev {
                            let start = bi * BLOCK;
                            let end = (start + BLOCK).min(graph.indexed_len);
                            for slot in start..end {
                                if visited.mark(slot) {
                                    candidates.push(probe.distance(slot)?);
                                }
                            }
                        }
                    }
                }
                for slot in graph.indexed_len..self.len {
                    if visited.mark(slot) {
                        candidates.push(probe.distance(slot)?);
                    }
                }

                if candidates.len() > k {
                    candidates.select_nth_unstable(k);
                    candidates.truncate(k);
                }
                let mut hits = Vec::with_capacity(candidates.len());
                for Neighbor(dist, slot) in candidates {
                    let key = self.get(slot).expect("continuity finalist").0;
                    charge(key.len() + 32, 1)?;
                    hits.push((key.to_vec(), dist));
                }
                hits.sort_unstable_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                Ok(hits)
            })();
            scratch.trim_oversized();
            res
        })?;
        out.hits = hits;
        out.comparisons = probe.count;
        out.bytes = graph.bytes;
        Ok(out)
    }
}

impl Cache {
    /// Returns a cloned cache carrying forward any continuity-compatible `Arc<Graph>`
    /// across small append/update mutations instead of forcing an immediate rebuild.
    pub(super) fn carry_continuity(&self, new_len: usize) -> Arc<Self> {
        let kept = self.graph.lock().ok().and_then(|g| g.clone()).filter(|g| {
            g.indexed_len > 0
                && new_len >= g.indexed_len
                && (new_len - g.indexed_len) <= (g.indexed_len / 16).max(CONTINUITY_MIN_DELTA)
        });
        Arc::new(Self {
            graph: Mutex::new(kept),
            building: Mutex::new(()),
            built: AtomicUsize::new(0),
        })
    }

    pub(super) fn cached(&self) -> bool {
        self.graph.lock().map_or(true, |g| g.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FlatVectorIndex, PackedStorage, VectorIndex};
    use hpql_core::VectorMetric;

    #[test]
    fn hnsw_persistence_reload_and_continuity_delta_search() -> Result<(), HpqlError> {
        let index = FlatVectorIndex::new(4, VectorMetric::L2);
        for i in 0..128_u16 {
            let v = [f32::from(i), f32::from(i % 7), f32::from((i * 3) % 11), 1.0];
            index.upsert(&u32::from(i).to_be_bytes(), &v)?;
        }

        // 1. Build HNSW graph on snapshot 1 and persist to PackedStorage under db:app:vec:...
        let snap1 = index.snapshot()?;
        let res1 = snap1.approximate(&[50.0, 1.0, 7.0, 1.0], 5, 32, 8, 32, || Ok(()))?;
        assert!(res1.build_comparisons > 0);
        assert_eq!(res1.hits[0].0, 50_u32.to_be_bytes());

        let store = PackedStorage::in_memory()?;
        let ns = crate::StorageNamespace::hnsw_graph("app", "items", "idx_emb")?.encode();
        assert!(snap1.persist_graph(&store, &ns, b"graph_v1")?);

        // 2. Simulate cold restart into a fresh FlatVectorIndex with identical vectors:
        //    reloading `HPQLHN01` must serve queries with `build_comparisons == 0`!
        let restored = FlatVectorIndex::new(4, VectorMetric::L2);
        for i in 0..128_u16 {
            let v = [f32::from(i), f32::from(i % 7), f32::from((i * 3) % 11), 1.0];
            restored.upsert(&u32::from(i).to_be_bytes(), &v)?;
        }
        let snap_reopen = restored.snapshot()?;
        assert!(snap_reopen.load_persisted_graph(&store, &ns, b"graph_v1")?);
        let res_reopen =
            snap_reopen.approximate(&[50.0, 1.0, 7.0, 1.0], 5, 32, 8, 32, || Ok(()))?;
        assert_eq!(res_reopen.build_comparisons, 0);
        assert_eq!(res_reopen.hits, res1.hits);

        // 3. Corrupted persisted bytes fail closed with HpqlError::Corrupt.
        let mut corrupted = snap1.export_graph_bytes()?.unwrap();
        corrupted[20] ^= 0xFF;
        assert!(matches!(
            snap_reopen.import_graph_bytes(&corrupted),
            Err(HpqlError::Corrupt(_))
        ));

        // 4. HnswContinuity: append 2 new vectors AND update slot 10 in-place;
        //    subsequent snapshot reuses the cached graph (`build_comparisons == 0`) while
        //    immediately finding both the appended vector AND the updated in-place vector!
        index.upsert(&10_u32.to_be_bytes(), &[300.0, 0.0, 0.0, 1.0])?;
        index.upsert(&999_u32.to_be_bytes(), &[50.01, 1.0, 7.0, 1.0])?;
        index.upsert(&1000_u32.to_be_bytes(), &[200.0, 0.0, 0.0, 1.0])?;
        let snap2 = index.snapshot()?;
        let res2 = snap2.approximate(&[200.0, 0.0, 0.0, 1.0], 3, 32, 8, 32, || Ok(()))?;
        assert_eq!(
            res2.build_comparisons, 0,
            "expected HnswContinuity to avoid cold HNSW rebuild after small append/update"
        );
        assert_eq!(res2.hits[0].0, 1000_u32.to_be_bytes());
        let res2_updated = snap2.approximate(&[300.0, 0.0, 0.0, 1.0], 3, 32, 8, 32, || Ok(()))?;
        assert_eq!(res2_updated.build_comparisons, 0);
        assert_eq!(res2_updated.hits[0].0, 10_u32.to_be_bytes());

        // 5. Removing a vector swap-removes a slot, cleanly invalidating continuity and rebuilding.
        index.remove(&10_u32.to_be_bytes())?;
        let snap3 = index.snapshot()?;
        let res3 = snap3.approximate(&[300.0, 0.0, 0.0, 1.0], 3, 32, 8, 32, || Ok(()))?;
        assert!(res3.build_comparisons > 0);
        assert_ne!(res3.hits[0].0, 10_u32.to_be_bytes());
        Ok(())
    }
}

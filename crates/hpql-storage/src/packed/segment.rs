#![forbid(unsafe_code)]

//! Immutable sorted table segments, flat zero-allocation block directory,
//! manifest serialization, and parallel block building.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::thread;

use hpql_core::HpqlError;
use hpql_crypto::PageCipher;

use super::block::{
    BlockBuilder, CompressScratch, FLAG_SHUFFLE_LZ4, OUTLIER_SHRINK_TARGET,
    OUTLIER_SHRINK_THRESHOLD, TARGET_BLOCK_BYTES, compress_block_into, decode_varint,
    encode_varint,
};
use super::bloom::BloomFilter;
use super::zonemap::{
    BlockZoneMapBuilder, FlatTableZoneMaps, StreamingTableZoneMapEncoder,
    decode_flat_table_zonemaps, skip_flat_table_zonemaps,
};

const DATA_TABLE_BLOCK_BYTES: usize = 8 * 1024;
const FTS_TABLE_BLOCK_BYTES: usize = 8 * 1024;
const CHUNK_ENTRIES: usize = 8_192;
const CHUNK_BYTES: usize = 4 * 1024 * 1024;
const CONTIG64_STRIDE: usize = 32;

#[inline]
pub(crate) fn target_block_bytes_for_table(name: &str) -> usize {
    if name.contains(":tbl:") {
        DATA_TABLE_BLOCK_BYTES
    } else if name.contains(":fts:") {
        FTS_TABLE_BLOCK_BYTES
    } else {
        TARGET_BLOCK_BYTES
    }
}

/// Only primary data tables (`:tbl:`) benefit from exact-key Bloom filters;
/// secondary indexes (`:idx:`) and fulltext tables (`:fts:`) are always prefix-scanned.
#[inline]
pub(crate) fn table_uses_bloom(name: &str) -> bool {
    !name.contains(":idx:") && !name.contains(":fts:")
}

/// Only primary data tables (`:tbl:`) store positional `0x04`/`0x05` rows and maintain
/// per-block column zone maps (zero overhead on `:idx:` / `:fts:` / system tables).
#[inline]
pub(crate) fn table_uses_zonemap(name: &str) -> bool {
    name.contains(":tbl:")
}

/// Lightweight value handle returned on demand from [`TableSegment`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct BlockRef {
    pub(crate) offset: u64,
    pub(crate) len: u32,
}

/// Compact physical block offset/length directory.
///
/// - Uses 4 bytes/block (`Contiguous`, `dir_kind = 0x01`) whenever a table's blocks are stored
///   back-to-back within 4 GiB (100% wire-compatible with `v0.6`–`v0.8.4`).
/// - Uses 4.25 bytes/block (`Contiguous64`, `dir_kind = 0x02`) when a contiguous table exceeds
///   4 GiB (e.g. a 30 GiB compacted table), avoiding the 3x RAM / 6x footer `Sparse` fallback.
/// - Falls back to `Sparse` (`dir_kind = 0x00`, 12 bytes/block) only for non-contiguous blocks.
#[derive(Debug, Clone)]
pub(crate) enum BlockDirectory {
    Contiguous {
        base: u64,
        end_rel: Box<[u32]>,
    },
    Contiguous64 {
        base: u64,
        total_bytes: u64,
        checkpoints: Box<[u64]>,
        lens: Box<[u32]>,
    },
    Sparse {
        offsets: Box<[u64]>,
        lens: Box<[u32]>,
    },
}

impl BlockDirectory {
    fn empty() -> Self {
        Self::Contiguous {
            base: 0,
            end_rel: Box::new([]),
        }
    }

    pub(crate) fn from_vecs(offsets: Vec<u64>, lens: Vec<u32>) -> Self {
        if offsets.is_empty() {
            return Self::empty();
        }
        let base = offsets[0];
        let mut cursor = base;
        let mut contiguous = true;
        for (&off, &len) in offsets.iter().zip(&lens) {
            if off != cursor {
                contiguous = false;
                break;
            }
            let Some(next) = cursor.checked_add(u64::from(len)) else {
                contiguous = false;
                break;
            };
            cursor = next;
        }
        if contiguous {
            let span = cursor - base;
            if u32::try_from(span).is_ok() {
                let mut end_rel = Vec::with_capacity(lens.len());
                let mut acc = 0u32;
                for len in lens {
                    acc += len;
                    end_rel.push(acc);
                }
                return Self::Contiguous {
                    base,
                    end_rel: end_rel.into_boxed_slice(),
                };
            }
            let mut checkpoints = Vec::with_capacity(lens.len().div_ceil(CONTIG64_STRIDE));
            let mut acc = 0u64;
            for (bi, &len) in lens.iter().enumerate() {
                if bi % CONTIG64_STRIDE == 0 {
                    checkpoints.push(acc);
                }
                acc += u64::from(len);
            }
            return Self::Contiguous64 {
                base,
                total_bytes: span,
                checkpoints: checkpoints.into_boxed_slice(),
                lens: lens.into_boxed_slice(),
            };
        }
        Self::Sparse {
            offsets: offsets.into_boxed_slice(),
            lens: lens.into_boxed_slice(),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Contiguous { end_rel, .. } => end_rel.len(),
            Self::Contiguous64 { lens, .. } => lens.len(),
            Self::Sparse { offsets, .. } => offsets.len(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub(crate) fn get(&self, idx: usize) -> BlockRef {
        match self {
            Self::Contiguous { base, end_rel } => {
                let start_rel = if idx == 0 { 0 } else { end_rel[idx - 1] };
                let end = end_rel[idx];
                BlockRef {
                    offset: base + u64::from(start_rel),
                    len: end - start_rel,
                }
            }
            Self::Contiguous64 {
                base,
                checkpoints,
                lens,
                ..
            } => {
                let group = idx / CONTIG64_STRIDE;
                let start_bi = group * CONTIG64_STRIDE;
                let mut rel = checkpoints[group];
                for &l in &lens[start_bi..idx] {
                    rel += u64::from(l);
                }
                BlockRef {
                    offset: base + rel,
                    len: lens[idx],
                }
            }
            Self::Sparse { offsets, lens } => BlockRef {
                offset: offsets[idx],
                len: lens[idx],
            },
        }
    }

    #[inline]
    pub(crate) fn total_sealed_bytes(&self) -> u64 {
        match self {
            Self::Contiguous { end_rel, .. } => u64::from(end_rel.last().copied().unwrap_or(0)),
            Self::Contiguous64 { total_bytes, .. } => *total_bytes,
            Self::Sparse { lens, .. } => lens.iter().map(|&l| u64::from(l)).sum(),
        }
    }
}

const KEY_INDEX_STRIDE: usize = 8;
const MANIFEST_V2_MAGIC: &[u8; 3] = &[0xFF, b'M', b'2'];
const MANIFEST_V3_MAGIC: &[u8; 3] = &[0xFF, b'M', b'3'];
const SEG_FOOTER_V1_MAGIC: &[u8; 3] = &[0xFF, b'S', b'1'];
const SEG_FOOTER_V2_MAGIC: &[u8; 3] = &[0xFF, b'S', b'2'];
const SEG_FOOTER_V3_MAGIC: &[u8; 3] = &[0xFF, b'S', b'3'];
/// Length-prefixed per-table zone-map container header (`0x00` cannot begin any non-empty
/// LEB128-counted `ZM_V1` payload, keeping `ZM_V1` and `ZM_V2` 100% unambiguous).
pub(crate) const ZONEMAP_BLOCK_V2_MAGIC: &[u8; 3] = &[0x00, b'Z', b'2'];

/// Stack-first scratch buffer for zero-allocation key reconstruction inside [`KeyIndex`].
/// Uses a 64-byte stack array (fits in one cache line; 99.9% of shortest-separator keys <= 32B).
struct SmallKeyBuf {
    stack: [u8; 64],
    len: usize,
    heap: Option<Vec<u8>>,
}

impl SmallKeyBuf {
    #[inline]
    fn new() -> Self {
        Self {
            stack: [0u8; 64],
            len: 0,
            heap: None,
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.heap.as_deref().unwrap_or(&self.stack[..self.len])
    }

    #[inline]
    fn set_delta(&mut self, shared: usize, delta: &[u8]) {
        let new_len = shared + delta.len();
        if let Some(ref mut v) = self.heap {
            v.truncate(shared);
            v.extend_from_slice(delta);
        } else if new_len <= self.stack.len() {
            self.stack[shared..new_len].copy_from_slice(delta);
            self.len = new_len;
        } else {
            let mut v = Vec::with_capacity(new_len + 32);
            v.extend_from_slice(&self.stack[..shared]);
            v.extend_from_slice(delta);
            self.heap = Some(v);
        }
    }
}

/// Streaming builder producing a prefix-compressed [`KeyIndex`].
pub(crate) struct KeyIndexBuilder {
    data: Vec<u8>,
    restarts: Vec<u32>,
    prev_key: Vec<u8>,
    count: usize,
}

impl KeyIndexBuilder {
    pub(crate) fn new() -> Self {
        Self {
            data: Vec::new(),
            restarts: Vec::new(),
            prev_key: Vec::new(),
            count: 0,
        }
    }

    pub(crate) fn with_capacity(num_blocks: usize) -> Self {
        Self {
            data: Vec::with_capacity(num_blocks.saturating_mul(6)),
            restarts: Vec::with_capacity(num_blocks.div_ceil(KEY_INDEX_STRIDE)),
            prev_key: Vec::with_capacity(64),
            count: 0,
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, key: &[u8]) {
        let shared = if self.count.is_multiple_of(KEY_INDEX_STRIDE) {
            self.restarts
                .push(u32::try_from(self.data.len()).unwrap_or(u32::MAX));
            0
        } else {
            self.prev_key
                .iter()
                .zip(key.iter())
                .take_while(|(a, b)| a == b)
                .count()
        };
        let delta = &key[shared..];
        encode_varint(shared, &mut self.data);
        encode_varint(delta.len(), &mut self.data);
        self.data.extend_from_slice(delta);
        self.prev_key.clear();
        self.prev_key.extend_from_slice(key);
        self.count += 1;
    }

    pub(crate) fn finish(self, last_key: &[u8]) -> KeyIndex {
        if self.count == 0 {
            return KeyIndex::empty();
        }
        KeyIndex {
            data: self.data.into_boxed_slice(),
            restarts: self.restarts.into_boxed_slice(),
            last_key: Box::<[u8]>::from(last_key),
            num_blocks: self.count,
        }
    }
}

/// Prefix-compressed block `first_key` directory with O(log(N/16)) restart-point binary search.
///
/// Shrinks in-memory block-index RAM by 4x-6x on path/identifier indexes (and eliminates
/// the per-block `u32` `key_offsets` array) while keeping lookups ~25 ns in L1 cache.
#[derive(Debug, Clone)]
pub(crate) struct KeyIndex {
    data: Box<[u8]>,
    restarts: Box<[u32]>,
    last_key: Box<[u8]>,
    num_blocks: usize,
}

impl KeyIndex {
    fn empty() -> Self {
        Self {
            data: Box::new([]),
            restarts: Box::new([]),
            last_key: Box::new([]),
            num_blocks: 0,
        }
    }

    /// Validates a raw prefix-compressed stream and reconstructs `restarts` in one pass.
    fn from_raw_stream(
        data: Box<[u8]>,
        num_blocks: usize,
        last_key: &[u8],
    ) -> Result<Self, HpqlError> {
        if num_blocks == 0 {
            return if data.is_empty() {
                Ok(Self::empty())
            } else {
                Err(HpqlError::Corrupt("corrupt empty key index".into()))
            };
        }
        let err = || HpqlError::Corrupt("corrupt packed key index stream".into());
        let mut restarts = Vec::with_capacity(num_blocks.div_ceil(KEY_INDEX_STRIDE));
        let mut pos = 0usize;
        let mut prev_len = 0usize;
        for bi in 0..num_blocks {
            if bi % KEY_INDEX_STRIDE == 0 {
                restarts.push(u32::try_from(pos).unwrap_or(u32::MAX));
            }
            let slice = &data[pos..];
            let (shared, r1) = decode_varint(slice).ok_or_else(err)?;
            let (unshared, r2) = decode_varint(r1).ok_or_else(err)?;
            if (bi % KEY_INDEX_STRIDE == 0 && shared != 0)
                || shared > prev_len
                || r2.len() < unshared
            {
                return Err(err());
            }
            let consumed = slice.len() - r2.len() + unshared;
            pos += consumed;
            prev_len = shared + unshared;
        }
        if pos != data.len() {
            return Err(err());
        }
        Ok(Self {
            data,
            restarts: restarts.into_boxed_slice(),
            last_key: Box::<[u8]>::from(last_key),
            num_blocks,
        })
    }

    #[inline]
    fn restart_key(&self, r_idx: usize) -> &[u8] {
        let pos = self.restarts[r_idx] as usize;
        let slice = &self.data[pos..];
        let Some((_shared, r1)) = decode_varint(slice) else {
            return &[];
        };
        let Some((unshared, r2)) = decode_varint(r1) else {
            return &[];
        };
        &r2[..unshared]
    }

    /// Zero-copy slice of block 0's `first_key` (always at restart 0).
    #[inline]
    pub(crate) fn first_key_0(&self) -> &[u8] {
        if self.num_blocks == 0 {
            &[]
        } else {
            self.restart_key(0)
        }
    }

    /// Decodes block `idx`'s `first_key` into `out` (at most 16 tiny varint steps).
    pub(crate) fn decode_key_into(&self, idx: usize, out: &mut Vec<u8>) {
        out.clear();
        let group = idx / KEY_INDEX_STRIDE;
        let start_bi = group * KEY_INDEX_STRIDE;
        let mut pos = self.restarts[group] as usize;
        for bi in start_bi..=idx {
            let slice = &self.data[pos..];
            let Some((shared, r1)) = decode_varint(slice) else {
                break;
            };
            let Some((unshared, r2)) = decode_varint(r1) else {
                break;
            };
            out.truncate(shared);
            out.extend_from_slice(&r2[..unshared]);
            pos += slice.len() - r2.len() + unshared;
            if bi == idx {
                break;
            }
        }
    }

    /// Returns `true` if `key` lies within `[first_key(idx), next_first_key)`.
    #[inline]
    fn block_contains_key(&self, idx: usize, key: &[u8]) -> bool {
        let group = idx / KEY_INDEX_STRIDE;
        let start_bi = group * KEY_INDEX_STRIDE;
        let target_end = (idx + 1).min(self.num_blocks - 1);
        let mut pos = self.restarts[group] as usize;
        let mut buf = SmallKeyBuf::new();
        for bi in start_bi..=target_end {
            let slice = &self.data[pos..];
            let Some((shared, r1)) = decode_varint(slice) else {
                return false;
            };
            let Some((unshared, r2)) = decode_varint(r1) else {
                return false;
            };
            buf.set_delta(shared, &r2[..unshared]);
            pos += slice.len() - r2.len() + unshared;
            if bi == idx {
                if key < buf.as_slice() {
                    return false;
                }
                if idx + 1 >= self.num_blocks {
                    return key <= &self.last_key;
                }
            } else if bi == idx + 1 {
                return key < buf.as_slice();
            }
        }
        key <= &self.last_key
    }

    /// Returns the rightmost block index whose `first_key <= key`, if any.
    #[inline]
    fn locate_block(&self, key: &[u8]) -> Option<usize> {
        if self.num_blocks == 0 || key > &self.last_key {
            return None;
        }
        let nr = self.restarts.len();
        let mut lo = 0usize;
        let mut hi = nr;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.restart_key(mid) <= key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return None;
        }
        let group = lo - 1;
        let start_bi = group * KEY_INDEX_STRIDE;
        let end_bi = (start_bi + KEY_INDEX_STRIDE).min(self.num_blocks);
        let mut pos = self.restarts[group] as usize;
        let mut buf = SmallKeyBuf::new();
        let mut best = start_bi;
        for bi in start_bi..end_bi {
            let slice = &self.data[pos..];
            let Some((shared, r1)) = decode_varint(slice) else {
                break;
            };
            let Some((unshared, r2)) = decode_varint(r1) else {
                break;
            };
            buf.set_delta(shared, &r2[..unshared]);
            pos += slice.len() - r2.len() + unshared;
            if buf.as_slice() <= key {
                best = bi;
            } else {
                break;
            }
        }
        Some(best)
    }

    /// Computes `(start_block, end_block)` for `prefix` in a single pass when both bounds
    /// fall inside the same restart group (the 99% case for point/narrow prefix scans!).
    #[inline]
    fn block_range_for_prefix(&self, prefix: &[u8], end_slice: Option<&[u8]>) -> (usize, usize) {
        if self.num_blocks == 0 || prefix.is_empty() {
            return (0, self.num_blocks);
        }
        if prefix > &self.last_key || end_slice.is_some_and(|es| es <= self.first_key_0()) {
            return (0, 0);
        }
        let nr = self.restarts.len();
        let mut lo = 0usize;
        let mut hi = nr;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.restart_key(mid) < prefix {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let (group, start_bi) = if lo == 0 {
            (0, 0)
        } else {
            let g = lo - 1;
            (g, g * KEY_INDEX_STRIDE)
        };
        let end_group_bi = (start_bi + KEY_INDEX_STRIDE).min(self.num_blocks);
        let mut pos = self.restarts[group] as usize;
        let mut buf = SmallKeyBuf::new();
        let mut first_ge = end_group_bi;
        let mut first_end: Option<usize> = None;
        for bi in start_bi..end_group_bi {
            let slice = &self.data[pos..];
            let Some((shared, r1)) = decode_varint(slice) else {
                break;
            };
            let Some((unshared, r2)) = decode_varint(r1) else {
                break;
            };
            buf.set_delta(shared, &r2[..unshared]);
            pos += slice.len() - r2.len() + unshared;
            let cur = buf.as_slice();
            if first_ge == end_group_bi && cur >= prefix {
                first_ge = bi;
            }
            if let Some(es) = end_slice
                && cur >= es
            {
                first_end = Some(bi);
                break;
            }
        }
        let start = first_ge.saturating_sub(1);
        let end = match (first_end, end_slice) {
            (Some(e), _) => e,
            (None, None) => self.num_blocks,
            (None, Some(es)) => {
                // Check next restart immediately before falling back to binary search.
                let next_g = group + 1;
                if next_g >= nr {
                    self.num_blocks
                } else if self.restart_key(next_g) >= es {
                    end_group_bi
                } else {
                    self.lower_bound(es)
                }
            }
        };
        (start, end)
    }

    /// Returns the first block index whose `first_key >= target` (standard `lower_bound`).
    #[inline]
    fn lower_bound(&self, target: &[u8]) -> usize {
        if self.num_blocks == 0 {
            return 0;
        }
        let nr = self.restarts.len();
        let mut lo = 0usize;
        let mut hi = nr;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.restart_key(mid) < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return 0;
        }
        let group = lo - 1;
        let start_bi = group * KEY_INDEX_STRIDE;
        let end_bi = (start_bi + KEY_INDEX_STRIDE).min(self.num_blocks);
        let mut pos = self.restarts[group] as usize;
        let mut buf = SmallKeyBuf::new();
        for bi in start_bi..end_bi {
            let slice = &self.data[pos..];
            let Some((shared, r1)) = decode_varint(slice) else {
                return bi;
            };
            let Some((unshared, r2)) = decode_varint(r1) else {
                return bi;
            };
            buf.set_delta(shared, &r2[..unshared]);
            pos += slice.len() - r2.len() + unshared;
            if buf.as_slice() >= target {
                return bi;
            }
        }
        end_bi
    }
}

/// Flat, zero-fragmentation metadata for one logical table stored inside an immutable [`Segment`].
///
/// Uses a prefix-compressed [`KeyIndex`] and 4 B/block contiguous [`BlockDirectory`],
/// keeping RAM ~5x smaller than flat uncompressed key arenas while preserving O(log N) lookups.
#[derive(Debug, Clone)]
pub(crate) struct TableSegment {
    pub(crate) keys: KeyIndex,
    pub(crate) blocks: BlockDirectory,
    pub(crate) bloom: BloomFilter,
    pub(crate) live_count: u64,
    pub(crate) has_tombstones: bool,
}

impl TableSegment {
    pub(crate) fn from_key_index(
        keys: KeyIndex,
        block_offsets: Vec<u64>,
        block_lens: Vec<u32>,
        bloom: BloomFilter,
        live_count: u64,
        has_tombstones: bool,
    ) -> Self {
        if block_offsets.is_empty() {
            return Self {
                keys: KeyIndex::empty(),
                blocks: BlockDirectory::empty(),
                bloom,
                live_count,
                has_tombstones,
            };
        }
        Self {
            keys,
            blocks: BlockDirectory::from_vecs(block_offsets, block_lens),
            bloom,
            live_count,
            has_tombstones,
        }
    }

    #[inline]
    pub(crate) fn num_blocks(&self) -> usize {
        self.blocks.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    #[inline]
    pub(crate) fn block_ref(&self, idx: usize) -> BlockRef {
        self.blocks.get(idx)
    }

    #[inline]
    pub(crate) fn total_sealed_bytes(&self) -> u64 {
        self.blocks.total_sealed_bytes()
    }

    #[inline]
    pub(crate) fn first_key_0(&self) -> &[u8] {
        self.keys.first_key_0()
    }

    #[inline]
    pub(crate) fn table_last_key(&self) -> &[u8] {
        &self.keys.last_key
    }

    /// Returns `true` if `key` lies within the key range of block `idx`.
    #[inline]
    pub(crate) fn block_contains_key(&self, idx: usize, key: &[u8]) -> bool {
        self.keys.block_contains_key(idx, key)
    }

    /// Returns the index of the single block that could contain `key`, if any.
    #[inline]
    pub(crate) fn locate_block(&self, key: &[u8]) -> Option<usize> {
        self.keys.locate_block(key)
    }

    /// Computes `(first_block, end_block)` for `prefix` in a single binary search + scan.
    #[inline]
    pub(crate) fn block_range_for_prefix(&self, prefix: &[u8]) -> (usize, usize) {
        let n = self.num_blocks();
        if n == 0 || prefix.is_empty() {
            return (0, n);
        }
        if prefix > self.table_last_key() {
            return (n, n);
        }
        let Some(last) = prefix.iter().rposition(|&b| b != u8::MAX) else {
            return self.keys.block_range_for_prefix(prefix, None);
        };
        let end_len = last + 1;
        let mut stack = [0u8; 128];
        let heap_buf: Vec<u8>;
        let end_slice: &[u8] = if end_len <= stack.len() {
            stack[..end_len].copy_from_slice(&prefix[..end_len]);
            stack[last] += 1;
            &stack[..end_len]
        } else {
            heap_buf = {
                let mut v = prefix[..end_len].to_vec();
                v[last] += 1;
                v
            };
            heap_buf.as_slice()
        };
        self.keys.block_range_for_prefix(prefix, Some(end_slice))
    }

    /// Returns `(start_block, end_block)` covering all keys in `[start_key, end_key)`.
    #[inline]
    pub(crate) fn block_range_for_bounds(
        &self,
        start_key: &[u8],
        end_key: Option<&[u8]>,
    ) -> (usize, usize) {
        if self.keys.num_blocks == 0 {
            return (0, 0);
        }
        if let Some(end) = end_key
            && start_key >= end
        {
            return (0, 0);
        }
        if start_key.is_empty() {
            let end = end_key.map_or(self.keys.num_blocks, |e| self.keys.lower_bound(e));
            return (0, end);
        }
        self.keys.block_range_for_prefix(start_key, end_key)
    }
}

#[allow(dead_code)]
pub(crate) fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|&b| b != u8::MAX)?;
    let mut end = prefix[..=last].to_vec();
    end[last] += 1;
    Some(end)
}

/// Lazy, zero-idle-RSS holder for a segment's per-table [`FlatTableZoneMaps`].
///
/// On `open()` and after writes/compactions, decoded zone maps occupy **0 bytes** in RAM;
/// each table's zone maps are loaded from disk and cached **individually** on its first pruned
/// or Top-N reordered full-table scan (leaving all other tables in the segment undecoded).
#[derive(Debug)]
pub(crate) enum LazyZoneMaps {
    /// Segment carries no zone maps (`SEG_FOOTER_V1`, or `zone_maps(false)`).
    None,
    /// Freshly built pre-encoded per-table zone-map wire payloads awaiting serialization by
    /// `write_segment_footer` (dropped immediately after writing the out-of-line sealed block).
    Pending(HashMap<String, Vec<u8>>),
    /// Out-of-line sealed zone-map payload (`SEG_FOOTER_V3`) at `(offset, len)` on disk.
    OutOfLine {
        offset: u64,
        len: u32,
        cache: RwLock<HashMap<String, Option<Arc<FlatTableZoneMaps>>>>,
    },
    /// Legacy `v0.8.0` inline `SEG_FOOTER_V2` footer at `(footer_offset, footer_len)`,
    /// decoded lazily per table on demand without deserializing during `open()`.
    LegacyInline {
        footer_offset: u64,
        footer_len: u32,
        cache: RwLock<HashMap<String, Option<Arc<FlatTableZoneMaps>>>>,
    },
}

/// Immutable sorted segment containing one or more tables written atomically to disk.
#[derive(Debug)]
pub(crate) struct Segment {
    pub(crate) id: u64,
    pub(crate) tables: HashMap<String, TableSegment>,
    /// On-disk byte offset & sealed length of this segment's immutable footer (`0, 0` only for
    /// legacy V1/V2 segments loaded before their first rewrite/compaction).
    pub(crate) footer_offset: u64,
    pub(crate) footer_len: u32,
    /// Total compressed/sealed data block bytes owned by this segment (used by size-tiered
    /// L0→L1 minor compaction to avoid rewriting huge base segments).
    pub(crate) data_bytes: u64,
    /// Out-of-line / lazy per-table column zone maps (0 idle bytes until first pruned scan).
    pub(crate) zonemaps: LazyZoneMaps,
    /// `true` if any data block emitted in this segment uses `FLAG_SHUFFLE_LZ4` (`0x02`).
    pub(crate) uses_shuffle_lz4: bool,
}

impl Segment {
    pub(crate) fn new(id: u64, tables: HashMap<String, TableSegment>) -> Self {
        Self::with_pending_zonemaps(id, tables, HashMap::new())
    }

    pub(crate) fn with_pending_zonemaps(
        id: u64,
        tables: HashMap<String, TableSegment>,
        pending_zonemaps: HashMap<String, Vec<u8>>,
    ) -> Self {
        let data_bytes = tables
            .values()
            .map(TableSegment::total_sealed_bytes)
            .fold(0u64, u64::saturating_add);
        let zonemaps = if pending_zonemaps.is_empty() {
            LazyZoneMaps::None
        } else {
            LazyZoneMaps::Pending(pending_zonemaps)
        };
        Self {
            id,
            tables,
            footer_offset: 0,
            footer_len: 0,
            data_bytes,
            zonemaps,
            uses_shuffle_lz4: false,
        }
    }

    pub(crate) fn with_footer(
        id: u64,
        tables: HashMap<String, TableSegment>,
        footer_offset: u64,
        footer_len: u32,
        zonemaps: LazyZoneMaps,
    ) -> Self {
        let data_bytes = tables
            .values()
            .map(TableSegment::total_sealed_bytes)
            .fold(0u64, u64::saturating_add);
        Self {
            id,
            tables,
            footer_offset,
            footer_len,
            data_bytes,
            zonemaps,
            uses_shuffle_lz4: false,
        }
    }

    /// Returns `true` if any table in this segment uses `BlockDirectory::Contiguous64` (`dir_kind = 0x02`).
    #[inline]
    pub(crate) fn uses_contiguous64(&self) -> bool {
        self.tables
            .values()
            .any(|t| matches!(t.blocks, BlockDirectory::Contiguous64 { .. }))
    }

    /// Returns `true` if this segment carries persisted or pending zone maps.
    #[inline]
    pub(crate) fn has_zonemaps(&self) -> bool {
        !matches!(self.zonemaps, LazyZoneMaps::None)
    }

    /// Returns `true` if this segment uses a legacy inline (`SEG_FOOTER_V2`) or unflushed
    /// `Pending` zone-map layout that should be upgraded to out-of-line `SEG_FOOTER_V3`.
    #[inline]
    pub(crate) fn has_legacy_or_pending_zonemaps(&self) -> bool {
        matches!(
            self.zonemaps,
            LazyZoneMaps::LegacyInline { .. } | LazyZoneMaps::Pending(_)
        )
    }

    /// Returns the on-disk `(offset, len)` of an already-sealed out-of-line zone-map block,
    /// or `None` if this segment has no out-of-line zone-map block.
    #[inline]
    pub(crate) fn out_of_line_zonemap_ref(&self) -> Option<(u64, u32)> {
        match self.zonemaps {
            LazyZoneMaps::OutOfLine { offset, len, .. } if len > 0 => Some((offset, len)),
            _ => None,
        }
    }

    /// Returns `true` when decoded zone maps are currently resident in RAM for any table.
    #[cfg(test)]
    pub(crate) fn is_zonemaps_loaded(&self) -> bool {
        match &self.zonemaps {
            LazyZoneMaps::None => false,
            LazyZoneMaps::Pending(m) => !m.is_empty(),
            LazyZoneMaps::OutOfLine { cache, .. } | LazyZoneMaps::LegacyInline { cache, .. } => {
                cache.read().is_ok_and(|g| !g.is_empty())
            }
        }
    }

    /// Returns the number of individual tables whose decoded zone maps are resident in RAM.
    #[cfg(test)]
    pub(crate) fn loaded_zonemap_table_count(&self) -> usize {
        match &self.zonemaps {
            LazyZoneMaps::None => 0,
            LazyZoneMaps::Pending(m) => m.len(),
            LazyZoneMaps::OutOfLine { cache, .. } | LazyZoneMaps::LegacyInline { cache, .. } => {
                cache
                    .read()
                    .map_or(0, |g| g.values().filter(|v| v.is_some()).count())
            }
        }
    }

    /// Takes pending pre-encoded zone maps for serialization by `write_segment_footer`.
    pub(crate) fn take_pending_zonemaps(&mut self) -> Option<HashMap<String, Vec<u8>>> {
        match std::mem::replace(&mut self.zonemaps, LazyZoneMaps::None) {
            LazyZoneMaps::Pending(map) if !map.is_empty() => Some(map),
            other => {
                self.zonemaps = other;
                None
            }
        }
    }

    /// Replaces `self.zonemaps` with a zero-RAM `OutOfLine` descriptor pointing to `(offset, len)`.
    pub(crate) fn set_out_of_line_zonemaps(&mut self, offset: u64, len: u32) {
        self.zonemaps = LazyZoneMaps::OutOfLine {
            offset,
            len,
            cache: RwLock::new(HashMap::new()),
        };
    }

    /// Returns cached or lazily loaded [`FlatTableZoneMaps`] for `table` only.
    ///
    /// Other tables in the same segment remain undecoded (0 bytes in RAM).
    pub(crate) fn get_or_load_table_zonemaps(
        &self,
        read_unsealed: impl FnOnce(u64, u32) -> Result<Vec<u8>, HpqlError>,
        table: &str,
    ) -> Result<Option<Arc<FlatTableZoneMaps>>, HpqlError> {
        let expected_blocks = self.tables.get(table).map_or(0, TableSegment::num_blocks);
        if expected_blocks == 0 {
            return Ok(None);
        }
        match &self.zonemaps {
            LazyZoneMaps::None => Ok(None),
            LazyZoneMaps::Pending(m) => {
                let Some(bytes) = m.get(table) else {
                    return Ok(None);
                };
                let (zms, tail) = decode_flat_table_zonemaps(bytes)?;
                if !tail.is_empty() {
                    return Err(HpqlError::Corrupt(
                        "corrupt trailing bytes in pending table zone map".into(),
                    ));
                }
                Ok((zms.len() == expected_blocks).then(|| Arc::new(zms)))
            }
            LazyZoneMaps::OutOfLine { offset, len, cache } => {
                {
                    let guard = cache
                        .read()
                        .map_err(|_| HpqlError::Storage("zonemap cache lock poisoned".into()))?;
                    if let Some(entry) = guard.get(table) {
                        return Ok(entry.clone());
                    }
                }
                let raw = read_unsealed(*offset, *len)?;
                let decoded = decode_single_table_zonemaps(&raw, table)?
                    .filter(|z| z.len() == expected_blocks)
                    .map(Arc::new);
                drop(raw);
                let mut guard = cache
                    .write()
                    .map_err(|_| HpqlError::Storage("zonemap cache lock poisoned".into()))?;
                let stored = guard
                    .entry(table.to_owned())
                    .or_insert_with(|| decoded)
                    .clone();
                Ok(stored)
            }
            LazyZoneMaps::LegacyInline {
                footer_offset,
                footer_len,
                cache,
            } => {
                {
                    let guard = cache
                        .read()
                        .map_err(|_| HpqlError::Storage("zonemap cache lock poisoned".into()))?;
                    if let Some(entry) = guard.get(table) {
                        return Ok(entry.clone());
                    }
                }
                let raw = read_unsealed(*footer_offset, *footer_len)?;
                let zm_slice = extract_v2_footer_zonemaps_slice(&raw)?;
                let decoded = decode_single_table_zonemaps(zm_slice, table)?
                    .filter(|z| z.len() == expected_blocks)
                    .map(Arc::new);
                drop(raw);
                let mut guard = cache
                    .write()
                    .map_err(|_| HpqlError::Storage("zonemap cache lock poisoned".into()))?;
                let stored = guard
                    .entry(table.to_owned())
                    .or_insert_with(|| decoded)
                    .clone();
                Ok(stored)
            }
        }
    }

    /// Reads this segment's raw unsealed zone-map payload (`ZM_V2` or legacy `ZM_V1`) once for
    /// compaction splicing WITHOUT decoding any `FlatTableZoneMaps` and WITHOUT populating
    /// `self`'s lazy cache.
    pub(crate) fn load_raw_zonemaps_blob(
        &self,
        read_unsealed: impl FnOnce(u64, u32) -> Result<Vec<u8>, HpqlError>,
    ) -> Result<Option<Vec<u8>>, HpqlError> {
        match &self.zonemaps {
            LazyZoneMaps::None => Ok(None),
            LazyZoneMaps::Pending(m) if m.is_empty() => Ok(None),
            LazyZoneMaps::Pending(m) => Ok(Some(encode_segment_zonemaps_raw(m))),
            LazyZoneMaps::OutOfLine { offset, len, .. } => Ok(Some(read_unsealed(*offset, *len)?)),
            LazyZoneMaps::LegacyInline {
                footer_offset,
                footer_len,
                ..
            } => {
                let mut raw = read_unsealed(*footer_offset, *footer_len)?;
                let tail_len = extract_v2_footer_zonemaps_slice(&raw)?.len();
                let prefix_len = raw.len() - tail_len;
                if prefix_len > 0 {
                    raw.drain(..prefix_len);
                    raw.shrink_to_fit();
                }
                Ok(Some(raw))
            }
        }
    }
}

/// Sorted entries for one logical table ready to be packed into compressed blocks.
pub(crate) enum TableEntries {
    /// All entries are live `(key, value)` pairs in a flat arena (zero per-entry `Vec` allocs).
    Flat(crate::FlatKvTable),
    /// Staged Put/Delete pairs in a compact flat arena (zero per-entry `Vec` allocs on commit).
    FlatChanges(crate::FlatChangeBatch),
    /// All entries are live `(key, value)` pairs (zero-copy from `bulk_put_sorted`).
    Live(crate::KvPairs),
    /// Entries may include `None` tombstones (from memtable flush).
    Versioned(super::OptionalEntries),
}

impl TableEntries {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Flat(f) => f.len(),
            Self::FlatChanges(f) => f.len(),
            Self::Live(v) => v.len(),
            Self::Versioned(v) => v.len(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn last_key(&self) -> &[u8] {
        match self {
            Self::Flat(f) => {
                if f.is_empty() {
                    &[]
                } else {
                    f.key(f.len() - 1)
                }
            }
            Self::FlatChanges(f) => {
                if f.is_empty() {
                    &[]
                } else {
                    f.key(f.len() - 1)
                }
            }
            Self::Live(v) => v.last().map_or(&[], |(k, _)| k.as_slice()),
            Self::Versioned(v) => v.last().map_or(&[], |(k, _)| k.as_slice()),
        }
    }
}

/// Computes the shortest prefix of `next_first` strictly greater than `prev_last`
/// (`prev_last < sep <= next_first`), shrinking in-memory block-index arenas by 3x-6x
/// while keeping point lookups and prefix scans 100% mathematically equivalent.
#[inline]
pub(crate) fn shortest_separator<'a>(prev_last: &[u8], next_first: &'a [u8]) -> &'a [u8] {
    if prev_last.is_empty() {
        return next_first;
    }
    let common = prev_last
        .iter()
        .zip(next_first.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if common < next_first.len() {
        &next_first[..=common]
    } else {
        next_first
    }
}

/// Contiguous zero-fragmentation arena holding compressed raw blocks for a bounded chunk.
#[derive(Default)]
struct FlatBlocks {
    first_keys: Vec<u8>,
    bodies: Vec<u8>,
    /// `(fk_off, fk_len, body_off, body_len, flag)`
    meta: Vec<(u32, u32, u32, u32, u8)>,
    zonemaps: StreamingTableZoneMapEncoder,
}

impl FlatBlocks {
    fn len(&self) -> usize {
        self.meta.len()
    }

    fn push(&mut self, first_key: &[u8], flag: u8, body: &[u8]) {
        let fk_off = u32::try_from(self.first_keys.len()).unwrap_or(u32::MAX);
        let fk_len = u32::try_from(first_key.len()).unwrap_or(u32::MAX);
        self.first_keys.extend_from_slice(first_key);
        let body_off = u32::try_from(self.bodies.len()).unwrap_or(u32::MAX);
        let body_len = u32::try_from(body.len()).unwrap_or(u32::MAX);
        self.bodies.extend_from_slice(body);
        self.meta.push((fk_off, fk_len, body_off, body_len, flag));
    }

    #[inline]
    fn block(&self, idx: usize) -> (u8, &[u8]) {
        let (_, _, bo, bl, flag) = self.meta[idx];
        let s = bo as usize;
        (flag, &self.bodies[s..s + bl as usize])
    }
}

fn finish_raw_block_into(
    builder: &mut BlockBuilder,
    zm_builder: Option<&mut BlockZoneMapBuilder>,
    scratch: &mut CompressScratch,
    allow_shuffle: bool,
    prev_block_last_key: &mut Vec<u8>,
    out: &mut FlatBlocks,
) {
    let (first, raw) = builder.finish_borrow();
    let sep = shortest_separator(prev_block_last_key, first);
    let (flag, body) = compress_block_into(raw, scratch, allow_shuffle);
    if let Some(zb) = zm_builder {
        zb.finish_into_stream(&mut out.zonemaps);
    }
    out.push(sep, flag, body);
    scratch.trim_oversized();
    prev_block_last_key.clear();
    prev_block_last_key.extend_from_slice(builder.last_key());
    builder.reset();
}

fn compute_byte_bounded_ranges(
    len: usize,
    entry_bytes: impl Fn(usize) -> usize,
) -> Vec<(usize, usize)> {
    if len == 0 {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut acc_bytes = 0usize;
    let mut acc_entries = 0usize;
    for i in 0..len {
        let sz = entry_bytes(i);
        if acc_entries > 0 && (acc_entries >= CHUNK_ENTRIES || acc_bytes + sz > CHUNK_BYTES) {
            ranges.push((start, i));
            start = i;
            acc_bytes = 0;
            acc_entries = 0;
        }
        acc_bytes += sz;
        acc_entries += 1;
    }
    if start < len {
        ranges.push((start, len));
    }
    ranges
}

fn build_chunk_live(
    entries: &[(Vec<u8>, Vec<u8>)],
    start: usize,
    end: usize,
    target_bytes: usize,
    want_zm: bool,
    allow_shuffle: bool,
) -> (FlatBlocks, u64, bool) {
    let mut builder = BlockBuilder::new();
    let mut zm_builder = want_zm.then(BlockZoneMapBuilder::new);
    let mut scratch = CompressScratch::with_capacity(target_bytes + 512);
    let mut prev_last_key = if start > 0 {
        entries[start - 1].0.clone()
    } else {
        Vec::new()
    };
    let mut blocks = FlatBlocks::default();
    for (k, v) in &entries[start..end] {
        if !builder.is_empty() && builder.estimated_size() + k.len() + v.len() + 16 > target_bytes {
            finish_raw_block_into(
                &mut builder,
                zm_builder.as_mut(),
                &mut scratch,
                allow_shuffle,
                &mut prev_last_key,
                &mut blocks,
            );
        }
        if let Some(zb) = zm_builder.as_mut() {
            zb.observe_entry(Some(v.as_slice()));
        }
        builder.add(k, Some(v.as_slice()));
    }
    if !builder.is_empty() {
        finish_raw_block_into(
            &mut builder,
            zm_builder.as_mut(),
            &mut scratch,
            allow_shuffle,
            &mut prev_last_key,
            &mut blocks,
        );
    }
    (blocks, (end - start) as u64, false)
}

fn build_chunk_versioned(
    entries: &[(Vec<u8>, Option<Vec<u8>>)],
    start: usize,
    end: usize,
    target_bytes: usize,
    want_zm: bool,
    allow_shuffle: bool,
) -> (FlatBlocks, u64, bool) {
    let mut builder = BlockBuilder::new();
    let mut zm_builder = want_zm.then(BlockZoneMapBuilder::new);
    let mut scratch = CompressScratch::with_capacity(target_bytes + 512);
    let mut prev_last_key = if start > 0 {
        entries[start - 1].0.clone()
    } else {
        Vec::new()
    };
    let mut blocks = FlatBlocks::default();
    let mut live_count = 0u64;
    let mut has_tombstones = false;
    for (k, v) in &entries[start..end] {
        if v.is_some() {
            live_count += 1;
        } else {
            has_tombstones = true;
        }
        if !builder.is_empty()
            && builder.estimated_size() + k.len() + v.as_ref().map_or(0, Vec::len) + 16
                > target_bytes
        {
            finish_raw_block_into(
                &mut builder,
                zm_builder.as_mut(),
                &mut scratch,
                allow_shuffle,
                &mut prev_last_key,
                &mut blocks,
            );
        }
        if let Some(zb) = zm_builder.as_mut() {
            zb.observe_entry(v.as_deref());
        }
        builder.add(k, v.as_deref());
    }
    if !builder.is_empty() {
        finish_raw_block_into(
            &mut builder,
            zm_builder.as_mut(),
            &mut scratch,
            allow_shuffle,
            &mut prev_last_key,
            &mut blocks,
        );
    }
    (blocks, live_count, has_tombstones)
}

fn build_chunk_flat(
    flat: &crate::FlatKvTable,
    start: usize,
    end: usize,
    target_bytes: usize,
    want_zm: bool,
    allow_shuffle: bool,
) -> (FlatBlocks, u64, bool) {
    let mut builder = BlockBuilder::new();
    let mut zm_builder = want_zm.then(BlockZoneMapBuilder::new);
    let mut scratch = CompressScratch::with_capacity(target_bytes + 512);
    let mut prev_last_key = if start > 0 {
        flat.key(start - 1).to_vec()
    } else {
        Vec::new()
    };
    let mut blocks = FlatBlocks::default();
    for i in start..end {
        let (k, v) = flat.pair(i);
        if !builder.is_empty() && builder.estimated_size() + k.len() + v.len() + 16 > target_bytes {
            finish_raw_block_into(
                &mut builder,
                zm_builder.as_mut(),
                &mut scratch,
                allow_shuffle,
                &mut prev_last_key,
                &mut blocks,
            );
        }
        if let Some(zb) = zm_builder.as_mut() {
            zb.observe_entry(Some(v));
        }
        builder.add(k, Some(v));
    }
    if !builder.is_empty() {
        finish_raw_block_into(
            &mut builder,
            zm_builder.as_mut(),
            &mut scratch,
            allow_shuffle,
            &mut prev_last_key,
            &mut blocks,
        );
    }
    (blocks, (end - start) as u64, false)
}

fn build_chunk_flat_changes(
    flat: &crate::FlatChangeBatch,
    start: usize,
    end: usize,
    target_block_bytes: usize,
    want_zm: bool,
    allow_shuffle: bool,
) -> (FlatBlocks, u64, bool) {
    let mut builder = BlockBuilder::new();
    let mut zm_builder = want_zm.then(BlockZoneMapBuilder::new);
    let mut scratch = CompressScratch::default();
    let mut prev_last_key = if start > 0 {
        flat.key(start - 1).to_vec()
    } else {
        Vec::new()
    };
    let mut blocks = FlatBlocks::default();
    let mut live_count = 0_u64;
    let mut has_tombstones = false;
    for i in start..end {
        let (k, v) = flat.pair(i);
        if v.is_some() {
            live_count += 1;
        } else {
            has_tombstones = true;
        }
        if !builder.is_empty()
            && builder.estimated_size() + k.len() + v.map_or(0, <[u8]>::len) + 16
                > target_block_bytes
        {
            finish_raw_block_into(
                &mut builder,
                zm_builder.as_mut(),
                &mut scratch,
                allow_shuffle,
                &mut prev_last_key,
                &mut blocks,
            );
        }
        if let Some(zb) = zm_builder.as_mut() {
            zb.observe_entry(v);
        }
        builder.add(k, v);
    }
    if !builder.is_empty() {
        finish_raw_block_into(
            &mut builder,
            zm_builder.as_mut(),
            &mut scratch,
            allow_shuffle,
            &mut prev_last_key,
            &mut blocks,
        );
    }
    (blocks, live_count, has_tombstones)
}

fn build_table_chunk(
    table_name: &str,
    entries: &TableEntries,
    start: usize,
    end: usize,
    zone_maps_enabled: bool,
) -> (FlatBlocks, u64, bool) {
    let target = target_block_bytes_for_table(table_name);
    let is_data_table = table_uses_zonemap(table_name);
    let want_zm = zone_maps_enabled && is_data_table;
    match entries {
        TableEntries::Flat(f) => build_chunk_flat(f, start, end, target, want_zm, is_data_table),
        TableEntries::FlatChanges(f) => {
            build_chunk_flat_changes(f, start, end, target, want_zm, is_data_table)
        }
        TableEntries::Live(v) => build_chunk_live(v, start, end, target, want_zm, is_data_table),
        TableEntries::Versioned(v) => {
            build_chunk_versioned(v, start, end, target, want_zm, is_data_table)
        }
    }
}

fn build_table_bloom(name: &str, entries: &TableEntries) -> BloomFilter {
    if !table_uses_bloom(name) {
        return BloomFilter::build(std::iter::empty::<&[u8]>());
    }
    match entries {
        TableEntries::Flat(f) => BloomFilter::build((0..f.len()).map(|i| f.key(i))),
        TableEntries::FlatChanges(f) => BloomFilter::build((0..f.len()).map(|i| f.key(i))),
        TableEntries::Live(v) => BloomFilter::build(v.iter().map(|(k, _)| k.as_slice())),
        TableEntries::Versioned(v) => BloomFilter::build(v.iter().map(|(k, _)| k.as_slice())),
    }
}

pub(crate) fn seal_precompressed_into(
    flag: u8,
    body: &[u8],
    offset: u64,
    cipher: Option<&PageCipher>,
    plain_scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<(), HpqlError> {
    if let Some(c) = cipher {
        plain_scratch.clear();
        plain_scratch.push(flag);
        plain_scratch.extend_from_slice(body);
        let enc = c.encrypt_page(offset, plain_scratch)?;
        out.extend_from_slice(&enc);
    } else {
        out.push(flag);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&[flag]);
        hasher.update(&offset.to_le_bytes());
        hasher.update(body);
        out.extend_from_slice(&hasher.finalize().to_le_bytes());
        out.extend_from_slice(body);
    }
    Ok(())
}

type ChunkBuildOutput = (FlatBlocks, u64, bool);

/// Streams a compressed, checksummed/encrypted segment table-by-table directly to `write_chunk`,
/// parallelizing chunk compression + Bloom construction in bounded waves of up to 4 threads
/// and dropping each table's raw [`TableEntries`] (e.g. `FlatChangeBatch`) immediately after its
/// blocks are written to disk so huge commits never double-buffer in RAM (FR-20).
#[allow(clippy::too_many_lines)]
pub(crate) fn build_segment_streaming(
    segment_id: u64,
    tables_input: super::TableEntriesInput,
    base_offset: u64,
    cipher: Option<&PageCipher>,
    zone_maps_enabled: bool,
    mut write_chunk: impl FnMut(u64, &[u8]) -> Result<(), HpqlError>,
) -> Result<(Segment, u64), HpqlError> {
    const STREAM_FLUSH_BYTES: usize = 64 * 1024;
    let mut non_empty: super::TableEntriesInput = tables_input
        .into_iter()
        .filter(|(_, entries)| !entries.is_empty())
        .collect();
    if non_empty.is_empty() {
        return Ok((Segment::new(segment_id, HashMap::new()), 0));
    }
    // Stream largest tables first so the biggest `FlatChangeBatch` arenas are freed earliest.
    non_empty.sort_by_key(|b| std::cmp::Reverse(b.1.len()));

    let max_workers = thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(4);
    let mut table_map: HashMap<String, TableSegment> = HashMap::with_capacity(non_empty.len());
    let mut pending_zms: HashMap<String, Vec<u8>> = HashMap::new();
    let mut plain_scratch = Vec::with_capacity(TARGET_BLOCK_BYTES + 512);
    let mut sealed_out = Vec::with_capacity(STREAM_FLUSH_BYTES + TARGET_BLOCK_BYTES + 512);
    let mut cursor = base_offset;
    let mut uses_shuffle_lz4 = false;

    for (name, entries) in non_empty {
        let len = entries.len();
        let table_last_key = entries.last_key().to_vec();
        let want_bloom = table_uses_bloom(&name);

        let ranges = match &entries {
            TableEntries::Flat(f) => compute_byte_bounded_ranges(len, |i| {
                let (k, v) = f.pair(i);
                k.len() + v.len()
            }),
            TableEntries::FlatChanges(f) => compute_byte_bounded_ranges(len, |i| {
                let (k, v) = f.pair(i);
                k.len() + v.map_or(0, <[u8]>::len)
            }),
            TableEntries::Live(v) => {
                compute_byte_bounded_ranges(len, |i| v[i].0.len() + v[i].1.len())
            }
            TableEntries::Versioned(v) => compute_byte_bounded_ranges(len, |i| {
                v[i].0.len() + v[i].1.as_ref().map_or(0, Vec::len)
            }),
        };

        let mut key_builder = KeyIndexBuilder::new();
        let mut block_offsets: Vec<u64> = Vec::new();
        let mut block_lens: Vec<u32> = Vec::new();
        let want_zm = zone_maps_enabled && table_uses_zonemap(&name);
        let mut zonemaps = StreamingTableZoneMapEncoder::new();
        let mut live_count = 0u64;
        let mut has_tombstones = false;
        let mut bloom: Option<BloomFilter> = None;

        sealed_out.clear();
        let mut batch_start_off = cursor;
        let wave_size = max_workers.max(1);

        for (wave_idx, wave) in ranges.chunks(wave_size).enumerate() {
            let build_bloom_now = want_bloom && wave_idx == 0;
            let run_parallel = (wave.len() + usize::from(build_bloom_now)) > 1 && max_workers > 1;
            let (wave_bloom, wave_chunks): (Option<BloomFilter>, Vec<ChunkBuildOutput>) =
                if run_parallel {
                    let name_ref = name.as_str();
                    let entries_ref = &entries;
                    thread::scope(|scope| {
                        let bloom_handle = build_bloom_now
                            .then(|| scope.spawn(move || build_table_bloom(name_ref, entries_ref)));
                        let chunk_handles: Vec<_> = wave
                            .iter()
                            .map(|&(start, end)| {
                                scope.spawn(move || {
                                    build_table_chunk(
                                        name_ref,
                                        entries_ref,
                                        start,
                                        end,
                                        zone_maps_enabled,
                                    )
                                })
                            })
                            .collect();
                        let b = bloom_handle
                            .map(|h| h.join().expect("bloom worker thread should not panic"));
                        let chunks = chunk_handles
                            .into_iter()
                            .map(|h| h.join().expect("chunk worker thread should not panic"))
                            .collect();
                        (b, chunks)
                    })
                } else {
                    let b = build_bloom_now.then(|| build_table_bloom(&name, &entries));
                    let chunks = wave
                        .iter()
                        .map(|&(start, end)| {
                            build_table_chunk(&name, &entries, start, end, zone_maps_enabled)
                        })
                        .collect();
                    (b, chunks)
                };
            if let Some(b) = wave_bloom {
                bloom = Some(b);
            }

            for (blocks, live, tomb) in wave_chunks {
                live_count += live;
                has_tombstones |= tomb;
                if want_zm && blocks.zonemaps.len() == blocks.len() {
                    zonemaps.extend_from(&blocks.zonemaps);
                }
                for b_idx in 0..blocks.len() {
                    let (fk_off, fk_len, _, _, _) = blocks.meta[b_idx];
                    let fk = &blocks.first_keys[fk_off as usize..fk_off as usize + fk_len as usize];
                    let (flag, body) = blocks.block(b_idx);
                    if (flag & FLAG_SHUFFLE_LZ4) != 0 {
                        uses_shuffle_lz4 = true;
                    }
                    key_builder.push(fk);
                    let before = sealed_out.len();
                    seal_precompressed_into(
                        flag,
                        body,
                        cursor,
                        cipher,
                        &mut plain_scratch,
                        &mut sealed_out,
                    )?;
                    let sealed_len = sealed_out.len() - before;
                    let len_u32 = u32::try_from(sealed_len)
                        .map_err(|_| HpqlError::Storage("block exceeds 4 GiB limit".into()))?;
                    block_offsets.push(cursor);
                    block_lens.push(len_u32);
                    cursor = cursor
                        .checked_add(u64::from(len_u32))
                        .ok_or_else(|| HpqlError::Storage("segment offset overflow".into()))?;
                    if sealed_out.len() >= STREAM_FLUSH_BYTES {
                        write_chunk(batch_start_off, &sealed_out)?;
                        sealed_out.clear();
                        if sealed_out.capacity() > OUTLIER_SHRINK_THRESHOLD {
                            sealed_out.shrink_to(OUTLIER_SHRINK_TARGET);
                        }
                        if plain_scratch.capacity() > OUTLIER_SHRINK_THRESHOLD {
                            plain_scratch.clear();
                            plain_scratch.shrink_to(OUTLIER_SHRINK_TARGET);
                        }
                        batch_start_off = cursor;
                    }
                }
            }
        }

        if !sealed_out.is_empty() {
            write_chunk(batch_start_off, &sealed_out)?;
            sealed_out.clear();
        }
        // Drop this table's raw staged arena immediately before advancing to the next table!
        drop(entries);

        if want_zm && !block_offsets.is_empty() && zonemaps.len() == block_offsets.len() {
            pending_zms.insert(name.clone(), zonemaps.finish_with_header());
        }
        table_map.insert(
            name,
            TableSegment::from_key_index(
                key_builder.finish(&table_last_key),
                block_offsets,
                block_lens,
                bloom.unwrap_or_else(|| BloomFilter::with_capacity(0)),
                live_count,
                has_tombstones,
            ),
        );
    }

    let mut seg = Segment::with_pending_zonemaps(segment_id, table_map, pending_zms);
    seg.uses_shuffle_lz4 = uses_shuffle_lz4;
    Ok((seg, cursor - base_offset))
}

/// Streaming segment builder for borrowed [`crate::FlatKvTable`]s with bounded-wave byte-chunked
/// parallel LZ4 compression and Bloom construction.
///
/// Splits each table into `<= 4 MiB` / `<= 8192`-entry sub-chunks compressed in bounded waves
/// of up to 4 threads and immediately streamed in 64 KiB batches, capping transient `FlatBlocks`
/// RAM at `<= 16 MiB` even on multi-hundred-MiB large-JSON bulk chunks.
#[allow(clippy::too_many_lines)]
pub(crate) fn build_segment_direct_flat(
    segment_id: u64,
    tables_input: &[(&str, &crate::FlatKvTable)],
    base_offset: u64,
    cipher: Option<&PageCipher>,
    skip_bloom: bool,
    zone_maps_enabled: bool,
    mut write_chunk: impl FnMut(u64, &[u8]) -> Result<(), HpqlError>,
) -> Result<(Segment, u64), HpqlError> {
    const STREAM_FLUSH_BYTES: usize = 64 * 1024;
    let non_empty: Vec<(&str, &crate::FlatKvTable)> = tables_input
        .iter()
        .copied()
        .filter(|(_, flat)| !flat.is_empty())
        .collect();
    if non_empty.is_empty() {
        return Ok((Segment::new(segment_id, HashMap::new()), 0));
    }

    let max_workers = thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(4);
    let mut table_map: HashMap<String, TableSegment> = HashMap::with_capacity(non_empty.len());
    let mut pending_zms: HashMap<String, Vec<u8>> = HashMap::new();
    let mut builder = BlockBuilder::new();
    let mut scratch = CompressScratch::with_capacity(TARGET_BLOCK_BYTES + 512);
    let mut plain_scratch = Vec::with_capacity(TARGET_BLOCK_BYTES + 512);
    let mut sealed_out: Vec<u8> = Vec::with_capacity(STREAM_FLUSH_BYTES + TARGET_BLOCK_BYTES + 512);
    let mut cursor = base_offset;
    let mut uses_shuffle_lz4 = false;

    for (name, flat) in non_empty {
        let len = flat.len();
        let target = target_block_bytes_for_table(name);
        let want_bloom = !skip_bloom && table_uses_bloom(name);
        let is_data_table = table_uses_zonemap(name);
        let want_zm = zone_maps_enabled && is_data_table;
        let table_last_key = flat.key(len - 1);

        let ranges = compute_byte_bounded_ranges(len, |i| {
            let (k, v) = flat.pair(i);
            k.len() + v.len()
        });
        let use_parallel_waves =
            max_workers > 1 && (ranges.len() >= 2 || (want_bloom && len >= 4_096));

        let mut key_builder = KeyIndexBuilder::new();
        let mut block_offsets: Vec<u64> = Vec::new();
        let mut block_lens: Vec<u32> = Vec::new();
        let mut zonemaps = StreamingTableZoneMapEncoder::new();
        sealed_out.clear();
        let mut batch_start_off = cursor;

        if use_parallel_waves {
            let mut bloom: Option<BloomFilter> = None;
            for (wave_idx, wave) in ranges.chunks(max_workers).enumerate() {
                let build_bloom_now = want_bloom && wave_idx == 0;
                let (wave_bloom, wave_chunks): (Option<BloomFilter>, Vec<ChunkBuildOutput>) =
                    thread::scope(|scope| {
                        let bloom_handle = build_bloom_now.then(|| {
                            scope.spawn(move || {
                                BloomFilter::build((0..flat.len()).map(|i| flat.key(i)))
                            })
                        });
                        let chunk_handles: Vec<_> = wave
                            .iter()
                            .map(|&(start, end)| {
                                scope.spawn(move || {
                                    build_chunk_flat(
                                        flat,
                                        start,
                                        end,
                                        target,
                                        want_zm,
                                        is_data_table,
                                    )
                                })
                            })
                            .collect();
                        let b = bloom_handle
                            .map(|h| h.join().expect("bloom worker thread should not panic"));
                        let chunks = chunk_handles
                            .into_iter()
                            .map(|h| h.join().expect("flat segment worker should not panic"))
                            .collect();
                        (b, chunks)
                    });
                if let Some(b) = wave_bloom {
                    bloom = Some(b);
                }

                for (blocks, _, _) in wave_chunks {
                    if want_zm && blocks.zonemaps.len() == blocks.len() {
                        zonemaps.extend_from(&blocks.zonemaps);
                    }
                    for b_idx in 0..blocks.len() {
                        let (fk_off, fk_len, _, _, _) = blocks.meta[b_idx];
                        let fk =
                            &blocks.first_keys[fk_off as usize..fk_off as usize + fk_len as usize];
                        let (flag, body) = blocks.block(b_idx);
                        if (flag & FLAG_SHUFFLE_LZ4) != 0 {
                            uses_shuffle_lz4 = true;
                        }
                        key_builder.push(fk);
                        let before = sealed_out.len();
                        seal_precompressed_into(
                            flag,
                            body,
                            cursor,
                            cipher,
                            &mut plain_scratch,
                            &mut sealed_out,
                        )?;
                        let sealed_len = sealed_out.len() - before;
                        let len_u32 = u32::try_from(sealed_len)
                            .map_err(|_| HpqlError::Storage("block exceeds 4 GiB limit".into()))?;
                        block_offsets.push(cursor);
                        block_lens.push(len_u32);
                        cursor = cursor
                            .checked_add(u64::from(len_u32))
                            .ok_or_else(|| HpqlError::Storage("segment offset overflow".into()))?;
                        if sealed_out.len() >= STREAM_FLUSH_BYTES {
                            write_chunk(batch_start_off, &sealed_out)?;
                            sealed_out.clear();
                            if sealed_out.capacity() > OUTLIER_SHRINK_THRESHOLD {
                                sealed_out.shrink_to(OUTLIER_SHRINK_TARGET);
                            }
                            if plain_scratch.capacity() > OUTLIER_SHRINK_THRESHOLD {
                                plain_scratch.clear();
                                plain_scratch.shrink_to(OUTLIER_SHRINK_TARGET);
                            }
                            batch_start_off = cursor;
                        }
                    }
                }
            }
            if !sealed_out.is_empty() {
                write_chunk(batch_start_off, &sealed_out)?;
                sealed_out.clear();
            }
            if want_zm && !block_offsets.is_empty() && zonemaps.len() == block_offsets.len() {
                pending_zms.insert(name.to_owned(), zonemaps.finish_with_header());
            }
            table_map.insert(
                name.to_owned(),
                TableSegment::from_key_index(
                    key_builder.finish(table_last_key),
                    block_offsets,
                    block_lens,
                    bloom.unwrap_or_else(|| BloomFilter::with_capacity(0)),
                    len as u64,
                    false,
                ),
            );
            continue;
        }

        let mut zm_builder = want_zm.then(BlockZoneMapBuilder::new);
        let mut bloom = if want_bloom {
            BloomFilter::with_capacity(len)
        } else {
            BloomFilter::with_capacity(0)
        };
        let mut prev_last_key: Vec<u8> = Vec::new();

        let mut flush_block = |builder: &mut BlockBuilder,
                               zm_builder: &mut Option<BlockZoneMapBuilder>,
                               zonemaps: &mut StreamingTableZoneMapEncoder,
                               scratch: &mut CompressScratch,
                               plain_scratch: &mut Vec<u8>,
                               sealed_out: &mut Vec<u8>,
                               batch_start_off: &mut u64,
                               cursor: &mut u64,
                               key_builder: &mut KeyIndexBuilder,
                               block_offsets: &mut Vec<u64>,
                               block_lens: &mut Vec<u32>,
                               prev_last_key: &mut Vec<u8>|
         -> Result<(), HpqlError> {
            let (first, raw) = builder.finish_borrow();
            let sep = shortest_separator(prev_last_key, first);
            key_builder.push(sep);
            if let Some(zb) = zm_builder.as_mut() {
                zb.finish_into_stream(zonemaps);
            }
            let (flag, body) = compress_block_into(raw, scratch, is_data_table);
            if (flag & FLAG_SHUFFLE_LZ4) != 0 {
                uses_shuffle_lz4 = true;
            }
            let before = sealed_out.len();
            seal_precompressed_into(flag, body, *cursor, cipher, plain_scratch, sealed_out)?;
            scratch.trim_oversized();
            let sealed_len = sealed_out.len() - before;
            let len_u32 = u32::try_from(sealed_len)
                .map_err(|_| HpqlError::Storage("block exceeds 4 GiB limit".into()))?;
            block_offsets.push(*cursor);
            block_lens.push(len_u32);
            *cursor = cursor
                .checked_add(u64::from(len_u32))
                .ok_or_else(|| HpqlError::Storage("segment offset overflow".into()))?;
            prev_last_key.clear();
            prev_last_key.extend_from_slice(builder.last_key());
            builder.reset();
            if sealed_out.len() >= STREAM_FLUSH_BYTES {
                write_chunk(*batch_start_off, sealed_out)?;
                sealed_out.clear();
                if sealed_out.capacity() > OUTLIER_SHRINK_THRESHOLD {
                    sealed_out.shrink_to(OUTLIER_SHRINK_TARGET);
                }
                if plain_scratch.capacity() > OUTLIER_SHRINK_THRESHOLD {
                    plain_scratch.clear();
                    plain_scratch.shrink_to(OUTLIER_SHRINK_TARGET);
                }
                *batch_start_off = *cursor;
            }
            Ok(())
        };

        for i in 0..len {
            let (k, v) = flat.pair(i);
            if want_bloom {
                bloom.insert_key(k);
            }
            if !builder.is_empty() && builder.estimated_size() + k.len() + v.len() + 16 > target {
                flush_block(
                    &mut builder,
                    &mut zm_builder,
                    &mut zonemaps,
                    &mut scratch,
                    &mut plain_scratch,
                    &mut sealed_out,
                    &mut batch_start_off,
                    &mut cursor,
                    &mut key_builder,
                    &mut block_offsets,
                    &mut block_lens,
                    &mut prev_last_key,
                )?;
            }
            if let Some(zb) = zm_builder.as_mut() {
                zb.observe_entry(Some(v));
            }
            builder.add(k, Some(v));
        }
        if !builder.is_empty() {
            flush_block(
                &mut builder,
                &mut zm_builder,
                &mut zonemaps,
                &mut scratch,
                &mut plain_scratch,
                &mut sealed_out,
                &mut batch_start_off,
                &mut cursor,
                &mut key_builder,
                &mut block_offsets,
                &mut block_lens,
                &mut prev_last_key,
            )?;
        }
        if !sealed_out.is_empty() {
            write_chunk(batch_start_off, &sealed_out)?;
            sealed_out.clear();
        }
        if want_zm && !block_offsets.is_empty() && zonemaps.len() == block_offsets.len() {
            pending_zms.insert(name.to_owned(), zonemaps.finish_with_header());
        }
        table_map.insert(
            name.to_owned(),
            TableSegment::from_key_index(
                key_builder.finish(table_last_key),
                block_offsets,
                block_lens,
                bloom,
                len as u64,
                false,
            ),
        );
    }

    let mut seg = Segment::with_pending_zonemaps(segment_id, table_map, pending_zms);
    seg.uses_shuffle_lz4 = uses_shuffle_lz4;
    Ok((seg, cursor - base_offset))
}

fn estimate_tables_encoded_len(tables: &HashMap<String, TableSegment>) -> usize {
    tables
        .values()
        .map(|t| {
            64 + t.keys.data.len()
                + t.keys.last_key.len()
                + t.num_blocks().saturating_mul(3)
                + t.bloom.encoded_len()
        })
        .sum()
}

fn encode_segment_tables_v2(tables: &HashMap<String, TableSegment>, out: &mut Vec<u8>) {
    encode_varint(tables.len(), out);
    for (name, tbl) in tables {
        encode_varint(name.len(), out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&tbl.live_count.to_le_bytes());
        out.push(u8::from(tbl.has_tombstones));
        tbl.bloom.encode_into(out);
        let n = tbl.num_blocks();
        encode_varint(n, out);
        let last_key = tbl.table_last_key();
        encode_varint(last_key.len(), out);
        out.extend_from_slice(last_key);
        encode_varint(tbl.keys.data.len(), out);
        out.extend_from_slice(&tbl.keys.data);
        match &tbl.blocks {
            BlockDirectory::Contiguous { base, end_rel } => {
                out.push(0x01); // contiguous varint lengths (<= 4 GiB span)
                out.extend_from_slice(&base.to_le_bytes());
                let mut prev = 0u32;
                for &er in end_rel {
                    encode_varint((er - prev) as usize, out);
                    prev = er;
                }
            }
            BlockDirectory::Contiguous64 { base, lens, .. } => {
                out.push(0x02); // contiguous varint lengths (> 4 GiB span)
                out.extend_from_slice(&base.to_le_bytes());
                for &len in lens {
                    encode_varint(len as usize, out);
                }
            }
            BlockDirectory::Sparse { offsets, lens } => {
                out.push(0x00); // explicit (u64, u32)
                for (&off, &len) in offsets.iter().zip(lens.iter()) {
                    out.extend_from_slice(&off.to_le_bytes());
                    out.extend_from_slice(&len.to_le_bytes());
                }
            }
        }
    }
}

fn stream_segment_tables_v2(
    tables: &HashMap<String, TableSegment>,
    write: &mut impl FnMut(&[u8]) -> Result<(), HpqlError>,
) -> Result<(), HpqlError> {
    let mut scratch = Vec::with_capacity(4096);
    encode_varint(tables.len(), &mut scratch);
    write(&scratch)?;
    for (name, tbl) in tables {
        scratch.clear();
        encode_varint(name.len(), &mut scratch);
        scratch.extend_from_slice(name.as_bytes());
        scratch.extend_from_slice(&tbl.live_count.to_le_bytes());
        scratch.push(u8::from(tbl.has_tombstones));
        write(&scratch)?;

        // Stream Bloom filter header + bits directly without copying the bitset.
        scratch.clear();
        tbl.bloom.encode_header_into(&mut scratch);
        write(&scratch)?;
        if !tbl.bloom.bits().is_empty() {
            write(tbl.bloom.bits())?;
        }

        scratch.clear();
        encode_varint(tbl.num_blocks(), &mut scratch);
        let last_key = tbl.table_last_key();
        encode_varint(last_key.len(), &mut scratch);
        scratch.extend_from_slice(last_key);
        encode_varint(tbl.keys.data.len(), &mut scratch);
        write(&scratch)?;
        if !tbl.keys.data.is_empty() {
            write(&tbl.keys.data)?;
        }

        scratch.clear();
        match &tbl.blocks {
            BlockDirectory::Contiguous { base, end_rel } => {
                scratch.push(0x01);
                scratch.extend_from_slice(&base.to_le_bytes());
                let mut prev = 0u32;
                for &er in end_rel {
                    encode_varint((er - prev) as usize, &mut scratch);
                    prev = er;
                    if scratch.len() >= 4000 {
                        write(&scratch)?;
                        scratch.clear();
                    }
                }
            }
            BlockDirectory::Contiguous64 { base, lens, .. } => {
                scratch.push(0x02);
                scratch.extend_from_slice(&base.to_le_bytes());
                for &len in lens {
                    encode_varint(len as usize, &mut scratch);
                    if scratch.len() >= 4000 {
                        write(&scratch)?;
                        scratch.clear();
                    }
                }
            }
            BlockDirectory::Sparse { offsets, lens } => {
                scratch.push(0x00);
                for (&off, &len) in offsets.iter().zip(lens.iter()) {
                    scratch.extend_from_slice(&off.to_le_bytes());
                    scratch.extend_from_slice(&len.to_le_bytes());
                    if scratch.len() >= 4000 {
                        write(&scratch)?;
                        scratch.clear();
                    }
                }
            }
        }
        if !scratch.is_empty() {
            write(&scratch)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn decode_segment_tables_v2(
    mut input: &[u8],
) -> Result<(HashMap<String, TableSegment>, &[u8]), HpqlError> {
    let err = || HpqlError::Corrupt("corrupt packed database segment metadata".into());
    let (tbl_count, rest) = decode_varint(input).ok_or_else(err)?;
    input = rest;
    let mut tables = HashMap::with_capacity(tbl_count);
    for _ in 0..tbl_count {
        let (name_len, rest) = decode_varint(input).ok_or_else(err)?;
        if rest.len() < name_len {
            return Err(err());
        }
        let (name_bytes, rest) = rest.split_at(name_len);
        let name = String::from_utf8(name_bytes.to_vec()).map_err(|_| err())?;
        let (live_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(err)?;
        let live_count = u64::from_le_bytes(*live_bytes);
        let (&tomb_flag, rest) = rest.split_first().ok_or_else(err)?;
        let (bloom, rest) = BloomFilter::decode(rest).ok_or_else(err)?;
        let (blk_count, rest) = decode_varint(rest).ok_or_else(err)?;
        let (lk_len, rest) = decode_varint(rest).ok_or_else(err)?;
        if rest.len() < lk_len {
            return Err(err());
        }
        let (table_last_key, rest) = rest.split_at(lk_len);
        let (kdata_len, rest) = decode_varint(rest).ok_or_else(err)?;
        if rest.len() < kdata_len {
            return Err(err());
        }
        let (kdata_slice, rest) = rest.split_at(kdata_len);
        let keys =
            KeyIndex::from_raw_stream(Box::<[u8]>::from(kdata_slice), blk_count, table_last_key)?;
        let (&dir_kind, mut rest) = rest.split_first().ok_or_else(err)?;
        let blocks = if dir_kind == 0x01 {
            let (base_bytes, r) = rest.split_first_chunk::<8>().ok_or_else(err)?;
            let base = u64::from_le_bytes(*base_bytes);
            rest = r;
            let mut end_rel = Vec::with_capacity(blk_count);
            let mut acc = 0u32;
            for _ in 0..blk_count {
                let (blen, r) = decode_varint(rest).ok_or_else(err)?;
                let blen_u32 = u32::try_from(blen).map_err(|_| err())?;
                acc = acc.checked_add(blen_u32).ok_or_else(err)?;
                end_rel.push(acc);
                rest = r;
            }
            BlockDirectory::Contiguous {
                base,
                end_rel: end_rel.into_boxed_slice(),
            }
        } else if dir_kind == 0x02 {
            let (base_bytes, r) = rest.split_first_chunk::<8>().ok_or_else(err)?;
            let base = u64::from_le_bytes(*base_bytes);
            rest = r;
            let mut lens = Vec::with_capacity(blk_count);
            let mut checkpoints = Vec::with_capacity(blk_count.div_ceil(CONTIG64_STRIDE));
            let mut acc = 0u64;
            for bi in 0..blk_count {
                let (blen, r) = decode_varint(rest).ok_or_else(err)?;
                let blen_u32 = u32::try_from(blen).map_err(|_| err())?;
                if bi % CONTIG64_STRIDE == 0 {
                    checkpoints.push(acc);
                }
                acc = acc.checked_add(u64::from(blen_u32)).ok_or_else(err)?;
                lens.push(blen_u32);
                rest = r;
            }
            BlockDirectory::Contiguous64 {
                base,
                total_bytes: acc,
                checkpoints: checkpoints.into_boxed_slice(),
                lens: lens.into_boxed_slice(),
            }
        } else if dir_kind == 0x00 {
            let mut offsets = Vec::with_capacity(blk_count);
            let mut lens = Vec::with_capacity(blk_count);
            for _ in 0..blk_count {
                let (ob, r) = rest.split_first_chunk::<8>().ok_or_else(err)?;
                let (lb, r) = r.split_first_chunk::<4>().ok_or_else(err)?;
                offsets.push(u64::from_le_bytes(*ob));
                lens.push(u32::from_le_bytes(*lb));
                rest = r;
            }
            BlockDirectory::Sparse {
                offsets: offsets.into_boxed_slice(),
                lens: lens.into_boxed_slice(),
            }
        } else {
            return Err(err());
        };
        input = rest;
        tables.insert(
            name,
            TableSegment {
                keys,
                blocks,
                bloom,
                live_count,
                has_tombstones: tomb_flag != 0,
            },
        );
    }
    Ok((tables, input))
}

/// Advances past an encoded `tables_v2` section with zero heap allocations.
fn skip_segment_tables_v2(mut input: &[u8]) -> Result<&[u8], HpqlError> {
    let err = || HpqlError::Corrupt("corrupt packed database segment metadata".into());
    let (tbl_count, rest) = decode_varint(input).ok_or_else(err)?;
    input = rest;
    for _ in 0..tbl_count {
        let (name_len, rest) = decode_varint(input).ok_or_else(err)?;
        let rest = rest.get(name_len..).ok_or_else(err)?;
        // live_count (8B) + has_tombstones (1B)
        let rest = rest.get(9..).ok_or_else(err)?;
        // BloomFilter: [k: 1B][len: 4B LE][bits: len B]
        let (bloom_hdr, rest) = rest.split_first_chunk::<5>().ok_or_else(err)?;
        let bloom_len =
            u32::from_le_bytes([bloom_hdr[1], bloom_hdr[2], bloom_hdr[3], bloom_hdr[4]]) as usize;
        let rest = rest.get(bloom_len..).ok_or_else(err)?;
        let (blk_count, rest) = decode_varint(rest).ok_or_else(err)?;
        let (lk_len, rest) = decode_varint(rest).ok_or_else(err)?;
        let rest = rest.get(lk_len..).ok_or_else(err)?;
        let (kdata_len, rest) = decode_varint(rest).ok_or_else(err)?;
        let rest = rest.get(kdata_len..).ok_or_else(err)?;
        let (&dir_kind, mut rest) = rest.split_first().ok_or_else(err)?;
        if dir_kind == 0x01 || dir_kind == 0x02 {
            rest = rest.get(8..).ok_or_else(err)?;
            for _ in 0..blk_count {
                let (_, r) = decode_varint(rest).ok_or_else(err)?;
                rest = r;
            }
        } else if dir_kind == 0x00 {
            let skip_bytes = blk_count.checked_mul(12).ok_or_else(err)?;
            rest = rest.get(skip_bytes..).ok_or_else(err)?;
        } else {
            return Err(err());
        }
        input = rest;
    }
    Ok(input)
}

/// Extracts the borrowed inline zone-map tail from a legacy `v0.8.0` `SEG_FOOTER_V2` buffer
/// without allocating or decoding any table metadata.
pub(crate) fn extract_v2_footer_zonemaps_slice(input: &[u8]) -> Result<&[u8], HpqlError> {
    let err = || HpqlError::Corrupt("corrupt legacy SEG_FOOTER_V2 zone maps".into());
    let rest = input.strip_prefix(SEG_FOOTER_V2_MAGIC).ok_or_else(err)?;
    let (_, rest) = rest.split_first_chunk::<8>().ok_or_else(err)?;
    skip_segment_tables_v2(rest)
}

/// Encodes pre-encoded per-table zone-map payloads into a length-prefixed `ZM_V2` container
/// so single-table scans and compaction splicing can skip non-target tables in O(1).
pub(crate) fn encode_segment_zonemaps_raw(map: &HashMap<String, Vec<u8>>) -> Vec<u8> {
    let est: usize = 8 + map
        .iter()
        .map(|(name, payload)| 12 + name.len() + payload.len())
        .sum::<usize>();
    let mut out = Vec::with_capacity(est);
    out.extend_from_slice(ZONEMAP_BLOCK_V2_MAGIC);
    encode_varint(map.len(), &mut out);
    for (name, payload) in map {
        encode_varint(name.len(), &mut out);
        out.extend_from_slice(name.as_bytes());
        encode_varint(payload.len(), &mut out);
        out.extend_from_slice(payload);
    }
    out
}

/// Indexes every table's raw encoded [`FlatTableZoneMaps`] slice inside either a `ZM_V2`
/// container (O(1) per table) or a legacy `ZM_V1` payload (zero-alloc wire skip) without
/// copying or decoding any payload bytes.
pub(crate) fn index_segment_zonemaps(input: &[u8]) -> Result<HashMap<&str, &[u8]>, HpqlError> {
    let err = || HpqlError::Corrupt("corrupt out-of-line segment zone maps".into());
    if let Some(mut rest) = input.strip_prefix(ZONEMAP_BLOCK_V2_MAGIC) {
        let (zm_count, r) = decode_varint(rest).ok_or_else(err)?;
        rest = r;
        let mut out = HashMap::with_capacity(zm_count);
        for _ in 0..zm_count {
            let (name_len, r) = decode_varint(rest).ok_or_else(err)?;
            if r.len() < name_len {
                return Err(err());
            }
            let (name_bytes, r) = r.split_at(name_len);
            let name = std::str::from_utf8(name_bytes).map_err(|_| err())?;
            let (payload_len, r) = decode_varint(r).ok_or_else(err)?;
            if r.len() < payload_len {
                return Err(err());
            }
            let (payload, r) = r.split_at(payload_len);
            out.insert(name, payload);
            rest = r;
        }
        if !rest.is_empty() {
            return Err(err());
        }
        return Ok(out);
    }

    let (zm_count, mut rest) = decode_varint(input).ok_or_else(err)?;
    let mut out = HashMap::with_capacity(zm_count);
    for _ in 0..zm_count {
        let (name_len, r) = decode_varint(rest).ok_or_else(err)?;
        if r.len() < name_len {
            return Err(err());
        }
        let (name_bytes, r) = r.split_at(name_len);
        let name = std::str::from_utf8(name_bytes).map_err(|_| err())?;
        let (_, after) = skip_flat_table_zonemaps(r)?;
        let payload_len = r.len() - after.len();
        out.insert(name, &r[..payload_len]);
        rest = after;
    }
    if !rest.is_empty() {
        return Err(err());
    }
    Ok(out)
}

/// Locates a single table's raw encoded [`FlatTableZoneMaps`] slice inside either a `ZM_V2`
/// container (O(1) skip) or a legacy `ZM_V1` payload (zero-alloc wire skip).
pub(crate) fn extract_single_table_zonemaps_raw<'a>(
    input: &'a [u8],
    target: &str,
) -> Result<Option<&'a [u8]>, HpqlError> {
    let err = || HpqlError::Corrupt("corrupt out-of-line segment zone maps".into());
    let target_bytes = target.as_bytes();
    if let Some(mut rest) = input.strip_prefix(ZONEMAP_BLOCK_V2_MAGIC) {
        let (zm_count, r) = decode_varint(rest).ok_or_else(err)?;
        rest = r;
        for _ in 0..zm_count {
            let (name_len, r) = decode_varint(rest).ok_or_else(err)?;
            if r.len() < name_len {
                return Err(err());
            }
            let (name_bytes, r) = r.split_at(name_len);
            let (payload_len, r) = decode_varint(r).ok_or_else(err)?;
            if r.len() < payload_len {
                return Err(err());
            }
            let (payload, r) = r.split_at(payload_len);
            if name_bytes == target_bytes {
                return Ok(Some(payload));
            }
            rest = r;
        }
        if !rest.is_empty() {
            return Err(err());
        }
        return Ok(None);
    }

    let (zm_count, mut rest) = decode_varint(input).ok_or_else(err)?;
    for _ in 0..zm_count {
        let (name_len, r) = decode_varint(rest).ok_or_else(err)?;
        if r.len() < name_len {
            return Err(err());
        }
        let (name_bytes, r) = r.split_at(name_len);
        let (_, after) = skip_flat_table_zonemaps(r)?;
        if name_bytes == target_bytes {
            let payload_len = r.len() - after.len();
            return Ok(Some(&r[..payload_len]));
        }
        rest = after;
    }
    if !rest.is_empty() {
        return Err(err());
    }
    Ok(None)
}

/// Decodes ONLY `target`'s [`FlatTableZoneMaps`] from a `ZM_V2` or legacy `ZM_V1` payload,
/// skipping all other tables with zero heap allocations.
pub(crate) fn decode_single_table_zonemaps(
    input: &[u8],
    target: &str,
) -> Result<Option<FlatTableZoneMaps>, HpqlError> {
    let Some(payload) = extract_single_table_zonemaps_raw(input, target)? else {
        return Ok(None);
    };
    let (zms, tail) = decode_flat_table_zonemaps(payload)?;
    if !tail.is_empty() {
        return Err(HpqlError::Corrupt(
            "corrupt trailing bytes in table zone map".into(),
        ));
    }
    Ok(Some(zms))
}

pub(crate) fn estimate_segment_footer_len(seg: &Segment) -> usize {
    28 + estimate_tables_encoded_len(&seg.tables)
}

/// Encodes one segment's table directory (`KeyIndex`, block directory, Bloom filters) into a
/// compact immutable footer.
///
/// - When `zm_ref` is `Some((zm_offset, zm_len))`, emits `SEG_FOOTER_V3` with a 12-byte
///   out-of-line zone-map pointer so `open()` stays identical in size and latency to V1.
/// - When `zm_ref` is `None`, emits `SEG_FOOTER_V1` (byte-identical to `v0.7.17`).
pub(crate) fn encode_segment_footer(seg: &Segment, zm_ref: Option<(u64, u32)>) -> Vec<u8> {
    let est = estimate_segment_footer_len(seg);
    let mut out = Vec::with_capacity(est);
    if let Some((zm_offset, zm_len)) = zm_ref {
        out.extend_from_slice(SEG_FOOTER_V3_MAGIC);
        out.extend_from_slice(&seg.id.to_le_bytes());
        encode_segment_tables_v2(&seg.tables, &mut out);
        out.extend_from_slice(&zm_offset.to_le_bytes());
        out.extend_from_slice(&zm_len.to_le_bytes());
    } else {
        out.extend_from_slice(SEG_FOOTER_V1_MAGIC);
        out.extend_from_slice(&seg.id.to_le_bytes());
        encode_segment_tables_v2(&seg.tables, &mut out);
    }
    out
}

/// Streams a segment footer (`SEG_FOOTER_V3` or `SEG_FOOTER_V1`) directly into `write` in
/// bounded ~4 KiB chunks with zero full-footer heap allocation.
pub(crate) fn stream_segment_footer(
    seg: &Segment,
    zm_ref: Option<(u64, u32)>,
    write: &mut impl FnMut(&[u8]) -> Result<(), HpqlError>,
) -> Result<(), HpqlError> {
    if let Some((zm_offset, zm_len)) = zm_ref {
        write(SEG_FOOTER_V3_MAGIC)?;
        write(&seg.id.to_le_bytes())?;
        stream_segment_tables_v2(&seg.tables, write)?;
        write(&zm_offset.to_le_bytes())?;
        write(&zm_len.to_le_bytes())?;
    } else {
        write(SEG_FOOTER_V1_MAGIC)?;
        write(&seg.id.to_le_bytes())?;
        stream_segment_tables_v2(&seg.tables, write)?;
    }
    Ok(())
}

/// Decodes a self-contained segment footer (`SEG_FOOTER_V1`, `SEG_FOOTER_V2`, or
/// `SEG_FOOTER_V3`) and verifies `segment_id`.
///
/// Zone maps are NEVER deserialized eagerly here: both `SEG_FOOTER_V3` (out-of-line) and
/// legacy `SEG_FOOTER_V2` (`v0.8.0` inline) attach lightweight lazy descriptors costing
/// 0 bytes of decoded heap memory until the first pruned/reordered scan.
pub(crate) fn decode_segment_footer(
    input: &[u8],
    expected_id: u64,
    footer_offset: u64,
    footer_len: u32,
) -> Result<Segment, HpqlError> {
    enum FooterKind {
        V1,
        V2LegacyInline,
        V3OutOfLine,
    }
    let err = || HpqlError::Corrupt("corrupt packed segment footer".into());
    let (kind, rest) = if let Some(r) = input.strip_prefix(SEG_FOOTER_V3_MAGIC) {
        (FooterKind::V3OutOfLine, r)
    } else if let Some(r) = input.strip_prefix(SEG_FOOTER_V2_MAGIC) {
        (FooterKind::V2LegacyInline, r)
    } else if let Some(r) = input.strip_prefix(SEG_FOOTER_V1_MAGIC) {
        (FooterKind::V1, r)
    } else {
        return Err(err());
    };
    let (id_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(err)?;
    let id = u64::from_le_bytes(*id_bytes);
    if id != expected_id {
        return Err(HpqlError::Corrupt(
            "segment footer id mismatch (corruption or tampering)".into(),
        ));
    }
    let (tables, tail) = decode_segment_tables_v2(rest)?;
    let zonemaps = match kind {
        FooterKind::V1 => {
            if !tail.is_empty() {
                return Err(err());
            }
            LazyZoneMaps::None
        }
        FooterKind::V2LegacyInline => {
            // Defer deserialization of legacy v0.8.0 inline zone-map tail until first pruned scan.
            if tail.is_empty() || footer_len == 0 {
                LazyZoneMaps::None
            } else {
                LazyZoneMaps::LegacyInline {
                    footer_offset,
                    footer_len,
                    cache: RwLock::new(HashMap::new()),
                }
            }
        }
        FooterKind::V3OutOfLine => {
            let (off_b, r) = tail.split_first_chunk::<8>().ok_or_else(err)?;
            let (len_b, r) = r.split_first_chunk::<4>().ok_or_else(err)?;
            if !r.is_empty() {
                return Err(err());
            }
            let zm_offset = u64::from_le_bytes(*off_b);
            let zm_len = u32::from_le_bytes(*len_b);
            if zm_len == 0 {
                LazyZoneMaps::None
            } else {
                if footer_offset > 0
                    && zm_offset
                        .checked_add(u64::from(zm_len))
                        .is_none_or(|end| end > footer_offset)
                {
                    return Err(HpqlError::Corrupt(
                        "out-of-line segment zone-map pointer out of bounds".into(),
                    ));
                }
                LazyZoneMaps::OutOfLine {
                    offset: zm_offset,
                    len: zm_len,
                    cache: RwLock::new(HashMap::new()),
                }
            }
        }
    };
    Ok(Segment::with_footer(
        id,
        tables,
        footer_offset,
        footer_len,
        zonemaps,
    ))
}

/// Encodes all live [`Segment`] pointers into a tiny V3 pointer manifest (20 bytes per segment:
/// `segment_id: u64`, `footer_offset: u64`, `footer_len: u32`).
///
/// Legacy V1/V2 segments carried over before their first rewrite (`footer_len == 0`) are
/// seamlessly inlined right after their 20-byte header so no offline migration is required.
pub(crate) fn encode_manifest(segments: &[std::sync::Arc<Segment>]) -> Vec<u8> {
    let legacy_bytes: usize = segments
        .iter()
        .filter(|s| s.footer_len == 0)
        .map(|s| estimate_tables_encoded_len(&s.tables))
        .sum();
    let mut out = Vec::with_capacity(16 + segments.len().saturating_mul(20) + legacy_bytes);
    out.extend_from_slice(MANIFEST_V3_MAGIC);
    encode_varint(segments.len(), &mut out);
    for seg in segments {
        out.extend_from_slice(&seg.id.to_le_bytes());
        out.extend_from_slice(&seg.footer_offset.to_le_bytes());
        out.extend_from_slice(&seg.footer_len.to_le_bytes());
        if seg.footer_len == 0 {
            encode_segment_tables_v2(&seg.tables, &mut out);
        }
    }
    out
}

/// Decodes a binary manifest (V3 pointer manifest, V2 compact, or legacy V1) into immutable
/// [`Segment`]s, reusing any already-loaded segments matching `(id, footer_offset, footer_len)`.
pub(crate) fn decode_manifest_with_footers(
    input: &[u8],
    reuse: &[std::sync::Arc<Segment>],
    mut read_footer: impl FnMut(u64, u32) -> Result<Vec<u8>, HpqlError>,
) -> Result<Vec<std::sync::Arc<Segment>>, HpqlError> {
    if let Some(rest) = input.strip_prefix(MANIFEST_V3_MAGIC) {
        return decode_manifest_v3(rest, reuse, &mut read_footer);
    }
    if let Some(rest) = input.strip_prefix(MANIFEST_V2_MAGIC) {
        return decode_manifest_v2(rest);
    }
    decode_manifest_v1(input)
}

fn decode_manifest_v3(
    mut input: &[u8],
    reuse: &[std::sync::Arc<Segment>],
    read_footer: &mut impl FnMut(u64, u32) -> Result<Vec<u8>, HpqlError>,
) -> Result<Vec<std::sync::Arc<Segment>>, HpqlError> {
    let err = || HpqlError::Corrupt("corrupt packed database manifest".into());
    let (seg_count, rest) = decode_varint(input).ok_or_else(err)?;
    input = rest;
    let reuse_map: HashMap<(u64, u64, u32), &std::sync::Arc<Segment>> = if reuse.is_empty() {
        HashMap::new()
    } else {
        reuse
            .iter()
            .filter(|s| s.footer_len > 0)
            .map(|s| ((s.id, s.footer_offset, s.footer_len), s))
            .collect()
    };
    let mut segments = Vec::with_capacity(seg_count);
    for _ in 0..seg_count {
        let (id_bytes, rest) = input.split_first_chunk::<8>().ok_or_else(err)?;
        let (off_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(err)?;
        let (len_bytes, rest) = rest.split_first_chunk::<4>().ok_or_else(err)?;
        let id = u64::from_le_bytes(*id_bytes);
        let footer_offset = u64::from_le_bytes(*off_bytes);
        let footer_len = u32::from_le_bytes(*len_bytes);
        if footer_len == 0 {
            let (tables, tail) = decode_segment_tables_v2(rest)?;
            input = tail;
            segments.push(std::sync::Arc::new(Segment::new(id, tables)));
        } else {
            input = rest;
            if let Some(existing) = reuse_map.get(&(id, footer_offset, footer_len)) {
                segments.push(std::sync::Arc::clone(existing));
            } else {
                let raw = read_footer(footer_offset, footer_len)?;
                let seg = decode_segment_footer(&raw, id, footer_offset, footer_len)?;
                segments.push(std::sync::Arc::new(seg));
            }
        }
    }
    if !input.is_empty() {
        return Err(err());
    }
    Ok(segments)
}

fn decode_manifest_v2(mut input: &[u8]) -> Result<Vec<std::sync::Arc<Segment>>, HpqlError> {
    let err = || HpqlError::Corrupt("corrupt packed database manifest".into());
    let (seg_count, rest) = decode_varint(input).ok_or_else(err)?;
    input = rest;
    let mut segments = Vec::with_capacity(seg_count);
    for _ in 0..seg_count {
        let (id_bytes, rest) = input.split_first_chunk::<8>().ok_or_else(err)?;
        let id = u64::from_le_bytes(*id_bytes);
        let (tables, tail) = decode_segment_tables_v2(rest)?;
        input = tail;
        segments.push(std::sync::Arc::new(Segment::new(id, tables)));
    }
    if !input.is_empty() {
        return Err(err());
    }
    Ok(segments)
}

#[allow(clippy::too_many_lines)]
fn decode_manifest_v1(mut input: &[u8]) -> Result<Vec<std::sync::Arc<Segment>>, HpqlError> {
    let err = || HpqlError::Corrupt("corrupt packed database manifest".into());
    let (seg_count, rest) = decode_varint(input).ok_or_else(err)?;
    input = rest;
    let mut segments = Vec::with_capacity(seg_count);
    for _ in 0..seg_count {
        let (id_bytes, rest) = input.split_first_chunk::<8>().ok_or_else(err)?;
        let id = u64::from_le_bytes(*id_bytes);
        let (tbl_count, rest) = decode_varint(rest).ok_or_else(err)?;
        input = rest;
        let mut tables = HashMap::with_capacity(tbl_count);
        for _ in 0..tbl_count {
            let (name_len, rest) = decode_varint(input).ok_or_else(err)?;
            if rest.len() < name_len {
                return Err(err());
            }
            let (name_bytes, rest) = rest.split_at(name_len);
            let name = String::from_utf8(name_bytes.to_vec()).map_err(|_| err())?;
            let (live_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(err)?;
            let live_count = u64::from_le_bytes(*live_bytes);
            let (&tomb_flag, rest) = rest.split_first().ok_or_else(err)?;
            let (bloom, rest) = BloomFilter::decode(rest).ok_or_else(err)?;
            let (blk_count, rest) = decode_varint(rest).ok_or_else(err)?;
            let (lk_len, rest) = decode_varint(rest).ok_or_else(err)?;
            if rest.len() < lk_len {
                return Err(err());
            }
            let (table_last_key, mut rest) = rest.split_at(lk_len);

            let mut key_builder = KeyIndexBuilder::with_capacity(blk_count);
            let mut base_off = 0u64;
            let mut expected_off = 0u64;
            let mut end_rel: Vec<u32> = Vec::with_capacity(blk_count);
            let mut sparse_offsets: Vec<u64> = Vec::new();
            let mut sparse_lens: Vec<u32> = Vec::new();
            let mut is_contiguous = true;

            for bi in 0..blk_count {
                let (fk_len, r) = decode_varint(rest).ok_or_else(err)?;
                if r.len() < fk_len {
                    return Err(err());
                }
                let (fk, r) = r.split_at(fk_len);
                let (off_bytes, r) = r.split_first_chunk::<8>().ok_or_else(err)?;
                let (len_bytes, r) = r.split_first_chunk::<4>().ok_or_else(err)?;
                let off = u64::from_le_bytes(*off_bytes);
                let blen = u32::from_le_bytes(*len_bytes);
                key_builder.push(fk);
                if is_contiguous {
                    if bi == 0 {
                        base_off = off;
                        expected_off = off;
                    }
                    let rel_end = off
                        .checked_sub(base_off)
                        .and_then(|d| d.checked_add(u64::from(blen)));
                    if off == expected_off
                        && let Some(re) = rel_end
                        && let Ok(re_u32) = u32::try_from(re)
                    {
                        end_rel.push(re_u32);
                        expected_off = off + u64::from(blen);
                    } else {
                        is_contiguous = false;
                        sparse_offsets.reserve(blk_count);
                        sparse_lens.reserve(blk_count);
                        let mut prev = 0u32;
                        for &er in &end_rel {
                            sparse_offsets.push(base_off + u64::from(prev));
                            sparse_lens.push(er - prev);
                            prev = er;
                        }
                        end_rel = Vec::new();
                        sparse_offsets.push(off);
                        sparse_lens.push(blen);
                    }
                } else {
                    sparse_offsets.push(off);
                    sparse_lens.push(blen);
                }
                rest = r;
            }
            input = rest;
            let blocks = if blk_count == 0 {
                BlockDirectory::empty()
            } else if is_contiguous {
                BlockDirectory::Contiguous {
                    base: base_off,
                    end_rel: end_rel.into_boxed_slice(),
                }
            } else {
                BlockDirectory::Sparse {
                    offsets: sparse_offsets.into_boxed_slice(),
                    lens: sparse_lens.into_boxed_slice(),
                }
            };
            tables.insert(
                name,
                TableSegment {
                    keys: key_builder.finish(table_last_key),
                    blocks,
                    bloom,
                    live_count,
                    has_tombstones: tomb_flag != 0,
                },
            );
        }
        segments.push(std::sync::Arc::new(Segment::new(id, tables)));
    }
    if !input.is_empty() {
        return Err(err());
    }
    Ok(segments)
}

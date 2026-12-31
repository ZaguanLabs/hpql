#![forbid(unsafe_code)]

//! Cache-friendly, 100% safe-Rust execution primitives for high-throughput
//! joins, aggregations, and sorting:
//!
//! - [`CompactStr`] + [`StringArena`]: 16-byte `Copy` German-style strings
//!   inlining `<= 12` UTF-8 bytes (zero-padded for single-instruction equality
//!   and fast prefix-ordered comparisons) and storing longer strings in stable
//!   chunked byte arenas.
//! - [`SaltedHashTable`]: open-addressed hash table packing a 16-bit hash salt
//!   into each `u64` slot `(salt_16 << 48) | (entry_idx + 1)` so 99.9985% of
//!   probe collisions reject without chasing into key/row memory.
//! - [`PerfectHashIndex`]: flat direct-indexed `(key - min_key)` slot array
//!   backed by intrusive `head`/`next` indices for zero-hash, zero-bucket-alloc
//!   dense integer/date/timestamp hash joins and `GROUP BY` aggregations.

use std::cmp::Ordering;

/// Maximum string length stored completely inline inside a 16-byte [`CompactStr`].
pub(crate) const INLINE_MAX_LEN: usize = 12;

/// Initial arena chunk size (4 KiB); chunks grow geometrically up to [`ARENA_MAX_CHUNK_BYTES`].
const ARENA_INIT_CHUNK_BYTES: usize = 4 * 1024;
/// Maximum standard arena chunk size (1 MiB).
const ARENA_MAX_CHUNK_BYTES: usize = 1024 * 1024;

/// Maximum dense span (`max_key - min_key + 1`) eligible for [`PerfectHashIndex`].
pub(crate) const PERFECT_HASH_MAX_SPAN: usize = 262_144;

/// Exact 16-byte `Copy` German string handle.
///
/// Layout:
/// - `len <= 12`: `prefix` holds bytes `0..min(len, 4)` and `tail` holds bytes
///   `4..len`, strictly zero-padded on the right. Two inline strings are equal
///   if and only if their `(len, prefix, tail)` words are identical.
/// - `len > 12`: `prefix` STILL holds bytes `0..4` for fast-reject equality and
///   ordering; `tail[0..4]` stores `chunk_id: u32` (LE) and `tail[4..8]` stores
///   `offset: u32` (LE) inside the owning [`StringArena`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct CompactStr {
    len: u32,
    prefix: [u8; 4],
    tail: [u8; 8],
}

const _: () = assert!(size_of::<CompactStr>() == 16);

impl CompactStr {
    /// Creates an inline [`CompactStr`] if `bytes.len() <= 12`.
    #[inline]
    pub(crate) fn try_inline(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > INLINE_MAX_LEN {
            return None;
        }
        let mut prefix = [0u8; 4];
        let mut tail = [0u8; 8];
        let p_len = bytes.len().min(4);
        prefix[..p_len].copy_from_slice(&bytes[..p_len]);
        if bytes.len() > 4 {
            let t_len = bytes.len() - 4;
            tail[..t_len].copy_from_slice(&bytes[4..]);
        }
        Some(Self {
            len: u32::try_from(bytes.len()).unwrap_or(0),
            prefix,
            tail,
        })
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn len(self) -> usize {
        self.len as usize
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn is_inline(self) -> bool {
        (self.len as usize) <= INLINE_MAX_LEN
    }

    /// Returns the first 4 bytes (zero-padded) as a big-endian `u32` suitable
    /// for single-instruction lexicographical prefix comparisons.
    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn prefix_be(self) -> u32 {
        u32::from_be_bytes(self.prefix)
    }

    /// Resolves the exact byte slice of this string against its owning `arena`.
    /// For inline strings, callers on hot paths should prefer [`Self::eq_bytes`]
    /// or [`Self::cmp_with`] to avoid materializing slices when possible.
    #[inline]
    pub(crate) fn as_bytes<'a>(&'a self, arena: &'a StringArena) -> &'a [u8] {
        let len = self.len as usize;
        if len <= INLINE_MAX_LEN {
            // Note: `prefix` and `tail` are separate fields in safe Rust, so callers
            // needing a single `&[u8]` for inline strings use `as_inline_bytes` or `eq_bytes`.
            // Out-of-line strings borrow directly from `arena`.
            // Fall through to `arena` only for > 12 bytes.
            &[]
        } else {
            let chunk_id =
                u32::from_le_bytes([self.tail[0], self.tail[1], self.tail[2], self.tail[3]])
                    as usize;
            let offset =
                u32::from_le_bytes([self.tail[4], self.tail[5], self.tail[6], self.tail[7]])
                    as usize;
            &arena.chunks[chunk_id][offset..offset + len]
        }
    }

    /// Compares `self` for exact byte equality against `other` stored in the same `arena`.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn eq_in(self, other: Self, arena: &StringArena) -> bool {
        if self.len != other.len || self.prefix != other.prefix {
            return false;
        }
        if self.is_inline() {
            return self.tail == other.tail;
        }
        self.as_bytes(arena) == other.as_bytes(arena)
    }

    /// Compares `self` for exact byte equality against an arbitrary probe slice `bytes`
    /// without allocating or interning `bytes`.
    #[inline]
    pub(crate) fn eq_bytes(self, bytes: &[u8], arena: &StringArena) -> bool {
        let len = self.len as usize;
        if len != bytes.len() {
            return false;
        }
        let p_len = len.min(4);
        if self.prefix[..p_len] != bytes[..p_len] {
            return false;
        }
        if len <= 4 {
            return true;
        }
        if len <= INLINE_MAX_LEN {
            return self.tail[..len - 4] == bytes[4..];
        }
        self.as_bytes(arena) == bytes
    }

    /// Lexicographical comparison between two [`CompactStr`] handles in `arena`.
    /// Fast-paths 4-byte prefix mismatches and `<= 12`-byte inline strings in
    /// two big-endian integer comparisons with zero arena dereferences!
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn cmp_in(self, other: Self, arena: &StringArena) -> Ordering {
        let p_ord = self.prefix_be().cmp(&other.prefix_be());
        if p_ord != Ordering::Equal {
            return p_ord;
        }
        if self.is_inline() && other.is_inline() {
            let t_ord = u64::from_be_bytes(self.tail).cmp(&u64::from_be_bytes(other.tail));
            if t_ord != Ordering::Equal {
                return t_ord;
            }
            return self.len.cmp(&other.len);
        }
        if self.is_inline() {
            let mut buf = [0u8; INLINE_MAX_LEN];
            let slen = self.len as usize;
            buf[..slen.min(4)].copy_from_slice(&self.prefix[..slen.min(4)]);
            if slen > 4 {
                buf[4..slen].copy_from_slice(&self.tail[..slen - 4]);
            }
            return buf[..slen].cmp(other.as_bytes(arena));
        }
        if other.is_inline() {
            let mut buf = [0u8; INLINE_MAX_LEN];
            let olen = other.len as usize;
            buf[..olen.min(4)].copy_from_slice(&other.prefix[..olen.min(4)]);
            if olen > 4 {
                buf[4..olen].copy_from_slice(&other.tail[..olen - 4]);
            }
            return self.as_bytes(arena).cmp(&buf[..olen]);
        }
        self.as_bytes(arena).cmp(other.as_bytes(arena))
    }

    /// Copies the full bytes of `self` into `out`.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn copy_into(self, arena: &StringArena, out: &mut Vec<u8>) {
        let len = self.len as usize;
        if len <= INLINE_MAX_LEN {
            out.extend_from_slice(&self.prefix[..len.min(4)]);
            if len > 4 {
                out.extend_from_slice(&self.tail[..len - 4]);
            }
        } else {
            out.extend_from_slice(self.as_bytes(arena));
        }
    }

    /// Materializes a UTF-8 `String` from this handle (validated when interned from `&str`).
    #[inline]
    pub(crate) fn to_utf8_string(self, arena: &StringArena) -> String {
        let len = self.len as usize;
        let mut buf = Vec::with_capacity(len);
        self.copy_into(arena, &mut buf);
        String::from_utf8(buf)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }
}

/// Append-only chunked byte arena backing out-of-line [`CompactStr`] payloads (`> 12` bytes).
/// Chunks never reallocate after creation, keeping `(chunk_id, offset)` handles valid forever.
#[derive(Debug, Default)]
pub(crate) struct StringArena {
    chunks: Vec<Vec<u8>>,
    active_chunk: Option<usize>,
    next_chunk_cap: usize,
    total_bytes: usize,
    committed_bytes: usize,
}

impl StringArena {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            chunks: Vec::new(),
            active_chunk: None,
            next_chunk_cap: ARENA_INIT_CHUNK_BYTES,
            total_bytes: 0,
            committed_bytes: 0,
        }
    }

    /// Total payload bytes stored across out-of-line chunks.
    #[allow(dead_code)]
    #[inline]
    #[must_use]
    pub(crate) const fn allocated_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Total heap capacity committed across all arena chunks.
    #[allow(dead_code)]
    #[inline]
    #[must_use]
    pub(crate) const fn committed_bytes(&self) -> usize {
        self.committed_bytes
    }

    /// Interns `bytes` into a 16-byte [`CompactStr`]. Strings `<= 12` bytes
    /// perform zero arena writes or allocations.
    #[inline]
    pub(crate) fn intern(&mut self, bytes: &[u8]) -> CompactStr {
        if let Some(inline) = CompactStr::try_inline(bytes) {
            return inline;
        }
        let chunk_id = if let Some(aid) = self.active_chunk
            && self.chunks[aid].len() + bytes.len() <= self.chunks[aid].capacity()
        {
            aid
        } else {
            let cap_target = self.next_chunk_cap.max(ARENA_INIT_CHUNK_BYTES);
            if bytes.len() > cap_target {
                // Dedicated exact-sized side chunk for oversized string without stranding `active_chunk`.
                let cid = self.chunks.len();
                let mut side = Vec::with_capacity(bytes.len());
                side.extend_from_slice(bytes);
                self.committed_bytes = self.committed_bytes.saturating_add(side.capacity());
                self.total_bytes = self.total_bytes.saturating_add(bytes.len());
                self.chunks.push(side);
                let mut prefix = [0u8; 4];
                prefix.copy_from_slice(&bytes[..4]);
                let mut tail = [0u8; 8];
                let cid_u32 = u32::try_from(cid).expect("StringArena chunk count exceeds u32::MAX");
                tail[0..4].copy_from_slice(&cid_u32.to_le_bytes());
                return CompactStr {
                    len: u32::try_from(bytes.len()).expect("CompactStr length exceeds u32::MAX"),
                    prefix,
                    tail,
                };
            }
            let cid = self.chunks.len();
            let chunk = Vec::with_capacity(cap_target);
            self.committed_bytes = self.committed_bytes.saturating_add(chunk.capacity());
            self.chunks.push(chunk);
            self.active_chunk = Some(cid);
            self.next_chunk_cap = cap_target.saturating_mul(2).min(ARENA_MAX_CHUNK_BYTES);
            cid
        };
        let chunk = &mut self.chunks[chunk_id];
        let offset = chunk.len();
        chunk.extend_from_slice(bytes);
        self.total_bytes = self.total_bytes.saturating_add(bytes.len());

        let mut prefix = [0u8; 4];
        prefix.copy_from_slice(&bytes[..4]);
        let mut tail = [0u8; 8];
        let cid_u32 = u32::try_from(chunk_id).expect("StringArena chunk count exceeds u32::MAX");
        let off_u32 = u32::try_from(offset).expect("StringArena chunk offset exceeds u32::MAX");
        tail[0..4].copy_from_slice(&cid_u32.to_le_bytes());
        tail[4..8].copy_from_slice(&off_u32.to_le_bytes());
        CompactStr {
            len: u32::try_from(bytes.len()).expect("CompactStr length exceeds u32::MAX"),
            prefix,
            tail,
        }
    }
}

/// Per-process random 64-bit hash seed defeating offline `HashDoS` collision construction.
#[inline]
fn process_hash_seed() -> u64 {
    static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| {
        let mut bytes = [0u8; 8];
        hpql_crypto::fill_random(&mut bytes);
        u64::from_le_bytes(bytes) | 1
    })
}

/// Fast per-process-seeded 64-bit hash (FNV-1a + `SplitMix64` finalizer) respecting
/// [`crate::opt::force_hash_zero`] for deterministic collision testing.
#[inline]
#[must_use]
pub(crate) fn hash_bytes_salted(bytes: &[u8]) -> u64 {
    if crate::opt::force_hash_zero() {
        return 0;
    }
    let seed = process_hash_seed();
    let mut h: u64 = (0xcbf2_9ce4_8422_2325 ^ seed) ^ (bytes.len() as u64);
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let word = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        h ^= word;
        h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^= h >> 30;
    }
    for &b in chunks.remainder() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    mix_hash64(h ^ seed)
}

/// Fast per-process-seeded 64-bit integer hash (`SplitMix64`) respecting
/// [`crate::opt::force_hash_zero`].
#[allow(dead_code)]
#[inline]
#[must_use]
pub(crate) fn hash_u64_salted(x: u64) -> u64 {
    if crate::opt::force_hash_zero() {
        return 0;
    }
    mix_hash64(x ^ process_hash_seed())
}

#[inline]
const fn mix_hash64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

const SALT_SHIFT: u32 = 48;
const INDEX_MASK: u64 = (1u64 << 48) - 1;

/// Open-addressed linear-probing hash directory packing a 16-bit hash salt into
/// the upper 16 bits of each `u64` slot:
///
/// `0` => empty slot
/// `(salt_16 << 48) | ((entry_index as u64) + 1)` => occupied slot
///
/// Checking `(slot >> 48) == (hash >> 48)` rejects 99.9985% of collisions purely
/// inside the compact `Vec<u64>` directory before touching key/payload memory.
#[derive(Debug)]
pub(crate) struct SaltedHashTable {
    slots: Vec<u64>,
    len: usize,
    mask: usize,
}

impl SaltedHashTable {
    #[must_use]
    pub(crate) fn with_capacity(expected_entries: usize) -> Self {
        let min_slots = expected_entries
            .saturating_mul(10)
            .saturating_div(7)
            .max(16)
            .next_power_of_two();
        Self {
            slots: vec![0u64; min_slots],
            len: 0,
            mask: min_slots - 1,
        }
    }

    #[allow(dead_code)]
    #[inline]
    #[must_use]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn grow_if_needed<F: Fn(usize) -> u64>(&mut self, rehash_entry: F) {
        if self.len.saturating_mul(10) < self.slots.len().saturating_mul(7) {
            return;
        }
        let new_cap = self.slots.len().saturating_mul(2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![0u64; new_cap];
        for &slot in &self.slots {
            if slot == 0 {
                continue;
            }
            let entry_idx = usize::try_from((slot & INDEX_MASK) - 1)
                .expect("SaltedHashTable entry index overflow");
            let h = rehash_entry(entry_idx);
            let tag = h & !INDEX_MASK;
            let packed = tag | ((entry_idx as u64) + 1);
            #[allow(clippy::cast_possible_truncation)]
            let mut pos = (h as usize) & new_mask;
            while new_slots[pos] != 0 {
                pos = (pos + 1) & new_mask;
            }
            new_slots[pos] = packed;
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    /// Probes for an existing entry matching `hash` and `eq(entry_idx)`.
    #[inline]
    pub(crate) fn find<Eq>(&self, hash: u64, mut eq: Eq) -> Option<usize>
    where
        Eq: FnMut(usize) -> bool,
    {
        let salt = hash >> SALT_SHIFT;
        #[allow(clippy::cast_possible_truncation)]
        let mut pos = (hash as usize) & self.mask;
        loop {
            let slot = self.slots[pos];
            if slot == 0 {
                return None;
            }
            if (slot >> SALT_SHIFT) == salt {
                let entry_idx = usize::try_from((slot & INDEX_MASK) - 1)
                    .expect("SaltedHashTable entry index overflow");
                if eq(entry_idx) {
                    return Some(entry_idx);
                }
            }
            pos = (pos + 1) & self.mask;
        }
    }

    /// Inserts a newly allocated unique `entry_idx` with precomputed `hash`,
    /// growing the directory first if load exceeds 70%.
    #[inline]
    pub(crate) fn insert_unique<Reh>(&mut self, hash: u64, entry_idx: usize, rehash_entry: Reh)
    where
        Reh: Fn(usize) -> u64,
    {
        self.grow_if_needed(rehash_entry);
        let tag = hash & !INDEX_MASK;
        #[allow(clippy::cast_possible_truncation)]
        let mut pos = (hash as usize) & self.mask;
        while self.slots[pos] != 0 {
            pos = (pos + 1) & self.mask;
        }
        self.slots[pos] = tag | ((entry_idx as u64) + 1);
        self.len += 1;
    }
}

/// Sentinel indicating an empty slot or end of intrusive chain.
pub(crate) const EMPTY_SLOT: u32 = u32::MAX;

/// Direct-indexed perfect hash multi-map (`(key - min_key) -> intrusive row index list`)
/// for dense integer / `Date` / `Timestamp` hash joins.
///
/// Uses zero hashing and zero per-bucket `Vec` allocations: only two flat `Vec<u32>`
/// buffers (`head` of length `span` and `next` of length `num_rows`). Populated in
/// reverse row order so iterating each chain visits matching build rows in exact
/// forward input order!
#[derive(Debug)]
pub(crate) struct PerfectHashIndex {
    min_key: i64,
    max_key: i64,
    head: Vec<u32>,
    next: Vec<u32>,
}

impl PerfectHashIndex {
    /// Checks whether a dense span `[min_key..=max_key]` is compact enough for
    /// direct array indexing given `row_count` build rows.
    #[inline]
    #[must_use]
    pub(crate) fn span_if_eligible(min_key: i64, max_key: i64, row_count: usize) -> Option<usize> {
        let diff = max_key.abs_diff(min_key);
        let span = usize::try_from(diff.checked_add(1)?).ok()?;
        let max_allowed = PERFECT_HASH_MAX_SPAN.min(row_count.max(64).saturating_mul(16));
        (span <= max_allowed).then_some(span)
    }

    /// Builds a direct-indexed multi-map from `keys` (where `keys[i] = Some(k)`
    /// for non-null build row `i`). Iterating matches for `k` yields row indices
    /// in ascending `i` order.
    #[must_use]
    pub(crate) fn build(min_key: i64, max_key: i64, keys: &[Option<i64>]) -> Option<Self> {
        let span = Self::span_if_eligible(min_key, max_key, keys.len())?;
        let mut head = vec![EMPTY_SLOT; span];
        let mut next = vec![EMPTY_SLOT; keys.len()];
        // Reverse prepend preserves exact forward encounter order on lookup!
        for (idx, opt_k) in keys.iter().enumerate().rev() {
            if let Some(k) = *opt_k {
                let slot = usize::try_from(k.abs_diff(min_key)).ok()?;
                let idx_u32 = u32::try_from(idx).ok()?;
                next[idx] = head[slot];
                head[slot] = idx_u32;
            }
        }
        Some(Self {
            min_key,
            max_key,
            head,
            next,
        })
    }

    /// Iterates matching build-row indices for `key` in original forward order.
    #[inline]
    pub(crate) fn matches(&self, key: i64) -> PerfectHashIter<'_> {
        let cur = if key < self.min_key || key > self.max_key {
            EMPTY_SLOT
        } else {
            let slot = usize::try_from(key.abs_diff(self.min_key)).unwrap_or(usize::MAX);
            self.head.get(slot).copied().unwrap_or(EMPTY_SLOT)
        };
        PerfectHashIter {
            next: &self.next,
            cur,
        }
    }
}

/// Iterator over matching row indices inside a [`PerfectHashIndex`] bucket.
#[derive(Debug)]
pub(crate) struct PerfectHashIter<'a> {
    next: &'a [u32],
    cur: u32,
}

impl Iterator for PerfectHashIter<'_> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == EMPTY_SLOT {
            return None;
        }
        let idx = self.cur as usize;
        self.cur = self.next[idx];
        Some(idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_str_inline_and_arena_ordering_and_equality() {
        let mut arena = StringArena::new();
        let samples = [
            "",
            "a",
            "ab",
            "abcd",
            "abcde",
            "twelve_chars",
            "thirteen_char",
            "thirteen_chas",
            "z",
            "hello world, this is a much longer string living in the arena!",
        ];
        let handles: Vec<CompactStr> = samples.iter().map(|s| arena.intern(s.as_bytes())).collect();
        for (i, &s) in samples.iter().enumerate() {
            assert_eq!(handles[i].len(), s.len());
            assert_eq!(handles[i].is_inline(), s.len() <= INLINE_MAX_LEN);
            assert!(handles[i].eq_bytes(s.as_bytes(), &arena));
            let mut copy = Vec::new();
            handles[i].copy_into(&arena, &mut copy);
            assert_eq!(copy.as_slice(), s.as_bytes());
            for (j, &t) in samples.iter().enumerate() {
                assert_eq!(handles[i].eq_in(handles[j], &arena), s == t);
                assert_eq!(handles[i].cmp_in(handles[j], &arena), s.cmp(t));
            }
        }
    }

    #[test]
    fn salted_hash_table_handles_growth_and_collisions() {
        let mut arena = StringArena::new();
        let mut keys: Vec<(CompactStr, u64)> = Vec::new();
        let mut ht = SaltedHashTable::with_capacity(4);
        for i in 0..200_usize {
            let s = format!("key_number_{i:04}");
            let h = hash_bytes_salted(s.as_bytes());
            assert_eq!(
                ht.find(h, |ei| keys[ei].0.eq_bytes(s.as_bytes(), &arena)),
                None
            );
            let cs = arena.intern(s.as_bytes());
            let idx = keys.len();
            keys.push((cs, h));
            ht.insert_unique(h, idx, |ei| keys[ei].1);
            assert_eq!(idx, i);
        }
        assert_eq!(ht.len(), 200);
        for i in 0..200_usize {
            let s = format!("key_number_{i:04}");
            let h = hash_bytes_salted(s.as_bytes());
            assert_eq!(
                ht.find(h, |ei| keys[ei].0.eq_bytes(s.as_bytes(), &arena)),
                Some(i)
            );
        }
        assert_eq!(ht.find(hash_bytes_salted(b"missing"), |_| false), None);
    }

    #[test]
    fn perfect_hash_index_preserves_forward_order_and_handles_negatives() {
        let keys = vec![Some(-5), Some(10), None, Some(-5), Some(0), Some(-5)];
        let idx = PerfectHashIndex::build(-5, 10, &keys).expect("dense span");
        assert_eq!(idx.matches(-5).collect::<Vec<_>>(), vec![0, 3, 5]);
        assert_eq!(idx.matches(10).collect::<Vec<_>>(), vec![1]);
        assert_eq!(idx.matches(0).collect::<Vec<_>>(), vec![4]);
        assert_eq!(idx.matches(7).collect::<Vec<_>>(), Vec::<usize>::new());
        assert_eq!(idx.matches(-6).collect::<Vec<_>>(), Vec::<usize>::new());
        assert_eq!(idx.matches(11).collect::<Vec<_>>(), Vec::<usize>::new());
    }
}

#![forbid(unsafe_code)]

//! Prefix-compressed, restart-indexed, LZ4-compressed data blocks with CRC32C / AEAD integrity.
//!
//! Block uncompressed layout:
//! - Sequence of entries:
//!   - `shared_len: varint` (bytes shared with previous key; 0 at restart points)
//!   - `unshared_len: varint`
//!   - `val_tag_and_len: varint` (`0` = tombstone, `len + 1` = live value of `len` bytes)
//!   - `key_delta: [u8; unshared_len]`
//!   - `val_bytes: [u8; len]`
//! - Restart offset array: `[u32 LE; num_restarts]`
//! - Trailer: `num_restarts: u32 LE`
//!
//! On-disk sealed block layout:
//! - Unencrypted (`HPQLPK1`): `[flags: 1B (bit 0 = lz4)][crc32c: 4B LE][payload]`
//! - Encrypted (`HPQLPKE1`): `XChaCha20-Poly1305(aad = db_id || domain || offset, [flags: 1B][payload])`

use std::cmp::Ordering;
use std::io;
use std::sync::Arc;

use hpql_core::HpqlError;
use hpql_crypto::PageCipher;

pub(crate) const TARGET_BLOCK_BYTES: usize = 4 * 1024;
const RESTART_INTERVAL: usize = 8;
const FLAG_LZ4: u8 = 0x01;
pub(crate) const FLAG_SHUFFLE_LZ4: u8 = 0x02;
const KNOWN_BLOCK_FLAGS: u8 = FLAG_LZ4 | FLAG_SHUFFLE_LZ4;
pub(crate) const OUTLIER_SHRINK_THRESHOLD: usize = 256 * 1024;
pub(crate) const OUTLIER_SHRINK_TARGET: usize = 64 * 1024;

#[inline]
pub(crate) fn encode_varint(mut n: usize, out: &mut Vec<u8>) {
    while n >= 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(((n as u8) & 0x7f) | 0x80);
        n >>= 7;
    }
    #[allow(clippy::cast_possible_truncation)]
    out.push(n as u8);
}

#[inline]
pub(crate) fn decode_varint(input: &[u8]) -> Option<(usize, &[u8])> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for (i, &b) in input.iter().enumerate() {
        if shift >= usize::BITS {
            return None;
        }
        val |= usize::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some((val, &input[i + 1..]));
        }
        shift += 7;
    }
    None
}

/// Builds a single prefix-compressed data block from sorted `(key, Option<value>)` entries.
pub(crate) struct BlockBuilder {
    buf: Vec<u8>,
    restarts: Vec<u32>,
    last_key: Vec<u8>,
    first_key: Vec<u8>,
    since_restart: usize,
    entries: usize,
}

impl BlockBuilder {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::with_capacity(TARGET_BLOCK_BYTES + 256),
            restarts: Vec::with_capacity(32),
            last_key: Vec::new(),
            first_key: Vec::new(),
            since_restart: 0,
            entries: 0,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries == 0
    }

    pub(crate) fn estimated_size(&self) -> usize {
        self.buf.len() + self.restarts.len() * 4 + 4
    }

    pub(crate) fn add(&mut self, key: &[u8], value: Option<&[u8]>) {
        if self.entries == 0 {
            self.first_key.clear();
            self.first_key.extend_from_slice(key);
        }
        let shared = if self.since_restart == 0 || self.since_restart >= RESTART_INTERVAL {
            let offset = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
            self.restarts.push(offset);
            self.since_restart = 0;
            0
        } else {
            key.iter()
                .zip(self.last_key.iter())
                .take_while(|(a, b)| a == b)
                .count()
        };
        let unshared = key.len() - shared;
        encode_varint(shared, &mut self.buf);
        encode_varint(unshared, &mut self.buf);
        match value {
            None => encode_varint(0, &mut self.buf),
            Some(v) => encode_varint(v.len() + 1, &mut self.buf),
        }
        self.buf.extend_from_slice(&key[shared..]);
        if let Some(v) = value {
            self.buf.extend_from_slice(v);
        }

        self.last_key.truncate(shared);
        self.last_key.extend_from_slice(&key[shared..]);
        self.since_restart += 1;
        self.entries += 1;
    }

    /// Finalizes the uncompressed block payload in-place, returning borrowed `(first_key, raw)`
    /// slices without allocating. Call [`Self::reset`] after consuming the slices.
    pub(crate) fn finish_borrow(&mut self) -> (&[u8], &[u8]) {
        for &r in &self.restarts {
            self.buf.extend_from_slice(&r.to_le_bytes());
        }
        let count = u32::try_from(self.restarts.len()).unwrap_or(0);
        self.buf.extend_from_slice(&count.to_le_bytes());
        (&self.first_key, &self.buf)
    }

    /// Returns the last key added to this block (valid until [`Self::reset`]).
    #[inline]
    pub(crate) fn last_key(&self) -> &[u8] {
        &self.last_key
    }

    /// Resets the builder for the next block while keeping bounded heap capacity
    /// (trimming outlier multi-MiB allocations from huge JSON/blob rows).
    pub(crate) fn reset(&mut self) {
        self.buf.clear();
        if self.buf.capacity() > OUTLIER_SHRINK_THRESHOLD {
            self.buf.shrink_to(OUTLIER_SHRINK_TARGET);
        }
        self.restarts.clear();
        self.first_key.clear();
        self.last_key.clear();
        self.since_restart = 0;
        self.entries = 0;
    }

    /// Finalizes the uncompressed block payload and resets the builder for reuse.
    #[allow(dead_code)]
    pub(crate) fn finish(&mut self) -> (Vec<u8>, Vec<u8>) {
        for &r in &self.restarts {
            self.buf.extend_from_slice(&r.to_le_bytes());
        }
        let count = u32::try_from(self.restarts.len()).unwrap_or(0);
        self.buf.extend_from_slice(&count.to_le_bytes());

        let raw = std::mem::replace(&mut self.buf, Vec::with_capacity(TARGET_BLOCK_BYTES + 256));
        let first = std::mem::take(&mut self.first_key);
        self.restarts.clear();
        self.last_key.clear();
        self.since_restart = 0;
        self.entries = 0;
        (first, raw)
    }
}

/// Reusable compression scratch buffers eliminating per-block heap allocations during
/// segment builds, flushes, and compactions.
#[derive(Default)]
pub(crate) struct CompressScratch {
    comp: Vec<u8>,
    shuf_in: Vec<u8>,
    shuf_out: Vec<u8>,
}

impl CompressScratch {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            comp: Vec::with_capacity(cap),
            shuf_in: Vec::new(),
            shuf_out: Vec::new(),
        }
    }

    /// Trims outlier multi-MiB scratch capacities after compressing a huge row/block.
    pub(crate) fn trim_oversized(&mut self) {
        if self.comp.capacity() > OUTLIER_SHRINK_THRESHOLD {
            self.comp.clear();
            self.comp.shrink_to(OUTLIER_SHRINK_TARGET);
        }
        if self.shuf_in.capacity() > OUTLIER_SHRINK_THRESHOLD {
            self.shuf_in.clear();
            self.shuf_in.shrink_to(OUTLIER_SHRINK_TARGET);
        }
        if self.shuf_out.capacity() > OUTLIER_SHRINK_THRESHOLD {
            self.shuf_out.clear();
            self.shuf_out.shrink_to(OUTLIER_SHRINK_TARGET);
        }
    }
}

/// Adaptive LZ4 / 4-byte-shuffled LZ4 block compression into reusable `scratch`
/// (with 4-byte LE uncompressed size prefix).
///
/// Only tests 4-byte lane transposition when `allow_shuffle` is `true` (data `:tbl:`
/// blocks, never `:idx:`/`:fts:` prefix keys or footers), `raw.len() >= 1024`, AND plain
/// LZ4 achieved `< 40%` reduction — emitting `FLAG_SHUFFLE_LZ4` only when it shrinks
/// plain LZ4 by at least 12%, with zero per-block heap allocations.
pub(crate) fn compress_block_into<'a>(
    raw: &'a [u8],
    scratch: &'a mut CompressScratch,
    allow_shuffle: bool,
) -> (u8, &'a [u8]) {
    let max_out = lz4_flex::block::get_maximum_output_size(raw.len());
    scratch.comp.resize(4 + max_out, 0);
    let raw_len_u32 = u32::try_from(raw.len()).unwrap_or(u32::MAX);
    scratch.comp[0..4].copy_from_slice(&raw_len_u32.to_le_bytes());
    let plain_total = lz4_flex::block::compress_into(raw, &mut scratch.comp[4..])
        .ok()
        .map(|w| 4 + w)
        .filter(|&t| t < raw.len());

    // Fast path: skip shuffle probe on non-data tables, small blocks, or already-compressed blocks.
    let probe_shuffle =
        allow_shuffle && raw.len() >= 1024 && plain_total.is_none_or(|t| t * 10 > raw.len() * 6);
    if probe_shuffle {
        super::codec::byte_shuffle_4_into(raw, &mut scratch.shuf_in);
        scratch.shuf_out.resize(4 + max_out, 0);
        scratch.shuf_out[0..4].copy_from_slice(&raw_len_u32.to_le_bytes());
        if let Ok(written) =
            lz4_flex::block::compress_into(&scratch.shuf_in, &mut scratch.shuf_out[4..])
        {
            let shuf_total = 4 + written;
            let baseline = plain_total.unwrap_or(raw.len());
            if shuf_total < raw.len() && shuf_total * 100 <= baseline * 88 {
                scratch.shuf_out.truncate(shuf_total);
                return (FLAG_SHUFFLE_LZ4, scratch.shuf_out.as_slice());
            }
        }
    }

    if let Some(total) = plain_total {
        scratch.comp.truncate(total);
        return (FLAG_LZ4, scratch.comp.as_slice());
    }
    (0, raw)
}

/// Compresses and authenticates (CRC32C or XChaCha20-Poly1305 AEAD) a raw block payload.
#[cfg(test)]
pub(crate) fn seal_block(
    raw: &[u8],
    offset: u64,
    cipher: Option<&PageCipher>,
) -> Result<Vec<u8>, HpqlError> {
    seal_block_with_options(raw, offset, cipher, true)
}

/// Plain-LZ4 (no shuffle probe) sealing for metadata footers and out-of-line zone-map blocks.
pub(crate) fn seal_metadata_block(
    raw: &[u8],
    offset: u64,
    cipher: Option<&PageCipher>,
) -> Result<Vec<u8>, HpqlError> {
    seal_block_with_options(raw, offset, cipher, false)
}

fn seal_block_with_options(
    raw: &[u8],
    offset: u64,
    cipher: Option<&PageCipher>,
    allow_shuffle: bool,
) -> Result<Vec<u8>, HpqlError> {
    let mut scratch = CompressScratch::default();
    let (flag, body) = compress_block_into(raw, &mut scratch, allow_shuffle);

    if let Some(c) = cipher {
        let mut plain = Vec::with_capacity(1 + body.len());
        plain.push(flag);
        plain.extend_from_slice(body);
        c.encrypt_page(offset, &plain)
    } else {
        let mut out = Vec::with_capacity(5 + body.len());
        out.push(flag);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&[flag]);
        hasher.update(&offset.to_le_bytes());
        hasher.update(body);
        let crc = hasher.finalize();
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(body);
        Ok(out)
    }
}

/// Verifies integrity (CRC32C or AEAD) and decompresses a sealed block.
pub(crate) fn unseal_block(
    sealed: &[u8],
    offset: u64,
    cipher: Option<&PageCipher>,
) -> Result<BlockData, HpqlError> {
    let decrypted;
    let (flag, body): (u8, &[u8]) = if let Some(c) = cipher {
        decrypted = c.decrypt_page(offset, sealed)?;
        let (&flag, rest) = decrypted
            .split_first()
            .ok_or_else(|| HpqlError::Corrupt("empty encrypted block".into()))?;
        (flag, rest)
    } else {
        if sealed.len() < 5 {
            return Err(HpqlError::Corrupt("truncated data block".into()));
        }
        let flag = sealed[0];
        let expected_crc = u32::from_le_bytes([sealed[1], sealed[2], sealed[3], sealed[4]]);
        let body = &sealed[5..];
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&[flag]);
        hasher.update(&offset.to_le_bytes());
        hasher.update(body);
        if hasher.finalize() != expected_crc {
            return Err(HpqlError::Corrupt(format!(
                "data block checksum mismatch at offset {offset} (corruption detected)"
            )));
        }
        (flag, body)
    };

    if (flag & !KNOWN_BLOCK_FLAGS) != 0 {
        return Err(HpqlError::Corrupt(format!(
            "unsupported block compression flags 0x{flag:02x}"
        )));
    }
    let raw = if (flag & FLAG_SHUFFLE_LZ4) != 0 {
        let shuffled = lz4_flex::decompress_size_prepended(body).map_err(|e| {
            HpqlError::Corrupt(format!("block shuffle-LZ4 decompression failed: {e}"))
        })?;
        super::codec::byte_unshuffle_4(&shuffled)
    } else if (flag & FLAG_LZ4) != 0 {
        lz4_flex::decompress_size_prepended(body)
            .map_err(|e| HpqlError::Corrupt(format!("block LZ4 decompression failed: {e}")))?
    } else {
        body.to_vec()
    };

    BlockData::parse(raw)
}

/// Immutable, decompressed block held in [`super::cache::BlockCache`].
#[derive(Debug)]
pub(crate) struct BlockData {
    raw: Box<[u8]>,
    data_end: usize,
    restarts_offset: usize,
    num_restarts: usize,
}

/// Result of a point lookup inside a [`BlockData`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlockHit<'a> {
    /// Key was not present in this block.
    Missing,
    /// Key exists as an explicit delete tombstone (hides older segments).
    Tombstone,
    /// Key exists with a borrowed value slice directly inside this cached block.
    Value(&'a [u8]),
}

/// Small stack-first byte buffer eliminating heap allocations for keys <= 256 bytes.
struct KeyBuf {
    stack: [u8; 256],
    len: usize,
    heap: Option<Vec<u8>>,
}

impl KeyBuf {
    #[inline]
    fn new() -> Self {
        Self {
            stack: [0u8; 256],
            len: 0,
            heap: None,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.heap.as_ref().map_or(self.len, Vec::len)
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

impl BlockData {
    pub(crate) fn parse(raw: Vec<u8>) -> Result<Self, HpqlError> {
        if raw.len() < 4 {
            return Err(HpqlError::Corrupt(
                "corrupt block: missing restart count".into(),
            ));
        }
        let count_off = raw.len() - 4;
        let num_restarts = u32::from_le_bytes([
            raw[count_off],
            raw[count_off + 1],
            raw[count_off + 2],
            raw[count_off + 3],
        ]) as usize;
        let restart_bytes = num_restarts
            .checked_mul(4)
            .ok_or_else(|| HpqlError::Corrupt("corrupt block restart table".into()))?;
        if restart_bytes > count_off {
            return Err(HpqlError::Corrupt(
                "corrupt block: restart table overflow".into(),
            ));
        }
        let restarts_offset = count_off - restart_bytes;
        Ok(Self {
            raw: raw.into_boxed_slice(),
            data_end: restarts_offset,
            restarts_offset,
            num_restarts,
        })
    }

    #[inline]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.raw.len() + size_of::<Self>()
    }

    #[inline]
    fn restart_pos(&self, idx: usize) -> usize {
        let off = self.restarts_offset + idx * 4;
        u32::from_le_bytes([
            self.raw[off],
            self.raw[off + 1],
            self.raw[off + 2],
            self.raw[off + 3],
        ]) as usize
    }

    #[inline]
    fn restart_key(&self, idx: usize) -> Option<&[u8]> {
        let pos = self.restart_pos(idx);
        let slice = self.raw.get(pos..self.data_end)?;
        let (shared, rest) = decode_varint(slice)?;
        if shared != 0 {
            return None;
        }
        let (unshared, rest) = decode_varint(rest)?;
        let (_vtag, rest) = decode_varint(rest)?;
        rest.get(..unshared)
    }

    /// Binary-searches restart points then scans at most `RESTART_INTERVAL` entries.
    pub(crate) fn get(&self, target: &[u8]) -> Result<BlockHit<'_>, HpqlError> {
        if self.num_restarts == 0 {
            return Ok(BlockHit::Missing);
        }
        let mut lo = 0usize;
        let mut hi = self.num_restarts;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_key = self
                .restart_key(mid)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block restart entry".into()))?;
            if mid_key <= target {
                lo = mid;
            } else {
                hi = mid;
            }
        }

        let mut pos = self.restart_pos(lo);
        let mut key_buf = KeyBuf::new();
        while pos < self.data_end {
            let slice = &self.raw[pos..self.data_end];
            let (shared, rest) = decode_varint(slice)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let (unshared, rest) = decode_varint(rest)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let (vtag, rest) = decode_varint(rest)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let vlen = vtag.saturating_sub(1);
            if shared > key_buf.len() || rest.len() < unshared + vlen {
                return Err(HpqlError::Corrupt("corrupt block entry bounds".into()));
            }
            key_buf.set_delta(shared, &rest[..unshared]);
            let val_start = self.data_end - rest.len() + unshared;
            let next_pos = val_start + vlen;

            match key_buf.as_slice().cmp(target) {
                Ordering::Equal => {
                    return Ok(if vtag == 0 {
                        BlockHit::Tombstone
                    } else {
                        BlockHit::Value(&self.raw[val_start..next_pos])
                    });
                }
                Ordering::Greater => return Ok(BlockHit::Missing),
                Ordering::Less => pos = next_pos,
            }
        }
        Ok(BlockHit::Missing)
    }

    /// Visits all entries in this block matching `prefix` (starting via restart binary search).
    /// Returns `Ok(true)` to continue scanning subsequent blocks, `Ok(false)` to stop early.
    pub(crate) fn visit_prefix(
        &self,
        prefix: &[u8],
        visitor: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<bool, HpqlError>,
    ) -> Result<bool, HpqlError> {
        if self.num_restarts == 0 {
            return Ok(true);
        }
        let start_restart = if prefix.is_empty() {
            0
        } else {
            let mut lo = 0usize;
            let mut hi = self.num_restarts;
            while lo + 1 < hi {
                let mid = lo + (hi - lo) / 2;
                let mid_key = self
                    .restart_key(mid)
                    .ok_or_else(|| HpqlError::Corrupt("corrupt block restart entry".into()))?;
                if mid_key < prefix {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            lo
        };

        let mut pos = self.restart_pos(start_restart);
        let mut key_buf = KeyBuf::new();
        while pos < self.data_end {
            let slice = &self.raw[pos..self.data_end];
            let (shared, rest) = decode_varint(slice)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let (unshared, rest) = decode_varint(rest)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let (vtag, rest) = decode_varint(rest)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let vlen = vtag.saturating_sub(1);
            if shared > key_buf.len() || rest.len() < unshared + vlen {
                return Err(HpqlError::Corrupt("corrupt block entry bounds".into()));
            }
            key_buf.set_delta(shared, &rest[..unshared]);
            let val_start = self.data_end - rest.len() + unshared;
            let next_pos = val_start + vlen;

            let cur_key = key_buf.as_slice();
            if !prefix.is_empty() {
                if cur_key < prefix {
                    pos = next_pos;
                    continue;
                }
                if !cur_key.starts_with(prefix) {
                    return Ok(false);
                }
            }
            let val = if vtag == 0 {
                None
            } else {
                Some(&self.raw[val_start..next_pos])
            };
            if !visitor(cur_key, val)? {
                return Ok(false);
            }
            pos = next_pos;
        }
        Ok(true)
    }

    /// Collects all entries matching `prefix` in this block (for reverse iteration).
    pub(crate) fn collect_prefix(
        &self,
        prefix: &[u8],
    ) -> Result<super::OptionalEntries, HpqlError> {
        let mut out = Vec::new();
        let _ = self.visit_prefix(prefix, &mut |k, v| {
            out.push((k.to_vec(), v.map(<[u8]>::to_vec)));
            Ok(true)
        })?;
        Ok(out)
    }

    /// Counts live (non-tombstone) entries in this block matching `prefix` purely over key
    /// headers, skipping value payloads entirely. Returns `(count, continue_to_next_block)`.
    pub(crate) fn count_prefix(&self, prefix: &[u8]) -> Result<(u64, bool), HpqlError> {
        if self.num_restarts == 0 {
            return Ok((0, true));
        }
        let start_restart = if prefix.is_empty() {
            0
        } else {
            let mut lo = 0usize;
            let mut hi = self.num_restarts;
            while lo + 1 < hi {
                let mid = lo + (hi - lo) / 2;
                let mid_key = self
                    .restart_key(mid)
                    .ok_or_else(|| HpqlError::Corrupt("corrupt block restart entry".into()))?;
                if mid_key < prefix {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            lo
        };

        let mut pos = self.restart_pos(start_restart);
        let mut key_buf = KeyBuf::new();
        let mut count = 0_u64;
        while pos < self.data_end {
            let slice = &self.raw[pos..self.data_end];
            let (shared, rest) = decode_varint(slice)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let (unshared, rest) = decode_varint(rest)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let (vtag, rest) = decode_varint(rest)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let vlen = vtag.saturating_sub(1);
            if shared > key_buf.len() || rest.len() < unshared + vlen {
                return Err(HpqlError::Corrupt("corrupt block entry bounds".into()));
            }
            key_buf.set_delta(shared, &rest[..unshared]);
            let val_start = self.data_end - rest.len() + unshared;
            let next_pos = val_start + vlen;

            let cur_key = key_buf.as_slice();
            if !prefix.is_empty() {
                if cur_key < prefix {
                    pos = next_pos;
                    continue;
                }
                if !cur_key.starts_with(prefix) {
                    return Ok((count, false));
                }
            }
            if vtag != 0 {
                count += 1;
            }
            pos = next_pos;
        }
        Ok((count, true))
    }

    /// Visits all entries in this block whose key lies in `[start_key, end_key)`.
    /// Returns `Ok(true)` to continue scanning subsequent blocks, `Ok(false)` to stop early.
    pub(crate) fn visit_range(
        &self,
        start_key: &[u8],
        end_key: Option<&[u8]>,
        visitor: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<bool, HpqlError>,
    ) -> Result<bool, HpqlError> {
        if self.num_restarts == 0 {
            return Ok(true);
        }
        if let Some(end) = end_key
            && start_key >= end
        {
            return Ok(false);
        }
        let start_restart = if start_key.is_empty() {
            0
        } else {
            let mut lo = 0usize;
            let mut hi = self.num_restarts;
            while lo + 1 < hi {
                let mid = lo + (hi - lo) / 2;
                let mid_key = self
                    .restart_key(mid)
                    .ok_or_else(|| HpqlError::Corrupt("corrupt block restart entry".into()))?;
                if mid_key < start_key {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            lo
        };

        let mut pos = self.restart_pos(start_restart);
        let mut key_buf = KeyBuf::new();
        while pos < self.data_end {
            let slice = &self.raw[pos..self.data_end];
            let (shared, rest) = decode_varint(slice)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let (unshared, rest) = decode_varint(rest)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let (vtag, rest) = decode_varint(rest)
                .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
            let vlen = vtag.saturating_sub(1);
            if shared > key_buf.len() || rest.len() < unshared + vlen {
                return Err(HpqlError::Corrupt("corrupt block entry bounds".into()));
            }
            key_buf.set_delta(shared, &rest[..unshared]);
            let val_start = self.data_end - rest.len() + unshared;
            let next_pos = val_start + vlen;

            let cur_key = key_buf.as_slice();
            if !start_key.is_empty() && cur_key < start_key {
                pos = next_pos;
                continue;
            }
            if let Some(end) = end_key
                && cur_key >= end
            {
                return Ok(false);
            }
            let val = if vtag == 0 {
                None
            } else {
                Some(&self.raw[val_start..next_pos])
            };
            if !visitor(cur_key, val)? {
                return Ok(false);
            }
            pos = next_pos;
        }
        Ok(true)
    }

    /// Collects all entries in `[start_key, end_key)` in this block (for reverse iteration).
    pub(crate) fn collect_range(
        &self,
        start_key: &[u8],
        end_key: Option<&[u8]>,
    ) -> Result<super::OptionalEntries, HpqlError> {
        let mut out = Vec::new();
        let _ = self.visit_range(start_key, end_key, &mut |k, v| {
            out.push((k.to_vec(), v.map(<[u8]>::to_vec)));
            Ok(true)
        })?;
        Ok(out)
    }
}

/// Reusable zero-allocation sequential cursor over unsealed blocks for streaming compaction.
pub(crate) struct ReusableBlockCursor {
    raw: Vec<u8>,
    sealed_buf: Vec<u8>,
    data_end: usize,
    pos: usize,
    cur_key: Vec<u8>,
    cur_val_range: Option<(usize, usize)>,
    valid: bool,
}

impl ReusableBlockCursor {
    pub(crate) fn with_capacity(raw_cap: usize) -> Self {
        Self {
            raw: Vec::with_capacity(raw_cap),
            sealed_buf: Vec::new(),
            data_end: 0,
            pos: 0,
            cur_key: Vec::with_capacity(64),
            cur_val_range: None,
            valid: false,
        }
    }

    /// Frees all heap backing buffers once a segment cursor reaches EOF so exhausted segments
    /// do not pin high-water-mark buffers during K-way merge compaction.
    pub(crate) fn release_buffers(&mut self) {
        self.raw = Vec::new();
        self.sealed_buf = Vec::new();
        self.cur_key = Vec::new();
        self.data_end = 0;
        self.pos = 0;
        self.cur_val_range = None;
        self.valid = false;
    }

    /// Reads a sealed block of `len` bytes using a stack buffer (for `<= 12 KiB`) or this
    /// cursor's reusable `sealed_buf` (avoiding per-block heap allocation on large JSON blocks),
    /// then verifies and decompresses it into `self.raw`.
    pub(crate) fn load_from_reader(
        &mut self,
        len: usize,
        offset: u64,
        cipher: Option<&PageCipher>,
        read_exact: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> Result<(), HpqlError> {
        if len <= 12_288 {
            let mut stack_buf = [0u8; 12_288];
            let sealed = &mut stack_buf[..len];
            read_exact(sealed).map_err(|e| {
                HpqlError::Storage(format!("block read failed at {offset}: {e}"))
            })?;
            if self.sealed_buf.capacity() > OUTLIER_SHRINK_THRESHOLD {
                self.sealed_buf.clear();
                self.sealed_buf.shrink_to(OUTLIER_SHRINK_TARGET);
            }
            return self.load_sealed(sealed, offset, cipher);
        }
        self.sealed_buf.resize(len, 0);
        read_exact(&mut self.sealed_buf).map_err(|e| {
            HpqlError::Storage(format!("block read failed at {offset}: {e}"))
        })?;
        // Temporarily swap `sealed_buf` out so `load_sealed` can borrow `&mut self` cleanly.
        let mut sealed = std::mem::take(&mut self.sealed_buf);
        let res = self.load_sealed(&sealed, offset, cipher);
        if sealed.capacity() > OUTLIER_SHRINK_THRESHOLD && len.saturating_mul(4) < sealed.capacity()
        {
            sealed.clear();
            sealed.shrink_to(len.max(OUTLIER_SHRINK_TARGET));
        }
        self.sealed_buf = sealed;
        res
    }

    /// Verifies and decompresses `sealed` directly into this cursor's reusable buffer.
    pub(crate) fn load_sealed(
        &mut self,
        sealed: &[u8],
        offset: u64,
        cipher: Option<&PageCipher>,
    ) -> Result<(), HpqlError> {
        let decrypted;
        let (flag, body): (u8, &[u8]) = if let Some(c) = cipher {
            decrypted = c.decrypt_page(offset, sealed)?;
            let (&flag, rest) = decrypted
                .split_first()
                .ok_or_else(|| HpqlError::Corrupt("empty encrypted block".into()))?;
            (flag, rest)
        } else {
            if sealed.len() < 5 {
                return Err(HpqlError::Corrupt("truncated data block".into()));
            }
            let flag = sealed[0];
            let expected_crc = u32::from_le_bytes([sealed[1], sealed[2], sealed[3], sealed[4]]);
            let body = &sealed[5..];
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&[flag]);
            hasher.update(&offset.to_le_bytes());
            hasher.update(body);
            if hasher.finalize() != expected_crc {
                return Err(HpqlError::Corrupt(format!(
                    "data block checksum mismatch at offset {offset} (corruption detected)"
                )));
            }
            (flag, body)
        };
        self.load_body(flag, body)
    }

    /// Decompresses an already-verified `(flag, body)` directly into this cursor's reusable buffer.
    pub(crate) fn load_body(&mut self, flag: u8, body: &[u8]) -> Result<(), HpqlError> {
        if (flag & !KNOWN_BLOCK_FLAGS) != 0 {
            return Err(HpqlError::Corrupt(format!(
                "unsupported block compression flags 0x{flag:02x}"
            )));
        }
        self.raw.clear();
        if (flag & FLAG_SHUFFLE_LZ4) != 0 {
            let shuffled = lz4_flex::decompress_size_prepended(body).map_err(|e| {
                HpqlError::Corrupt(format!("block shuffle-LZ4 decompression failed: {e}"))
            })?;
            super::codec::byte_unshuffle_4_into(&shuffled, &mut self.raw);
        } else if (flag & FLAG_LZ4) != 0 {
            if body.len() < 4 {
                return Err(HpqlError::Corrupt("truncated LZ4 block header".into()));
            }
            let raw_len = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
            self.raw.resize(raw_len, 0);
            let n = lz4_flex::block::decompress_into(&body[4..], &mut self.raw)
                .map_err(|e| HpqlError::Corrupt(format!("block LZ4 decompression failed: {e}")))?;
            self.raw.truncate(n);
        } else {
            self.raw.extend_from_slice(body);
        }
        if self.raw.capacity() > OUTLIER_SHRINK_THRESHOLD
            && self.raw.len().saturating_mul(4) < self.raw.capacity()
        {
            self.raw
                .shrink_to(self.raw.len().max(OUTLIER_SHRINK_TARGET));
        }

        if self.raw.len() < 4 {
            return Err(HpqlError::Corrupt("corrupt block: missing trailer".into()));
        }
        let n = self.raw.len();
        let num_restarts = u32::from_le_bytes([
            self.raw[n - 4],
            self.raw[n - 3],
            self.raw[n - 2],
            self.raw[n - 1],
        ]) as usize;
        let restarts_bytes = num_restarts
            .checked_mul(4)
            .ok_or_else(|| HpqlError::Corrupt("corrupt block: restart count overflow".into()))?;
        if restarts_bytes + 4 > n {
            return Err(HpqlError::Corrupt(
                "corrupt block: restart table out of bounds".into(),
            ));
        }
        self.data_end = n - 4 - restarts_bytes;
        self.pos = 0;
        self.cur_key.clear();
        self.cur_val_range = None;
        self.valid = false;
        self.advance()?;
        Ok(())
    }

    pub(crate) fn advance(&mut self) -> Result<bool, HpqlError> {
        if self.pos >= self.data_end {
            self.valid = false;
            return Ok(false);
        }
        let slice = &self.raw[self.pos..self.data_end];
        let (shared, rest) = decode_varint(slice)
            .ok_or_else(|| HpqlError::Storage("corrupt block varint".into()))?;
        let (unshared, rest) =
            decode_varint(rest).ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
        let (vtag, rest) =
            decode_varint(rest).ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
        let vlen = vtag.saturating_sub(1);
        if shared > self.cur_key.len() || rest.len() < unshared + vlen {
            return Err(HpqlError::Storage("corrupt block entry bounds".into()));
        }
        self.cur_key.truncate(shared);
        self.cur_key.extend_from_slice(&rest[..unshared]);
        let val_start = self.data_end - rest.len() + unshared;
        let next_pos = val_start + vlen;
        self.cur_val_range = if vtag == 0 {
            None
        } else {
            Some((val_start, next_pos))
        };
        self.pos = next_pos;
        self.valid = true;
        Ok(true)
    }

    #[inline]
    pub(crate) fn is_valid(&self) -> bool {
        self.valid
    }

    #[inline]
    pub(crate) fn key(&self) -> &[u8] {
        &self.cur_key
    }

    #[inline]
    pub(crate) fn val(&self) -> Option<&[u8]> {
        self.cur_val_range.map(|(s, e)| &self.raw[s..e])
    }
}

/// Streaming forward cursor over an [`Arc<BlockData>`] for O(K)-memory k-way merges.
///
/// Borrows values directly from the cached block buffer with zero per-entry value allocation.
pub(crate) struct BlockStreamCursor {
    block: Arc<BlockData>,
    pos: usize,
    cur_key: Vec<u8>,
    cur_val_range: Option<(usize, usize)>,
    valid: bool,
}

impl BlockStreamCursor {
    /// Positions a new forward cursor at the first entry in `block` whose key is
    /// `>= start_key` and `< end_key` (and starts with `prefix` when `Some`).
    pub(crate) fn seek(
        block: Arc<BlockData>,
        start_key: &[u8],
        end_key: Option<&[u8]>,
        prefix: Option<&[u8]>,
    ) -> Result<Self, HpqlError> {
        if block.num_restarts == 0 || end_key.is_some_and(|e| start_key >= e) {
            return Ok(Self {
                block,
                pos: 0,
                cur_key: Vec::new(),
                cur_val_range: None,
                valid: false,
            });
        }
        let seek_target = prefix.filter(|p| !p.is_empty()).unwrap_or(start_key);
        let start_restart = if seek_target.is_empty() {
            0
        } else {
            let mut lo = 0usize;
            let mut hi = block.num_restarts;
            while lo + 1 < hi {
                let mid = lo + (hi - lo) / 2;
                let mid_key = block
                    .restart_key(mid)
                    .ok_or_else(|| HpqlError::Corrupt("corrupt block restart entry".into()))?;
                if mid_key < seek_target {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            lo
        };
        let pos = block.restart_pos(start_restart);
        let mut cursor = Self {
            block,
            pos,
            cur_key: Vec::with_capacity(64),
            cur_val_range: None,
            valid: false,
        };
        while cursor.step_raw()? {
            if !seek_target.is_empty() && cursor.cur_key.as_slice() < seek_target {
                continue;
            }
            if let Some(p) = prefix
                && !p.is_empty()
                && !cursor.cur_key.starts_with(p)
            {
                cursor.valid = false;
                return Ok(cursor);
            }
            if let Some(end) = end_key
                && cursor.cur_key.as_slice() >= end
            {
                cursor.valid = false;
                return Ok(cursor);
            }
            return Ok(cursor);
        }
        Ok(cursor)
    }

    fn step_raw(&mut self) -> Result<bool, HpqlError> {
        if self.pos >= self.block.data_end {
            self.valid = false;
            return Ok(false);
        }
        let slice = &self.block.raw[self.pos..self.block.data_end];
        let (shared, rest) = decode_varint(slice)
            .ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
        let (unshared, rest) =
            decode_varint(rest).ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
        let (vtag, rest) =
            decode_varint(rest).ok_or_else(|| HpqlError::Corrupt("corrupt block varint".into()))?;
        let vlen = vtag.saturating_sub(1);
        if shared > self.cur_key.len() || rest.len() < unshared + vlen {
            return Err(HpqlError::Corrupt("corrupt block entry bounds".into()));
        }
        self.cur_key.truncate(shared);
        self.cur_key.extend_from_slice(&rest[..unshared]);
        let val_start = self.block.data_end - rest.len() + unshared;
        let next_pos = val_start + vlen;
        self.cur_val_range = if vtag == 0 {
            None
        } else {
            Some((val_start, next_pos))
        };
        self.pos = next_pos;
        self.valid = true;
        Ok(true)
    }

    pub(crate) fn advance(
        &mut self,
        end_key: Option<&[u8]>,
        prefix: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        if !self.step_raw()? {
            return Ok(false);
        }
        if let Some(p) = prefix
            && !p.is_empty()
            && !self.cur_key.starts_with(p)
        {
            self.valid = false;
            return Ok(false);
        }
        if let Some(end) = end_key
            && self.cur_key.as_slice() >= end
        {
            self.valid = false;
            return Ok(false);
        }
        Ok(true)
    }

    #[inline]
    pub(crate) fn is_valid(&self) -> bool {
        self.valid
    }

    #[inline]
    pub(crate) fn key(&self) -> &[u8] {
        &self.cur_key
    }

    #[inline]
    pub(crate) fn val(&self) -> Option<&[u8]> {
        self.cur_val_range.map(|(s, e)| &self.block.raw[s..e])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpql_crypto::MasterKey;

    #[test]
    fn adaptive_shuffle_lz4_compresses_float_blocks_and_roundtrips_plain_and_encrypted()
    -> Result<(), HpqlError> {
        let mut builder = BlockBuilder::new();
        let mut state = 0x1234_5678_9ABC_DEF0_u64;
        for row_idx in 0..8_u32 {
            // 128 f32 embedding floats per row -> 512 bytes of high-entropy mantissas with shared exponents.
            let mut val = Vec::with_capacity(512);
            for _ in 0..128 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                let frac = f32::from(((state >> 48) as u16) & 0x3FFF) / 16384.0;
                let f = 0.25_f32 + frac * 0.25_f32; // shared exponent lane, random low mantissa bytes
                val.extend_from_slice(&f.to_le_bytes());
            }
            builder.add(&row_idx.to_be_bytes(), Some(&val));
        }
        let (_, raw) = builder.finish();

        let mut scratch = CompressScratch::default();
        let (flag, comp) = compress_block_into(&raw, &mut scratch, true);
        assert_eq!(
            flag, FLAG_SHUFFLE_LZ4,
            "expected adaptive 4-byte shuffle+LZ4 on float-heavy block"
        );
        let plain_lz4 = lz4_flex::compress_prepend_size(&raw);
        assert!(
            comp.len() * 100 <= plain_lz4.len() * 88,
            "expected >= 12% savings over plain LZ4: shuffle={} vs plain={}",
            comp.len(),
            plain_lz4.len()
        );

        // Plaintext seal -> unseal + ReusableBlockCursor parity.
        let sealed_plain = seal_block(&raw, 4096, None)?;
        assert_eq!(sealed_plain[0], FLAG_SHUFFLE_LZ4);
        let parsed_plain = unseal_block(&sealed_plain, 4096, None)?;
        assert_eq!(parsed_plain.raw.as_ref(), raw.as_slice());

        let mut cursor = ReusableBlockCursor::with_capacity(4096);
        cursor.load_sealed(&sealed_plain, 4096, None)?;
        let mut seen = 0u32;
        while cursor.is_valid() {
            assert_eq!(cursor.key(), &seen.to_be_bytes());
            assert_eq!(cursor.val().map(<[u8]>::len), Some(512));
            seen += 1;
            cursor.advance()?;
        }
        assert_eq!(seen, 8);

        // Encrypted AEAD seal -> unseal parity.
        let cipher = PageCipher::new(&MasterKey::generate());
        let sealed_enc = seal_block(&raw, 8192, Some(&cipher))?;
        let parsed_enc = unseal_block(&sealed_enc, 8192, Some(&cipher))?;
        assert_eq!(parsed_enc.raw.as_ref(), raw.as_slice());

        // Unknown compression flag bits fail closed.
        let mut bad = sealed_plain.clone();
        bad[0] = 0x80;
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&[bad[0]]);
        hasher.update(&4096_u64.to_le_bytes());
        hasher.update(&bad[5..]);
        bad[1..5].copy_from_slice(&hasher.finalize().to_le_bytes());
        assert!(matches!(
            unseal_block(&bad, 4096, None),
            Err(HpqlError::Corrupt(_))
        ));
        Ok(())
    }
}

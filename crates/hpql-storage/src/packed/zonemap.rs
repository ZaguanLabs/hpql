#![forbid(unsafe_code)]

//! Per-block typed column zone maps ([`FlatTableZoneMaps`], [`BlockZoneMap`]) and
//! [`BlockReorderer`] for pre-decompression block pruning and Top-N early termination in
//! `PackedStorage`.
//!
//! Performance & memory architecture:
//! - [`ColZoneSummary`] is packed into **17 bytes** (`Copy`, zero enum/bool padding),
//!   eliminating per-block `Box<[ColZoneSummary]>` heap fragmentation via a single
//!   contiguous [`FlatTableZoneMaps`] arena.
//! - Zone maps are stored **out-of-line** in `SEG_FOOTER_V3` and loaded lazily via
//!   `OnceLock` only on the first unindexed pruned/reordered scan, costing **0 bytes of
//!   idle RSS** and **0 ms open latency** on strict-index or read-only opens.
//! - Legacy `v0.8.0` `SEG_FOOTER_V2` inline zone-map footers are also decoded lazily on
//!   demand using the exact same wire codec.

use std::cmp::Ordering;

use hpql_core::HpqlError;

use super::block::{decode_varint, encode_varint};

/// Maximum positional columns tracked per block zone map to keep footer metadata compact.
pub const MAX_ZONEMAP_COLS: usize = 32;

const ROW_CODEC_INDEXED_U32: u8 = 0x04;
const ROW_CODEC_INDEXED_U16: u8 = 0x05;

const TAG_NULL: u8 = 0x00;
const TAG_FALSE: u8 = 0x01;
const TAG_TRUE: u8 = 0x02;
const TAG_I32: u8 = 0x03;
const TAG_I64: u8 = 0x04;
const TAG_F64: u8 = 0x05;
const TAG_STR: u8 = 0x06;
const TAG_TIMESTAMP: u8 = 0x09;
const TAG_DATE: u8 = 0x0A;

const FLAG_HAS_NULL: u8 = 0x01;
const FLAG_HAS_NON_NULL: u8 = 0x02;
const FLAG_EXACT_PREFIX: u8 = 0x04;
const FLAG_HAS_NON_ASCII: u8 = 0x08;

const BTAG_EMPTY: u8 = 0;
const BTAG_INT: u8 = 1;
const BTAG_FLOAT: u8 = 2;
const BTAG_STR: u8 = 3;
const BTAG_ANY: u8 = 4;

/// Typed min/max summary bounds for one column across all rows in a data block.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ColZoneBounds {
    /// No non-null values observed yet (all NULLs or empty).
    Empty,
    /// Ordered 64-bit signed integer domain (`I32`, `I64`, `Date`, `Timestamp`, `Bool`).
    Int { min: i64, max: i64 },
    /// Finite IEEE-754 floating-point domain (`F64`).
    Float { min: f64, max: f64 },
    /// Leading 8-byte UTF-8 prefix bounds (zero-padded on the right, compared lexicographically).
    StrPrefix {
        min: [u8; 8],
        max: [u8; 8],
        /// `true` iff every non-null string in this block had byte length `<= 8`.
        exact_prefix: bool,
        /// `true` iff any 8-byte prefix observed in this block contained a byte `>= 0x80`.
        has_non_ascii: bool,
    },
    /// Mixed incompatible types, non-finite float (`NaN`), or untracked column type.
    Any,
}

/// Compact 17-byte packed column-level nullability and min/max summary for one data block.
///
/// Packs all flag bits (`has_null`, `has_non_null`, `exact_prefix`, `has_non_ascii`, and
/// 4-bit bound kind tag) into a single `u8` alongside raw 8-byte `min`/`max` payloads,
/// eliminating enum and bool alignment padding completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColZoneSummary {
    min_raw: [u8; 8],
    max_raw: [u8; 8],
    flags: u8,
}

const _: () = assert!(std::mem::size_of::<ColZoneSummary>() <= 24);

impl ColZoneSummary {
    #[must_use]
    const fn empty() -> Self {
        Self {
            min_raw: [0u8; 8],
            max_raw: [0u8; 8],
            flags: BTAG_EMPTY << 4,
        }
    }

    #[inline]
    #[must_use]
    pub const fn has_null(&self) -> bool {
        (self.flags & FLAG_HAS_NULL) != 0
    }

    #[inline]
    #[must_use]
    pub const fn has_non_null(&self) -> bool {
        (self.flags & FLAG_HAS_NON_NULL) != 0
    }

    #[inline]
    #[must_use]
    const fn btag(&self) -> u8 {
        self.flags >> 4
    }

    #[inline]
    fn set_btag(&mut self, tag: u8) {
        self.flags = (self.flags & 0x0F) | (tag << 4);
    }

    /// Unpacks the typed [`ColZoneBounds`] summary from this compact 17-byte representation.
    #[inline]
    #[must_use]
    pub fn bounds(&self) -> ColZoneBounds {
        match self.btag() {
            BTAG_EMPTY => ColZoneBounds::Empty,
            BTAG_INT => ColZoneBounds::Int {
                min: i64::from_le_bytes(self.min_raw),
                max: i64::from_le_bytes(self.max_raw),
            },
            BTAG_FLOAT => ColZoneBounds::Float {
                min: f64::from_le_bytes(self.min_raw),
                max: f64::from_le_bytes(self.max_raw),
            },
            BTAG_STR => ColZoneBounds::StrPrefix {
                min: self.min_raw,
                max: self.max_raw,
                exact_prefix: (self.flags & FLAG_EXACT_PREFIX) != 0,
                has_non_ascii: (self.flags & FLAG_HAS_NON_ASCII) != 0,
            },
            _ => ColZoneBounds::Any,
        }
    }

    #[inline]
    fn observe_null(&mut self) {
        self.flags |= FLAG_HAS_NULL;
    }

    #[inline]
    fn observe_int(&mut self, v: i64) {
        self.flags |= FLAG_HAS_NON_NULL;
        match self.btag() {
            BTAG_EMPTY => {
                self.set_btag(BTAG_INT);
                let b = v.to_le_bytes();
                self.min_raw = b;
                self.max_raw = b;
            }
            BTAG_INT => {
                let min = i64::from_le_bytes(self.min_raw);
                let max = i64::from_le_bytes(self.max_raw);
                if v < min {
                    self.min_raw = v.to_le_bytes();
                }
                if v > max {
                    self.max_raw = v.to_le_bytes();
                }
            }
            _ => self.set_btag(BTAG_ANY),
        }
    }

    #[inline]
    fn observe_float(&mut self, v: f64) {
        self.flags |= FLAG_HAS_NON_NULL;
        if v.is_nan() {
            self.set_btag(BTAG_ANY);
            return;
        }
        // Normalize -0.0 to +0.0 for deterministic ordering.
        let v = if v == 0.0 { 0.0 } else { v };
        match self.btag() {
            BTAG_EMPTY => {
                self.set_btag(BTAG_FLOAT);
                let b = v.to_le_bytes();
                self.min_raw = b;
                self.max_raw = b;
            }
            BTAG_FLOAT => {
                let min = f64::from_le_bytes(self.min_raw);
                let max = f64::from_le_bytes(self.max_raw);
                if v < min {
                    self.min_raw = v.to_le_bytes();
                }
                if v > max {
                    self.max_raw = v.to_le_bytes();
                }
            }
            _ => self.set_btag(BTAG_ANY),
        }
    }

    #[inline]
    fn observe_str(&mut self, bytes: &[u8]) {
        self.flags |= FLAG_HAS_NON_NULL;
        // O(1): only inspect the first 8 bytes (never scan multi-KB string payloads!).
        let prefix = str_prefix8_lo(bytes);
        let exact = bytes.len() <= 8;
        let non_ascii = !prefix.is_ascii();
        match self.btag() {
            BTAG_EMPTY => {
                self.set_btag(BTAG_STR);
                self.min_raw = prefix;
                self.max_raw = prefix;
                if exact {
                    self.flags |= FLAG_EXACT_PREFIX;
                }
                if non_ascii {
                    self.flags |= FLAG_HAS_NON_ASCII;
                }
            }
            BTAG_STR => {
                if prefix < self.min_raw {
                    self.min_raw = prefix;
                }
                if prefix > self.max_raw {
                    self.max_raw = prefix;
                }
                if !exact {
                    self.flags &= !FLAG_EXACT_PREFIX;
                }
                if non_ascii {
                    self.flags |= FLAG_HAS_NON_ASCII;
                }
            }
            _ => self.set_btag(BTAG_ANY),
        }
    }

    #[inline]
    fn observe_other_non_null(&mut self) {
        self.flags |= FLAG_HAS_NON_NULL;
        self.set_btag(BTAG_ANY);
    }
}

/// Per-block collection of column zone-map summaries (`cols[col_idx]`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockZoneMap {
    /// Positional column summaries. Empty when the block is unprunable (e.g. legacy codec).
    pub cols: Vec<ColZoneSummary>,
}

impl BlockZoneMap {
    /// Empty/unprunable zone map (fail-safe: always yields [`ZoneMapVerdict::Unknown`]).
    #[must_use]
    pub const fn unprunable() -> Self {
        Self { cols: Vec::new() }
    }

    /// Reuses this buffer's heap capacity to mirror `slice` with zero per-block allocations.
    #[inline]
    pub(crate) fn copy_from_slice(&mut self, slice: &[ColZoneSummary]) {
        self.cols.clear();
        self.cols.extend_from_slice(slice);
    }

    #[inline]
    #[must_use]
    pub fn is_prunable(&self) -> bool {
        !self.cols.is_empty()
    }

    #[inline]
    #[must_use]
    pub fn col(&self, idx: usize) -> Option<&ColZoneSummary> {
        self.cols.get(idx)
    }
}

/// Single-allocation flat arena storing per-block [`ColZoneSummary`] entries for one table.
///
/// Eliminates `n_blocks` separate heap allocations and slice headers. When every block in
/// the table has the same column width (the common case), `block_offsets` is empty (0 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatTableZoneMaps {
    num_blocks: usize,
    uniform_cols: u8,
    block_offsets: Box<[u32]>,
    entries: Box<[ColZoneSummary]>,
}

impl FlatTableZoneMaps {
    /// Returns the number of blocks covered by this table zone map.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.num_blocks
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.num_blocks == 0
    }

    /// Total number of packed [`ColZoneSummary`] entries held in the single flat allocation.
    #[inline]
    #[must_use]
    pub fn entries_len(&self) -> usize {
        self.entries.len()
    }

    /// Returns the borrowed column summaries for block `block_idx` with zero allocations.
    #[inline]
    #[must_use]
    pub fn block_cols(&self, block_idx: usize) -> &[ColZoneSummary] {
        if block_idx >= self.num_blocks {
            return &[];
        }
        if self.uniform_cols == u8::MAX {
            let start = self.block_offsets[block_idx] as usize;
            let end = self.block_offsets[block_idx + 1] as usize;
            &self.entries[start..end]
        } else {
            let stride = usize::from(self.uniform_cols);
            let start = block_idx * stride;
            &self.entries[start..start + stride]
        }
    }

    /// Builds a [`FlatTableZoneMaps`] from a slice of [`BlockZoneMap`]s.
    #[must_use]
    pub fn from_blocks(blocks: &[BlockZoneMap]) -> Self {
        let mut builder = FlatTableZoneMapsBuilder::with_capacity(blocks.len());
        for b in blocks {
            builder.push_block_cols(&b.cols);
        }
        builder.finish()
    }
}

/// Zero-fragmentation builder accumulating a table's per-block zone maps into a single
/// contiguous `Vec<ColZoneSummary>`.
#[derive(Debug, Default)]
pub(crate) struct FlatTableZoneMapsBuilder {
    num_blocks: usize,
    uniform_cols: Option<u8>,
    mixed_widths: bool,
    block_offsets: Vec<u32>,
    entries: Vec<ColZoneSummary>,
}

impl FlatTableZoneMapsBuilder {
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub(crate) fn with_capacity(est_blocks: usize) -> Self {
        Self {
            num_blocks: 0,
            uniform_cols: None,
            mixed_widths: false,
            block_offsets: Vec::new(),
            entries: Vec::with_capacity(est_blocks.saturating_mul(8)),
        }
    }

    pub(crate) fn push_block_cols(&mut self, cols: &[ColZoneSummary]) {
        let width_u8 = u8::try_from(cols.len()).unwrap_or(u8::MAX - 1);
        if self.mixed_widths {
            self.entries.extend_from_slice(cols);
            self.block_offsets
                .push(u32::try_from(self.entries.len()).unwrap_or(u32::MAX));
            self.num_blocks += 1;
            return;
        }
        match self.uniform_cols {
            None => {
                self.uniform_cols = Some(width_u8);
            }
            Some(prev) if prev != width_u8 => {
                // Transition lazily to variable-width offsets.
                self.mixed_widths = true;
                self.block_offsets.reserve(self.num_blocks + 2);
                let stride = usize::from(prev);
                for bi in 0..=self.num_blocks {
                    self.block_offsets
                        .push(u32::try_from(bi * stride).unwrap_or(u32::MAX));
                }
                self.entries.extend_from_slice(cols);
                self.block_offsets
                    .push(u32::try_from(self.entries.len()).unwrap_or(u32::MAX));
                self.num_blocks += 1;
                return;
            }
            Some(_) => {}
        }
        self.entries.extend_from_slice(cols);
        self.num_blocks += 1;
    }

    pub(crate) fn finish(self) -> FlatTableZoneMaps {
        if self.mixed_widths {
            FlatTableZoneMaps {
                num_blocks: self.num_blocks,
                uniform_cols: u8::MAX,
                block_offsets: self.block_offsets.into_boxed_slice(),
                entries: self.entries.into_boxed_slice(),
            }
        } else {
            FlatTableZoneMaps {
                num_blocks: self.num_blocks,
                uniform_cols: self.uniform_cols.unwrap_or(0),
                block_offsets: Box::new([]),
                entries: self.entries.into_boxed_slice(),
            }
        }
    }

    /// Encodes accumulated block summaries directly into compact wire bytes and drops the
    /// builder's `ColZoneSummary` arena immediately (avoiding an intermediate
    /// `FlatTableZoneMaps` allocation on write/compaction paths).
    #[cfg(test)]
    pub(crate) fn finish_encoded(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.entries.len().saturating_mul(12));
        encode_varint(self.num_blocks, &mut out);
        for bi in 0..self.num_blocks {
            let cols = if self.mixed_widths {
                let s = self.block_offsets[bi] as usize;
                let e = self.block_offsets[bi + 1] as usize;
                &self.entries[s..e]
            } else {
                let stride = usize::from(self.uniform_cols.unwrap_or(0));
                &self.entries[bi * stride..(bi + 1) * stride]
            };
            encode_block_cols_wire(cols, &mut out);
        }
        out
    }
}

#[inline]
fn encode_block_cols_wire(cols: &[ColZoneSummary], out: &mut Vec<u8>) {
    encode_varint(cols.len(), out);
    for c in cols {
        out.push(c.flags);
        if matches!(c.btag(), BTAG_INT | BTAG_FLOAT | BTAG_STR) {
            out.extend_from_slice(&c.min_raw);
            out.extend_from_slice(&c.max_raw);
        }
    }
}

/// Single-pass wire encoder for per-table zone maps.
///
/// Appends each finished block directly in compact wire format into one `Vec<u8>` without
/// retaining a parallel `Vec<ColZoneSummary>` arena or reallocating in `finish()`, cutting
/// slow-path compaction zone-map RAM in half.
#[derive(Debug, Default)]
pub(crate) struct StreamingTableZoneMapEncoder {
    num_blocks: usize,
    body: Vec<u8>,
}

impl StreamingTableZoneMapEncoder {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.num_blocks
    }

    #[inline]
    pub(crate) fn push_block_cols(&mut self, cols: &[ColZoneSummary]) {
        encode_block_cols_wire(cols, &mut self.body);
        self.num_blocks += 1;
    }

    #[inline]
    pub(crate) fn extend_from(&mut self, other: &Self) {
        if other.num_blocks == 0 {
            return;
        }
        self.body.extend_from_slice(&other.body);
        self.num_blocks += other.num_blocks;
    }

    /// Consumes the encoder and returns `(num_blocks, wire_body)` with zero copies.
    pub(crate) fn finish_parts(self) -> (usize, Vec<u8>) {
        (self.num_blocks, self.body)
    }

    /// Encodes `[varint num_blocks][wire_body]` into a standalone table zone-map payload.
    pub(crate) fn finish_with_header(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + self.body.len());
        encode_varint(self.num_blocks, &mut out);
        out.extend_from_slice(&self.body);
        out
    }
}

/// Streaming builder accumulating per-block column statistics while a data block is populated.
#[derive(Debug, Default)]
pub(crate) struct BlockZoneMapBuilder {
    cols: Vec<ColZoneSummary>,
    invalid: bool,
    observed_any: bool,
}

impl BlockZoneMapBuilder {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn reset(&mut self) {
        self.cols.clear();
        self.invalid = false;
        self.observed_any = false;
    }

    /// Observes one raw row value (or `None` tombstone) being added to the current block.
    #[inline]
    pub(crate) fn observe_entry(&mut self, val: Option<&[u8]>) {
        if self.invalid {
            return;
        }
        let Some(raw) = val else {
            // A tombstone does not introduce live rows, so it never invalidates min/max of live rows.
            return;
        };
        if !self.observe_indexed_row(raw) {
            self.invalid = true;
            self.cols.clear();
        }
    }

    fn observe_indexed_row(&mut self, raw: &[u8]) -> bool {
        if raw.len() < 3 {
            return false;
        }
        let tag = raw[0];
        let is_u16 = if tag == ROW_CODEC_INDEXED_U16 {
            true
        } else if tag == ROW_CODEC_INDEXED_U32 {
            false
        } else {
            return false;
        };
        let num_cols = usize::from(u16::from_le_bytes([raw[1], raw[2]]));
        let stride = if is_u16 { 2 } else { 4 };
        let header_len = 3 + num_cols * stride;
        if header_len > raw.len() {
            return false;
        }
        let tracked = num_cols.min(MAX_ZONEMAP_COLS);
        if self.cols.len() < tracked {
            self.cols.resize(tracked, ColZoneSummary::empty());
        }
        let payload = &raw[header_len..];
        let mut prev_end = 0usize;
        for col_idx in 0..tracked {
            let off_pos = 3 + col_idx * stride;
            let end = if is_u16 {
                usize::from(u16::from_le_bytes([raw[off_pos], raw[off_pos + 1]]))
            } else {
                u32::from_le_bytes([
                    raw[off_pos],
                    raw[off_pos + 1],
                    raw[off_pos + 2],
                    raw[off_pos + 3],
                ]) as usize
            };
            if end < prev_end || end > payload.len() {
                return false;
            }
            let cell = &payload[prev_end..end];
            prev_end = end;
            let Some((&ctag, rest)) = cell.split_first() else {
                return false;
            };
            let summary = &mut self.cols[col_idx];
            match ctag {
                TAG_NULL => summary.observe_null(),
                TAG_FALSE => summary.observe_int(0),
                TAG_TRUE => summary.observe_int(1),
                TAG_I32 | TAG_DATE => {
                    let Ok(arr): Result<[u8; 4], _> = rest.try_into() else {
                        return false;
                    };
                    summary.observe_int(i64::from(i32::from_le_bytes(arr)));
                }
                TAG_I64 | TAG_TIMESTAMP => {
                    let Ok(arr): Result<[u8; 8], _> = rest.try_into() else {
                        return false;
                    };
                    summary.observe_int(i64::from_le_bytes(arr));
                }
                TAG_F64 => {
                    let Ok(arr): Result<[u8; 8], _> = rest.try_into() else {
                        return false;
                    };
                    summary.observe_float(f64::from_le_bytes(arr));
                }
                TAG_STR => summary.observe_str(rest),
                _ => summary.observe_other_non_null(),
            }
        }
        self.observed_any = true;
        true
    }

    /// Encodes the finished block summaries directly into wire bytes in `out` while retaining
    /// `self.cols` capacity (zero per-block heap allocations and zero intermediate arena).
    pub(crate) fn finish_into_stream(&mut self, out: &mut StreamingTableZoneMapEncoder) {
        if self.invalid || !self.observed_any {
            out.push_block_cols(&[]);
        } else {
            out.push_block_cols(&self.cols);
        }
        self.reset();
    }

    #[cfg(test)]
    pub(crate) fn finish_and_reset(&mut self) -> BlockZoneMap {
        let out = if self.invalid || !self.observed_any {
            BlockZoneMap::unprunable()
        } else {
            BlockZoneMap {
                cols: self.cols.clone(),
            }
        };
        self.reset();
        out
    }
}

/// 3-valued block-pruning verdict returned by [`ZonePredicate::eval_block`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneMapVerdict {
    /// Guaranteed no row in the block can satisfy the predicate -> skip block before I/O & LZ4!
    AlwaysFalse,
    /// Every row in the block is guaranteed to satisfy the predicate.
    AlwaysTrue,
    /// Block may contain matching rows -> must read and filter.
    Unknown,
}

/// Sargeable block-level pruning predicate evaluated against [`BlockZoneMap`] or
/// [`FlatTableZoneMaps`].
#[derive(Debug, Clone, PartialEq)]
pub enum ZonePredicate {
    /// `col IS NULL`.
    IsNull { col: usize },
    /// `col IS NOT NULL`.
    IsNotNull { col: usize },
    /// Integer equality (`col = val`).
    IntEq { col: usize, val: i64 },
    /// Integer range (`lo <= col <= hi`, with inclusive/exclusive flags).
    IntRange {
        col: usize,
        /// `(value, inclusive)`
        lo: Option<(i64, bool)>,
        /// `(value, inclusive)`
        hi: Option<(i64, bool)>,
    },
    /// Finite `f64` equality or range.
    FloatRange {
        col: usize,
        /// `(value, inclusive)`
        lo: Option<(f64, bool)>,
        /// `(value, inclusive)`
        hi: Option<(f64, bool)>,
    },
    /// UTF-8 string prefix (`LIKE 'abc%'`, `STARTS_WITH`, or exact equality).
    StrPrefix { col: usize, prefix: Vec<u8> },
    /// UTF-8 lexicographic string range (`col >= lo`, `col <= hi`).
    StrRange {
        col: usize,
        lo: Option<(Vec<u8>, bool)>,
        hi: Option<(Vec<u8>, bool)>,
    },
    /// Conjunction: `AlwaysFalse` if ANY child is `AlwaysFalse`.
    And(Vec<Self>),
    /// Disjunction: `AlwaysFalse` iff ALL children are `AlwaysFalse`.
    Or(Vec<Self>),
}

/// Runtime pruning counters for diagnostics and verification assertions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneStats {
    pub blocks_total: u64,
    pub blocks_skipped: u64,
}

impl ZonePredicate {
    /// Convenience constructor for integer equality (`col = val`).
    #[must_use]
    pub const fn int_eq(col: usize, val: i64) -> Self {
        Self::IntEq { col, val }
    }

    /// Convenience constructor for `f64` equality (`col = val`).
    #[must_use]
    pub const fn float_eq(col: usize, val: f64) -> Self {
        Self::FloatRange {
            col,
            lo: Some((val, true)),
            hi: Some((val, true)),
        }
    }

    /// Convenience constructor for string equality (`col = s`).
    #[must_use]
    pub fn str_eq(col: usize, s: &str) -> Self {
        let bytes = s.as_bytes().to_vec();
        Self::StrRange {
            col,
            lo: Some((bytes.clone(), true)),
            hi: Some((bytes, true)),
        }
    }

    /// Evaluates this predicate against a borrowed block column slice (zero allocations).
    #[must_use]
    pub fn eval_cols(&self, cols: &[ColZoneSummary]) -> ZoneMapVerdict {
        if cols.is_empty() {
            return ZoneMapVerdict::Unknown;
        }
        match self {
            Self::IsNull { col } => {
                let Some(c) = cols.get(*col) else {
                    return ZoneMapVerdict::Unknown;
                };
                if !c.has_null() {
                    ZoneMapVerdict::AlwaysFalse
                } else if !c.has_non_null() {
                    ZoneMapVerdict::AlwaysTrue
                } else {
                    ZoneMapVerdict::Unknown
                }
            }
            Self::IsNotNull { col } => {
                let Some(c) = cols.get(*col) else {
                    return ZoneMapVerdict::Unknown;
                };
                if !c.has_non_null() {
                    ZoneMapVerdict::AlwaysFalse
                } else if !c.has_null() {
                    ZoneMapVerdict::AlwaysTrue
                } else {
                    ZoneMapVerdict::Unknown
                }
            }
            Self::IntEq { col, val } => {
                eval_int_range(cols, *col, Some((*val, true)), Some((*val, true)))
            }
            Self::IntRange { col, lo, hi } => eval_int_range(cols, *col, *lo, *hi),
            Self::FloatRange { col, lo, hi } => eval_float_range(cols, *col, *lo, *hi),
            Self::StrPrefix { col, prefix } => eval_str_prefix(cols, *col, prefix),
            Self::StrRange { col, lo, hi } => eval_str_range(cols, *col, lo.as_ref(), hi.as_ref()),
            Self::And(preds) => {
                if preds.is_empty() {
                    return ZoneMapVerdict::AlwaysTrue;
                }
                let mut all_true = true;
                for p in preds {
                    match p.eval_cols(cols) {
                        ZoneMapVerdict::AlwaysFalse => return ZoneMapVerdict::AlwaysFalse,
                        ZoneMapVerdict::Unknown => all_true = false,
                        ZoneMapVerdict::AlwaysTrue => {}
                    }
                }
                if all_true {
                    ZoneMapVerdict::AlwaysTrue
                } else {
                    ZoneMapVerdict::Unknown
                }
            }
            Self::Or(preds) => {
                if preds.is_empty() {
                    return ZoneMapVerdict::AlwaysFalse;
                }
                let mut all_false = true;
                for p in preds {
                    match p.eval_cols(cols) {
                        ZoneMapVerdict::AlwaysTrue => return ZoneMapVerdict::AlwaysTrue,
                        ZoneMapVerdict::Unknown => all_false = false,
                        ZoneMapVerdict::AlwaysFalse => {}
                    }
                }
                if all_false {
                    ZoneMapVerdict::AlwaysFalse
                } else {
                    ZoneMapVerdict::Unknown
                }
            }
        }
    }

    /// Evaluates this predicate against one block's [`BlockZoneMap`].
    #[must_use]
    pub fn eval_block(&self, zm: &BlockZoneMap) -> ZoneMapVerdict {
        self.eval_cols(&zm.cols)
    }
}

/// Returns the leading 8 bytes of `bytes`, zero-padded on the right.
#[inline]
#[must_use]
pub fn str_prefix8_lo(bytes: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    let n = bytes.len().min(8);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// Returns the leading 8 bytes of `bytes`, `0xFF`-padded on the right (upper bound for prefix match).
#[inline]
#[must_use]
pub fn str_prefix8_hi(bytes: &[u8]) -> [u8; 8] {
    let mut out = [0xFFu8; 8];
    let n = bytes.len().min(8);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

fn eval_int_range(
    cols: &[ColZoneSummary],
    col: usize,
    lo: Option<(i64, bool)>,
    hi: Option<(i64, bool)>,
) -> ZoneMapVerdict {
    let Some(c) = cols.get(col) else {
        return ZoneMapVerdict::Unknown;
    };
    if !c.has_non_null() {
        return ZoneMapVerdict::AlwaysFalse;
    }
    let ColZoneBounds::Int { min, max } = c.bounds() else {
        return ZoneMapVerdict::Unknown;
    };
    if let Some((lo_v, inc)) = lo
        && (max < lo_v || (!inc && max <= lo_v))
    {
        return ZoneMapVerdict::AlwaysFalse;
    }
    if let Some((hi_v, inc)) = hi
        && (min > hi_v || (!inc && min >= hi_v))
    {
        return ZoneMapVerdict::AlwaysFalse;
    }
    if !c.has_null() {
        let lo_ok = lo.is_none_or(|(lo_v, inc)| min > lo_v || (inc && min >= lo_v));
        let hi_ok = hi.is_none_or(|(hi_v, inc)| max < hi_v || (inc && max <= hi_v));
        if lo_ok && hi_ok {
            return ZoneMapVerdict::AlwaysTrue;
        }
    }
    ZoneMapVerdict::Unknown
}

fn eval_float_range(
    cols: &[ColZoneSummary],
    col: usize,
    lo: Option<(f64, bool)>,
    hi: Option<(f64, bool)>,
) -> ZoneMapVerdict {
    let Some(c) = cols.get(col) else {
        return ZoneMapVerdict::Unknown;
    };
    if !c.has_non_null() {
        return ZoneMapVerdict::AlwaysFalse;
    }
    let ColZoneBounds::Float { min, max } = c.bounds() else {
        return ZoneMapVerdict::Unknown;
    };
    if let Some((lo_v, inc)) = lo {
        if lo_v.is_nan() {
            return ZoneMapVerdict::Unknown;
        }
        if max < lo_v || (!inc && max <= lo_v) {
            return ZoneMapVerdict::AlwaysFalse;
        }
    }
    if let Some((hi_v, inc)) = hi {
        if hi_v.is_nan() {
            return ZoneMapVerdict::Unknown;
        }
        if min > hi_v || (!inc && min >= hi_v) {
            return ZoneMapVerdict::AlwaysFalse;
        }
    }
    if !c.has_null() {
        let lo_ok = lo.is_none_or(|(lo_v, inc)| min > lo_v || (inc && min >= lo_v));
        let hi_ok = hi.is_none_or(|(hi_v, inc)| max < hi_v || (inc && max <= hi_v));
        if lo_ok && hi_ok {
            return ZoneMapVerdict::AlwaysTrue;
        }
    }
    ZoneMapVerdict::Unknown
}

fn eval_str_prefix(cols: &[ColZoneSummary], col: usize, prefix: &[u8]) -> ZoneMapVerdict {
    let Some(c) = cols.get(col) else {
        return ZoneMapVerdict::Unknown;
    };
    if !c.has_non_null() {
        return ZoneMapVerdict::AlwaysFalse;
    }
    if prefix.is_empty() {
        return if c.has_null() {
            ZoneMapVerdict::Unknown
        } else {
            ZoneMapVerdict::AlwaysTrue
        };
    }
    let ColZoneBounds::StrPrefix { min, max, .. } = c.bounds() else {
        return ZoneMapVerdict::Unknown;
    };
    let lo_p = str_prefix8_lo(prefix);
    let hi_p = str_prefix8_hi(prefix);
    if max < lo_p || min > hi_p {
        return ZoneMapVerdict::AlwaysFalse;
    }
    ZoneMapVerdict::Unknown
}

fn eval_str_range(
    cols: &[ColZoneSummary],
    col: usize,
    lo: Option<&(Vec<u8>, bool)>,
    hi: Option<&(Vec<u8>, bool)>,
) -> ZoneMapVerdict {
    let Some(c) = cols.get(col) else {
        return ZoneMapVerdict::Unknown;
    };
    if !c.has_non_null() {
        return ZoneMapVerdict::AlwaysFalse;
    }
    let ColZoneBounds::StrPrefix {
        min,
        max,
        exact_prefix,
        ..
    } = c.bounds()
    else {
        return ZoneMapVerdict::Unknown;
    };
    if let Some((lo_bytes, inc)) = lo {
        let lo_p = str_prefix8_lo(lo_bytes);
        if max < lo_p || (!inc && exact_prefix && lo_bytes.len() <= 8 && max <= lo_p) {
            return ZoneMapVerdict::AlwaysFalse;
        }
    }
    if let Some((hi_bytes, inc)) = hi {
        let hi_p = str_prefix8_lo(hi_bytes);
        if min > hi_p || (!inc && exact_prefix && hi_bytes.len() <= 8 && min >= hi_p) {
            return ZoneMapVerdict::AlwaysFalse;
        }
    }
    ZoneMapVerdict::Unknown
}

/// Orders segment blocks by their column zone-map `min` (for `ASC`) or `max` (for `DESC`)
/// so Top-N `ORDER BY col LIMIT k` scans visit the best-ranked blocks first and prune
/// remaining blocks before disk I/O and LZ4 decompression.
#[derive(Debug, Clone, Copy)]
pub struct BlockReorderer;

impl BlockReorderer {
    /// Returns a permutation of `0..zonemaps.len()` ordered by the best possible
    /// `sort_col` value inside each block.
    #[must_use]
    pub fn order_blocks(zonemaps: &[BlockZoneMap], sort_col: usize, desc: bool) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..zonemaps.len()).collect();
        indices.sort_unstable_by(|&a, &b| {
            cmp_block_priority(&zonemaps[a].cols, &zonemaps[b].cols, sort_col, desc)
        });
        indices
    }

    /// Flat zero-allocation variant over [`FlatTableZoneMaps`].
    #[must_use]
    pub fn order_flat(zonemaps: &FlatTableZoneMaps, sort_col: usize, desc: bool) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..zonemaps.len()).collect();
        indices.sort_unstable_by(|&a, &b| {
            cmp_block_priority(
                zonemaps.block_cols(a),
                zonemaps.block_cols(b),
                sort_col,
                desc,
            )
        });
        indices
    }
}

#[derive(Debug, Clone, Copy)]
enum BlockPriorityKey {
    /// Must always visit first (unprunable / mixed types / `Any`).
    UnboundedFirst,
    /// Contains a `NULL` in `ASC` mode (sorts smaller than all non-null values).
    NullFirst,
    /// Ordered 64-bit integer bound (`min` for ASC, `max` for DESC).
    Int(i64),
    /// Ordered finite float bound (`min` for ASC, `max` for DESC).
    Float(f64),
    /// Ordered 8-byte UTF-8 prefix bound (`min` for ASC, `max` for DESC).
    Str([u8; 8]),
    /// All-NULL block in `DESC` mode (sorts last).
    NullLast,
}

fn block_priority_key(cols: &[ColZoneSummary], sort_col: usize, desc: bool) -> BlockPriorityKey {
    let Some(c) = cols.get(sort_col) else {
        return BlockPriorityKey::UnboundedFirst;
    };
    if !desc && c.has_null() {
        return BlockPriorityKey::NullFirst;
    }
    if !c.has_non_null() {
        return if desc {
            BlockPriorityKey::NullLast
        } else {
            BlockPriorityKey::NullFirst
        };
    }
    match c.bounds() {
        ColZoneBounds::Int { min, max } => BlockPriorityKey::Int(if desc { max } else { min }),
        ColZoneBounds::Float { min, max } => BlockPriorityKey::Float(if desc { max } else { min }),
        ColZoneBounds::StrPrefix { min, max, .. } => {
            BlockPriorityKey::Str(if desc { max } else { min })
        }
        ColZoneBounds::Empty => {
            if desc {
                BlockPriorityKey::NullLast
            } else {
                BlockPriorityKey::NullFirst
            }
        }
        ColZoneBounds::Any => BlockPriorityKey::UnboundedFirst,
    }
}

fn priority_rank(k: BlockPriorityKey) -> u8 {
    match k {
        BlockPriorityKey::UnboundedFirst => 0,
        BlockPriorityKey::NullFirst => 1,
        BlockPriorityKey::Int(_) | BlockPriorityKey::Float(_) | BlockPriorityKey::Str(_) => 2,
        BlockPriorityKey::NullLast => 3,
    }
}

fn cmp_block_priority(
    a: &[ColZoneSummary],
    b: &[ColZoneSummary],
    sort_col: usize,
    desc: bool,
) -> Ordering {
    let ka = block_priority_key(a, sort_col, desc);
    let kb = block_priority_key(b, sort_col, desc);
    let ra = priority_rank(ka);
    let rb = priority_rank(kb);
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (ka, kb) {
        (BlockPriorityKey::Int(x), BlockPriorityKey::Int(y)) => {
            if desc {
                y.cmp(&x)
            } else {
                x.cmp(&y)
            }
        }
        (BlockPriorityKey::Float(x), BlockPriorityKey::Float(y)) => {
            if desc {
                y.total_cmp(&x)
            } else {
                x.total_cmp(&y)
            }
        }
        (BlockPriorityKey::Str(x), BlockPriorityKey::Str(y)) => {
            if desc {
                y.cmp(&x)
            } else {
                x.cmp(&y)
            }
        }
        _ => Ordering::Equal,
    }
}

// ---------------------------------------------------------------------------
// Wire-compatible compact binary codec for SEG_FOOTER_V2 & SEG_FOOTER_V3
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) fn encode_flat_table_zonemaps(zonemaps: &FlatTableZoneMaps, out: &mut Vec<u8>) {
    encode_varint(zonemaps.len(), out);
    for bi in 0..zonemaps.len() {
        let cols = zonemaps.block_cols(bi);
        encode_varint(cols.len(), out);
        for c in cols {
            out.push(c.flags);
            if matches!(c.btag(), BTAG_INT | BTAG_FLOAT | BTAG_STR) {
                out.extend_from_slice(&c.min_raw);
                out.extend_from_slice(&c.max_raw);
            }
        }
    }
}

/// Validates and advances past one encoded [`FlatTableZoneMaps`] payload with zero heap
/// allocations, returning `(n_blocks, remaining_slice)`.
pub(crate) fn skip_flat_table_zonemaps(input: &[u8]) -> Result<(usize, &[u8]), HpqlError> {
    let err = || HpqlError::Corrupt("corrupt segment block zone maps".into());
    let (n_blocks, mut rest) = decode_varint(input).ok_or_else(err)?;
    for _ in 0..n_blocks {
        let (n_cols, r) = decode_varint(rest).ok_or_else(err)?;
        rest = r;
        for _ in 0..n_cols {
            let (&hdr, r) = rest.split_first().ok_or_else(err)?;
            rest = match hdr >> 4 {
                BTAG_EMPTY | BTAG_ANY => r,
                BTAG_INT | BTAG_FLOAT | BTAG_STR => {
                    if r.len() < 16 {
                        return Err(err());
                    }
                    &r[16..]
                }
                _ => return Err(err()),
            };
        }
    }
    Ok((n_blocks, rest))
}

pub(crate) fn decode_flat_table_zonemaps(
    input: &[u8],
) -> Result<(FlatTableZoneMaps, &[u8]), HpqlError> {
    let err = || HpqlError::Corrupt("corrupt segment block zone maps".into());
    let (n_blocks, mut rest) = decode_varint(input).ok_or_else(err)?;
    let mut builder = FlatTableZoneMapsBuilder::with_capacity(n_blocks.min(rest.len()));
    let mut row_cols: Vec<ColZoneSummary> = Vec::with_capacity(MAX_ZONEMAP_COLS);
    for _ in 0..n_blocks {
        let (n_cols, r) = decode_varint(rest).ok_or_else(err)?;
        rest = r;
        row_cols.clear();
        for _ in 0..n_cols {
            let (&hdr, r) = rest.split_first().ok_or_else(err)?;
            rest = r;
            let btag = hdr >> 4;
            let summary = match btag {
                BTAG_EMPTY | BTAG_ANY => ColZoneSummary {
                    min_raw: [0u8; 8],
                    max_raw: [0u8; 8],
                    flags: hdr,
                },
                BTAG_INT | BTAG_FLOAT | BTAG_STR => {
                    let (min_b, r) = rest.split_first_chunk::<8>().ok_or_else(err)?;
                    let (max_b, r) = r.split_first_chunk::<8>().ok_or_else(err)?;
                    rest = r;
                    ColZoneSummary {
                        min_raw: *min_b,
                        max_raw: *max_b,
                        flags: hdr,
                    }
                }
                _ => return Err(err()),
            };
            row_cols.push(summary);
        }
        builder.push_block_cols(&row_cols);
    }
    Ok((builder.finish(), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_test_row_u16(id: i64, name: Option<&str>, score: Option<f64>) -> Vec<u8> {
        let mut out = vec![ROW_CODEC_INDEXED_U16, 3, 0, 0, 0, 0, 0, 0, 0];
        let base = out.len();
        out.push(TAG_I64);
        out.extend_from_slice(&id.to_le_bytes());
        let e0 = u16::try_from(out.len() - base).unwrap();
        match name {
            Some(s) => {
                out.push(TAG_STR);
                out.extend_from_slice(s.as_bytes());
            }
            None => out.push(TAG_NULL),
        }
        let e1 = u16::try_from(out.len() - base).unwrap();
        match score {
            Some(f) => {
                out.push(TAG_F64);
                out.extend_from_slice(&f.to_le_bytes());
            }
            None => out.push(TAG_NULL),
        }
        let e2 = u16::try_from(out.len() - base).unwrap();
        out[3..5].copy_from_slice(&e0.to_le_bytes());
        out[5..7].copy_from_slice(&e1.to_le_bytes());
        out[7..9].copy_from_slice(&e2.to_le_bytes());
        out
    }

    #[test]
    fn zonemap_builder_verdicts_reorderer_and_roundtrip() -> Result<(), HpqlError> {
        assert!(
            std::mem::size_of::<ColZoneSummary>() <= 24,
            "ColZoneSummary must stay <= 24 bytes, got {}",
            std::mem::size_of::<ColZoneSummary>()
        );
        let mut b = BlockZoneMapBuilder::new();
        b.observe_entry(Some(&encode_test_row_u16(10, Some("alice"), Some(1.5))));
        b.observe_entry(Some(&encode_test_row_u16(20, Some("bob"), Some(2.5))));
        let zm0 = b.finish_and_reset();

        b.observe_entry(Some(&encode_test_row_u16(100, Some("zoe"), None)));
        b.observe_entry(Some(&encode_test_row_u16(200, None, Some(9.5))));
        let zm1 = b.finish_and_reset();

        assert_eq!(
            ZonePredicate::int_eq(0, 50).eval_block(&zm0),
            ZoneMapVerdict::AlwaysFalse
        );
        assert_eq!(
            ZonePredicate::int_eq(0, 15).eval_block(&zm0),
            ZoneMapVerdict::Unknown
        );
        assert_eq!(
            ZonePredicate::IntRange {
                col: 0,
                lo: Some((5, true)),
                hi: Some((25, true)),
            }
            .eval_block(&zm0),
            ZoneMapVerdict::AlwaysTrue
        );
        assert_eq!(
            ZonePredicate::StrPrefix {
                col: 1,
                prefix: b"char".to_vec(),
            }
            .eval_block(&zm0),
            ZoneMapVerdict::AlwaysFalse
        );
        assert_eq!(
            ZonePredicate::IsNull { col: 1 }.eval_block(&zm0),
            ZoneMapVerdict::AlwaysFalse
        );
        assert_eq!(
            ZonePredicate::IsNull { col: 1 }.eval_block(&zm1),
            ZoneMapVerdict::Unknown
        );
        assert_eq!(
            ZonePredicate::IsNotNull { col: 1 }.eval_block(&zm0),
            ZoneMapVerdict::AlwaysTrue
        );

        let maps = [zm0, zm1];
        assert_eq!(BlockReorderer::order_blocks(&maps, 0, false), vec![0, 1]);
        assert_eq!(BlockReorderer::order_blocks(&maps, 0, true), vec![1, 0]);
        // Column 2 has NULL in block 1 -> ASC visits block 1 first (NULL smallest); DESC visits block 1 first (max 9.5).
        assert_eq!(BlockReorderer::order_blocks(&maps, 2, false), vec![1, 0]);
        assert_eq!(BlockReorderer::order_blocks(&maps, 2, true), vec![1, 0]);

        let flat = FlatTableZoneMaps::from_blocks(&maps);
        assert_eq!(flat.len(), 2);
        assert_eq!(flat.entries_len(), 6);
        assert_eq!(BlockReorderer::order_flat(&flat, 0, true), vec![1, 0]);

        let mut buf = Vec::new();
        encode_flat_table_zonemaps(&flat, &mut buf);
        let (decoded, tail) = decode_flat_table_zonemaps(&buf)?;
        assert!(tail.is_empty());
        assert_eq!(decoded, flat);

        // `finish_encoded()` must match `encode_flat_table_zonemaps` byte-for-byte, and
        // `skip_flat_table_zonemaps` must advance cleanly across both uniform and mixed widths.
        let mut fb = FlatTableZoneMapsBuilder::new();
        fb.push_block_cols(flat.block_cols(0));
        fb.push_block_cols(flat.block_cols(1));
        let encoded_direct = fb.finish_encoded();
        assert_eq!(encoded_direct, buf);

        let mut with_tail = encoded_direct.clone();
        with_tail.extend_from_slice(b"TAIL");
        let (skipped_blocks, rem) = skip_flat_table_zonemaps(&with_tail)?;
        assert_eq!(skipped_blocks, 2);
        assert_eq!(rem, b"TAIL");

        // Truncated payload and invalid tag must fail closed.
        assert!(skip_flat_table_zonemaps(&encoded_direct[..encoded_direct.len() - 1]).is_err());
        let mut bad_tag = encoded_direct;
        // Byte 0 = n_blocks (2), byte 1 = n_cols (3), byte 2 = first col hdr; set btag = 0xf.
        bad_tag[2] = 0xf0;
        assert!(skip_flat_table_zonemaps(&bad_tag).is_err());
        Ok(())
    }
}

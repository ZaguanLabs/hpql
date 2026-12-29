#![forbid(unsafe_code)]

//! Per-block typed column zone maps (`BlockZoneMap`) and [`BlockReorderer`] for
//! pre-decompression block pruning and Top-N early termination in `PackedStorage`.
//!
//! Zone maps are computed on the fly while building data-table (`:tbl:`) blocks
//! by zero-copy inspection of `0x04`/`0x05` offset-indexed rows, persisted in
//! `SEG_FOOTER_V2` (backward compatible with legacy `SEG_FOOTER_V1`), and have
//! zero byte overhead on secondary index (`:idx:`) and full-text (`:fts:`) tables.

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

/// Typed min/max summary bounds for one column across all rows in a data block.
#[derive(Debug, Clone, PartialEq)]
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
        /// `true` iff any non-null string in this block contained a byte `>= 0x80`.
        has_non_ascii: bool,
    },
    /// Mixed incompatible types, non-finite float (`NaN`), or untracked column type.
    Any,
}

/// Column-level nullability and min/max summary for one data block.
#[derive(Debug, Clone, PartialEq)]
pub struct ColZoneSummary {
    pub bounds: ColZoneBounds,
    pub has_null: bool,
    pub has_non_null: bool,
}

impl ColZoneSummary {
    #[must_use]
    const fn empty() -> Self {
        Self {
            bounds: ColZoneBounds::Empty,
            has_null: false,
            has_non_null: false,
        }
    }

    #[inline]
    fn observe_null(&mut self) {
        self.has_null = true;
    }

    #[inline]
    fn observe_int(&mut self, v: i64) {
        self.has_non_null = true;
        match &mut self.bounds {
            ColZoneBounds::Empty => self.bounds = ColZoneBounds::Int { min: v, max: v },
            ColZoneBounds::Int { min, max } => {
                if v < *min {
                    *min = v;
                }
                if v > *max {
                    *max = v;
                }
            }
            _ => self.bounds = ColZoneBounds::Any,
        }
    }

    #[inline]
    fn observe_float(&mut self, v: f64) {
        self.has_non_null = true;
        if v.is_nan() {
            self.bounds = ColZoneBounds::Any;
            return;
        }
        // Normalize -0.0 to +0.0 for deterministic ordering.
        let v = if v == 0.0 { 0.0 } else { v };
        match &mut self.bounds {
            ColZoneBounds::Empty => self.bounds = ColZoneBounds::Float { min: v, max: v },
            ColZoneBounds::Float { min, max } => {
                if v < *min {
                    *min = v;
                }
                if v > *max {
                    *max = v;
                }
            }
            _ => self.bounds = ColZoneBounds::Any,
        }
    }

    #[inline]
    fn observe_str(&mut self, bytes: &[u8]) {
        self.has_non_null = true;
        let prefix = str_prefix8_lo(bytes);
        let exact = bytes.len() <= 8;
        let non_ascii = bytes.iter().any(|&b| b >= 0x80);
        match &mut self.bounds {
            ColZoneBounds::Empty => {
                self.bounds = ColZoneBounds::StrPrefix {
                    min: prefix,
                    max: prefix,
                    exact_prefix: exact,
                    has_non_ascii: non_ascii,
                };
            }
            ColZoneBounds::StrPrefix {
                min,
                max,
                exact_prefix,
                has_non_ascii,
            } => {
                if prefix < *min {
                    *min = prefix;
                }
                if prefix > *max {
                    *max = prefix;
                }
                *exact_prefix &= exact;
                *has_non_ascii |= non_ascii;
            }
            _ => self.bounds = ColZoneBounds::Any,
        }
    }

    #[inline]
    fn observe_other_non_null(&mut self) {
        self.has_non_null = true;
        self.bounds = ColZoneBounds::Any;
    }
}

/// Per-block collection of column zone-map summaries (`cols[col_idx]`).
#[derive(Debug, Clone, PartialEq)]
pub struct BlockZoneMap {
    /// Positional column summaries. Empty when the block is unprunable (e.g. legacy codec).
    pub cols: Box<[ColZoneSummary]>,
}

impl BlockZoneMap {
    /// Empty/unprunable zone map (fail-safe: always yields [`ZoneMapVerdict::Unknown`]).
    #[must_use]
    pub fn unprunable() -> Self {
        Self { cols: Box::new([]) }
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

/// Streaming builder accumulating [`BlockZoneMap`] statistics while a data block is populated.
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
            self.cols.resize_with(tracked, ColZoneSummary::empty);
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

    pub(crate) fn finish_and_reset(&mut self) -> BlockZoneMap {
        let out = if self.invalid || !self.observed_any {
            BlockZoneMap::unprunable()
        } else {
            BlockZoneMap {
                cols: std::mem::take(&mut self.cols).into_boxed_slice(),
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

/// Statistics returned from pruned block scans.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneStats {
    pub blocks_total: u64,
    pub blocks_skipped: u64,
}

/// Sargeable block-level pruning predicate evaluated against [`BlockZoneMap`].
#[derive(Debug, Clone, PartialEq)]
pub enum ZonePredicate {
    IsNull {
        col: usize,
    },
    IsNotNull {
        col: usize,
    },
    IntEq {
        col: usize,
        val: i64,
    },
    IntRange {
        col: usize,
        /// `(value, inclusive)`
        lo: Option<(i64, bool)>,
        /// `(value, inclusive)`
        hi: Option<(i64, bool)>,
    },
    FloatRange {
        col: usize,
        /// `(value, inclusive)`
        lo: Option<(f64, bool)>,
        /// `(value, inclusive)`
        hi: Option<(f64, bool)>,
    },
    StrPrefix {
        col: usize,
        prefix: Vec<u8>,
    },
    StrRange {
        col: usize,
        lo: Option<(Vec<u8>, bool)>,
        hi: Option<(Vec<u8>, bool)>,
    },
    And(Vec<ZonePredicate>),
    Or(Vec<ZonePredicate>),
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

impl ZonePredicate {
    /// Evaluates this predicate against one block's [`BlockZoneMap`].
    /// Never returns `AlwaysFalse` when a matching row could exist (zero false negatives).
    #[must_use]
    pub fn eval_block(&self, zm: &BlockZoneMap) -> ZoneMapVerdict {
        if !zm.is_prunable() {
            return ZoneMapVerdict::Unknown;
        }
        match self {
            Self::IsNull { col } => {
                let Some(c) = zm.col(*col) else {
                    return ZoneMapVerdict::Unknown;
                };
                if !c.has_null {
                    ZoneMapVerdict::AlwaysFalse
                } else if !c.has_non_null {
                    ZoneMapVerdict::AlwaysTrue
                } else {
                    ZoneMapVerdict::Unknown
                }
            }
            Self::IsNotNull { col } => {
                let Some(c) = zm.col(*col) else {
                    return ZoneMapVerdict::Unknown;
                };
                if !c.has_non_null {
                    ZoneMapVerdict::AlwaysFalse
                } else if !c.has_null {
                    ZoneMapVerdict::AlwaysTrue
                } else {
                    ZoneMapVerdict::Unknown
                }
            }
            Self::IntEq { col, val } => {
                eval_int_range(zm, *col, Some((*val, true)), Some((*val, true)))
            }
            Self::IntRange { col, lo, hi } => eval_int_range(zm, *col, *lo, *hi),
            Self::FloatRange { col, lo, hi } => eval_float_range(zm, *col, *lo, *hi),
            Self::StrPrefix { col, prefix } => eval_str_prefix(zm, *col, prefix),
            Self::StrRange { col, lo, hi } => eval_str_range(zm, *col, lo.as_ref(), hi.as_ref()),
            Self::And(children) => {
                let mut all_true = true;
                for child in children {
                    match child.eval_block(zm) {
                        ZoneMapVerdict::AlwaysFalse => return ZoneMapVerdict::AlwaysFalse,
                        ZoneMapVerdict::AlwaysTrue => {}
                        ZoneMapVerdict::Unknown => all_true = false,
                    }
                }
                if all_true {
                    ZoneMapVerdict::AlwaysTrue
                } else {
                    ZoneMapVerdict::Unknown
                }
            }
            Self::Or(children) => {
                if children.is_empty() {
                    return ZoneMapVerdict::AlwaysFalse;
                }
                let mut all_false = true;
                for child in children {
                    match child.eval_block(zm) {
                        ZoneMapVerdict::AlwaysTrue => return ZoneMapVerdict::AlwaysTrue,
                        ZoneMapVerdict::AlwaysFalse => {}
                        ZoneMapVerdict::Unknown => all_false = false,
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
}

fn eval_int_range(
    zm: &BlockZoneMap,
    col: usize,
    lo: Option<(i64, bool)>,
    hi: Option<(i64, bool)>,
) -> ZoneMapVerdict {
    let Some(c) = zm.col(col) else {
        return ZoneMapVerdict::Unknown;
    };
    if !c.has_non_null {
        return ZoneMapVerdict::AlwaysFalse;
    }
    let ColZoneBounds::Int { min, max } = c.bounds else {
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
    if !c.has_null {
        let lo_ok = lo.is_none_or(|(lo_v, inc)| min > lo_v || (inc && min >= lo_v));
        let hi_ok = hi.is_none_or(|(hi_v, inc)| max < hi_v || (inc && max <= hi_v));
        if lo_ok && hi_ok {
            return ZoneMapVerdict::AlwaysTrue;
        }
    }
    ZoneMapVerdict::Unknown
}

fn eval_float_range(
    zm: &BlockZoneMap,
    col: usize,
    lo: Option<(f64, bool)>,
    hi: Option<(f64, bool)>,
) -> ZoneMapVerdict {
    let Some(c) = zm.col(col) else {
        return ZoneMapVerdict::Unknown;
    };
    if !c.has_non_null {
        return ZoneMapVerdict::AlwaysFalse;
    }
    let ColZoneBounds::Float { min, max } = c.bounds else {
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
    if !c.has_null {
        let lo_ok = lo.is_none_or(|(lo_v, inc)| min > lo_v || (inc && min >= lo_v));
        let hi_ok = hi.is_none_or(|(hi_v, inc)| max < hi_v || (inc && max <= hi_v));
        if lo_ok && hi_ok {
            return ZoneMapVerdict::AlwaysTrue;
        }
    }
    ZoneMapVerdict::Unknown
}

fn eval_str_prefix(zm: &BlockZoneMap, col: usize, prefix: &[u8]) -> ZoneMapVerdict {
    let Some(c) = zm.col(col) else {
        return ZoneMapVerdict::Unknown;
    };
    if !c.has_non_null {
        return ZoneMapVerdict::AlwaysFalse;
    }
    if prefix.is_empty() {
        return if c.has_null {
            ZoneMapVerdict::Unknown
        } else {
            ZoneMapVerdict::AlwaysTrue
        };
    }
    let ColZoneBounds::StrPrefix { min, max, .. } = c.bounds else {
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
    zm: &BlockZoneMap,
    col: usize,
    lo: Option<&(Vec<u8>, bool)>,
    hi: Option<&(Vec<u8>, bool)>,
) -> ZoneMapVerdict {
    let Some(c) = zm.col(col) else {
        return ZoneMapVerdict::Unknown;
    };
    if !c.has_non_null {
        return ZoneMapVerdict::AlwaysFalse;
    }
    let ColZoneBounds::StrPrefix {
        min,
        max,
        exact_prefix,
        ..
    } = c.bounds
    else {
        return ZoneMapVerdict::Unknown;
    };
    if let Some((lo_bytes, inc)) = lo {
        let lo_p = str_prefix8_lo(lo_bytes);
        // Any string `s` in block has `prefix8(s) <= max`. If `max < lo_p`, then `s < lo_bytes`.
        // If `exact_prefix && lo_bytes.len() <= 8`, `prefix8` is exact so `max <= lo_p` for `>` also prunes!
        if max < lo_p || (!inc && exact_prefix && lo_bytes.len() <= 8 && max <= lo_p) {
            return ZoneMapVerdict::AlwaysFalse;
        }
    }
    if let Some((hi_bytes, inc)) = hi {
        let hi_p = str_prefix8_lo(hi_bytes);
        // Any string `s` in block has `s >= min` (zero-padded 8-byte prefix).
        // If `min > hi_p`, every `s` has prefix `> prefix8(hi_bytes)`, hence `s > hi_bytes`.
        // For strict `< hi_bytes` with `hi_bytes.len() <= 8`, `min >= hi_p` guarantees `s >= hi_bytes`!
        if min > hi_p || (!inc && hi_bytes.len() <= 8 && min >= hi_p) {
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
    ///
    /// - For `ASC`: unprunable blocks first, then blocks containing `NULL`s (since
    ///   `NULL` sorts smallest in HPQL), then ascending by block `min`.
    /// - For `DESC`: unprunable blocks first, then descending by block `max`, then
    ///   all-`NULL` blocks last.
    #[must_use]
    pub fn order_blocks(zonemaps: &[BlockZoneMap], sort_col: usize, desc: bool) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..zonemaps.len()).collect();
        indices.sort_by(|&a, &b| cmp_block_priority(&zonemaps[a], &zonemaps[b], sort_col, desc));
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

fn block_priority_key(zm: &BlockZoneMap, sort_col: usize, desc: bool) -> BlockPriorityKey {
    let Some(c) = zm.col(sort_col) else {
        return BlockPriorityKey::UnboundedFirst;
    };
    if !desc && c.has_null {
        return BlockPriorityKey::NullFirst;
    }
    if !c.has_non_null {
        return if desc {
            BlockPriorityKey::NullLast
        } else {
            BlockPriorityKey::NullFirst
        };
    }
    match c.bounds {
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
        BlockPriorityKey::Int(_) => 2,
        BlockPriorityKey::Float(_) => 3,
        BlockPriorityKey::Str(_) => 4,
        BlockPriorityKey::NullLast => 5,
    }
}

fn cmp_block_priority(a: &BlockZoneMap, b: &BlockZoneMap, sort_col: usize, desc: bool) -> Ordering {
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
// Compact binary codec for SEG_FOOTER_V2 zone-map trailer
// ---------------------------------------------------------------------------

const BTAG_EMPTY: u8 = 0;
const BTAG_INT: u8 = 1;
const BTAG_FLOAT: u8 = 2;
const BTAG_STR: u8 = 3;
const BTAG_ANY: u8 = 4;

pub(crate) fn encode_table_zonemaps(zonemaps: &[BlockZoneMap], out: &mut Vec<u8>) {
    encode_varint(zonemaps.len(), out);
    for zm in zonemaps {
        encode_varint(zm.cols.len(), out);
        for c in &zm.cols {
            let mut flags = 0u8;
            if c.has_null {
                flags |= 0x01;
            }
            if c.has_non_null {
                flags |= 0x02;
            }
            match c.bounds {
                ColZoneBounds::Empty => {
                    out.push(flags | (BTAG_EMPTY << 4));
                }
                ColZoneBounds::Int { min, max } => {
                    out.push(flags | (BTAG_INT << 4));
                    out.extend_from_slice(&min.to_le_bytes());
                    out.extend_from_slice(&max.to_le_bytes());
                }
                ColZoneBounds::Float { min, max } => {
                    out.push(flags | (BTAG_FLOAT << 4));
                    out.extend_from_slice(&min.to_le_bytes());
                    out.extend_from_slice(&max.to_le_bytes());
                }
                ColZoneBounds::StrPrefix {
                    min,
                    max,
                    exact_prefix,
                    has_non_ascii,
                } => {
                    if exact_prefix {
                        flags |= 0x04;
                    }
                    if has_non_ascii {
                        flags |= 0x08;
                    }
                    out.push(flags | (BTAG_STR << 4));
                    out.extend_from_slice(&min);
                    out.extend_from_slice(&max);
                }
                ColZoneBounds::Any => {
                    out.push(flags | (BTAG_ANY << 4));
                }
            }
        }
    }
}

pub(crate) fn decode_table_zonemaps(
    input: &[u8],
) -> Result<(Box<[BlockZoneMap]>, &[u8]), HpqlError> {
    let err = || HpqlError::Corrupt("corrupt segment block zone maps".into());
    let (n_blocks, mut rest) = decode_varint(input).ok_or_else(err)?;
    let mut blocks = Vec::with_capacity(n_blocks);
    for _ in 0..n_blocks {
        let (n_cols, r) = decode_varint(rest).ok_or_else(err)?;
        rest = r;
        let mut cols = Vec::with_capacity(n_cols);
        for _ in 0..n_cols {
            let (&hdr, r) = rest.split_first().ok_or_else(err)?;
            rest = r;
            let has_null = (hdr & 0x01) != 0;
            let has_non_null = (hdr & 0x02) != 0;
            let btag = hdr >> 4;
            let bounds = match btag {
                BTAG_EMPTY => ColZoneBounds::Empty,
                BTAG_INT => {
                    let (min_b, r) = rest.split_first_chunk::<8>().ok_or_else(err)?;
                    let (max_b, r) = r.split_first_chunk::<8>().ok_or_else(err)?;
                    rest = r;
                    ColZoneBounds::Int {
                        min: i64::from_le_bytes(*min_b),
                        max: i64::from_le_bytes(*max_b),
                    }
                }
                BTAG_FLOAT => {
                    let (min_b, r) = rest.split_first_chunk::<8>().ok_or_else(err)?;
                    let (max_b, r) = r.split_first_chunk::<8>().ok_or_else(err)?;
                    rest = r;
                    ColZoneBounds::Float {
                        min: f64::from_le_bytes(*min_b),
                        max: f64::from_le_bytes(*max_b),
                    }
                }
                BTAG_STR => {
                    let (min_b, r) = rest.split_first_chunk::<8>().ok_or_else(err)?;
                    let (max_b, r) = r.split_first_chunk::<8>().ok_or_else(err)?;
                    rest = r;
                    ColZoneBounds::StrPrefix {
                        min: *min_b,
                        max: *max_b,
                        exact_prefix: (hdr & 0x04) != 0,
                        has_non_ascii: (hdr & 0x08) != 0,
                    }
                }
                BTAG_ANY => ColZoneBounds::Any,
                _ => return Err(err()),
            };
            cols.push(ColZoneSummary {
                bounds,
                has_null,
                has_non_null,
            });
        }
        blocks.push(BlockZoneMap {
            cols: cols.into_boxed_slice(),
        });
    }
    Ok((blocks.into_boxed_slice(), rest))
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
        let mut b = BlockZoneMapBuilder::new();
        b.observe_entry(Some(&encode_test_row_u16(10, Some("apple"), Some(1.5))));
        b.observe_entry(Some(&encode_test_row_u16(20, Some("apricot"), Some(3.5))));
        let zm1 = b.finish_and_reset();

        b.observe_entry(Some(&encode_test_row_u16(100, Some("zebra"), None)));
        b.observe_entry(Some(&encode_test_row_u16(200, None, None)));
        let zm2 = b.finish_and_reset();

        // Int range pruning & AlwaysTrue.
        assert_eq!(
            ZonePredicate::IntEq { col: 0, val: 50 }.eval_block(&zm1),
            ZoneMapVerdict::AlwaysFalse
        );
        assert_eq!(
            ZonePredicate::IntRange {
                col: 0,
                lo: Some((10, true)),
                hi: Some((25, true)),
            }
            .eval_block(&zm1),
            ZoneMapVerdict::AlwaysTrue
        );
        // String prefix pruning.
        assert_eq!(
            ZonePredicate::StrPrefix {
                col: 1,
                prefix: b"ban".to_vec(),
            }
            .eval_block(&zm1),
            ZoneMapVerdict::AlwaysFalse
        );
        assert_eq!(
            ZonePredicate::StrPrefix {
                col: 1,
                prefix: b"ap".to_vec(),
            }
            .eval_block(&zm1),
            ZoneMapVerdict::Unknown
        );
        // Nullability verdicts.
        assert_eq!(
            ZonePredicate::IsNull { col: 2 }.eval_block(&zm1),
            ZoneMapVerdict::AlwaysFalse
        );
        assert_eq!(
            ZonePredicate::IsNull { col: 2 }.eval_block(&zm2),
            ZoneMapVerdict::AlwaysTrue
        );

        // Reorderer: ASC orders zm1 before zm2; DESC orders zm2 before zm1 on col 0!
        let maps = vec![zm1.clone(), zm2.clone()];
        assert_eq!(BlockReorderer::order_blocks(&maps, 0, false), vec![0, 1]);
        assert_eq!(BlockReorderer::order_blocks(&maps, 0, true), vec![1, 0]);
        // On col 2 (score): zm2 has NULLs, so ASC visits zm2 first (NULL < non-null), DESC visits zm1 first!
        assert_eq!(BlockReorderer::order_blocks(&maps, 2, false), vec![1, 0]);
        assert_eq!(BlockReorderer::order_blocks(&maps, 2, true), vec![0, 1]);

        // Binary round-trip.
        let mut buf = Vec::new();
        encode_table_zonemaps(&maps, &mut buf);
        let (decoded, tail) = decode_table_zonemaps(&buf)?;
        assert!(tail.is_empty());
        assert_eq!(decoded.as_ref(), maps.as_slice());
        Ok(())
    }
}

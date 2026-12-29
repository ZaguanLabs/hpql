#![forbid(unsafe_code)]

//! Dynamic runtime filters and online adaptive predicate reordering for
//! high-throughput join and scan execution:
//!
//! - [`PrefixRangeFilter`]: L1-cache-resident order-preserving compressed range
//!   bitset (`(ord_key - min_ord) >> shift`) supporting integer/date/timestamp
//!   keys and 4-byte big-endian UTF-8 string prefixes, with exact `shift == 0`
//!   mode, dense branchless collapse, and `may_contain_range(lo, hi)` for block
//!   zone-map pruning.
//! - [`SelectivityOptionalFilter`]: online selectivity tracker that auto-pauses
//!   unselective runtime filters with linear backoff so 100%-hit joins pay
//!   negligible overhead.
//! - [`AdaptiveFilter`]: online conjunction reorderer for pure, infallible
//!   multi-predicate `AND` filters using periodic rejection-rate swaps and
//!   exponential backoff.

use hpql_lang::ast::{BinOp, Expr};

/// Default bitset capacity in bits (16,384 bits = 2 KiB, strictly L1-resident).
const DEFAULT_MAX_BITS: usize = 16_384;

/// Batch size for online selectivity evaluation in [`SelectivityOptionalFilter`].
const SELECTIVITY_BATCH: u32 = 256;

/// Maximum backoff multiplier (in batches) when pausing an unselective filter.
const MAX_PAUSE_BACKOFF: u32 = 16;

/// Maps a signed `i64` to an order-preserving `u64` (`i64::MIN -> 0`, `i64::MAX -> u64::MAX`).
#[inline]
#[must_use]
pub(crate) const fn i64_to_ord(v: i64) -> u64 {
    v.cast_unsigned() ^ (1u64 << 63)
}

/// Maps the leading up to 4 bytes of a UTF-8 string (zero-padded on the right)
/// to an order-preserving `u64` prefix key.
#[inline]
#[must_use]
pub(crate) fn str_prefix_to_ord(bytes: &[u8]) -> u64 {
    let mut prefix = [0u8; 4];
    let n = bytes.len().min(4);
    prefix[..n].copy_from_slice(&bytes[..n]);
    u64::from(u32::from_be_bytes(prefix))
}

/// Order-preserving compressed range bitset fitting inside L1 CPU cache.
#[derive(Debug, Clone)]
pub(crate) struct PrefixRangeFilter {
    min_ord: u64,
    max_ord: u64,
    shift: u32,
    /// When `true`, >= 95% of buckets in `[min_ord..=max_ord]` are occupied so
    /// the bitset collapses to a branchless `[min_ord..=max_ord]` range check.
    dense_full: bool,
    words: Vec<u64>,
}

impl PrefixRangeFilter {
    /// Builds a [`PrefixRangeFilter`] from an iterator of order-preserving `u64` keys.
    /// Returns `None` if the iterator is empty.
    #[must_use]
    pub(crate) fn from_ord_slice(keys: &[u64]) -> Option<Self> {
        Self::from_ord_slice_with_bits(keys, DEFAULT_MAX_BITS)
    }

    /// Builds a [`PrefixRangeFilter`] capped to `max_bits` bits.
    #[must_use]
    pub(crate) fn from_ord_slice_with_bits(keys: &[u64], max_bits: usize) -> Option<Self> {
        let (&first, rest) = keys.split_first()?;
        let mut min_ord = first;
        let mut max_ord = first;
        for &k in rest {
            min_ord = min_ord.min(k);
            max_ord = max_ord.max(k);
        }
        let max_bits = max_bits.max(64);
        let span = max_ord - min_ord;
        let mut shift = 0u32;
        while shift < 64 && (span >> shift) >= (max_bits as u64) {
            shift += 1;
        }
        let num_buckets = usize::try_from((span >> shift).saturating_add(1))
            .unwrap_or(max_bits)
            .min(max_bits);
        let num_words = num_buckets.div_ceil(64);
        let mut words = vec![0u64; num_words];
        for &k in keys {
            let b = usize::try_from((k - min_ord) >> shift).unwrap_or(num_buckets - 1);
            words[b >> 6] |= 1u64 << (b & 63);
        }
        let set_bits: usize = words.iter().map(|w| w.count_ones() as usize).sum();
        let dense_full = set_bits.saturating_mul(20) >= num_buckets.saturating_mul(19);
        if dense_full {
            words.clear();
            words.shrink_to_fit();
        }
        Some(Self {
            min_ord,
            max_ord,
            shift,
            dense_full,
            words,
        })
    }

    /// Builds a [`PrefixRangeFilter`] from signed `i64` keys.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_i64_iter(iter: impl Iterator<Item = i64>) -> Option<Self> {
        let keys: Vec<u64> = iter.map(i64_to_ord).collect();
        Self::from_ord_slice(&keys)
    }

    /// Builds a [`PrefixRangeFilter`] from 4-byte UTF-8 string prefixes.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_str_iter<'a>(iter: impl Iterator<Item = &'a [u8]>) -> Option<Self> {
        let keys: Vec<u64> = iter.map(str_prefix_to_ord).collect();
        Self::from_ord_slice(&keys)
    }

    /// Point membership check in the order-preserving `u64` domain.
    /// Zero false negatives; exact when `shift == 0` and `!dense_full`.
    #[inline]
    #[must_use]
    pub(crate) fn may_contain_ord(&self, ord: u64) -> bool {
        if ord < self.min_ord || ord > self.max_ord {
            return false;
        }
        if self.dense_full {
            return true;
        }
        let bit = usize::try_from((ord - self.min_ord) >> self.shift).unwrap_or(usize::MAX);
        self.words
            .get(bit >> 6)
            .is_some_and(|w| (*w & (1u64 << (bit & 63))) != 0)
    }

    #[inline]
    #[must_use]
    pub(crate) fn may_contain_i64(&self, v: i64) -> bool {
        self.may_contain_ord(i64_to_ord(v))
    }

    #[inline]
    #[must_use]
    pub(crate) fn may_contain_str(&self, bytes: &[u8]) -> bool {
        self.may_contain_ord(str_prefix_to_ord(bytes))
    }

    /// Range overlap check `[lo_ord..=hi_ord]` for block zone-map pruning.
    /// Returns `false` only when NO key in the filter can fall inside `[lo_ord..=hi_ord]`.
    #[allow(dead_code)]
    #[must_use]
    pub(crate) fn may_contain_range(&self, lo_ord: u64, hi_ord: u64) -> bool {
        if hi_ord < self.min_ord || lo_ord > self.max_ord || lo_ord > hi_ord {
            return false;
        }
        if self.dense_full {
            return true;
        }
        let clamped_lo = lo_ord.max(self.min_ord);
        let clamped_hi = hi_ord.min(self.max_ord);
        let b_lo = usize::try_from((clamped_lo - self.min_ord) >> self.shift).unwrap_or(0);
        let b_hi = usize::try_from((clamped_hi - self.min_ord) >> self.shift)
            .unwrap_or(self.words.len().saturating_mul(64).saturating_sub(1));
        let w_lo = b_lo >> 6;
        let w_hi = (b_hi >> 6).min(self.words.len().saturating_sub(1));
        if w_lo > w_hi {
            return false;
        }
        let lo_mask = u64::MAX << (b_lo & 63);
        let hi_mask = u64::MAX >> (63 - (b_hi & 63));
        if w_lo == w_hi {
            return (self.words[w_lo] & lo_mask & hi_mask) != 0;
        }
        if (self.words[w_lo] & lo_mask) != 0 || (self.words[w_hi] & hi_mask) != 0 {
            return true;
        }
        self.words[w_lo + 1..w_hi].iter().any(|&w| w != 0)
    }
}

/// Adaptive wrapper around [`PrefixRangeFilter`] that tracks probe selectivity
/// in 256-row batches and auto-pauses with linear backoff when > 80% of probes pass.
#[derive(Debug)]
pub(crate) struct SelectivityOptionalFilter {
    filter: PrefixRangeFilter,
    batch_processed: u32,
    batch_passed: u32,
    pause_rows_left: u32,
    backoff: u32,
}

impl SelectivityOptionalFilter {
    #[must_use]
    pub(crate) const fn new(filter: PrefixRangeFilter) -> Self {
        Self {
            filter,
            batch_processed: 0,
            batch_passed: 0,
            pause_rows_left: 0,
            backoff: 1,
        }
    }

    #[inline]
    pub(crate) fn check_i64(&mut self, v: i64) -> bool {
        if self.pause_rows_left > 0 {
            self.pause_rows_left -= 1;
            return true;
        }
        let passed = self.filter.may_contain_i64(v);
        self.record(passed);
        passed
    }

    #[inline]
    pub(crate) fn check_str(&mut self, bytes: &[u8]) -> bool {
        if self.pause_rows_left > 0 {
            self.pause_rows_left -= 1;
            return true;
        }
        let passed = self.filter.may_contain_str(bytes);
        self.record(passed);
        passed
    }

    #[inline]
    fn record(&mut self, passed: bool) {
        self.batch_processed += 1;
        self.batch_passed += u32::from(passed);
        if self.batch_processed >= SELECTIVITY_BATCH {
            // Pause when > 80% pass (`passed * 5 > processed * 4`).
            if self.batch_passed.saturating_mul(5) > self.batch_processed.saturating_mul(4) {
                self.pause_rows_left = self.backoff.saturating_mul(SELECTIVITY_BATCH);
                self.backoff = (self.backoff + 1).min(MAX_PAUSE_BACKOFF);
            } else {
                self.backoff = 1;
            }
            self.batch_processed = 0;
            self.batch_passed = 0;
        }
    }
}

/// Online conjunction reorderer for pure, infallible `AND` predicates.
///
/// Tracks per-conjunct evaluation and rejection counts and periodically bubbles
/// higher-selectivity conjuncts earlier using adjacent swaps with exponential
/// backoff so steady-state overhead is near zero.
#[derive(Debug)]
pub(crate) struct AdaptiveFilter {
    order: Vec<usize>,
    checked: Vec<u64>,
    rejected: Vec<u64>,
    cost_weight: Vec<u64>,
    rows_seen: u64,
    next_adapt_at: u64,
    adapt_interval: u64,
}

impl AdaptiveFilter {
    /// Creates an adaptive filter tracker for `conjuncts`.
    #[must_use]
    pub(crate) fn new(conjuncts: &[&Expr]) -> Self {
        let n = conjuncts.len();
        let cost_weight = conjuncts
            .iter()
            .map(|e| estimate_conjunct_cost(e))
            .collect();
        Self {
            order: (0..n).collect(),
            checked: vec![0; n],
            rejected: vec![0; n],
            cost_weight,
            rows_seen: 0,
            next_adapt_at: 64,
            adapt_interval: 64,
        }
    }

    /// Evaluates conjuncts in current adaptive order, short-circuiting on the
    /// first `false` (or `NULL`/non-truthy) result, and periodically swaps
    /// adjacent conjuncts when a later conjunct rejects more efficiently.
    pub(crate) fn eval_row<E, F>(&mut self, mut eval_idx: F) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<bool, E>,
    {
        let mut all_true = true;
        for pos in 0..self.order.len() {
            let cid = self.order[pos];
            self.checked[cid] += 1;
            if !eval_idx(cid)? {
                self.rejected[cid] += 1;
                all_true = false;
                break;
            }
        }
        self.rows_seen += 1;
        if self.rows_seen >= self.next_adapt_at {
            self.adapt();
        }
        Ok(all_true)
    }

    /// Returns the current evaluation order (indices into the original conjunct slice).
    #[cfg(test)]
    pub(crate) fn order(&self) -> &[usize] {
        &self.order
    }

    fn adapt(&mut self) {
        let mut swapped = false;
        // Compare adjacent conjuncts by cost-adjusted rejection efficiency:
        // efficiency(x) = rejected[x] / (checked[x] * cost_weight[x])
        // Cross-multiply to avoid floating-point arithmetic:
        // eff(b) > eff(a)  <=>  rej[b] * chk[a] * cost[a] > rej[a] * chk[b] * cost[b]
        for i in 0..self.order.len().saturating_sub(1) {
            let a = self.order[i];
            let b = self.order[i + 1];
            let ca = self.checked[a];
            let cb = self.checked[b];
            if ca < 16 || cb < 8 {
                continue;
            }
            let lhs =
                u128::from(self.rejected[b]) * u128::from(ca) * u128::from(self.cost_weight[a]);
            let rhs =
                u128::from(self.rejected[a]) * u128::from(cb) * u128::from(self.cost_weight[b]);
            // Require > 10% advantage before swapping to prevent oscillation.
            if lhs.saturating_mul(10) > rhs.saturating_mul(11) {
                self.order.swap(i, i + 1);
                swapped = true;
            }
        }
        if swapped {
            // Reset interval mildly so a second bubble pass can converge quickly.
            self.adapt_interval = (self.adapt_interval / 2).max(64);
        } else {
            // Stable order: exponential backoff up to 4096 rows.
            self.adapt_interval = self.adapt_interval.saturating_mul(2).min(4096);
        }
        self.next_adapt_at = self.rows_seen.saturating_add(self.adapt_interval);
    }
}

/// Flattens top-level `AND` binary trees into left-to-right conjunct slices.
pub(crate) fn flatten_and_conjuncts<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            flatten_and_conjuncts(left, out);
            flatten_and_conjuncts(right, out);
        }
        other => out.push(other),
    }
}

/// Returns `true` ONLY when `expr` is a pure, infallible, side-effect-free,
/// subquery-free comparison predicate safe to reorder across an `AND` chain.
///
/// Deliberately excludes function calls (e.g., `json_extract` guarded by
/// `json_valid`), casts, division/modulo, and subqueries so reordering can
/// never introduce an evaluation error that was previously short-circuited.
#[must_use]
pub(crate) fn is_pure_reorderable_conjunct(expr: &Expr) -> bool {
    match expr {
        Expr::IsNull { expr: inner, .. } => is_pure_leaf(inner),
        Expr::InList {
            expr: inner, list, ..
        } => is_pure_leaf(inner) && list.iter().all(is_pure_leaf),
        Expr::Binary { left, op, right } => match op {
            BinOp::Eq
            | BinOp::NotEq
            | BinOp::Is
            | BinOp::IsNot
            | BinOp::Lt
            | BinOp::LtEq
            | BinOp::Gt
            | BinOp::GtEq
            | BinOp::StartsWith
            | BinOp::Contains
            | BinOp::Like
            | BinOp::ILike
            | BinOp::Glob => is_pure_leaf(left) && is_pure_leaf(right),
            BinOp::Or => is_pure_reorderable_conjunct(left) && is_pure_reorderable_conjunct(right),
            _ => false,
        },
        Expr::Not(inner) => is_pure_reorderable_conjunct(inner),
        _ => false,
    }
}

#[inline]
fn is_pure_leaf(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Col(_)
            | Expr::Param(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Str(_)
            | Expr::Bool(_)
            | Expr::Null
    )
}

fn estimate_conjunct_cost(expr: &Expr) -> u64 {
    match expr {
        Expr::IsNull { .. } => 1,
        Expr::Binary {
            op:
                BinOp::Eq
                | BinOp::NotEq
                | BinOp::Is
                | BinOp::IsNot
                | BinOp::Lt
                | BinOp::LtEq
                | BinOp::Gt
                | BinOp::GtEq,
            ..
        } => 2,
        Expr::InList { list, .. } => 2 + (list.len() as u64).min(16),
        Expr::Binary {
            op: BinOp::Contains | BinOp::Like | BinOp::ILike | BinOp::Glob,
            ..
        } => 8,
        Expr::Binary { op: BinOp::Or, .. } => 5,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpql_lang::ast::ColRef;

    #[test]
    fn prefix_range_filter_exact_sparse_and_range_pruning() {
        let keys = vec![-100, -50, 0, 42, 1000];
        let filter = PrefixRangeFilter::from_i64_iter(keys.iter().copied()).unwrap();
        for &k in &keys {
            assert!(filter.may_contain_i64(k));
        }
        assert!(!filter.may_contain_i64(-101));
        assert!(!filter.may_contain_i64(1001));
        assert!(!filter.may_contain_i64(25));
        assert!(!filter.may_contain_range(i64_to_ord(1), i64_to_ord(41)));
        assert!(filter.may_contain_range(i64_to_ord(40), i64_to_ord(45)));
        assert!(!filter.may_contain_range(i64_to_ord(43), i64_to_ord(999)));

        // Dense range collapses to branchless min/max check.
        let dense = PrefixRangeFilter::from_i64_iter(0..200).unwrap();
        assert!(dense.dense_full);
        assert!(dense.may_contain_i64(0));
        assert!(dense.may_contain_i64(199));
        assert!(!dense.may_contain_i64(-1));
        assert!(!dense.may_contain_i64(200));

        // 4-byte UTF-8 prefix filtering.
        let sfilter = PrefixRangeFilter::from_str_iter(
            ["alpha", "delta", "omega"].into_iter().map(str::as_bytes),
        )
        .unwrap();
        assert!(sfilter.may_contain_str(b"alpha_2"));
        assert!(sfilter.may_contain_str(b"delta"));
        assert!(!sfilter.may_contain_str(b"bravo"));
        assert!(!sfilter.may_contain_str(b"zzzz"));
    }

    #[test]
    fn selectivity_optional_filter_pauses_on_unselective_probes() {
        let filter = PrefixRangeFilter::from_i64_iter(0..100).unwrap();
        let mut opt = SelectivityOptionalFilter::new(filter);
        // 256 consecutive hits trigger backoff pause.
        for i in 0..256 {
            assert!(opt.check_i64(i % 100));
        }
        assert!(opt.pause_rows_left > 0);
        // While paused, check_i64 returns true (pass-through) until pause drains.
        assert!(opt.check_i64(999_999));
    }

    #[test]
    fn adaptive_filter_bubbles_highly_selective_conjunct_first() {
        let c0 = Expr::Binary {
            left: Box::new(Expr::Col(ColRef {
                qualifier: None,
                name: "a".into(),
            })),
            op: BinOp::Gt,
            right: Box::new(Expr::Int(0)),
        };
        let c1 = Expr::Binary {
            left: Box::new(Expr::Col(ColRef {
                qualifier: None,
                name: "b".into(),
            })),
            op: BinOp::Eq,
            right: Box::new(Expr::Int(7)),
        };
        let conjuncts = [&c0, &c1];
        assert!(is_pure_reorderable_conjunct(&c0));
        assert!(is_pure_reorderable_conjunct(&c1));

        let mut af = AdaptiveFilter::new(&conjuncts);
        // c0 passes 95% of rows; c1 passes only 5% of rows!
        for i in 0..500_usize {
            let _ = af.eval_row::<(), _>(|cid| match cid {
                0 => Ok(i % 20 != 0),
                1 => Ok(i % 20 == 0),
                _ => Ok(true),
            });
        }
        assert_eq!(af.order(), &[1, 0]);
    }
}

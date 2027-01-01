#![forbid(unsafe_code)]

//! Clean-room sargability optimizer passes and orthogonal verification switches.
//!
//! All derived predicates are sound over-approximations or exact preimages used to unlock
//! primary-key and secondary-index access paths (`PK_RANGE_SCAN`, `INDEX_MULTI_SCAN`,
//! `INDEX_RANGE_SCAN`), while keeping the original `WHERE` expression as the residual filter.
//!
//! Passes:
//! 1. **Generic `MonotonePreimage`**: binary-searches discrete ordered domains (`i16`/`i32`/
//!    `u32`/`i64`, `Date`, `Timestamp`) over monotone unary functions (`date`, `datetime`,
//!    `unixepoch`, ISO `strftime`, `floor`, integer affine/division) and closed-form `floor(f64)`.
//! 2. **`PredicateFactoring`**: extracts common single-column constraints shared across every
//!    branch of an `OR` disjunction into `IN (...)` or a covering range envelope.
//! 3. **`OrRangeMerge`**: merges overlapping and adjacent integer/date/timestamp range disjuncts
//!    on the same column into a single contiguous index scan bound.
//! 4. **`LikePrefix` / `StartsWith` / `Glob` prefix pushdown**: derives exact UTF-8 half-open
//!    range bounds `[prefix, next_utf8_prefix(prefix))` (or exact equality when wildcard-free).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use hpql_core::{ColumnDef, ColumnType, TableDef, Value};
use hpql_lang::ast::{BinOp, Expr, JoinClause};

use crate::eval::{Params, RowMap, eval_expr, values_equal};

/// Bitflags controlling orthogonal verification and optimizer-bypass modes on the current thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyFlags(u8);

impl VerifyFlags {
    /// Default production mode: all optimizers and fast paths active.
    pub const NONE: Self = Self(0);
    /// Disable `opt.rs` sargability rewrites (`MonotonePreimage`, `PredicateFactoring`, `OrRangeMerge`, `LikePrefix`).
    pub const DISABLE_SARGABLE_OPT: Self = Self(1 << 0);
    /// Disable `CompiledGet` pre-compiled fast paths (force general executor).
    pub const DISABLE_FAST_READ: Self = Self(1 << 1);
    /// Disable planner rewrites (CTE flattening, dead `LEFT JOIN` elimination, streaming `LEFT JOIN`, `IN (SELECT)` pushdown).
    pub const DISABLE_PLAN_OPT: Self = Self(1 << 2);
    /// Force hash buckets in join/group/distinct tables to `0` to stress collision chains.
    pub const FORCE_HASH_ZERO: Self = Self(1 << 3);
    /// Force external merge-sort spilling into tiny multi-run temp files even on small inputs.
    pub const FORCE_EXTERNAL_SPILL: Self = Self(1 << 4);

    /// Combines two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if all bits in `flag` are set.
    #[must_use]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

thread_local! {
    static VERIFY_FLAGS: Cell<u8> = const { Cell::new(0) };
    static ZONEMAP_STATS: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

/// Resets the current thread's block zone-map pruning counters `(blocks_total, blocks_skipped)`.
pub fn reset_zonemap_stats() {
    ZONEMAP_STATS.with(|c| c.set((0, 0)));
}

/// Returns `(blocks_total, blocks_skipped)` accumulated by pruned scans on the current thread.
#[must_use]
pub fn zonemap_stats() -> (u64, u64) {
    ZONEMAP_STATS.with(Cell::get)
}

#[inline]
pub(crate) fn record_zonemap_stats(stats: hpql_storage::PruneStats) {
    if stats.blocks_total > 0 || stats.blocks_skipped > 0 {
        ZONEMAP_STATS.with(|c| {
            let (t, s) = c.get();
            c.set((
                t.saturating_add(stats.blocks_total),
                s.saturating_add(stats.blocks_skipped),
            ));
        });
    }
}

/// RAII guard activating [`VerifyFlags`] for the current thread until dropped.
#[derive(Debug)]
pub struct VerifyScope {
    prev: u8,
}

impl VerifyScope {
    /// Activates `flags` on the current thread, restoring the previous flags when dropped.
    #[must_use]
    pub fn enter(flags: VerifyFlags) -> Self {
        let prev = VERIFY_FLAGS.with(|cell| {
            let old = cell.get();
            cell.set(flags.0);
            old
        });
        Self { prev }
    }
}

impl Drop for VerifyScope {
    fn drop(&mut self) {
        VERIFY_FLAGS.with(|cell| cell.set(self.prev));
    }
}

/// Returns the active [`VerifyFlags`] on the current thread.
#[inline]
#[must_use]
pub fn current_verify_flags() -> VerifyFlags {
    VerifyFlags(VERIFY_FLAGS.with(Cell::get))
}

#[inline]
pub(crate) fn sargable_opt_enabled() -> bool {
    !current_verify_flags().contains(VerifyFlags::DISABLE_SARGABLE_OPT)
}

#[inline]
pub(crate) fn fast_read_enabled() -> bool {
    !current_verify_flags().contains(VerifyFlags::DISABLE_FAST_READ)
}

#[inline]
pub(crate) fn plan_opt_enabled() -> bool {
    !current_verify_flags().contains(VerifyFlags::DISABLE_PLAN_OPT)
}

#[inline]
pub(crate) fn force_hash_zero() -> bool {
    current_verify_flags().contains(VerifyFlags::FORCE_HASH_ZERO)
}

#[inline]
pub(crate) fn force_external_spill() -> bool {
    current_verify_flags().contains(VerifyFlags::FORCE_EXTERNAL_SPILL)
}

/// Automatically hoists scalar literal constants inside `WHERE` and `HAVING` predicates of a
/// [`hpql_lang::ast::GetQuery`] (including CTEs, joins, derived sources, and subqueries) into
/// synthetic `$__hpql_vp_N` parameters for prepared/parameterized round-trip verification.
#[must_use]
pub fn hoist_literals_to_params(
    query: &hpql_lang::ast::GetQuery,
) -> (hpql_lang::ast::GetQuery, Params) {
    let mut cloned = query.clone();
    let mut params = Params::new();
    let mut next_id = 0usize;
    hoist_query_literals(&mut cloned, &mut params, &mut next_id);
    (cloned, params)
}

fn hoist_query_literals(
    q: &mut hpql_lang::ast::GetQuery,
    params: &mut Params,
    next_id: &mut usize,
) {
    for cte in &mut q.ctes {
        hoist_query_literals(&mut cte.query, params, next_id);
    }
    if let Some(derived) = &mut q.derived {
        hoist_query_literals(&mut derived.query, params, next_id);
    }
    for j in &mut q.joins {
        if let Some(sub) = &mut j.subquery {
            hoist_query_literals(sub, params, next_id);
        }
        hoist_expr_literals(&mut j.on, params, next_id);
    }
    if let Some(f) = &mut q.filter {
        hoist_expr_literals(f, params, next_id);
    }
    if let Some(h) = &mut q.having {
        hoist_expr_literals(h, params, next_id);
    }
    for branch in &mut q.set_ops {
        hoist_query_literals(&mut branch.query, params, next_id);
    }
}

fn hoist_expr_literals(expr: &mut Expr, params: &mut Params, next_id: &mut usize) {
    match expr {
        Expr::Int(n) => {
            let name = format!("__hpql_vp_{}", *next_id);
            *next_id += 1;
            params.insert(name.clone(), Value::I64(*n));
            *expr = Expr::Param(name);
        }
        Expr::Float(f) if f.is_finite() => {
            let name = format!("__hpql_vp_{}", *next_id);
            *next_id += 1;
            params.insert(name.clone(), Value::F64(*f));
            *expr = Expr::Param(name);
        }
        Expr::Str(s) => {
            let name = format!("__hpql_vp_{}", *next_id);
            *next_id += 1;
            params.insert(name.clone(), Value::Str(std::mem::take(s)));
            *expr = Expr::Param(name);
        }
        Expr::Bool(b) => {
            let name = format!("__hpql_vp_{}", *next_id);
            *next_id += 1;
            params.insert(name.clone(), Value::Bool(*b));
            *expr = Expr::Param(name);
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            hoist_expr_literals(inner, params, next_id);
        }
        Expr::Binary { left, right, .. } => {
            hoist_expr_literals(left, params, next_id);
            hoist_expr_literals(right, params, next_id);
        }
        Expr::InList {
            expr: target, list, ..
        } => {
            hoist_expr_literals(target, params, next_id);
            for item in list {
                hoist_expr_literals(item, params, next_id);
            }
        }
        Expr::InSubquery {
            expr: target,
            subquery,
            ..
        } => {
            hoist_expr_literals(target, params, next_id);
            hoist_query_literals(subquery, params, next_id);
        }
        Expr::TupleCmpSubquery { lhs, subquery, .. }
        | Expr::TupleInSubquery { lhs, subquery, .. } => {
            for e in lhs {
                hoist_expr_literals(e, params, next_id);
            }
            hoist_query_literals(subquery, params, next_id);
        }
        Expr::OrderedAgg(oa) => {
            for arg in &mut oa.args {
                hoist_expr_literals(arg, params, next_id);
            }
            for item in &mut oa.order_by {
                hoist_expr_literals(&mut item.expr, params, next_id);
            }
        }
        Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
            hoist_query_literals(sub, params, next_id);
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            if let Some(s) = subject {
                hoist_expr_literals(s, params, next_id);
            }
            for (cond, val) in branches {
                hoist_expr_literals(cond, params, next_id);
                hoist_expr_literals(val, params, next_id);
            }
            if let Some(el) = else_expr {
                hoist_expr_literals(el, params, next_id);
            }
        }
        Expr::FuncCall { args, .. } => {
            for arg in args {
                hoist_expr_literals(arg, params, next_id);
            }
        }
        Expr::FilteredAgg { agg, filter } => {
            hoist_expr_literals(agg, params, next_id);
            hoist_expr_literals(filter, params, next_id);
        }
        Expr::Exists {
            filter: Some(f), ..
        } => hoist_expr_literals(f, params, next_id),
        _ => {}
    }
}

/// Additional sargable predicates derived from a `WHERE` expression for one base table.
#[derive(Debug, Default)]
pub(crate) struct DerivedSargables {
    pub(crate) eqs: Vec<(String, Value)>,
    pub(crate) ins: Vec<(String, Vec<Value>)>,
    pub(crate) ranges: Vec<(String, BinOp, Value)>,
}

const MAX_OR_BRANCHES: usize = 64;
const MAX_FACTORED_IN: usize = 64;

/// Derives sound sargable equality, `IN`, and range predicates from `filter` for `table`.
pub(crate) fn derive_sargables(
    table: &TableDef,
    alias: Option<&str>,
    filter: &Expr,
    joins: &[JoinClause],
    outer: Option<&RowMap>,
    params: &Params,
) -> DerivedSargables {
    let mut out = DerivedSargables::default();
    if !sargable_opt_enabled() {
        return out;
    }
    let ctx = OptCtx {
        table,
        alias,
        joins,
        outer,
        params,
    };
    collect_conjuncts(&ctx, filter, &mut out);
    out
}

struct OptCtx<'a> {
    table: &'a TableDef,
    alias: Option<&'a str>,
    joins: &'a [JoinClause],
    outer: Option<&'a RowMap>,
    params: &'a Params,
}

impl<'a> OptCtx<'a> {
    fn col_def(&self, name: &str) -> Option<&'a ColumnDef> {
        if let Some(c) = self.table.columns.iter().find(|c| c.name == name) {
            return Some(c);
        }
        if hpql_core::is_rowid_alias(name)
            && let Some(rowid_col) = self.table.rowid_column_name()
        {
            return self.table.columns.iter().find(|c| c.name == rowid_col);
        }
        None
    }

    fn matches_table(&self, qual: Option<&str>) -> bool {
        match qual {
            None => true,
            Some(q) => q == self.table.name || self.alias == Some(q),
        }
    }

    fn resolve_target_col(&self, expr: &Expr) -> Option<&'a ColumnDef> {
        let Expr::Col(col) = expr else {
            return None;
        };
        if !self.matches_table(col.qualifier.as_deref()) {
            return None;
        }
        self.col_def(&col.name)
    }

    fn eval_const(&self, expr: &Expr) -> Option<Value> {
        if !expr_is_const_for_table(expr, &self.table.name, self.alias, self.joins, self.outer) {
            return None;
        }
        let val = eval_expr(expr, self.outer, self.params).ok()?;
        if matches!(val, Value::Null) {
            return None;
        }
        Some(val)
    }
}

fn expr_is_const_for_table(
    expr: &Expr,
    table_name: &str,
    alias: Option<&str>,
    joins: &[JoinClause],
    outer: Option<&RowMap>,
) -> bool {
    match expr {
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::VecLit(_)
        | Expr::Param(_) => true,
        Expr::Col(col) => {
            if let Some(q) = &col.qualifier {
                if q == table_name || alias == Some(q.as_str()) {
                    return false;
                }
                if joins
                    .iter()
                    .any(|j| j.alias.as_deref() == Some(q.as_str()) || j.table == *q)
                {
                    return false;
                }
                return outer.is_some_and(|o| o.contains_key(&format!("{q}.{}", col.name)));
            }
            false
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            expr_is_const_for_table(inner, table_name, alias, joins, outer)
        }
        Expr::Binary { left, right, .. } => {
            expr_is_const_for_table(left, table_name, alias, joins, outer)
                && expr_is_const_for_table(right, table_name, alias, joins, outer)
        }
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } => {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "now"
                    | "unix_timestamp"
                    | "uuid"
                    | "uuid7"
                    | "randomblob"
                    | "changes"
                    | "total_changes"
                    | "last_insert_rowid"
                    | "raise"
            ) {
                return false;
            }
            args.iter()
                .all(|a| expr_is_const_for_table(a, table_name, alias, joins, outer))
        }
        _ => false,
    }
}

fn collect_conjuncts(ctx: &OptCtx<'_>, expr: &Expr, out: &mut DerivedSargables) {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            collect_conjuncts(ctx, left, out);
            collect_conjuncts(ctx, right, out);
        }
        Expr::Binary { op: BinOp::Or, .. } => {
            factor_and_merge_or(ctx, expr, out);
        }
        _ => {
            derive_atom_sargable(ctx, expr, out);
        }
    }
}

// --- Pass 1: Generic MonotonePreimage & Pass 4: LikePrefix / StartsWith / Glob ---

fn derive_atom_sargable(ctx: &OptCtx<'_>, expr: &Expr, out: &mut DerivedSargables) {
    match expr {
        Expr::Binary {
            left,
            op: op @ (BinOp::Like | BinOp::StartsWith | BinOp::Glob),
            right,
        } => {
            derive_string_prefix_bounds(ctx, left, *op, right, out);
        }
        Expr::Binary { left, op, right }
            if matches!(
                op,
                BinOp::Eq | BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq
            ) =>
        {
            if let Some(rhs_val) = ctx.eval_const(right) {
                derive_monotone_preimage(ctx, left, *op, &rhs_val, out);
            } else if let Some(lhs_val) = ctx.eval_const(left) {
                derive_monotone_preimage(ctx, right, flip_cmp(*op), &lhs_val, out);
            }
        }
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } if name.eq_ignore_ascii_case("between") && args.len() == 3 => {
            if let Some(lo) = ctx.eval_const(&args[1]) {
                derive_monotone_preimage(ctx, &args[0], BinOp::GtEq, &lo, out);
            }
            if let Some(hi) = ctx.eval_const(&args[2]) {
                derive_monotone_preimage(ctx, &args[0], BinOp::LtEq, &hi, out);
            }
        }
        _ => {}
    }
}

const fn flip_cmp(op: BinOp) -> BinOp {
    match op {
        BinOp::Lt => BinOp::Gt,
        BinOp::LtEq => BinOp::GtEq,
        BinOp::Gt => BinOp::Lt,
        BinOp::GtEq => BinOp::LtEq,
        other => other,
    }
}

/// Computes the smallest valid UTF-8 string strictly greater than every string starting with
/// `prefix`, or `None` if `prefix` consists solely of `char::MAX`.
#[must_use]
pub fn next_utf8_prefix(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(last) = chars.pop() {
        let code = u32::from(last);
        let next_code = if code == 0xD7FF {
            0xE000
        } else if code < u32::from(char::MAX) {
            code + 1
        } else {
            continue;
        };
        if let Some(next_ch) = char::from_u32(next_code) {
            chars.push(next_ch);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

fn derive_string_prefix_bounds(
    ctx: &OptCtx<'_>,
    left: &Expr,
    op: BinOp,
    right: &Expr,
    out: &mut DerivedSargables,
) {
    let Some(col) = ctx.resolve_target_col(left) else {
        return;
    };
    if !matches!(
        col.col_type,
        ColumnType::Str { .. }
            | ColumnType::Char(_)
            | ColumnType::MediumText
            | ColumnType::LongText
    ) {
        return;
    }
    let Some(Value::Str(pat)) = ctx.eval_const(right) else {
        return;
    };

    match op {
        BinOp::StartsWith => {
            if pat.is_empty() {
                return;
            }
            out.ranges
                .push((col.name.clone(), BinOp::GtEq, Value::Str(pat.clone())));
            if let Some(upper) = next_utf8_prefix(&pat) {
                out.ranges
                    .push((col.name.clone(), BinOp::Lt, Value::Str(upper)));
            }
        }
        BinOp::Like => {
            if crate::eval::is_sqlite_mode() {
                return;
            }
            let wildcard_pos = pat.find(['%', '_']);
            let prefix = match wildcard_pos {
                None => {
                    // Wildcard-free case-sensitive `LIKE 'exact'` implies exact equality.
                    out.eqs.push((col.name.clone(), Value::Str(pat)));
                    return;
                }
                Some(0) => return,
                Some(pos) => &pat[..pos],
            };
            out.ranges
                .push((col.name.clone(), BinOp::GtEq, Value::Str(prefix.to_owned())));
            if let Some(upper) = next_utf8_prefix(prefix) {
                out.ranges
                    .push((col.name.clone(), BinOp::Lt, Value::Str(upper)));
            }
        }
        BinOp::Glob => {
            let wildcard_pos = pat.find(['*', '?', '[']);
            let prefix = match wildcard_pos {
                None => {
                    out.eqs.push((col.name.clone(), Value::Str(pat)));
                    return;
                }
                Some(0) => return,
                Some(pos) => &pat[..pos],
            };
            out.ranges
                .push((col.name.clone(), BinOp::GtEq, Value::Str(prefix.to_owned())));
            if let Some(upper) = next_utf8_prefix(prefix) {
                out.ranges
                    .push((col.name.clone(), BinOp::Lt, Value::Str(upper)));
            }
        }
        _ => {}
    }
}

/// Direction of monotonicity for a unary function over an ordered domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Monotonicity {
    NonDecreasing,
    NonIncreasing,
}

/// Discrete integer-backed domain bounds for binary-search preimage inversion.
#[derive(Clone, Copy, Debug)]
struct DiscreteDomain {
    lo: i64,
    hi: i64,
    kind: DomainKind,
}

#[derive(Clone, Copy, Debug)]
enum DomainKind {
    I32,
    I64,
    Date,
    Timestamp,
}

impl DomainKind {
    fn to_value(self, x: i64) -> Value {
        match self {
            Self::I32 => Value::I32(i32::try_from(x).unwrap_or(i32::MIN)),
            Self::I64 => Value::I64(x),
            Self::Date => Value::Date(i32::try_from(x).unwrap_or(i32::MIN)),
            Self::Timestamp => Value::Timestamp(x),
        }
    }
}

/// Timestamp bounds covering years `0000-01-01 00:00:00 UTC` through `9999-12-31 23:59:59.999999 UTC`.
const TS_YEAR_0000_START: i64 = -62_167_219_200_000_000;
const TS_YEAR_9999_END: i64 = 253_402_300_799_999_999;
/// Days since `1970-01-01` covering `0000-01-01` through `9999-12-31`.
const DATE_YEAR_0000_START: i64 = -719_528;
const DATE_YEAR_9999_END: i64 = 2_932_896;
/// Unix seconds covering `0000-01-01 00:00:00` through `9999-12-31 23:59:59`.
const UNIX_YEAR_0000_START: i64 = -62_167_219_200;
const UNIX_YEAR_9999_END: i64 = 253_402_300_799;

fn int_domain(col_type: &ColumnType) -> Option<DiscreteDomain> {
    match col_type {
        ColumnType::I16 => Some(DiscreteDomain {
            lo: i64::from(i16::MIN),
            hi: i64::from(i16::MAX),
            kind: DomainKind::I32,
        }),
        ColumnType::I32 => Some(DiscreteDomain {
            lo: i64::from(i32::MIN),
            hi: i64::from(i32::MAX),
            kind: DomainKind::I32,
        }),
        ColumnType::U32 => Some(DiscreteDomain {
            lo: 0,
            hi: i64::from(u32::MAX),
            kind: DomainKind::I64,
        }),
        ColumnType::I64 => Some(DiscreteDomain {
            lo: i64::MIN,
            hi: i64::MAX,
            kind: DomainKind::I64,
        }),
        _ => None,
    }
}

/// Overflow-safe midpoint `lo + ((hi - lo) / 2)` for arbitrary `i64` bounds `lo <= hi`.
#[inline]
const fn midpoint_i64(lo: i64, hi: i64) -> i64 {
    let diff = hi.abs_diff(lo);
    lo.wrapping_add_unsigned(diff / 2)
}

/// Binary search for the smallest `x in [lo, hi]` where `pred(x)` is `true`
/// (assuming `pred` transitions monotonically from `false` to `true`).
fn first_true(mut lo: i64, mut hi: i64, mut pred: impl FnMut(i64) -> bool) -> Option<i64> {
    if lo > hi || !pred(hi) {
        return None;
    }
    while lo < hi {
        let mid = midpoint_i64(lo, hi);
        if pred(mid) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(lo)
}

/// Binary search for the largest `x in [lo, hi]` where `pred(x)` is `true`
/// (assuming `pred` transitions monotonically from `true` to `false`).
fn last_true(mut lo: i64, mut hi: i64, mut pred: impl FnMut(i64) -> bool) -> Option<i64> {
    if lo > hi || !pred(lo) {
        return None;
    }
    while lo < hi {
        let diff = hi.abs_diff(lo);
        let mid = lo.wrapping_add_unsigned(diff.div_ceil(2));
        if pred(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Some(lo)
}

fn cmp_values_ordered(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    #[allow(clippy::cast_precision_loss)]
    match (a, b) {
        (Value::I32(x), Value::I32(y)) | (Value::Date(x), Value::Date(y)) => Some(x.cmp(y)),
        (Value::I64(x), Value::I64(y)) | (Value::Timestamp(x), Value::Timestamp(y)) => {
            Some(x.cmp(y))
        }
        (Value::I32(x), Value::I64(y)) => Some(i64::from(*x).cmp(y)),
        (Value::I64(x), Value::I32(y)) => Some(x.cmp(&i64::from(*y))),
        (Value::F64(x), Value::F64(y)) if x.is_finite() && y.is_finite() => Some(x.total_cmp(y)),
        (Value::F64(x), Value::I64(y)) if x.is_finite() => Some(x.total_cmp(&(*y as f64))),
        (Value::I64(x), Value::F64(y)) if y.is_finite() => Some((*x as f64).total_cmp(y)),
        (Value::F64(x), Value::I32(y)) if x.is_finite() => Some(x.total_cmp(&f64::from(*y))),
        (Value::I32(x), Value::F64(y)) if y.is_finite() => Some(f64::from(*x).total_cmp(y)),
        (Value::Str(x), Value::Str(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

fn is_monotone_iso_strftime_fmt(fmt: &str) -> bool {
    matches!(
        fmt,
        "%Y" | "%Y-%m" | "%Y-%m-%d" | "%Y-%m-%d %H" | "%Y-%m-%d %H:%M" | "%Y-%m-%d %H:%M:%S"
    )
}

fn starts_with_four_digit_year(s: &str) -> bool {
    s.len() >= 4 && s.as_bytes()[..4].iter().all(u8::is_ascii_digit)
}

fn derive_monotone_preimage(
    ctx: &OptCtx<'_>,
    expr: &Expr,
    op: BinOp,
    target: &Value,
    out: &mut DerivedSargables,
) {
    // 1. Unary/datetime monotone functions: `floor(col)`, `date(col)`, `datetime(col)`, `unixepoch(col)`, `strftime(fmt, col)`.
    if let Expr::FuncCall {
        name,
        distinct: false,
        args,
    } = expr
    {
        let fname = name.to_ascii_lowercase();
        if fname == "floor" && args.len() == 1 {
            if let Some(col) = ctx.resolve_target_col(&args[0]) {
                derive_floor_preimage(col, op, target, out);
            }
            return;
        }
        if matches!(
            fname.as_str(),
            "date" | "datetime" | "unixepoch" | "strftime"
        ) {
            derive_datetime_preimage(ctx, &fname, args, op, target, out);
            return;
        }
    }

    // 2. Integer arithmetic monotone expressions: `col + k`, `col - k`, `k + col`, `k - col`, `col * k`, `col / k`.
    if let Expr::Binary {
        left,
        op: arith_op,
        right,
    } = expr
        && matches!(arith_op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div)
    {
        derive_int_arith_preimage(ctx, left, *arith_op, right, op, target, out);
    }
}

fn derive_floor_preimage(col: &ColumnDef, op: BinOp, target: &Value, out: &mut DerivedSargables) {
    // On integer columns, `floor(col)` is the identity function.
    if int_domain(&col.col_type).is_some() {
        if op == BinOp::Eq {
            out.eqs.push((col.name.clone(), target.clone()));
        } else {
            out.ranges.push((col.name.clone(), op, target.clone()));
        }
        return;
    }
    // Closed-form exact preimage for `floor(f64_col) <op> finite_const`.
    if col.col_type != ColumnType::F64 {
        return;
    }
    #[allow(clippy::cast_precision_loss)]
    let c = match target {
        Value::F64(f) if f.is_finite() => *f,
        Value::I64(n) => *n as f64,
        Value::I32(n) => f64::from(*n),
        _ => return,
    };
    let is_integral = (c.fract()).abs() == 0.0;
    match op {
        BinOp::Eq if is_integral => {
            out.ranges
                .push((col.name.clone(), BinOp::GtEq, Value::F64(c)));
            out.ranges
                .push((col.name.clone(), BinOp::Lt, Value::F64(c + 1.0)));
        }
        BinOp::GtEq => {
            let lo = c.ceil();
            out.ranges
                .push((col.name.clone(), BinOp::GtEq, Value::F64(lo)));
        }
        BinOp::Gt => {
            let lo = c.floor() + 1.0;
            out.ranges
                .push((col.name.clone(), BinOp::GtEq, Value::F64(lo)));
        }
        BinOp::LtEq => {
            let hi = c.floor() + 1.0;
            out.ranges
                .push((col.name.clone(), BinOp::Lt, Value::F64(hi)));
        }
        BinOp::Lt => {
            let hi = c.ceil();
            out.ranges
                .push((col.name.clone(), BinOp::Lt, Value::F64(hi)));
        }
        _ => {}
    }
}

fn derive_datetime_preimage(
    ctx: &OptCtx<'_>,
    fname: &str,
    args: &[Expr],
    op: BinOp,
    target: &Value,
    out: &mut DerivedSargables,
) {
    let (fmt_opt, col_arg_idx, mod_start_idx) = if fname == "strftime" {
        if args.len() < 2 {
            return;
        }
        let Some(Value::Str(fmt)) = ctx.eval_const(&args[0]) else {
            return;
        };
        if !is_monotone_iso_strftime_fmt(&fmt) {
            return;
        }
        (Some(fmt), 1, 2)
    } else {
        if args.is_empty() {
            return;
        }
        (None, 0, 1)
    };

    let Some(col) = ctx.resolve_target_col(&args[col_arg_idx]) else {
        return;
    };

    // Only allow simple, strictly order-preserving modifiers (none or single `'unixepoch'` for integer cols).
    let mods: Vec<Value> = args[mod_start_idx..]
        .iter()
        .filter_map(|a| ctx.eval_const(a))
        .collect();
    if mods.len() != args.len() - mod_start_idx {
        return;
    }

    let (domain, require_unixepoch_mod) = match col.col_type {
        ColumnType::Timestamp if mods.is_empty() => (
            DiscreteDomain {
                lo: TS_YEAR_0000_START,
                hi: TS_YEAR_9999_END,
                kind: DomainKind::Timestamp,
            },
            false,
        ),
        ColumnType::Date if mods.is_empty() => (
            DiscreteDomain {
                lo: DATE_YEAR_0000_START,
                hi: DATE_YEAR_9999_END,
                kind: DomainKind::Date,
            },
            false,
        ),
        ColumnType::I64
            if mods.len() == 1
                && matches!(&mods[0], Value::Str(m) if m.trim().eq_ignore_ascii_case("unixepoch")) =>
        {
            (
                DiscreteDomain {
                    lo: UNIX_YEAR_0000_START,
                    hi: UNIX_YEAR_9999_END,
                    kind: DomainKind::I64,
                },
                true,
            )
        }
        _ => return,
    };

    let is_string_output = fname != "unixepoch";
    if is_string_output {
        let Value::Str(target_s) = target else {
            return;
        };
        if !starts_with_four_digit_year(target_s) {
            return;
        }
        // Years >= 10000 format with 5+ digits starting with '1'..'9'; for `<`/`<=` a year-10000
        // row could lexicographically sort before e.g. '2026'. Only emit bounds that are 100%
        // sound across the entire column range: `=` (exact 4-digit year window) and `>=`/`>`
        // when the target year starts with '1'..'9' (so negative/0000-0999 years are < target
        // and all years >= 10000 have timestamps > lo).
        match op {
            BinOp::Eq => {}
            BinOp::GtEq | BinOp::Gt if target_s.as_bytes()[0] >= b'1' => {}
            _ => return,
        }
    } else if !matches!(target, Value::I64(_) | Value::I32(_)) {
        return;
    }

    let eval_point = |x: i64| -> Option<Value> {
        let mut call_args = Vec::with_capacity(3);
        if let Some(ref fmt) = fmt_opt {
            call_args.push(Value::Str(fmt.clone()));
        }
        call_args.push(domain.kind.to_value(x));
        if require_unixepoch_mod {
            call_args.push(Value::Str("unixepoch".to_owned()));
        }
        crate::eval::datetime::evaluate(fname, &call_args).ok()
    };

    let emit_upper_open = is_string_output && matches!(op, BinOp::GtEq | BinOp::Gt);
    solve_monotone_domain(
        col,
        domain,
        Monotonicity::NonDecreasing,
        op,
        target,
        emit_upper_open,
        eval_point,
        out,
    );
}

#[allow(clippy::too_many_lines)]
fn derive_int_arith_preimage(
    ctx: &OptCtx<'_>,
    left: &Expr,
    arith_op: BinOp,
    right: &Expr,
    cmp_op: BinOp,
    target: &Value,
    out: &mut DerivedSargables,
) {
    let target_i64 = match target {
        Value::I64(n) => *n,
        Value::I32(n) => i64::from(*n),
        _ => return,
    };

    let (col, k, col_on_left) = if let Some(c) = ctx.resolve_target_col(left)
        && let Some(kv) = ctx.eval_const(right)
    {
        let Some(k_num) = as_i64(&kv) else {
            return;
        };
        (c, k_num, true)
    } else if let Some(c) = ctx.resolve_target_col(right)
        && let Some(kv) = ctx.eval_const(left)
        && matches!(arith_op, BinOp::Add | BinOp::Sub | BinOp::Mul)
    {
        let Some(k_num) = as_i64(&kv) else {
            return;
        };
        (c, k_num, false)
    } else {
        return;
    };

    let Some(domain) = int_domain(&col.col_type) else {
        return;
    };
    if matches!(arith_op, BinOp::Mul | BinOp::Div) && k == 0 {
        return;
    }

    // Restrict evaluation safely so checked overflow at extreme i64 boundaries cannot invert order.
    let (safe_lo, safe_hi, mono) = match (arith_op, col_on_left) {
        (BinOp::Add, _) => {
            let lo = if k < 0 {
                domain.lo.max(i64::MIN.saturating_sub(k))
            } else {
                domain.lo
            };
            let hi = if k > 0 {
                domain.hi.min(i64::MAX.saturating_sub(k))
            } else {
                domain.hi
            };
            // Only rewrite when the full column domain cannot wrap/error on overflow, or when
            // target is strictly bounded away from overflow.
            if lo > domain.lo || hi < domain.hi {
                // Overflowing rows would error at runtime anyway; clamping to valid domain is safe
                // ONLY for narrow types (i16/i32/u32) where i64 arithmetic cannot overflow.
                if matches!(col.col_type, ColumnType::I64) {
                    return;
                }
            }
            (lo, hi, Monotonicity::NonDecreasing)
        }
        (BinOp::Sub, true) => {
            if matches!(col.col_type, ColumnType::I64) && k != 0 {
                return;
            }
            (domain.lo, domain.hi, Monotonicity::NonDecreasing)
        }
        (BinOp::Sub, false) => {
            if matches!(col.col_type, ColumnType::I64) {
                return;
            }
            (domain.lo, domain.hi, Monotonicity::NonIncreasing)
        }
        (BinOp::Mul, _) => {
            if matches!(col.col_type, ColumnType::I64) {
                return;
            }
            if i128::from(domain.lo)
                .checked_mul(i128::from(k))
                .is_none_or(|v| v < i128::from(i64::MIN) || v > i128::from(i64::MAX))
                || i128::from(domain.hi)
                    .checked_mul(i128::from(k))
                    .is_none_or(|v| v < i128::from(i64::MIN) || v > i128::from(i64::MAX))
            {
                return;
            }
            let mono = if k > 0 {
                Monotonicity::NonDecreasing
            } else {
                Monotonicity::NonIncreasing
            };
            (domain.lo, domain.hi, mono)
        }
        (BinOp::Div, true) => {
            // `i64::MIN / -1` overflows; skip k == -1 on i64.
            if matches!(col.col_type, ColumnType::I64) && k == -1 {
                return;
            }
            let mono = if k > 0 {
                Monotonicity::NonDecreasing
            } else {
                Monotonicity::NonIncreasing
            };
            (domain.lo, domain.hi, mono)
        }
        _ => return,
    };

    let target_val = Value::I64(target_i64);
    let eval_point = |x: i64| -> Option<Value> {
        let res = match (arith_op, col_on_left) {
            (BinOp::Add, _) => x.checked_add(k)?,
            (BinOp::Sub, true) => x.checked_sub(k)?,
            (BinOp::Sub, false) => k.checked_sub(x)?,
            (BinOp::Mul, _) => x.checked_mul(k)?,
            (BinOp::Div, true) => x.checked_div(k)?,
            _ => return None,
        };
        Some(Value::I64(res))
    };

    solve_monotone_domain(
        col,
        DiscreteDomain {
            lo: safe_lo,
            hi: safe_hi,
            kind: domain.kind,
        },
        mono,
        cmp_op,
        &target_val,
        false,
        eval_point,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn solve_monotone_domain(
    col: &ColumnDef,
    domain: DiscreteDomain,
    mono: Monotonicity,
    op: BinOp,
    target: &Value,
    open_upper: bool,
    mut eval_point: impl FnMut(i64) -> Option<Value>,
    out: &mut DerivedSargables,
) {
    use std::cmp::Ordering;

    let cmp_target = |x: i64, eval: &mut dyn FnMut(i64) -> Option<Value>| -> Option<Ordering> {
        let val = eval(x)?;
        let ord = cmp_values_ordered(&val, target)?;
        Some(match mono {
            Monotonicity::NonDecreasing => ord,
            Monotonicity::NonIncreasing => ord.reverse(),
        })
    };

    // Under `NonIncreasing`, `f(x) >= c` behaves like `(-f)(x) <= (-c)`, so flip comparison.
    let eff_op = match mono {
        Monotonicity::NonDecreasing => op,
        Monotonicity::NonIncreasing => flip_cmp(op),
    };

    match eff_op {
        BinOp::Eq => {
            let lo = first_true(domain.lo, domain.hi, |x| {
                matches!(
                    cmp_target(x, &mut eval_point),
                    Some(Ordering::Equal | Ordering::Greater)
                )
            });
            let hi = last_true(domain.lo, domain.hi, |x| {
                matches!(
                    cmp_target(x, &mut eval_point),
                    Some(Ordering::Less | Ordering::Equal)
                )
            });
            if let (Some(l), Some(h)) = (lo, hi)
                && l <= h
                && matches!(cmp_target(l, &mut eval_point), Some(Ordering::Equal))
                && matches!(cmp_target(h, &mut eval_point), Some(Ordering::Equal))
            {
                if l == h {
                    out.eqs.push((col.name.clone(), domain.kind.to_value(l)));
                } else {
                    out.ranges
                        .push((col.name.clone(), BinOp::GtEq, domain.kind.to_value(l)));
                    out.ranges
                        .push((col.name.clone(), BinOp::LtEq, domain.kind.to_value(h)));
                }
            }
        }
        BinOp::GtEq => {
            if let Some(l) = first_true(domain.lo, domain.hi, |x| {
                matches!(
                    cmp_target(x, &mut eval_point),
                    Some(Ordering::Equal | Ordering::Greater)
                )
            }) {
                out.ranges
                    .push((col.name.clone(), BinOp::GtEq, domain.kind.to_value(l)));
                if !open_upper && domain.hi < i64::MAX && matches!(col.col_type, ColumnType::I64) {
                    // Only emit upper cap when strictly needed (none needed for open-ended >=).
                }
            }
        }
        BinOp::Gt => {
            if let Some(l) = first_true(domain.lo, domain.hi, |x| {
                matches!(cmp_target(x, &mut eval_point), Some(Ordering::Greater))
            }) {
                out.ranges
                    .push((col.name.clone(), BinOp::GtEq, domain.kind.to_value(l)));
            }
        }
        BinOp::LtEq => {
            if let Some(h) = last_true(domain.lo, domain.hi, |x| {
                matches!(
                    cmp_target(x, &mut eval_point),
                    Some(Ordering::Less | Ordering::Equal)
                )
            }) {
                out.ranges
                    .push((col.name.clone(), BinOp::LtEq, domain.kind.to_value(h)));
            }
        }
        BinOp::Lt => {
            if let Some(h) = last_true(domain.lo, domain.hi, |x| {
                matches!(cmp_target(x, &mut eval_point), Some(Ordering::Less))
            }) {
                out.ranges
                    .push((col.name.clone(), BinOp::LtEq, domain.kind.to_value(h)));
            }
        }
        _ => {}
    }
}

fn as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::I64(n) => Some(*n),
        Value::I32(n) => Some(i64::from(*n)),
        _ => None,
    }
}

// --- Pass 2: PredicateFactoring & Pass 3: OrRangeMerge ---

/// Single-column summary extracted from one disjunct branch of an `OR` expression.
#[derive(Debug, Clone)]
enum BranchColConstraint {
    /// Exact set of discrete equality / `IN` values (`col = v` or `col IN (v1, v2)`).
    Discrete(Vec<Value>),
    /// Contiguous range `[lo, hi]` with inclusive flags.
    Range {
        lo: Option<(Value, bool)>,
        hi: Option<(Value, bool)>,
    },
}

fn flatten_or_branches<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) -> bool {
    if out.len() > MAX_OR_BRANCHES {
        return false;
    }
    if let Expr::Binary {
        left,
        op: BinOp::Or,
        right,
    } = expr
    {
        flatten_or_branches(left, out) && flatten_or_branches(right, out)
    } else {
        out.push(expr);
        out.len() <= MAX_OR_BRANCHES
    }
}

fn extract_branch_constraints(
    ctx: &OptCtx<'_>,
    expr: &Expr,
    out: &mut BTreeMap<String, BranchColConstraint>,
) {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            extract_branch_constraints(ctx, left, out);
            extract_branch_constraints(ctx, right, out);
        }
        Expr::Binary { left, op, right } => match op {
            BinOp::Eq => {
                let (col, val) = if let Some(c) = ctx.resolve_target_col(left)
                    && let Some(v) = ctx.eval_const(right)
                {
                    (c, v)
                } else if let Some(c) = ctx.resolve_target_col(right)
                    && let Some(v) = ctx.eval_const(left)
                {
                    (c, v)
                } else {
                    return;
                };
                out.insert(col.name.clone(), BranchColConstraint::Discrete(vec![val]));
            }
            BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq => {
                let (col, eff_op, val) = if let Some(c) = ctx.resolve_target_col(left)
                    && let Some(v) = ctx.eval_const(right)
                {
                    (c, *op, v)
                } else if let Some(c) = ctx.resolve_target_col(right)
                    && let Some(v) = ctx.eval_const(left)
                {
                    (c, flip_cmp(*op), v)
                } else {
                    return;
                };
                merge_range_into_branch(out, &col.name, eff_op, val);
            }
            _ => {}
        },
        Expr::InList {
            expr: inner,
            list,
            negated: false,
        } => {
            let Some(col) = ctx.resolve_target_col(inner) else {
                return;
            };
            let mut vals = Vec::with_capacity(list.len());
            for item in list {
                let Some(v) = ctx.eval_const(item) else {
                    return;
                };
                vals.push(v);
            }
            if !vals.is_empty() {
                out.insert(col.name.clone(), BranchColConstraint::Discrete(vals));
            }
        }
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } if name.eq_ignore_ascii_case("between") && args.len() == 3 => {
            let Some(col) = ctx.resolve_target_col(&args[0]) else {
                return;
            };
            if let Some(lo) = ctx.eval_const(&args[1]) {
                merge_range_into_branch(out, &col.name, BinOp::GtEq, lo);
            }
            if let Some(hi) = ctx.eval_const(&args[2]) {
                merge_range_into_branch(out, &col.name, BinOp::LtEq, hi);
            }
        }
        _ => {}
    }
}

fn merge_range_into_branch(
    map: &mut BTreeMap<String, BranchColConstraint>,
    col_name: &str,
    op: BinOp,
    val: Value,
) {
    let entry = map
        .entry(col_name.to_owned())
        .or_insert(BranchColConstraint::Range { lo: None, hi: None });
    if let BranchColConstraint::Range { lo, hi } = entry {
        match op {
            BinOp::GtEq => *lo = Some(tighter_lo(lo.take(), (val, true))),
            BinOp::Gt => *lo = Some(tighter_lo(lo.take(), (val, false))),
            BinOp::LtEq => *hi = Some(tighter_hi(hi.take(), (val, true))),
            BinOp::Lt => *hi = Some(tighter_hi(hi.take(), (val, false))),
            _ => {}
        }
    }
}

fn tighter_lo(a: Option<(Value, bool)>, b: (Value, bool)) -> (Value, bool) {
    let Some(a) = a else {
        return b;
    };
    match cmp_values_ordered(&a.0, &b.0) {
        Some(std::cmp::Ordering::Less) => b,
        Some(std::cmp::Ordering::Equal) => (a.0, a.1 && b.1),
        Some(std::cmp::Ordering::Greater) | None => a,
    }
}

fn tighter_hi(a: Option<(Value, bool)>, b: (Value, bool)) -> (Value, bool) {
    let Some(a) = a else {
        return b;
    };
    match cmp_values_ordered(&a.0, &b.0) {
        Some(std::cmp::Ordering::Greater) => b,
        Some(std::cmp::Ordering::Equal) => (a.0, a.1 && b.1),
        Some(std::cmp::Ordering::Less) | None => a,
    }
}

fn broader_lo(a: (Value, bool), b: (Value, bool)) -> Option<(Value, bool)> {
    match cmp_values_ordered(&a.0, &b.0)? {
        std::cmp::Ordering::Less => Some(a),
        std::cmp::Ordering::Greater => Some(b),
        std::cmp::Ordering::Equal => Some((a.0, a.1 || b.1)),
    }
}

fn broader_hi(a: (Value, bool), b: (Value, bool)) -> Option<(Value, bool)> {
    match cmp_values_ordered(&a.0, &b.0)? {
        std::cmp::Ordering::Greater => Some(a),
        std::cmp::Ordering::Less => Some(b),
        std::cmp::Ordering::Equal => Some((a.0, a.1 || b.1)),
    }
}

#[allow(clippy::too_many_lines)]
fn factor_and_merge_or(ctx: &OptCtx<'_>, expr: &Expr, out: &mut DerivedSargables) {
    let mut branches = Vec::new();
    if !flatten_or_branches(expr, &mut branches) || branches.len() < 2 {
        return;
    }

    let mut per_branch: Vec<BTreeMap<String, BranchColConstraint>> =
        Vec::with_capacity(branches.len());
    for branch in &branches {
        let mut map = BTreeMap::new();
        extract_branch_constraints(ctx, branch, &mut map);
        if map.is_empty() {
            // An unconstrained disjunct prevents factoring any column across all branches.
            return;
        }
        per_branch.push(map);
    }

    // Intersect column names constrained in EVERY branch.
    let mut common_cols: BTreeSet<String> = per_branch[0].keys().cloned().collect();
    for map in &per_branch[1..] {
        common_cols.retain(|k| map.contains_key(k));
        if common_cols.is_empty() {
            return;
        }
    }

    for col_name in common_cols {
        // Case A: Every branch constrains `col_name` via discrete equality / IN values -> factor `col IN (...)`.
        let all_discrete = per_branch
            .iter()
            .all(|m| matches!(m.get(&col_name), Some(BranchColConstraint::Discrete(_))));
        if all_discrete {
            let mut combined: Vec<Value> = Vec::new();
            let mut exceeded = false;
            for map in &per_branch {
                if let Some(BranchColConstraint::Discrete(vals)) = map.get(&col_name) {
                    for v in vals {
                        if !combined.iter().any(|existing| values_equal(existing, v)) {
                            if combined.len() >= MAX_FACTORED_IN {
                                exceeded = true;
                                break;
                            }
                            combined.push(v.clone());
                        }
                    }
                }
                if exceeded {
                    break;
                }
            }
            if !exceeded && !combined.is_empty() {
                if combined.len() == 1 {
                    out.eqs.push((col_name, combined.remove(0)));
                } else {
                    out.ins.push((col_name, combined));
                }
                continue;
            }
        }

        // Case B: Merge ranges/discrete points into a covering interval envelope `[min_lo, max_hi]`
        // (exact when intervals overlap or are integer-adjacent, sound envelope otherwise).
        let mut env_lo: Option<(Value, bool)> = None;
        let mut env_hi: Option<(Value, bool)> = None;
        let mut all_have_lo = true;
        let mut all_have_hi = true;

        for map in &per_branch {
            let (b_lo, b_hi) = match map.get(&col_name) {
                Some(BranchColConstraint::Range { lo, hi }) => (lo.clone(), hi.clone()),
                Some(BranchColConstraint::Discrete(vals)) => {
                    let mut min_v: Option<Value> = None;
                    let mut max_v: Option<Value> = None;
                    for v in vals {
                        min_v = match min_v {
                            None => Some(v.clone()),
                            Some(cur) => {
                                if cmp_values_ordered(v, &cur) == Some(std::cmp::Ordering::Less) {
                                    Some(v.clone())
                                } else {
                                    Some(cur)
                                }
                            }
                        };
                        max_v = match max_v {
                            None => Some(v.clone()),
                            Some(cur) => {
                                if cmp_values_ordered(v, &cur) == Some(std::cmp::Ordering::Greater)
                                {
                                    Some(v.clone())
                                } else {
                                    Some(cur)
                                }
                            }
                        };
                    }
                    (min_v.map(|v| (v, true)), max_v.map(|v| (v, true)))
                }
                None => (None, None),
            };

            if all_have_lo {
                if let Some(l) = b_lo {
                    env_lo = match env_lo.take() {
                        None => Some(l),
                        Some(cur) => {
                            if let Some(merged) = broader_lo(cur, l) {
                                Some(merged)
                            } else {
                                all_have_lo = false;
                                None
                            }
                        }
                    };
                } else {
                    all_have_lo = false;
                    env_lo = None;
                }
            }

            if all_have_hi {
                if let Some(h) = b_hi {
                    env_hi = match env_hi.take() {
                        None => Some(h),
                        Some(cur) => {
                            if let Some(merged) = broader_hi(cur, h) {
                                Some(merged)
                            } else {
                                all_have_hi = false;
                                None
                            }
                        }
                    };
                } else {
                    all_have_hi = false;
                    env_hi = None;
                }
            }
        }

        if all_have_lo && let Some((lo_val, lo_inc)) = env_lo {
            let op = if lo_inc { BinOp::GtEq } else { BinOp::Gt };
            out.ranges.push((col_name.clone(), op, lo_val));
        }
        if all_have_hi && let Some((hi_val, hi_inc)) = env_hi {
            let op = if hi_inc { BinOp::LtEq } else { BinOp::Lt };
            out.ranges.push((col_name, op, hi_val));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_utf8_prefix_handles_ascii_surrogate_gap_and_max_char() {
        assert_eq!(next_utf8_prefix("abc").as_deref(), Some("abd"));
        assert_eq!(next_utf8_prefix("a\u{D7FF}").as_deref(), Some("a\u{E000}"));
        assert_eq!(next_utf8_prefix("a\u{10FFFF}").as_deref(), Some("b"));
        assert_eq!(next_utf8_prefix("\u{10FFFF}"), None);
    }

    #[test]
    fn discrete_binary_search_finds_exact_bounds_without_overflow() {
        assert_eq!(midpoint_i64(i64::MIN, i64::MAX), -1);
        assert_eq!(first_true(0, 100, |x| x / 10 >= 3), Some(30));
        assert_eq!(last_true(0, 100, |x| x / 10 <= 3), Some(39));
        assert_eq!(first_true(i64::MIN, i64::MAX, |x| x >= 0), Some(0));
    }

    #[test]
    fn verify_scope_restores_previous_flags_on_drop() {
        assert!(sargable_opt_enabled());
        {
            let _g1 = VerifyScope::enter(VerifyFlags::DISABLE_SARGABLE_OPT);
            assert!(!sargable_opt_enabled());
            assert!(fast_read_enabled());
            {
                let _g2 = VerifyScope::enter(
                    VerifyFlags::DISABLE_FAST_READ.union(VerifyFlags::FORCE_HASH_ZERO),
                );
                assert!(sargable_opt_enabled());
                assert!(!fast_read_enabled());
                assert!(force_hash_zero());
            }
            assert!(!sargable_opt_enabled());
            assert!(!force_hash_zero());
        }
        assert!(sargable_opt_enabled());
    }
}

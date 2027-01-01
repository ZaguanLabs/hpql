//! Keep results in encounter order. The hash tables only map keys to positions.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, Value};
use hpql_lang::ast::{ColRef, Expr, GetQuery, SelectItem};

use super::compact::{
    CompactStr, EMPTY_SLOT, PerfectHashIndex, SaltedHashTable, StringArena, hash_bytes_salted,
};
use super::{
    AggCtx, CteEnv, Engine, Params, QueryResult, RowMap, Session, compare_keys,
    eval_aggregate_expr, eval_having_expr_with_select, heap_bytes, subquery, values_equal,
};

/// Single-value distinct key for `COUNT(DISTINCT)` and `SUM(DISTINCT)` that
/// unifies numeric equivalence classes (`I32`, `I64`, `Bool`, `F64`, `Decimal`)
/// while preserving `Hash`/`Eq` consistency.
pub(super) struct DistinctValue(pub(super) Value);

impl DistinctValue {
    pub(super) fn new(value: Value) -> Option<Self> {
        if matches!(value, Value::Null) || !value.eq(&value) {
            return None;
        }
        Some(Self(value))
    }
}

impl PartialEq for DistinctValue {
    fn eq(&self, other: &Self) -> bool {
        let num = |v: &Value| {
            matches!(
                v,
                Value::Bool(_)
                    | Value::I32(_)
                    | Value::I64(_)
                    | Value::F64(_)
                    | Value::Decimal { .. }
            )
        };
        if num(&self.0) && num(&other.0) {
            values_equal(&self.0, &other.0)
        } else {
            self.0 == other.0
        }
    }
}

impl Eq for DistinctValue {}

/// Lossy conversion from `Decimal(mantissa, scale)` to `f64` matching
/// `format!("{mantissa}e-{scale}").parse::<f64>()` bit-for-bit without heap allocation.
#[inline]
pub(super) fn decimal_to_f64_lossy(mantissa: i128, scale: u8) -> f64 {
    use std::io::Write;
    if mantissa == 0 {
        return 0.0;
    }
    if scale == 0 {
        #[allow(clippy::cast_precision_loss)]
        return mantissa as f64;
    }
    let mut buf = [0u8; 64];
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    if write!(&mut cur, "{mantissa}e-{scale}").is_ok() {
        let len = usize::try_from(cur.position()).unwrap_or(0);
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            return s.parse::<f64>().unwrap_or(0.0);
        }
    }
    0.0
}

fn canonical_numeric_hash_bits(v: &Value) -> Option<u64> {
    let f = match v {
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::I32(n) => f64::from(*n),
        #[allow(clippy::cast_precision_loss)]
        Value::I64(n) => *n as f64,
        Value::F64(f) => *f,
        Value::Decimal { mantissa, scale } => decimal_to_f64_lossy(*mantissa, *scale),
        _ => return None,
    };
    Some(if f == 0.0 {
        0.0_f64.to_bits()
    } else {
        f.to_bits()
    })
}

impl Hash for DistinctValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        if crate::opt::force_hash_zero() {
            0_u64.hash(state);
            return;
        }
        if let Some(bits) = canonical_numeric_hash_bits(&self.0) {
            1_u8.hash(state);
            bits.hash(state);
        } else {
            2_u8.hash(state);
            hash_values(std::slice::from_ref(&self.0), state);
        }
    }
}

/// Deduplication / grouping key. In `SQLite` mode, numeric equivalence classes
/// (`I32`, `I64`, `Bool`, `F64`, `Decimal`) unify (`1 == 1.0 == -0.0`) just like
/// [`DistinctValue`]; in native HPQL mode, strict typed equality is preserved.
struct Key<T>(T, bool);

impl<T: AsRef<[Value]>> Key<T> {
    fn new(values: T) -> Option<Self> {
        // A NaN (even inside a vector or nested result) never matches a prior
        // row under Value::PartialEq. Keep it out of the Eq domain.
        values
            .as_ref()
            .iter()
            .all(|v| v.eq(v))
            .then_some(Self(values, crate::eval::is_sqlite_mode()))
    }
}

impl<T: AsRef<[Value]>> PartialEq for Key<T> {
    fn eq(&self, other: &Self) -> bool {
        let a = self.0.as_ref();
        let b = other.0.as_ref();
        if a.len() != b.len() {
            return false;
        }
        if !self.1 {
            return a == b;
        }
        let is_num = |v: &Value| {
            matches!(
                v,
                Value::Bool(_)
                    | Value::I32(_)
                    | Value::I64(_)
                    | Value::F64(_)
                    | Value::Decimal { .. }
            )
        };
        a.iter().zip(b).all(|(x, y)| {
            if is_num(x) && is_num(y) {
                values_equal(x, y)
            } else {
                x == y
            }
        })
    }
}

impl<T: AsRef<[Value]>> Eq for Key<T> {}

impl<T: AsRef<[Value]>> Hash for Key<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        if crate::opt::force_hash_zero() {
            0_u64.hash(state);
            return;
        }
        if self.1 {
            let vals = self.0.as_ref();
            vals.len().hash(state);
            for v in vals {
                if let Some(bits) = canonical_numeric_hash_bits(v) {
                    1_u8.hash(state);
                    bits.hash(state);
                } else {
                    2_u8.hash(state);
                    hash_values(std::slice::from_ref(v), state);
                }
            }
        } else {
            hash_values(self.0.as_ref(), state);
        }
    }
}

fn hash_values(values: &[Value], state: &mut impl Hasher) {
    values.len().hash(state);
    for v in values {
        std::mem::discriminant(v).hash(state);
        match v {
            Value::Bool(v) => v.hash(state),
            Value::I32(v) | Value::Date(v) => v.hash(state),
            Value::I64(v) | Value::Timestamp(v) => v.hash(state),
            Value::Decimal { mantissa, scale } => (mantissa, scale).hash(state),
            Value::F64(v) => (if *v == 0.0 { 0 } else { v.to_bits() }).hash(state),
            Value::Str(v) | Value::Json(v) => v.hash(state),
            Value::Bytes(v) => v.hash(state),
            Value::Uuid(v) => v.hash(state),
            Value::VecF32(vector) => {
                vector.len().hash(state);
                for f in vector {
                    (if *f == 0.0 { 0 } else { f.to_bits() }).hash(state);
                }
            }
            Value::NestedRows(rows) => {
                rows.len().hash(state);
                for child in rows {
                    hash_values(&child.values, state);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn deduplicate(
    rows: &mut Vec<Row>,
    source: Option<&mut Vec<RowMap>>,
) -> Result<(), HpqlError> {
    deduplicate_with_nocase(rows, source, &[])
}

pub(super) fn deduplicate_with_nocase(
    rows: &mut Vec<Row>,
    source: Option<&mut Vec<RowMap>>,
    nocase_cols: &[bool],
) -> Result<(), HpqlError> {
    let any_nocase = nocase_cols.iter().any(|&b| b);
    let sqlite_mode = crate::eval::is_sqlite_mode();
    let mut keep = Vec::with_capacity(rows.len());
    if any_nocase {
        let mut seen = HashSet::new();
        for row in rows.iter() {
            charge(1, row.values.len().max(1))?;
            let norm: Vec<Value> = row
                .values
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    if nocase_cols.get(i).copied().unwrap_or(false)
                        && let Value::Str(s) = v
                    {
                        Value::Str(if sqlite_mode {
                            s.to_ascii_lowercase()
                        } else {
                            s.to_lowercase()
                        })
                    } else {
                        v.clone()
                    }
                })
                .collect();
            let unique = Key::new(norm).is_none_or(|key| seen.insert(key));
            if unique {
                charge(48, 0)?;
            }
            keep.push(unique);
        }
    } else {
        let mut seen: HashSet<Key<&[Value]>> = HashSet::with_capacity(rows.len().min(4096));
        for row in rows.iter() {
            charge(1, row.values.len().max(1))?;
            let unique = Key::new(row.values.as_slice()).is_none_or(|key| seen.insert(key));
            if unique {
                charge(48, 0)?;
            }
            keep.push(unique);
        }
    }
    let mut flags = keep.iter();
    rows.retain(|_| flags.next() == Some(&true));
    if let Some(source) = source {
        let mut flags = keep.into_iter();
        source.retain(|_| flags.next().unwrap_or(false));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SingleColDomain {
    I64,
    I32,
    Date,
    Timestamp,
    Str,
}

#[allow(clippy::too_many_lines)]
fn try_fast_single_col_buckets<'a>(
    rows: &'a [RowMap],
    expr: &Expr,
    params: &Params,
) -> Result<Option<Vec<Vec<&'a RowMap>>>, HpqlError> {
    if !crate::opt::plan_opt_enabled() || rows.len() < 16 {
        return Ok(None);
    }
    let col_ref = match expr {
        Expr::Col(c) => Some(c),
        _ => None,
    };

    let mut domain: Option<SingleColDomain> = None;
    let mut min_i64 = i64::MAX;
    let mut max_i64 = i64::MIN;
    let mut evaluated: Vec<Value> = if col_ref.is_some() {
        Vec::new()
    } else {
        Vec::with_capacity(rows.len())
    };
    let mut has_int = false;

    for row in rows {
        charge(size_of::<Value>(), 1)?;
        let val: &Value = if let Some(c) = col_ref {
            crate::eval::resolve_col_ref(c, Some(row))
        } else {
            let v = super::eval_expr(expr, Some(row), params)?;
            charge(heap_bytes(&v), 0)?;
            evaluated.push(v);
            evaluated.last().expect("pushed value")
        };

        let cur_dom = match val {
            Value::Null => None,
            Value::I64(n) => {
                min_i64 = min_i64.min(*n);
                max_i64 = max_i64.max(*n);
                has_int = true;
                Some(SingleColDomain::I64)
            }
            Value::I32(n) => {
                let k = i64::from(*n);
                min_i64 = min_i64.min(k);
                max_i64 = max_i64.max(k);
                has_int = true;
                Some(SingleColDomain::I32)
            }
            Value::Date(n) => {
                let k = i64::from(*n);
                min_i64 = min_i64.min(k);
                max_i64 = max_i64.max(k);
                has_int = true;
                Some(SingleColDomain::Date)
            }
            Value::Timestamp(n) => {
                min_i64 = min_i64.min(*n);
                max_i64 = max_i64.max(*n);
                has_int = true;
                Some(SingleColDomain::Timestamp)
            }
            Value::Str(_) => Some(SingleColDomain::Str),
            _ => return Ok(None),
        };
        if let Some(d) = cur_dom {
            if let Some(prev) = domain {
                if prev != d {
                    return Ok(None);
                }
            } else {
                domain = Some(d);
            }
        }
    }

    match domain {
        None => {
            charge(112, 1)?;
            Ok(Some(vec![rows.iter().collect()]))
        }
        Some(
            SingleColDomain::I64
            | SingleColDomain::I32
            | SingleColDomain::Date
            | SingleColDomain::Timestamp,
        ) => {
            if !has_int {
                return Ok(None);
            }
            let Some(span) = PerfectHashIndex::span_if_eligible(min_i64, max_i64, rows.len())
            else {
                return Ok(None);
            };
            charge(span.saturating_mul(size_of::<u32>()), 1)?;
            let mut slot_to_group = vec![EMPTY_SLOT; span];
            let mut null_group = EMPTY_SLOT;
            let mut groups: Vec<Vec<&RowMap>> = Vec::new();

            for (i, row) in rows.iter().enumerate() {
                let key_opt = if let Some(c) = col_ref {
                    match crate::eval::resolve_col_ref(c, Some(row)) {
                        Value::Null => None,
                        Value::I64(n) | Value::Timestamp(n) => Some(*n),
                        Value::I32(n) | Value::Date(n) => Some(i64::from(*n)),
                        _ => unreachable!("verified homogeneous integer domain"),
                    }
                } else {
                    match &evaluated[i] {
                        Value::Null => None,
                        Value::I64(n) | Value::Timestamp(n) => Some(*n),
                        Value::I32(n) | Value::Date(n) => Some(i64::from(*n)),
                        _ => unreachable!("verified homogeneous integer domain"),
                    }
                };
                let gidx = if let Some(k) = key_opt {
                    let slot =
                        usize::try_from(k.abs_diff(min_i64)).expect("slot validated within span");
                    let existing = slot_to_group[slot];
                    if existing == EMPTY_SLOT {
                        let new_idx = groups.len();
                        let new_u32 = u32::try_from(new_idx)
                            .map_err(|_| HpqlError::ResourceLimit("too many groups".into()))?;
                        slot_to_group[slot] = new_u32;
                        charge(112, 1)?;
                        groups.push(Vec::new());
                        new_idx
                    } else {
                        existing as usize
                    }
                } else if null_group == EMPTY_SLOT {
                    let new_idx = groups.len();
                    let new_u32 = u32::try_from(new_idx)
                        .map_err(|_| HpqlError::ResourceLimit("too many groups".into()))?;
                    null_group = new_u32;
                    charge(112, 1)?;
                    groups.push(Vec::new());
                    new_idx
                } else {
                    null_group as usize
                };
                groups[gidx].push(row);
            }
            Ok(Some(groups))
        }
        Some(SingleColDomain::Str) => {
            let mut arena = StringArena::new();
            let mut keys: Vec<(CompactStr, u64, usize)> = Vec::new();
            let mut table = SaltedHashTable::with_capacity(rows.len().min(256));
            let mut null_group = EMPTY_SLOT;
            let mut groups: Vec<Vec<&RowMap>> = Vec::new();

            for (i, row) in rows.iter().enumerate() {
                let str_opt: Option<&str> = if let Some(c) = col_ref {
                    match crate::eval::resolve_col_ref(c, Some(row)) {
                        Value::Null => None,
                        Value::Str(s) => Some(s.as_str()),
                        _ => unreachable!("verified homogeneous Str domain"),
                    }
                } else {
                    match &evaluated[i] {
                        Value::Null => None,
                        Value::Str(s) => Some(s.as_str()),
                        _ => unreachable!("verified homogeneous Str domain"),
                    }
                };
                let gidx = if let Some(s) = str_opt {
                    let bytes = s.as_bytes();
                    let h = hash_bytes_salted(bytes);
                    if let Some(ki) = table.find(h, |ei| keys[ei].0.eq_bytes(bytes, &arena)) {
                        keys[ki].2
                    } else {
                        let cs = arena.intern(bytes);
                        let gidx = groups.len();
                        let ki = keys.len();
                        keys.push((cs, h, gidx));
                        table.insert_unique(h, ki, |ei| keys[ei].1);
                        charge(112 + bytes.len(), 1)?;
                        groups.push(Vec::new());
                        gidx
                    }
                } else if null_group == EMPTY_SLOT {
                    let new_idx = groups.len();
                    let new_u32 = u32::try_from(new_idx)
                        .map_err(|_| HpqlError::ResourceLimit("too many groups".into()))?;
                    null_group = new_u32;
                    charge(112, 1)?;
                    groups.push(Vec::new());
                    new_idx
                } else {
                    null_group as usize
                };
                groups[gidx].push(row);
            }
            Ok(Some(groups))
        }
    }
}

fn buckets<'a>(
    rows: &'a [RowMap],
    columns: &[&Expr],
    params: &Params,
) -> Result<Vec<Vec<&'a RowMap>>, HpqlError> {
    charge(rows.len().saturating_mul(size_of::<&RowMap>()), rows.len())?;
    if columns.is_empty() {
        // COUNT and friends have a single bucket even for empty input.
        return Ok(vec![rows.iter().collect()]);
    }
    if let [single] = columns
        && !matches!(single, Expr::Collate { nocase: true, .. })
        && let Some(fast_groups) = try_fast_single_col_buckets(rows, single, params)?
    {
        return Ok(fast_groups);
    }
    let sqlite_mode = crate::eval::is_sqlite_mode();
    let mut positions = HashMap::new();
    let mut groups: Vec<Vec<&RowMap>> = Vec::new();
    for row in rows {
        charge(columns.len() * size_of::<Value>(), columns.len())?;
        let values = columns
            .iter()
            .map(|column| {
                let mut value = super::eval_expr(column, Some(row), params)?;
                if matches!(column, Expr::Collate { nocase: true, .. })
                    && let Value::Str(s) = value
                {
                    value = Value::Str(if sqlite_mode {
                        s.to_ascii_lowercase()
                    } else {
                        s.to_lowercase()
                    });
                }
                charge(heap_bytes(&value), 0)?;
                Ok(value)
            })
            .collect::<Result<Vec<_>, HpqlError>>()?;
        let index = Key::new(values).map_or(groups.len(), |key| {
            *positions.entry(key).or_insert(groups.len())
        });
        if index == groups.len() {
            charge(112, 1)?;
            groups.push(Vec::new());
        }
        groups[index].push(row);
    }
    Ok(groups)
}

fn order_key(
    expr: &Expr,
    select: &[SelectItem],
    values: &[Value],
    bucket: &[&RowMap],
    ctx: &mut AggCtx<'_>,
) -> Result<Value, HpqlError> {
    if let Expr::Int(ord) = expr
        && *ord >= 1
        && let Ok(idx) = usize::try_from(*ord - 1)
        && idx < values.len()
    {
        charge(heap_bytes(&values[idx]), 0)?;
        return Ok(values[idx].clone());
    }
    // Reuse an aggregate already computed for the SELECT list, including aliases.
    for (i, item) in select.iter().enumerate() {
        charge(0, 1)?;
        if let SelectItem::Expr {
            expr: selected,
            alias,
        } = item
            && (selected == expr
                || matches!(expr, Expr::Col(ColRef {qualifier: None, name}) if alias.as_ref() == Some(name)))
        {
            charge(heap_bytes(&values[i]), 0)?;
            return Ok(values[i].clone());
        }
    }
    eval_aggregate_expr(expr, bucket, ctx)
}

// A GROUP BY term may be a 1-based positional ordinal (`GROUP BY 1`) or a computed
// projection alias (`HOUR(ts) AS label`). An actual input column takes precedence over
// a same-named alias.
fn group_terms<'a>(rows: &[RowMap], q: &'a GetQuery) -> Vec<&'a Expr> {
    q.group_by
        .iter()
        .map(|term| {
            if let Expr::Int(ord) = term
                && *ord >= 1
                && let Ok(idx) = usize::try_from(*ord - 1)
                && let Some(SelectItem::Expr { expr, .. }) = q.select.get(idx)
            {
                return expr;
            }
            if let Expr::Col(col) = term
                && col.qualifier.is_none()
                && !rows.first().is_some_and(|row| row.contains_key(&col.name))
                && let Some(expr) = q.select.iter().find_map(|s| match s {
                    SelectItem::Expr {
                        expr,
                        alias: Some(a),
                    } if a == &col.name => Some(expr),
                    _ => None,
                })
            {
                return expr;
            }
            term
        })
        .collect()
}

fn grouping_sets<'a>(
    rows: &'a [RowMap],
    terms: &[&Expr],
    rollup: bool,
    params: &Params,
) -> Result<Vec<(usize, Vec<&'a RowMap>)>, HpqlError> {
    let mut groups = Vec::new();
    if rollup && rows.is_empty() {
        return Ok(groups);
    }
    let start = if rollup { 0 } else { terms.len() };
    // Recompute each subtotal from the original rows. DISTINCT metrics cannot
    // be obtained by summing the child groups.
    for depth in (start..=terms.len()).rev() {
        let set = buckets(rows, &terms[..depth], params)?;
        charge(set.len() * 32, set.len())?;
        groups.extend(set.into_iter().map(|group| (depth, group)));
    }
    Ok(groups)
}

impl Engine {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn exec_grouped(
        &self,
        session: &Session,
        rows: &[RowMap],
        q: &GetQuery,
        schema_cols: &[String],
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<QueryResult, HpqlError> {
        let terms = group_terms(rows, q);
        let groups = grouping_sets(
            rows,
            &terms,
            q.grouping == hpql_lang::ast::Grouping::Rollup,
            params,
        )?;
        for item in &q.select {
            if !matches!(item, SelectItem::Expr { .. }) {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message:
                        "SELECT * or nested relations are not supported with GROUP BY or aggregates"
                            .to_owned(),
                });
            }
        }
        let columns = q
            .select
            .iter()
            .enumerate()
            .map(|(idx, item)| match item {
                SelectItem::Expr { alias: Some(a), .. } => a.clone(),
                SelectItem::Expr {
                    expr: Expr::Col(c), ..
                } => c.name.clone(),
                SelectItem::Expr {
                    expr: Expr::Collate { expr, .. },
                    ..
                } => match expr.as_ref() {
                    Expr::Col(c) => c.name.clone(),
                    _ => format!("col_{idx}"),
                },
                SelectItem::Expr {
                    expr: Expr::FuncCall { name, .. },
                    ..
                } => name.to_ascii_lowercase(),
                SelectItem::Expr {
                    expr: Expr::GroupConcat(_),
                    ..
                } => "group_concat".into(),
                SelectItem::Expr {
                    expr: Expr::OrderedAgg(oa),
                    ..
                } => oa.name.to_ascii_lowercase(),
                SelectItem::Expr {
                    expr: Expr::FilteredAgg { agg, .. },
                    ..
                } => match agg.as_ref() {
                    Expr::FuncCall { name, .. } => name.to_ascii_lowercase(),
                    Expr::GroupConcat(_) => "group_concat".into(),
                    Expr::OrderedAgg(oa) => oa.name.to_ascii_lowercase(),
                    _ => format!("col_{idx}"),
                },
                _ => format!("col_{idx}"),
            })
            .collect();
        let mut sub_cache = subquery::SubqueryCache::default();
        let mut ctx = AggCtx {
            engine: self,
            session,
            params,
            allow_scan,
            ctes,
            cache: &mut sub_cache,
        };
        // SQLite bare-column MIN/MAX selection: when SELECT contains a single top-level
        // MIN(expr) or MAX(expr) aggregate, bare columns evaluate against the row that
        // attained the minimum/maximum value rather than `bucket[0]`.
        let sqlite_minmax_target: Option<(bool, &Expr)> = if crate::eval::is_sqlite_mode() {
            let mut found: Option<(bool, &Expr)> = None;
            let mut ambiguous = false;
            for item in &q.select {
                if let SelectItem::Expr { expr, .. } = item
                    && let Expr::FuncCall { name, args, .. } = expr
                    && args.len() == 1
                    && (name.eq_ignore_ascii_case("MIN") || name.eq_ignore_ascii_case("MAX"))
                {
                    if found.is_some() {
                        ambiguous = true;
                        break;
                    }
                    found = Some((name.eq_ignore_ascii_case("MIN"), &args[0]));
                }
            }
            if ambiguous { None } else { found }
        } else {
            None
        };

        let mut keyed = Vec::new();
        let mut out_rows = Vec::with_capacity(groups.len());
        for (depth, mut bucket) in groups {
            if let Some((is_min, target_arg)) = sqlite_minmax_target
                && bucket.len() > 1
            {
                let nocase = matches!(target_arg, Expr::Collate { nocase: true, .. });
                let mut best_pos: Option<usize> = None;
                let mut best_val: Option<Value> = None;
                for (i, row) in bucket.iter().enumerate() {
                    let v = ctx.eval_row(target_arg, row)?;
                    if matches!(v, Value::Null) {
                        continue;
                    }
                    let take = match &best_val {
                        None => true,
                        Some(curr) => {
                            let ord = if nocase && let (Value::Str(a), Value::Str(b)) = (&v, curr) {
                                a.as_bytes()
                                    .iter()
                                    .map(u8::to_ascii_lowercase)
                                    .cmp(b.as_bytes().iter().map(u8::to_ascii_lowercase))
                            } else {
                                super::compare_values(&v, curr)
                            };
                            if is_min {
                                ord == std::cmp::Ordering::Less
                            } else {
                                ord == std::cmp::Ordering::Greater
                            }
                        }
                    };
                    if take {
                        best_val = Some(v);
                        best_pos = Some(i);
                    }
                }
                if let Some(pos) = best_pos
                    && pos > 0
                {
                    bucket.swap(0, pos);
                }
            }
            let mut cached_select: Vec<Option<Value>> = Vec::new();
            if let Some(having_expr) = &q.having
                && !eval_having_expr_with_select(
                    having_expr,
                    &q.select,
                    &terms[depth..],
                    &bucket,
                    schema_cols,
                    &mut ctx,
                    &mut cached_select,
                )?
            {
                continue;
            }
            charge(
                (q.select.len() + q.order_by.len()) * size_of::<Value>(),
                q.select.len(),
            )?;
            let mut values = Vec::with_capacity(q.select.len());
            for (idx, item) in q.select.iter().enumerate() {
                values.push(
                    if let Some(cached) = cached_select.get_mut(idx).and_then(Option::take) {
                        cached
                    } else if let SelectItem::Expr { expr, .. } = item {
                        if terms[depth..].contains(&expr) {
                            Value::Null
                        } else {
                            eval_aggregate_expr(expr, &bucket, &mut ctx)?
                        }
                    } else {
                        Value::Null
                    },
                );
            }
            if q.order_by.is_empty() {
                out_rows.push(Row { values });
            } else {
                let key = q
                    .order_by
                    .iter()
                    .map(|term| order_key(&term.expr, &q.select, &values, &bucket, &mut ctx))
                    .collect::<Result<Vec<_>, _>>()?;
                keyed.push((key, Row { values }));
            }
        }
        if !keyed.is_empty() {
            let n = keyed.len();
            charge(
                n.saturating_mul(96),
                n.saturating_mul(q.order_by.len())
                    .saturating_mul(n.ilog2() as usize),
            )?;
            keyed.sort_by(|(a, _), (b, _)| compare_keys(a, b, &q.order_by));
            out_rows.extend(keyed.into_iter().map(|(_, row)| row));
        }
        if q.distinct {
            let nocase_cols: Vec<bool> = q
                .select
                .iter()
                .map(|item| {
                    matches!(
                        item,
                        SelectItem::Expr {
                            expr: Expr::Collate { nocase: true, .. },
                            ..
                        }
                    )
                })
                .collect();
            if nocase_cols.iter().any(|&b| b) {
                deduplicate_with_nocase(&mut out_rows, None, &nocase_cols)?;
            } else {
                deduplicate(&mut out_rows, None)?;
            }
        }
        let offset = q.offset.unwrap_or_default().min(out_rows.len());
        out_rows.drain(..offset);
        if let Some(limit) = q.limit {
            out_rows.truncate(limit);
        }
        Ok(QueryResult::Rows {
            columns,
            rows: out_rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }
}

/// Evaluate sort keys before sorting, charging both the sort and the output
/// (a parameterized separator may be much longer than an input record).
pub(super) fn concatenate(
    group: &hpql_lang::ast::GroupConcat,
    bucket: &[&RowMap],
    ctx: &mut AggCtx<'_>,
) -> Result<Value, HpqlError> {
    let sqlite_mode = crate::eval::is_sqlite_mode();
    let const_separator = if sqlite_mode {
        None
    } else {
        let Value::Str(separator) = super::eval_expr(&group.separator, None, ctx.params)? else {
            return Err(HpqlError::TypeMismatch {
                expected: "string separator".into(),
                actual: "non-string separator".into(),
            });
        };
        Some(separator)
    };
    let n = bucket.len();
    let order = &group.order_by;
    charge(
        n.saturating_mul(96 + size_of::<Value>() * order.len()),
        n.saturating_mul(order.len())
            .saturating_mul(n.max(1).ilog2() as usize),
    )?;
    let mut parts = Vec::with_capacity(n);
    for row in bucket {
        let val = ctx.eval_row(&group.value, row)?;
        if matches!(val, Value::Null) {
            continue;
        }
        let part = match val {
            Value::Str(s) | Value::Json(s) => s,
            other => crate::eval::value_to_text(&other)?,
        };
        let row_sep = if sqlite_mode {
            match ctx.eval_row(&group.separator, row)? {
                Value::Null => String::new(),
                Value::Str(s) | Value::Json(s) => s,
                other => crate::eval::value_to_text(&other)?,
            }
        } else {
            String::new()
        };
        let keys = order
            .iter()
            .map(|item| ctx.eval_row(&item.expr, row))
            .collect::<Result<Vec<_>, _>>()?;
        parts.push((keys, part, row_sep));
    }
    if parts.is_empty() {
        return Ok(Value::Null);
    }
    if !order.is_empty() {
        parts.sort_by(|(a, _, _), (b, _, _)| compare_keys(a, b, order));
    }
    let mut out = String::new();
    let mut first = true;
    let mut seen = HashSet::new();
    for (_, part, row_sep) in &parts {
        if group.distinct && !seen.insert(part) {
            continue;
        }
        if !first {
            let sep = const_separator.as_deref().unwrap_or(row_sep.as_str());
            charge(sep.len(), 1)?;
            out.push_str(sep);
        }
        charge(part.len(), 1)?;
        out.push_str(part);
        first = false;
    }
    Ok(Value::Str(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_hash_keys_preserve_value_equality_and_nonreflexive_values() {
        let nested = |f| {
            Value::NestedRows(vec![Row {
                values: vec![Value::F64(f)],
            }])
        };
        let mut rows = vec![
            vec![Value::I32(1)],
            vec![Value::I64(1)],
            vec![Value::Timestamp(1)],
            vec![Value::Str("a\0".into()), Value::Str("b".into())],
            vec![Value::Str("a".into()), Value::Str("\0b".into())],
            vec![Value::VecF32(vec![-0.0]), nested(-0.0)],
            vec![Value::VecF32(vec![0.0]), nested(0.0)],
            vec![nested(f64::NAN)],
            vec![nested(f64::NAN)],
            vec![Value::Null],
            vec![Value::Null],
        ]
        .into_iter()
        .map(|values| Row { values })
        .collect();
        deduplicate(&mut rows, None).unwrap();
        assert_eq!(rows.len(), 9);
        assert!(matches!(rows[8].values.as_slice(), [Value::Null]));
    }
}

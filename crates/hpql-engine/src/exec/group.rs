//! Keep results in encounter order. The hash tables only map keys to positions.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, Value};
use hpql_lang::ast::{ColRef, Expr, GetQuery, SelectItem};

use super::{
    AggCtx, CteEnv, Engine, Params, QueryResult, RowMap, Session, compare_keys,
    eval_aggregate_expr, eval_having_expr, heap_bytes, subquery, values_equal,
};

/// Single-value distinct key for `COUNT(DISTINCT)` and `SUM(DISTINCT)` that
/// unifies numeric equivalence classes (`I32`, `I64`, `Bool`, `F64`, `Decimal`)
/// while preserving `Hash`/`Eq` consistency.
pub(super) struct DistinctValue(Value);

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

fn canonical_numeric_hash_bits(v: &Value) -> Option<u64> {
    let f = match v {
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::I32(n) => f64::from(*n),
        #[allow(clippy::cast_precision_loss)]
        Value::I64(n) => *n as f64,
        Value::F64(f) => *f,
        Value::Decimal { mantissa, scale } => {
            if *mantissa == 0 {
                0.0
            } else if *scale == 0 {
                #[allow(clippy::cast_precision_loss)]
                {
                    *mantissa as f64
                }
            } else {
                format!("{mantissa}e-{scale}").parse::<f64>().unwrap_or(0.0)
            }
        }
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

/// Use the same typed equality as Row and Vec<Value>. The storage key codec
/// merges some types and concatenates fields, so it cannot represent this key.
#[derive(PartialEq)]
struct Key<T>(T);

impl<T: AsRef<[Value]>> Key<T> {
    fn new(values: T) -> Option<Self> {
        // A NaN (even inside a vector or nested result) never matches a prior
        // row under Value::PartialEq. Keep it out of the Eq domain.
        values
            .as_ref()
            .iter()
            .all(|v| v.eq(v))
            .then_some(Self(values))
    }
}

impl<T: PartialEq> Eq for Key<T> {}

impl<T: AsRef<[Value]>> Hash for Key<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        if crate::opt::force_hash_zero() {
            0_u64.hash(state);
            return;
        }
        hash_values(self.0.as_ref(), state);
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
    let mut seen = HashSet::new();
    let mut keep = Vec::with_capacity(rows.len());
    for row in rows.iter() {
        charge(1, row.values.len().max(1))?;
        let unique = Key::new(row.values.as_slice()).is_none_or(|key| seen.insert(key));
        if unique {
            charge(48, 0)?;
        }
        keep.push(unique);
    }
    drop(seen);
    let mut flags = keep.iter();
    rows.retain(|_| flags.next() == Some(&true));
    if let Some(source) = source {
        let mut flags = keep.into_iter();
        source.retain(|_| flags.next().unwrap_or(false));
    }
    Ok(())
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
    let mut positions = HashMap::new();
    let mut groups: Vec<Vec<&RowMap>> = Vec::new();
    for row in rows {
        charge(columns.len() * size_of::<Value>(), columns.len())?;
        let values = columns
            .iter()
            .map(|column| {
                let value = super::eval_expr(column, Some(row), params)?;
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

// A GROUP BY name may refer to a computed projection, e.g. HOUR(ts) AS label.
// An actual input column takes precedence over a same-named alias.
fn group_terms<'a>(rows: &[RowMap], q: &'a GetQuery) -> Vec<&'a Expr> {
    q.group_by
        .iter()
        .map(|term| {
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
                    expr: Expr::FuncCall { name, .. },
                    ..
                } => name.to_ascii_lowercase(),
                SelectItem::Expr {
                    expr: Expr::GroupConcat(_),
                    ..
                } => "group_concat".into(),
                SelectItem::Expr {
                    expr: Expr::FilteredAgg { agg, .. },
                    ..
                } => match agg.as_ref() {
                    Expr::FuncCall { name, .. } => name.to_ascii_lowercase(),
                    Expr::GroupConcat(_) => "group_concat".into(),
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
        let mut keyed = Vec::new();
        let mut out_rows = Vec::with_capacity(groups.len());
        for (depth, bucket) in groups {
            if let Some(having_expr) = &q.having
                && !eval_having_expr(having_expr, &bucket, &mut ctx)?
            {
                continue;
            }
            charge(
                (q.select.len() + q.order_by.len()) * size_of::<Value>(),
                q.select.len(),
            )?;
            let mut values = Vec::with_capacity(q.select.len());
            for item in &q.select {
                values.push(if let SelectItem::Expr { expr, .. } = item {
                    if terms[depth..].contains(&expr) {
                        Value::Null
                    } else {
                        eval_aggregate_expr(expr, &bucket, &mut ctx)?
                    }
                } else {
                    Value::Null
                });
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
            deduplicate(&mut out_rows, None)?;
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
    let Value::Str(separator) = super::eval_expr(&group.separator, None, ctx.params)? else {
        return Err(HpqlError::TypeMismatch {
            expected: "string separator".into(),
            actual: "non-string separator".into(),
        });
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
        let Value::Str(part) = ctx.eval_row(&group.value, row)? else {
            continue;
        };
        let keys = order
            .iter()
            .map(|item| ctx.eval_row(&item.expr, row))
            .collect::<Result<Vec<_>, _>>()?;
        parts.push((keys, part));
    }
    if parts.is_empty() {
        return Ok(Value::Null);
    }
    if !order.is_empty() {
        parts.sort_by(|(a, _), (b, _)| compare_keys(a, b, order));
    }
    let mut out = String::new();
    let mut first = true;
    let mut seen = HashSet::new();
    for (_, part) in &parts {
        if group.distinct && !seen.insert(part) {
            continue;
        }
        if !first {
            charge(separator.len(), 1)?;
            out.push_str(&separator);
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

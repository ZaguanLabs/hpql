//! Keep results in encounter order. The hash tables only map keys to positions.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, Value};
use hpql_lang::ast::{ColRef, Expr, GetQuery, SelectItem};

use super::{
    Engine, Params, QueryResult, RowMap, compare_keys, eval_aggregate_expr, eval_having_expr,
    heap_bytes, resolve_col,
};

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

fn buckets<'a>(rows: &'a [RowMap], columns: &[ColRef]) -> Result<Vec<Vec<&'a RowMap>>, HpqlError> {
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
                let value = resolve_col(column, Some(row));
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
    params: &Params,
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
    eval_aggregate_expr(expr, bucket, params)
}

impl Engine {
    pub(super) fn exec_grouped(
        rows: &[RowMap],
        q: &GetQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let groups = buckets(rows, &q.group_by)?;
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
                _ => format!("col_{idx}"),
            })
            .collect();
        let mut keyed = Vec::new();
        let mut out_rows = Vec::with_capacity(groups.len());
        for bucket in groups {
            if let Some(having_expr) = &q.having
                && !eval_having_expr(having_expr, &bucket, params)?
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
                    eval_aggregate_expr(expr, &bucket, params)?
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
                    .map(|term| order_key(&term.expr, &q.select, &values, &bucket, params))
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

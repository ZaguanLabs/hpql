//! Restrict the build side of an equijoin when the left side needs few keys.

use std::collections::HashSet;
use std::fmt::Write;

use hpql_core::budget::charge;
use hpql_core::{ColumnType, HpqlError, TableDef, Value};
use hpql_lang::ast::{BinOp, ColRef, Expr, GetQuery, JoinClause, JoinKind};
use hpql_storage::ReadView;

use super::{
    Engine, RowMap, Session, decode_live_rows, encode_key_value, extract_equijoin_cols, heap_bytes,
    resolve_col, values_equal,
};

const MAX_PROBES: usize = 128;

#[derive(Debug)]
enum Lookup {
    Primary,
    Secondary(String),
}

fn lookup<'a>(tbl: &'a TableDef, column: &str) -> Option<(Lookup, &'a ColumnType)> {
    let col = tbl.columns.iter().find(|c| c.name == column)?;
    if Engine::pk_col(tbl).ok()?.name == col.name {
        return Some((Lookup::Primary, &col.col_type));
    }
    // A one-column index preserves primary key order within each bucket.
    Engine::all_indexes(tbl)
        .into_iter()
        .find(|idx| idx.columns.len() == 1 && idx.columns[0].0 == column)
        .map(|idx| (Lookup::Secondary(idx.name), &col.col_type))
}

fn probe_key(value: &Value, target: &ColumnType) -> Vec<u8> {
    match (target, value) {
        (ColumnType::U32 | ColumnType::I64, Value::I32(n)) => {
            encode_key_value(&Value::I64(i64::from(*n)))
        }
        (ColumnType::I16 | ColumnType::I32, Value::I64(n)) => i32::try_from(*n).map_or_else(
            |_| encode_key_value(value),
            |v| encode_key_value(&Value::I32(v)),
        ),
        _ => encode_key_value(value),
    }
}

// Hash joins need one representation for equal integers of different widths.
pub(super) fn hash_key(value: &Value) -> Vec<u8> {
    probe_key(value, &ColumnType::I64)
}

fn fetch(
    view: &dyn ReadView,
    db: &str,
    table: &TableDef,
    access: &Lookup,
    mut keys: Vec<Vec<u8>>,
) -> Result<Vec<RowMap>, HpqlError> {
    let data = Engine::data_table_name(db, &table.name);
    let raw = match access {
        Lookup::Primary => view.get_many(&data, &keys)?,
        Lookup::Secondary(index) => {
            for key in &mut keys {
                key.push(0);
            }
            let name = Engine::idx_table_name(db, &table.name, index);
            if let [prefix] = &keys[..] {
                view.scan_index_lookup(&name, &data, prefix, None)?
            } else {
                view.scan_index_multi_lookup(&name, &data, &keys)?
            }
        }
    };
    decode_live_rows(table, &raw)
}

/// Return None for the full hash build. All candidates still pass through the
/// complete ON predicate, including residual predicates for LEFT JOINs.
pub(super) fn candidates(
    view: &dyn ReadView,
    db: &str,
    table: &TableDef,
    left_rows: &[RowMap],
    left: &ColRef,
    right: &ColRef,
) -> Result<Option<Vec<RowMap>>, HpqlError> {
    let Some((access, target)) = lookup(table, &right.name) else {
        return Ok(None);
    };
    let mut keys = HashSet::new();
    for row in left_rows {
        let v = resolve_col(left, Some(row));
        if !matches!(v, Value::Null) {
            charge(48 + heap_bytes(&v), 1)?;
            keys.insert(probe_key(&v, target));
            if keys.len() > MAX_PROBES {
                return Ok(None);
            }
        }
    }
    fetch(view, db, table, &access, keys.into_iter().collect()).map(Some)
}

pub(super) fn children(
    view: &dyn ReadView,
    db: &str,
    table: &TableDef,
    column: &str,
    value: &Value,
) -> Result<Vec<RowMap>, HpqlError> {
    let Some((access, target)) = lookup(table, column) else {
        return Engine::scan_table_rows(view, db, table);
    };
    // A foreign key can use semantic equality across representations (e.g.
    // UUID and string). Fall back if a raw probe could miss an equal value.
    if !matches!(
        (target, value),
        (
            ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64,
            Value::I32(_) | Value::I64(_)
        ) | (ColumnType::Uuid | ColumnType::Uuid7, Value::Uuid(_))
            | (
                ColumnType::Str { .. }
                    | ColumnType::Char(_)
                    | ColumnType::MediumText
                    | ColumnType::LongText
                    | ColumnType::Enum(_),
                Value::Str(_)
            )
            | (
                ColumnType::Bytes | ColumnType::Blob | ColumnType::VarBinary(_),
                Value::Bytes(_)
            )
            | (ColumnType::Bool, Value::Bool(_))
            | (ColumnType::Timestamp, Value::Timestamp(_))
            | (ColumnType::Date, Value::Date(_))
    ) {
        return Engine::scan_table_rows(view, db, table);
    }
    fetch(view, db, table, &access, vec![probe_key(value, target)])
}

fn comma_join(q: &GetQuery) -> Option<&JoinClause> {
    let [join] = q.joins.as_slice() else {
        return None;
    };
    (join.kind == JoinKind::Inner && join.subquery.is_none() && matches!(join.on, Expr::Bool(true)))
        .then_some(join)
}

// For a correlated comma join, reject links belonging to other outer rows
// before copying qualified columns or probing the joined table. Only the
// leading conjunct is safe to evaluate here without changing short-circuiting.
pub(super) fn restrict_links(
    q: &GetQuery,
    outer: &RowMap,
    rows: &mut Vec<RowMap>,
) -> Result<(), HpqlError> {
    let (Some(join), Some(mut first)) = (comma_join(q), q.filter.as_ref()) else {
        return Ok(());
    };
    while let Expr::Binary {
        left,
        op: BinOp::And,
        ..
    } = first
    {
        first = left;
    }
    let Expr::Binary {
        left,
        op: BinOp::Eq,
        right,
    } = first
    else {
        return Ok(());
    };
    let (Expr::Col(col), Expr::Col(parent)) = (left.as_ref(), right.as_ref()) else {
        return Ok(());
    };
    let Some(prefix) = parent.qualifier.as_deref() else {
        return Ok(());
    };
    let base = q.alias.as_deref().unwrap_or(&q.table);
    let other = join.alias.as_deref().unwrap_or(&join.table);
    if col.qualifier.as_deref() != Some(base)
        || base == other
        || prefix == base
        || prefix == q.table
        || prefix == other
        || prefix == join.table
    {
        return Ok(());
    }
    if let Some(value) = outer.get(&format!("{prefix}.{}", parent.name)) {
        charge(0, rows.len())?;
        rows.retain(|row| row.get(&col.name).is_none_or(|v| values_equal(v, value)));
    }
    Ok(())
}

impl Engine {
    // The bridge translates a comma join to INNER JOIN ... ON true. An
    // unconditional equality in WHERE can select the same indexed candidates
    // as ON. Keep the full WHERE to recheck every match and residual predicate.
    pub(super) fn join_equality(
        &self,
        session: &Session,
        q: &GetQuery,
        base: &TableDef,
        join: &JoinClause,
    ) -> Result<Option<(ColRef, ColRef)>, HpqlError> {
        let prefix = join.alias.as_deref().unwrap_or(&join.table);
        if comma_join(q).is_none() {
            return Ok(extract_equijoin_cols(&join.on, prefix, &join.table));
        }
        let Some((l, r)) = q
            .filter
            .as_ref()
            .and_then(|f| extract_equijoin_cols(f, prefix, &join.table))
        else {
            return Ok(None);
        };
        let left = q.alias.as_deref().unwrap_or(&q.table);
        if left == prefix
            || l.qualifier.as_deref() != Some(left)
            || r.qualifier.as_deref() != Some(prefix)
        {
            return Ok(None);
        }
        let right = self.get_table(&session.database, &join.table)?;
        let pk = Self::pk_col(&right)?;
        let integer = |t: &ColumnType| {
            matches!(
                t,
                ColumnType::I16 | ColumnType::I32 | ColumnType::I64 | ColumnType::U32
            )
        };
        if pk.name != r.name
            || !integer(&pk.col_type)
            || !base
                .columns
                .iter()
                .any(|c| c.name == l.name && integer(&c.col_type))
        {
            return Ok(None);
        }
        Ok(Some((l, r)))
    }

    pub(super) fn explain_join(
        &self,
        session: &Session,
        q: &GetQuery,
        base: &TableDef,
        join: &JoinClause,
    ) -> Result<String, HpqlError> {
        let mut line = format!("JOIN {:?} {}", join.kind, join.table);
        if join.subquery.is_none()
            && let Some((_, right)) = self.join_equality(session, q, base, join)?
        {
            let table = self.get_table(&session.database, &join.table)?;
            if let Some((access, _)) = lookup(&table, &right.name) {
                let key = match access {
                    Lookup::Primary => "PRIMARY".into(),
                    Lookup::Secondary(name) => name,
                };
                let _ = write!(
                    line,
                    " LOOKUP {key} (up to {MAX_PROBES} keys, otherwise scan)"
                );
            }
        }
        Ok(line)
    }
}

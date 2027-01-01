//! Restrict the build side of an equijoin when the left side needs few keys.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt::Write;

use hpql_core::budget::charge;
use hpql_core::{ColumnType, HpqlError, SortOrder, TableDef, Value};
use hpql_lang::ast::{BinOp, ColRef, Expr, GetQuery, JoinClause, JoinKind};
use hpql_storage::ReadView;

use super::{
    Engine, RowMap, Session, decode_live_rows, decode_row_for_table, encode_index_component,
    encode_key_value, extract_equijoin_cols, heap_bytes, now_micros, values_equal,
};

const MAX_PROBES: usize = 128;

#[derive(Debug)]
pub(super) enum Lookup {
    Primary,
    CompositePkPrefix,
    Secondary(String, SortOrder),
}

pub(super) struct ProbeIndex<'a> {
    pub(super) access: Lookup,
    pub(super) target: &'a ColumnType,
    pub(super) composite: bool,
}

fn lookup<'a>(tbl: &'a TableDef, column: &str) -> Option<(Lookup, &'a ColumnType)> {
    let resolved = tbl.resolve_column_name(column)?;
    let col = tbl.columns.iter().find(|c| c.name == resolved)?;
    if !tbl.is_composite_pk() && Engine::pk_col(tbl).ok()?.name == col.name {
        return Some((Lookup::Primary, &col.col_type));
    }
    // A one-column non-partial, non-expression index preserves primary key order within each bucket.
    Engine::all_indexes(tbl)
        .into_iter()
        .find(|idx| {
            idx.where_sql.is_none()
                && !idx.has_expr_keys()
                && idx.columns.len() == 1
                && idx.columns[0].0 == resolved
        })
        .map(|idx| (Lookup::Secondary(idx.name, idx.columns[0].1), &col.col_type))
}

fn lookup_any<'a>(tbl: &'a TableDef, column: &str) -> Option<(Lookup, &'a ColumnType)> {
    if let Some(found) = lookup(tbl, column) {
        return Some(found);
    }
    let resolved = tbl.resolve_column_name(column)?;
    let col = tbl.columns.iter().find(|c| c.name == resolved)?;
    if tbl.is_composite_pk()
        && tbl
            .pk_column_names()
            .first()
            .is_some_and(|first| *first == resolved)
    {
        return Some((Lookup::CompositePkPrefix, &col.col_type));
    }
    // Any non-partial, non-expression index whose leading column matches supports exact prefix probes.
    Engine::all_indexes(tbl)
        .into_iter()
        .find(|idx| {
            idx.where_sql.is_none()
                && !idx.has_expr_keys()
                && idx.columns.first().is_some_and(|(c, _)| c == resolved)
        })
        .map(|idx| (Lookup::Secondary(idx.name, idx.columns[0].1), &col.col_type))
}

pub(super) fn resolve_probe_index<'a>(tbl: &'a TableDef, column: &str) -> Option<ProbeIndex<'a>> {
    if let Some((access, target)) = lookup(tbl, column) {
        return Some(ProbeIndex {
            access,
            target,
            composite: false,
        });
    }
    lookup_any(tbl, column).map(|(access, target)| ProbeIndex {
        access,
        target,
        composite: true,
    })
}

pub(super) fn probe_one(
    view: &dyn ReadView,
    db: &str,
    table: &TableDef,
    probe: &ProbeIndex<'_>,
    val: &Value,
) -> Result<Option<Vec<RowMap>>, HpqlError> {
    if matches!(val, Value::Null) {
        return Ok(Some(Vec::new()));
    }
    if !compatible_for_probe(probe.target, val) {
        return Ok(None);
    }
    let mut key = Vec::with_capacity(24);
    probe_key_into(val, probe.target, &probe.access, &mut key);
    if matches!(probe.access, Lookup::Primary) {
        let data = Engine::data_table_name(db, &table.name);
        let now = table.ttl_column.is_some().then(now_micros);
        let mut matched = Vec::new();
        let _ = view.get_with(&data, &key, &mut |raw| {
            let row = decode_row_for_table(table, raw)?;
            if now.is_none_or(|t| !Engine::is_expired(table, &row, t)) {
                matched.push(row);
            }
            Ok(())
        })?;
        return Ok(Some(matched));
    }
    let mut matched = fetch(view, db, table, &probe.access, &[key])?;
    if probe.composite && !matches!(probe.access, Lookup::CompositePkPrefix) && matched.len() > 1 {
        let pk = &Engine::pk_col(table)?.name;
        let n = matched.len();
        charge(n.saturating_mul(64), n.saturating_mul(n.ilog2() as usize))?;
        for row in &matched {
            let value = row
                .get(pk)
                .ok_or_else(|| HpqlError::Storage("missing primary key".into()))?;
            charge(heap_bytes(value).saturating_mul(2), 1)?;
        }
        matched.sort_by_cached_key(|row| encode_key_value(&row[pk]));
    }
    Ok(Some(matched))
}

pub(super) fn has_index(tbl: &TableDef, column: &str) -> bool {
    lookup_any(tbl, column).is_some()
}

fn compatible_for_probe(target: &ColumnType, value: &Value) -> bool {
    matches!(
        (target, value),
        (
            ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64,
            Value::I32(_) | Value::I64(_)
        ) | (ColumnType::F64, Value::F64(_))
            | (ColumnType::Decimal { .. }, Value::Decimal { .. })
            | (ColumnType::Uuid | ColumnType::Uuid7, Value::Uuid(_))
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
    )
}

fn coerce_probe_val<'a>(value: &'a Value, target: &ColumnType) -> Cow<'a, Value> {
    match (target, value) {
        (ColumnType::U32 | ColumnType::I64, Value::I32(n)) => Cow::Owned(Value::I64(i64::from(*n))),
        (ColumnType::I16 | ColumnType::I32, Value::I64(n)) => {
            i32::try_from(*n).map_or(Cow::Borrowed(value), |i| Cow::Owned(Value::I32(i)))
        }
        _ => Cow::Borrowed(value),
    }
}

fn probe_key_into(value: &Value, target: &ColumnType, access: &Lookup, out: &mut Vec<u8>) {
    out.clear();
    let coerced = coerce_probe_val(value, target);
    match access {
        Lookup::Primary => crate::eval::encode_key_value_into(&coerced, out),
        Lookup::CompositePkPrefix => {
            encode_index_component(&coerced, SortOrder::Asc, out);
        }
        Lookup::Secondary(_, order) => {
            encode_index_component(&coerced, *order, out);
        }
    }
}

fn probe_key(value: &Value, target: &ColumnType, access: &Lookup) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    probe_key_into(value, target, access, &mut out);
    out
}

pub(super) fn probe_key_for_pk_into(value: &Value, target: &ColumnType, out: &mut Vec<u8>) -> bool {
    if matches!(value, Value::Null) || !compatible_for_probe(target, value) {
        return false;
    }
    probe_key_into(value, target, &Lookup::Primary, out);
    true
}

// Hash joins need one representation for equal integers of different widths.
pub(super) fn hash_key_into(value: &Value, out: &mut Vec<u8>) {
    out.clear();
    match value {
        Value::I32(n) => crate::eval::encode_key_value_into(&Value::I64(i64::from(*n)), out),
        _ => crate::eval::encode_key_value_into(value, out),
    }
}

pub(super) fn hash_key(value: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    hash_key_into(value, &mut out);
    out
}

/// Type family used to guard hash joins against cross-type `values_equal` mismatches
/// (e.g. `I64` vs `F64`, `Decimal` vs `I64`, `Uuid` vs `Str`, `Bool` vs `I64`).
pub(super) fn hash_family(value: &Value) -> u8 {
    match value {
        Value::I32(_) | Value::I64(_) => 1,
        Value::F64(_) => 2,
        Value::Decimal { .. } => 3,
        Value::Str(_) => 4,
        Value::Bytes(_) => 5,
        Value::Bool(_) => 6,
        Value::Uuid(_) => 7,
        Value::Timestamp(_) => 8,
        Value::Date(_) => 9,
        _ => 10,
    }
}

fn fetch(
    view: &dyn ReadView,
    db: &str,
    table: &TableDef,
    access: &Lookup,
    keys: &[Vec<u8>],
) -> Result<Vec<RowMap>, HpqlError> {
    let data = Engine::data_table_name(db, &table.name);
    let raw = match access {
        Lookup::Primary => view.get_many(&data, keys)?,
        Lookup::CompositePkPrefix => {
            let mut out = Vec::new();
            for prefix in keys {
                let rows = view.scan_prefix(&data, prefix)?;
                out.extend(rows.into_iter().map(|(_, v)| v));
            }
            out
        }
        Lookup::Secondary(index, _) => {
            let name = Engine::idx_table_name(db, &table.name, index);
            if let [prefix] = keys {
                view.scan_index_lookup(&name, &data, prefix, None)?
            } else {
                view.scan_index_multi_lookup(&name, &data, keys)?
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
    let (access, target, composite) = if let Some((index, ty)) = lookup(table, &right.name) {
        (index, ty, false)
    } else if let Some((index, ty)) = lookup_any(table, &right.name) {
        (index, ty, true)
    } else {
        return Ok(None);
    };
    let mut keys: HashSet<Vec<u8>> = HashSet::new();
    let mut key_buf = Vec::with_capacity(24);
    for row in left_rows {
        let v = crate::eval::resolve_col_ref(left, Some(row));
        if !matches!(v, Value::Null) {
            if !compatible_for_probe(target, v) {
                return Ok(None);
            }
            charge(48 + heap_bytes(v), 1)?;
            probe_key_into(v, target, &access, &mut key_buf);
            if !keys.contains(key_buf.as_slice()) {
                keys.insert(key_buf.clone());
                if keys.len() > MAX_PROBES {
                    return Ok(None);
                }
            }
        }
    }
    let key_vec: Vec<Vec<u8>> = keys.into_iter().collect();
    let mut matched = fetch(view, db, table, &access, &key_vec)?;
    // A composite prefix is ordered by the remaining index columns. Restore
    // the table scan's PK order within each hash bucket before applying ON,
    // so duplicate matches and LIMIT retain their original encounter order.
    if composite && !matches!(access, Lookup::CompositePkPrefix) && matched.len() > 1 {
        let pk = &Engine::pk_col(table)?.name;
        let n = matched.len();
        charge(n.saturating_mul(64), n.saturating_mul(n.ilog2() as usize))?;
        for row in &matched {
            let value = row
                .get(pk)
                .ok_or_else(|| HpqlError::Storage("missing primary key".into()))?;
            charge(heap_bytes(value).saturating_mul(2), 1)?;
        }
        matched.sort_by_cached_key(|row| encode_key_value(&row[pk]));
    }
    Ok(Some(matched))
}

pub(super) fn children(
    view: &dyn ReadView,
    db: &str,
    table: &TableDef,
    column: &str,
    value: &Value,
) -> Result<Vec<RowMap>, HpqlError> {
    children_with_lookup(view, db, table, column, value, lookup(table, column))
}

/// Fetches child rows matching `column = value`, utilizing PK, single-column,
/// or leading-column composite indexes (order-independent, for FK enforcement).
pub(super) fn children_any_index(
    view: &dyn ReadView,
    db: &str,
    table: &TableDef,
    column: &str,
    value: &Value,
) -> Result<Vec<RowMap>, HpqlError> {
    children_with_lookup(view, db, table, column, value, lookup_any(table, column))
}

fn children_with_lookup(
    view: &dyn ReadView,
    db: &str,
    table: &TableDef,
    _column: &str,
    value: &Value,
    resolved: Option<(Lookup, &ColumnType)>,
) -> Result<Vec<RowMap>, HpqlError> {
    let Some((access, target)) = resolved else {
        return Engine::scan_table_rows(view, db, table);
    };
    // A foreign key can use semantic equality across representations (e.g.
    // UUID and string). Fall back if a raw probe could miss an equal value.
    if !compatible_for_probe(target, value) {
        return Engine::scan_table_rows(view, db, table);
    }
    fetch(
        view,
        db,
        table,
        &access,
        &[probe_key(value, target, &access)],
    )
}

/// Fetches candidate child rows for a batch of parent keys in one multi-lookup
/// (eliminating N+1 storage reads in nested relation projections).
pub(super) fn children_batch(
    view: &dyn ReadView,
    db: &str,
    table: &TableDef,
    column: &str,
    values: &[&Value],
) -> Result<Vec<RowMap>, HpqlError> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let Some((access, target)) = lookup(table, column) else {
        return Engine::scan_table_rows(view, db, table);
    };
    let mut keys: HashSet<Vec<u8>> = HashSet::with_capacity(values.len());
    let mut key_buf = Vec::with_capacity(24);
    for &value in values {
        if matches!(value, Value::Null) {
            continue;
        }
        if !compatible_for_probe(target, value) {
            return Engine::scan_table_rows(view, db, table);
        }
        charge(48 + heap_bytes(value), 1)?;
        probe_key_into(value, target, &access, &mut key_buf);
        if !keys.contains(key_buf.as_slice()) {
            keys.insert(key_buf.clone());
        }
    }
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let key_vec: Vec<Vec<u8>> = keys.into_iter().collect();
    fetch(view, db, table, &access, &key_vec)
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
    // Extracts an equijoin `(left_col, right_col)` for `join` from `join.on`, or for
    // `INNER JOIN` / `CROSS JOIN` / comma joins from unconditional `WHERE` conjuncts
    // linking any already-in-scope left relation to `join`. The full `WHERE` predicate
    // is still evaluated after joining to enforce all residual predicates.
    pub(super) fn join_equality(
        q: &GetQuery,
        base: &TableDef,
        join: &JoinClause,
    ) -> Option<(ColRef, ColRef)> {
        if join.table_func.is_some() {
            return None;
        }
        let prefix = join.alias.as_deref().unwrap_or(&join.table);
        let right_table_match = if join.alias.is_some() {
            ""
        } else {
            &join.table
        };
        if let Some(eq) = extract_equijoin_cols(&join.on, prefix, right_table_match) {
            return Some(eq);
        }
        if join.kind != JoinKind::Inner {
            return None;
        }
        let filter = q.filter.as_ref()?;
        let mut allowed_left: Vec<&str> = Vec::with_capacity(2 + q.joins.len() * 2);
        let base_qual = q.alias.as_deref().unwrap_or(&base.name);
        allowed_left.push(base_qual);
        if q.alias.is_none() {
            allowed_left.push(&base.name);
        }
        for prev in &q.joins {
            if std::ptr::eq(prev, join) {
                break;
            }
            let pq = prev.alias.as_deref().unwrap_or(&prev.table);
            allowed_left.push(pq);
            if prev.alias.is_none() {
                allowed_left.push(&prev.table);
            }
        }
        // Only pull a WHERE equijoin when the LHS qualifier unambiguously refers to an
        // already-joined relation (not the RHS itself, a later join, or an outer table).
        super::extract_equijoin_cols_for_left(filter, prefix, right_table_match, &allowed_left)
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn explain_join(
        &self,
        session: &Session,
        q: &GetQuery,
        base: &TableDef,
        join: &JoinClause,
        params: &super::Params,
        ctes: &super::compose::CteEnv,
    ) -> Result<String, HpqlError> {
        let mut line = format!("JOIN {:?} {}", join.kind, join.table);
        if let Some(tf) = &join.table_func {
            let _ = write!(line, " TABLE_FUNC {}", tf.name);
            return Ok(line);
        }
        if let Some(sub) = &join.subquery {
            let _ = write!(line, " DERIVED_SCAN");
            if let Ok(super::QueryResult::Explain(inner)) =
                self.exec_explain(session, &hpql_lang::Statement::Get(sub.clone()), params)
            {
                for sub_line in inner.lines() {
                    let _ = write!(line, "\n  {sub_line}");
                }
            } else {
                // Propagate strict-index errors inside joined derived subqueries.
                if session.strict_indexes {
                    let _ = self.exec_explain(
                        session,
                        &hpql_lang::Statement::Get(sub.clone()),
                        params,
                    )?;
                }
            }
            return Ok(line);
        }
        if join.subquery.is_none() && join.table_func.is_none() {
            if ctes.contains_key(&join.table) {
                let _ = write!(line, " CTE");
                return Ok(line);
            }
            if super::sys_tables::is_virtual_system_table(&join.table) {
                let _ = write!(line, " VIRTUAL_SYSTEM_TABLE");
                return Ok(line);
            }
            let table = self.session_table(session, &session.database, &join.table)?;
            let prefix = join.alias.as_deref().unwrap_or(&join.table);
            let right_table_match = if join.alias.is_some() {
                ""
            } else {
                &join.table
            };
            if join.index_hint.is_none()
                && let Some((_, _, _, probe)) =
                    super::extract_right_index_probe(&join.on, prefix, right_table_match, &table)
            {
                let key = match probe.access {
                    Lookup::Primary | Lookup::CompositePkPrefix => "PRIMARY".into(),
                    Lookup::Secondary(name, _) => name,
                };
                let _ = write!(line, " PROBE {key}");
                return Ok(line);
            }
            let rhs_filter = super::extract_rhs_single_table_filter(join, q.filter.as_ref(), None);
            let has_equijoin = Self::join_equality(q, base, join).is_some();
            if rhs_filter.is_some() || join.index_hint.is_some() {
                let mut rhs_q = super::synthetic_rhs_get_query(join, rhs_filter.clone());
                rhs_q.allow_scan = true;
                let allow_not_null_range = !has_equijoin || join.index_hint.is_some();
                if let Ok(plan) = Self::plan_rhs_join_access(
                    &table,
                    None,
                    rhs_filter.as_ref(),
                    Some(&rhs_q),
                    params,
                    allow_not_null_range,
                ) && !matches!(plan, super::AccessPlan::FullScan)
                {
                    let desc = match plan {
                        super::AccessPlan::PkLookup { .. }
                        | super::AccessPlan::CompositePkLookup { .. } => "PK_LOOKUP".to_owned(),
                        super::AccessPlan::PkMultiLookup { .. } => "PK_MULTI_LOOKUP".to_owned(),
                        super::AccessPlan::PkPrefixScan { .. } => "PK_PREFIX_SCAN".to_owned(),
                        super::AccessPlan::PkRangeScan { .. } => "PK_RANGE_SCAN".to_owned(),
                        super::AccessPlan::IndexScan { index_name, .. } => {
                            format!("INDEX_SCAN USING {index_name}")
                        }
                        super::AccessPlan::IndexRangeScan { index_name, .. } => {
                            format!("INDEX_RANGE_SCAN USING {index_name}")
                        }
                        super::AccessPlan::IndexMultiScan { index_name, .. } => {
                            format!("INDEX_MULTI_SCAN USING {index_name}")
                        }
                        super::AccessPlan::MultiIndexOr { .. } => "MULTI_INDEX_OR".to_owned(),
                        _ => String::new(),
                    };
                    if !desc.is_empty() {
                        let _ = write!(line, " {desc}");
                        return Ok(line);
                    }
                }
            }
            if let Some((_, right)) = Self::join_equality(q, base, join)
                && let Some((access, _)) = lookup_any(&table, &right.name)
            {
                let key = match access {
                    Lookup::Primary | Lookup::CompositePkPrefix => "PRIMARY".into(),
                    Lookup::Secondary(name, _) => name,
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

//! Shortcuts that can finish before materializing the entire candidate set.

use hpql_core::budget::charge;
use hpql_core::{ColumnType, HpqlError, Row, SortOrder, TableDef, Value};
use hpql_lang::ast::{BinOp, Expr, GetQuery, SelectItem};
use hpql_storage::{RowRangeScan, RowScan};

use super::row_codec::IndexedRowView;
use super::{
    AccessPlan, Engine, Params, QueryResult, RowMap, Session, decode_positional_for_table,
    decode_row_for_table, expr_has_subquery, has_aggregates, now_micros, qualifier_matches_table,
    qualify_base_rows,
};

fn flip_order(order: SortOrder) -> SortOrder {
    match order {
        SortOrder::Asc => SortOrder::Desc,
        SortOrder::Desc => SortOrder::Asc,
    }
}

/// An index key consists of an equality prefix, the remaining encoded columns
/// and finally the primary key. Only trust byte order for compatible encodings.
pub(super) fn traversal(
    table: &TableDef,
    suffix: &[(String, SortOrder)],
    q: &GetQuery,
) -> Option<SortOrder> {
    if q.order_by.is_empty() {
        return Some(SortOrder::Asc);
    }
    let pk_cols = Engine::pk_cols(table).ok()?;
    for (direction, reverse) in [(SortOrder::Asc, false), (SortOrder::Desc, true)] {
        let mut matched = true;
        for (i, item) in q.order_by.iter().enumerate() {
            let Expr::Col(col) = &item.expr else {
                matched = false;
                break;
            };
            if !qualifier_matches_table(col.qualifier.as_deref(), &table.name, q.alias.as_deref()) {
                matched = false;
                break;
            }
            let (definition, col_order) = if let Some((name, idx_order)) = suffix.get(i) {
                let Some(def) = table.columns.iter().find(|c| &c.name == name) else {
                    matched = false;
                    break;
                };
                (def, *idx_order)
            } else if let Some(&pk_def) = pk_cols.get(i.saturating_sub(suffix.len())) {
                (pk_def, SortOrder::Asc)
            } else {
                matched = false;
                break;
            };
            let effective = if reverse {
                flip_order(col_order)
            } else {
                col_order
            };
            let ordered = matches!(
                definition.col_type,
                ColumnType::I16
                    | ColumnType::U32
                    | ColumnType::I32
                    | ColumnType::I64
                    | ColumnType::F64
                    | ColumnType::Decimal { .. }
                    | ColumnType::Date
                    | ColumnType::Timestamp
                    | ColumnType::Bool
                    | ColumnType::Uuid
                    | ColumnType::Uuid7
                    | ColumnType::Str { .. }
                    | ColumnType::Char(_)
                    | ColumnType::MediumText
                    | ColumnType::LongText
                    | ColumnType::Enum(_)
                    | ColumnType::Bytes
                    | ColumnType::Blob
                    | ColumnType::VarBinary(_)
            );
            if !ordered
                || table.resolve_column_name(&col.name) != Some(definition.name.as_str())
                || item.order != effective
            {
                matched = false;
                break;
            }
        }
        if matched {
            return Some(direction);
        }
    }
    None
}

#[allow(clippy::too_many_lines)]
pub(super) fn traversal_index(
    table: &TableDef,
    idx: &hpql_core::IndexDef,
    prefix_len: usize,
    q: &GetQuery,
) -> Option<SortOrder> {
    if !idx.has_expr_keys() {
        return traversal(table, idx.columns.get(prefix_len..)?, q);
    }
    if q.order_by.is_empty() {
        return Some(SortOrder::Asc);
    }
    let pk_cols = Engine::pk_cols(table).ok()?;
    let suffix_len = idx.columns.len().saturating_sub(prefix_len);
    for (direction, reverse) in [(SortOrder::Asc, false), (SortOrder::Desc, true)] {
        let mut matched = true;
        for (i, item) in q.order_by.iter().enumerate() {
            let slot = prefix_len + i;
            if slot < idx.columns.len() {
                let (ref col_name, idx_order) = idx.columns[slot];
                let effective = if reverse {
                    flip_order(idx_order)
                } else {
                    idx_order
                };
                if item.order != effective {
                    matched = false;
                    break;
                }
                if let Some(expr_sql) = idx.key_expr_at(slot) {
                    let Ok(parsed) = super::cached_partial_where_expr(expr_sql) else {
                        matched = false;
                        break;
                    };
                    let Some(idx_canon) =
                        super::canonicalize_table_expr(&parsed, &table.name, None)
                    else {
                        matched = false;
                        break;
                    };
                    let Some(item_canon) =
                        super::canonicalize_table_expr(&item.expr, &table.name, q.alias.as_deref())
                    else {
                        matched = false;
                        break;
                    };
                    if idx_canon != item_canon {
                        matched = false;
                        break;
                    }
                } else {
                    let Expr::Col(col) = &item.expr else {
                        matched = false;
                        break;
                    };
                    if !qualifier_matches_table(
                        col.qualifier.as_deref(),
                        &table.name,
                        q.alias.as_deref(),
                    ) || col.name != *col_name
                    {
                        matched = false;
                        break;
                    }
                    let Some(def) = table.columns.iter().find(|c| c.name == *col_name) else {
                        matched = false;
                        break;
                    };
                    if !super::is_ordered_column_type(&def.col_type) {
                        matched = false;
                        break;
                    }
                }
            } else if let Some(&pk_def) = pk_cols.get(i.saturating_sub(suffix_len)) {
                let effective = if reverse {
                    SortOrder::Desc
                } else {
                    SortOrder::Asc
                };
                let Expr::Col(col) = &item.expr else {
                    matched = false;
                    break;
                };
                if !qualifier_matches_table(
                    col.qualifier.as_deref(),
                    &table.name,
                    q.alias.as_deref(),
                ) || col.name != pk_def.name
                    || item.order != effective
                    || !super::is_ordered_column_type(&pk_def.col_type)
                {
                    matched = false;
                    break;
                }
            } else {
                matched = false;
                break;
            }
        }
        if matched {
            return Some(direction);
        }
    }
    None
}

pub(super) fn can_stream(q: &GetQuery) -> bool {
    q.limit.is_some()
        && q.table_func.is_none()
        && q.ctes.is_empty()
        && q.set_ops.is_empty()
        && !q.for_update
        && !q.distinct
        && q.after.is_none()
        && q.joins.is_empty()
        && q.group_by.is_empty()
        && q.having.is_none()
        && !has_aggregates(&q.select)
        && !super::has_window_functions(&q.select)
}

pub(super) fn page_order(q: &GetQuery, table: &TableDef, plan: &AccessPlan) -> Option<SortOrder> {
    if !can_stream(q) {
        return None;
    }
    match plan {
        AccessPlan::IndexScan { ordered, .. }
        | AccessPlan::PkPrefixScan { ordered, .. }
        | AccessPlan::PkRangeScan { ordered, .. }
        | AccessPlan::IndexRangeScan { ordered, .. } => *ordered,
        AccessPlan::IndexMultiScan { .. } if q.order_by.is_empty() => Some(SortOrder::Asc),
        AccessPlan::FullScan => traversal(table, &[], q),
        _ => None,
    }
}

pub(super) struct MinMaxSpec {
    pub(super) column: String,
    pub(super) col_idx: usize,
    pub(super) index_name: Option<String>,
    pub(super) reverse: bool,
}

/// Extracts `(output_col_name, col_idx, col_name, is_max)` when `q` is a single-aggregate
/// `SELECT MIN(col)` or `SELECT MAX(col)` without `GROUP BY`, `HAVING`, `JOIN`, `ORDER BY`,
/// `NEAR`, `AFTER`, `FOR UPDATE`, `TTL`, or subquery predicates, on an ordered column.
pub(super) fn single_minmax_target(
    q: &GetQuery,
    table: &TableDef,
) -> Option<(String, usize, String, bool)> {
    let [
        SelectItem::Expr {
            expr:
                Expr::FuncCall {
                    name,
                    distinct: false,
                    args,
                },
            alias,
        },
    ] = q.select.as_slice()
    else {
        return None;
    };
    let is_max = if name.eq_ignore_ascii_case("max") {
        true
    } else if name.eq_ignore_ascii_case("min") {
        false
    } else {
        return None;
    };
    let [Expr::Col(col)] = args.as_slice() else {
        return None;
    };
    if q.filter.as_ref().is_some_and(expr_has_subquery)
        || table.ttl_column.is_some()
        || q.near.is_some()
        || q.for_update
        || !q.joins.is_empty()
        || !q.group_by.is_empty()
        || q.having.is_some()
        || q.after.is_some()
        || !q.order_by.is_empty()
        || !qualifier_matches_table(col.qualifier.as_deref(), &table.name, q.alias.as_deref())
    {
        return None;
    }
    let col_idx = table.resolve_column_index(&col.name)?;
    let col_def = &table.columns[col_idx];
    if !super::is_ordered_column_type(&col_def.col_type) {
        return None;
    }
    let out_col = alias
        .clone()
        .unwrap_or_else(|| format!("{}({})", name.to_ascii_lowercase(), col.name));
    Some((out_col, col_idx, col_def.name.clone(), is_max))
}

/// Detects an unfiltered `SELECT MIN(col)` or `SELECT MAX(col)` that can be answered in O(1)
/// by reading the first non-null key from the primary key or a non-partial secondary index.
pub(super) fn minmax_spec(q: &GetQuery, table: &TableDef) -> Option<MinMaxSpec> {
    if q.filter.is_some() {
        return None;
    }
    let (out_col, col_idx, col_name, is_max) = single_minmax_target(q, table)?;
    let is_leading_pk = table
        .pk_column_names()
        .first()
        .is_some_and(|first| *first == col_name);

    match q.index_hint.as_ref() {
        Some(hpql_lang::ast::IndexHint::NotIndexed) => {
            if is_leading_pk {
                return Some(MinMaxSpec {
                    column: out_col,
                    col_idx,
                    index_name: None,
                    reverse: is_max,
                });
            }
            return None;
        }
        Some(hpql_lang::ast::IndexHint::IndexedBy(hint_name)) => {
            for idx in Engine::all_indexes(table) {
                if idx.name != *hint_name || idx.where_sql.is_some() {
                    continue;
                }
                if idx.key_expr_at(0).is_none()
                    && let Some((first_col, idx_ord)) = idx.columns.first()
                    && first_col == &col_name
                {
                    let reverse = is_max ^ (*idx_ord == SortOrder::Desc);
                    return Some(MinMaxSpec {
                        column: out_col,
                        col_idx,
                        index_name: Some(idx.name),
                        reverse,
                    });
                }
            }
            return None;
        }
        None => {}
    }

    if is_leading_pk {
        return Some(MinMaxSpec {
            column: out_col,
            col_idx,
            index_name: None,
            reverse: is_max,
        });
    }
    for idx in Engine::all_indexes(table) {
        if idx.where_sql.is_some() {
            continue;
        }
        if idx.key_expr_at(0).is_none()
            && let Some((first_col, idx_ord)) = idx.columns.first()
            && first_col == &col_name
        {
            let reverse = is_max ^ (*idx_ord == SortOrder::Desc);
            return Some(MinMaxSpec {
                column: out_col,
                col_idx,
                index_name: Some(idx.name),
                reverse,
            });
        }
    }
    None
}

pub(super) struct FilteredMinMaxSpec {
    pub column: String,
    pub col_name: String,
    pub col_idx: usize,
    pub is_max: bool,
    pub reverse: bool,
}

/// Detects a filtered `SELECT MIN(col)` or `SELECT MAX(col)` whose `AccessPlan` streams
/// candidate rows in strict `col` order (`FullScan` on leading PK, `PkRangeScan`,
/// `IndexRangeScan`, or `IndexScan` whose next key column is `col`), allowing O(log N)
/// early stop on the first matching row.
pub(super) fn filtered_minmax_spec(
    q: &GetQuery,
    table: &TableDef,
    plan: &AccessPlan,
) -> Option<FilteredMinMaxSpec> {
    let _ = q.filter.as_ref()?;
    let (out_col, col_idx, col_name, is_max) = single_minmax_target(q, table)?;

    let reverse = match plan {
        AccessPlan::FullScan => {
            let is_leading_pk = table
                .pk_column_names()
                .first()
                .is_some_and(|first| *first == col_name);
            if !is_leading_pk {
                return None;
            }
            is_max
        }
        AccessPlan::PkRangeScan { .. } if !table.is_composite_pk() => {
            let pk = Engine::pk_col(table).ok()?;
            if pk.name != col_name {
                return None;
            }
            is_max
        }
        AccessPlan::IndexRangeScan {
            index_name,
            prefix_len,
            ..
        } => {
            let idx = Engine::all_indexes(table)
                .into_iter()
                .find(|i| &i.name == index_name)?;
            if idx.key_expr_at(*prefix_len).is_some() {
                return None;
            }
            let (slot_col, slot_ord) = idx.columns.get(*prefix_len)?;
            if slot_col != &col_name {
                return None;
            }
            is_max ^ (*slot_ord == SortOrder::Desc)
        }
        AccessPlan::IndexScan {
            index_name,
            prefix_vals,
            ..
        } => {
            let idx = Engine::all_indexes(table)
                .into_iter()
                .find(|i| &i.name == index_name)?;
            let slot = prefix_vals.len();
            if idx.key_expr_at(slot).is_some() {
                return None;
            }
            let (slot_col, slot_ord) = idx.columns.get(slot)?;
            if slot_col != &col_name {
                return None;
            }
            is_max ^ (*slot_ord == SortOrder::Desc)
        }
        _ => return None,
    };

    Some(FilteredMinMaxSpec {
        column: out_col,
        col_name,
        col_idx,
        is_max,
        reverse,
    })
}

pub(super) fn count_column<'a>(
    q: &'a GetQuery,
    table: &TableDef,
    plan: &AccessPlan,
) -> Option<&'a str> {
    let [
        SelectItem::Expr {
            expr:
                Expr::FuncCall {
                    name,
                    distinct: false,
                    args,
                },
            alias,
        },
    ] = q.select.as_slice()
    else {
        return None;
    };
    if !name.eq_ignore_ascii_case("count")
        || !matches!(args.as_slice(), [Expr::Str(s)] if s == "*")
        || table.ttl_column.is_some()
        || q.filter.as_ref().is_some_and(expr_has_subquery)
        || !matches!(
            plan,
            AccessPlan::FullScan
                | AccessPlan::IndexScan { .. }
                | AccessPlan::IndexMultiScan { .. }
                | AccessPlan::PkPrefixScan { .. }
                | AccessPlan::PkRangeScan { .. }
                | AccessPlan::IndexRangeScan { .. }
        )
        || q.near.is_some()
        || q.for_update
        || !q.joins.is_empty()
        || !q.group_by.is_empty()
        || q.having.is_some()
        || q.after.is_some()
        || !q.order_by.is_empty()
    {
        return None;
    }
    Some(alias.as_deref().unwrap_or("count"))
}

impl Engine {
    pub(super) fn table_minmax(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        spec: &MinMaxSpec,
    ) -> Result<QueryResult, HpqlError> {
        let mut result = Value::Null;
        if q.limit != Some(0) && q.offset.unwrap_or_default() == 0 {
            let view = session.view(self);
            let data = Self::data_table_name(&session.database, &tbl.name);
            let idx_name;
            let index = if let Some(name) = &spec.index_name {
                idx_name = Self::idx_table_name(&session.database, &tbl.name, name);
                Some((idx_name.as_str(), &[][..]))
            } else {
                None
            };
            view.walk_rows(
                RowScan {
                    data: &data,
                    index,
                    reverse: spec.reverse,
                },
                &mut |_, raw| {
                    let val = if let Some(iv) = IndexedRowView::parse(raw) {
                        iv.decode_col(spec.col_idx)?
                    } else {
                        decode_positional_for_table(tbl, raw)?
                            .get(spec.col_idx)
                            .cloned()
                            .unwrap_or(Value::Null)
                    };
                    if matches!(val, Value::Null) {
                        // In `reverse` order for MAX on an ASC index (or MIN on DESC), NULLs sit
                        // at the opposite end, so seeing NULL on the first entry means all NULLs.
                        if spec.index_name.is_some() && spec.reverse {
                            return Ok(false);
                        }
                        return Ok(true);
                    }
                    result = val;
                    Ok(false)
                },
            )?;
        }
        let rows = if q.limit == Some(0) || q.offset.unwrap_or_default() > 0 {
            vec![]
        } else {
            vec![Row {
                values: vec![result],
            }]
        };
        Ok(QueryResult::Rows {
            columns: vec![spec.column.clone()],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn table_filtered_minmax(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        outer_row: Option<&RowMap>,
        params: &Params,
        spec: &FilteredMinMaxSpec,
    ) -> Result<QueryResult, HpqlError> {
        let mut result = Value::Null;
        if q.limit != Some(0)
            && q.offset.unwrap_or_default() == 0
            && let Some(filter) = &q.filter
        {
            let view = session.view(self);
            let data = Self::data_table_name(&session.database, &tbl.name);
            let mut visit = |_: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
                hpql_core::budget::temporary(|| {
                    // Fast NULL check before allocating a RowMap or evaluating residual predicates:
                    // NULL sorts at the end of MAX scans (stop immediately) and the start of MIN scans (skip).
                    if let Some(iv) = IndexedRowView::parse(raw)
                        && matches!(iv.decode_col(spec.col_idx)?, Value::Null)
                    {
                        return Ok(!spec.is_max);
                    }
                    let mut row = decode_row_for_table(tbl, raw)?;
                    super::attach_rowid_alias(tbl, &mut row);
                    if q.alias.is_some() || outer_row.is_some() {
                        qualify_base_rows(
                            std::slice::from_mut(&mut row),
                            &tbl.name,
                            q.alias.as_deref(),
                            outer_row,
                        )?;
                    }
                    if !self.eval_filter(session, tbl, filter, &row, params, false, None)? {
                        return Ok(true);
                    }
                    let val = row.get(&spec.col_name).cloned().unwrap_or(Value::Null);
                    if matches!(val, Value::Null) {
                        return Ok(!spec.is_max);
                    }
                    result = val;
                    Ok(false)
                })
            };
            match plan {
                AccessPlan::FullScan => {
                    view.walk_rows(
                        RowScan {
                            data: &data,
                            index: None,
                            reverse: spec.reverse,
                        },
                        &mut visit,
                    )?;
                }
                AccessPlan::PkRangeScan {
                    start_key, end_key, ..
                } => {
                    view.walk_rows_range(
                        RowRangeScan {
                            data: &data,
                            index: None,
                            start_key,
                            end_key: end_key.as_deref(),
                            reverse: spec.reverse,
                        },
                        &mut visit,
                    )?;
                }
                AccessPlan::IndexRangeScan {
                    index_name,
                    start_key,
                    end_key,
                    ..
                } => {
                    let idx_tbl = Self::idx_table_name(&session.database, &tbl.name, index_name);
                    view.walk_rows_range(
                        RowRangeScan {
                            data: &data,
                            index: Some(&idx_tbl),
                            start_key,
                            end_key: end_key.as_deref(),
                            reverse: spec.reverse,
                        },
                        &mut visit,
                    )?;
                }
                AccessPlan::IndexScan {
                    index_name,
                    prefix_vals,
                    ..
                } => {
                    let idx_tbl = Self::idx_table_name(&session.database, &tbl.name, index_name);
                    let orders = Self::index_column_orders(tbl, index_name);
                    let prefix = Self::encode_index_prefix_vals(prefix_vals, &orders);
                    view.walk_rows(
                        RowScan {
                            data: &data,
                            index: Some((&idx_tbl, &prefix)),
                            reverse: spec.reverse,
                        },
                        &mut visit,
                    )?;
                }
                _ => {}
            }
        }
        let rows = if q.limit == Some(0) || q.offset.unwrap_or_default() > 0 {
            vec![]
        } else {
            vec![Row {
                values: vec![result],
            }]
        };
        Ok(QueryResult::Rows {
            columns: vec![spec.column.clone()],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }
    pub(super) fn table_count(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        column: &str,
        plan: &AccessPlan,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let count = if let Some(filter) = &q.filter {
            self.count_matching(session, tbl, q.alias.as_deref(), filter, plan, params)?
        } else {
            session
                .view(self)
                .row_count(&Self::data_table_name(&session.database, &q.table))?
        };
        let n =
            i64::try_from(count).map_err(|_| HpqlError::Storage("row count exceeds i64".into()))?;
        let rows = if q.limit == Some(0) || q.offset.unwrap_or_default() > 0 {
            vec![]
        } else {
            vec![Row {
                values: vec![Value::I64(n)],
            }]
        };
        Ok(QueryResult::Rows {
            columns: vec![column.into()],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    /// Only the counter survives each visit. Keep transaction read tracking
    /// and work charges, but release the decoded row and its qualified fields.
    fn count_matching(
        &self,
        session: &Session,
        tbl: &TableDef,
        alias: Option<&str>,
        filter: &Expr,
        plan: &AccessPlan,
        params: &Params,
    ) -> Result<u64, HpqlError> {
        // Index-only COUNT(*) fast path: when all WHERE conjuncts are fully satisfied by the
        // index equality prefix (plus optional partial-index predicate), count directly over
        // index block key headers with zero data-table reads and zero row decoding!
        if let AccessPlan::IndexScan {
            index_name,
            prefix_vals,
            ..
        } = plan
            && let Some(idx) = Self::all_indexes(tbl)
                .into_iter()
                .find(|i| &i.name == index_name)
            && Self::filter_fully_covered_by_index(tbl, alias, filter, &idx, prefix_vals, params)
        {
            let idx_tbl = Self::idx_table_name(&session.database, &tbl.name, index_name);
            let prefix = Self::encode_index_prefix_vals(
                prefix_vals,
                &Self::index_column_orders(tbl, index_name),
            );
            return session.view(self).count_prefix(&idx_tbl, &prefix);
        }

        let mut count = 0_u64;
        let mut visit = |_: &[u8], raw: &[u8]| {
            hpql_core::budget::temporary(|| {
                let mut row = decode_row_for_table(tbl, raw)?;
                super::attach_rowid_alias(tbl, &mut row);
                if alias.is_some() {
                    qualify_base_rows(std::slice::from_mut(&mut row), &tbl.name, alias, None)?;
                }
                if self.eval_filter(session, tbl, filter, &row, params, false, None)? {
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| HpqlError::Storage("row count overflow".into()))?;
                }
                Ok(true)
            })
        };
        self.walk_candidates(session, tbl, plan, &mut visit)?;
        Ok(count)
    }

    fn filter_fully_covered_by_index(
        tbl: &TableDef,
        alias: Option<&str>,
        filter: &Expr,
        idx: &hpql_core::IndexDef,
        prefix_vals: &[Value],
        params: &Params,
    ) -> bool {
        let idx_where_expr = idx
            .where_sql
            .as_deref()
            .and_then(|sql| super::cached_partial_where_expr(sql).ok());
        let prefix_cols: Vec<&str> = idx
            .columns
            .iter()
            .take(prefix_vals.len())
            .map(|(c, _)| c.as_str())
            .collect();

        let mut stack = vec![filter];
        while let Some(expr) = stack.pop() {
            if let Expr::Binary {
                left,
                op: BinOp::And,
                right,
            } = expr
            {
                stack.push(right);
                stack.push(left);
                continue;
            }
            if let Expr::Binary {
                left,
                op: BinOp::Eq,
                right,
            } = expr
                && let (Expr::Col(col), rhs) | (rhs, Expr::Col(col)) =
                    (left.as_ref(), right.as_ref())
                && qualifier_matches_table(col.qualifier.as_deref(), &tbl.name, alias)
                && let Some(p_idx) = prefix_cols.iter().position(|&c| c == col.name)
                && let Ok(raw_val) = super::eval_expr(rhs, None, params)
                && let Some(cdef) = tbl.columns.iter().find(|c| c.name == col.name)
                && let probe = crate::eval::apply_sqlite_numeric_affinity(&raw_val, &cdef.col_type)
                    .unwrap_or(raw_val)
                && super::fast_read::value_matches_col_type(&probe, &cdef.col_type)
                && probe == prefix_vals[p_idx]
            {
                continue;
            }
            if let Some(iw) = idx_where_expr.as_deref()
                && super::partial_index_implies_expr(iw, expr, &tbl.name, alias, Some(params))
            {
                continue;
            }
            return false;
        }
        true
    }

    fn walk_candidates(
        &self,
        session: &Session,
        tbl: &TableDef,
        plan: &AccessPlan,
        visit: &mut hpql_storage::RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let view = session.view(self);
        let data = Self::data_table_name(&session.database, &tbl.name);
        let mut walk = |index: Option<(&str, &[u8])>| {
            view.walk_rows(
                RowScan {
                    data: &data,
                    index,
                    reverse: false,
                },
                visit,
            )
        };
        match plan {
            AccessPlan::FullScan => walk(None)?,
            AccessPlan::IndexScan {
                index_name,
                prefix_vals,
                ..
            } => {
                let index = Self::idx_table_name(&session.database, &tbl.name, index_name);
                let prefix = Self::encode_index_prefix_vals(
                    prefix_vals,
                    &Self::index_column_orders(tbl, index_name),
                );
                walk(Some((&index, &prefix)))?;
            }
            AccessPlan::IndexMultiScan {
                index_name,
                prefixes,
            } => {
                // The planner deduplicates these equal-width column prefixes.
                let index = Self::idx_table_name(&session.database, &tbl.name, index_name);
                for prefix in prefixes {
                    walk(Some((&index, prefix)))?;
                }
            }
            AccessPlan::PkPrefixScan { prefix_bytes, .. } => {
                let end_key = super::next_key_prefix(prefix_bytes);
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data,
                        index: None,
                        start_key: prefix_bytes,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    visit,
                )?;
            }
            AccessPlan::PkRangeScan {
                start_key, end_key, ..
            } => {
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data,
                        index: None,
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    visit,
                )?;
            }
            AccessPlan::IndexRangeScan {
                index_name,
                start_key,
                end_key,
                ..
            } => {
                let index = Self::idx_table_name(&session.database, &tbl.name, index_name);
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data,
                        index: Some(&index),
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    visit,
                )?;
            }
            _ => unreachable!("expected scan plan"),
        }
        Ok(())
    }

    /// Reject rows outside a leading base-table range before expanding joins.
    /// Only deterministic comparisons on real columns are pushed. The original
    /// WHERE still runs on the completed join, including all residual terms.
    pub(super) fn prefilter(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        params: &Params,
    ) -> Result<Option<Vec<RowMap>>, HpqlError> {
        if !matches!(
            plan,
            AccessPlan::IndexScan { .. }
                | AccessPlan::IndexMultiScan { .. }
                | AccessPlan::PkPrefixScan { .. }
                | AccessPlan::PkRangeScan { .. }
                | AccessPlan::IndexRangeScan { .. }
                | AccessPlan::FullScan
        ) || q.for_update
            || (q.joins.is_empty() && q.group_by.is_empty() && !has_aggregates(&q.select))
        {
            return Ok(None);
        }
        let mut todo: Vec<_> = q.filter.iter().collect();
        let mut tests: Vec<(usize, &str, BinOp, Value)> = Vec::new();
        while let Some(expr) = todo.pop() {
            let Expr::Binary { left, op, right } = expr else {
                continue;
            };
            if *op == BinOp::And {
                todo.extend([right.as_ref(), left.as_ref()]);
                continue;
            }
            let Expr::Col(col) = left.as_ref() else {
                continue;
            };
            if !matches!(
                op,
                BinOp::Eq | BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq | BinOp::NotEq
            ) || !matches!(
                right.as_ref(),
                Expr::Param(_) | Expr::Int(_) | Expr::Str(_) | Expr::Float(_)
            ) || col
                .qualifier
                .as_deref()
                .is_some_and(|alias| alias != q.alias.as_deref().unwrap_or(&tbl.name))
                || (!q.joins.is_empty() && col.qualifier.is_none())
            {
                continue;
            }
            let Some(col_idx) = tbl.columns.iter().position(|c| c.name == col.name) else {
                continue;
            };
            let Ok(value) = super::eval_expr(right, None, params) else {
                continue;
            };
            tests.push((col_idx, col.name.as_str(), *op, value));
        }
        if tests.is_empty() {
            return Ok(None);
        }
        let now = now_micros();
        let mut rows = Vec::new();
        self.walk_candidates(session, tbl, plan, &mut |_, raw| {
            let matched = hpql_core::budget::temporary(|| {
                if let Some(iv) = IndexedRowView::parse(raw) {
                    for (col_idx, _, op, v) in &tests {
                        charge(0, 1)?;
                        let value = iv.decode_col(*col_idx)?;
                        // Keep NULL for the normal three-valued WHERE evaluation.
                        if !matches!(value, Value::Null)
                            && matches!(
                                crate::eval::sqlite_affinity_cmp_values(
                                    &value, true, *op, v, false
                                )?,
                                Value::Bool(false)
                            )
                        {
                            return Ok(None);
                        }
                    }
                    let row = decode_row_for_table(tbl, raw)?;
                    if Self::is_expired(tbl, &row, now) {
                        return Ok(None);
                    }
                    return Ok(Some(row));
                }
                let row = decode_row_for_table(tbl, raw)?;
                if Self::is_expired(tbl, &row, now) {
                    return Ok(None);
                }
                for (_, col, op, v) in &tests {
                    charge(0, 1)?;
                    // Keep NULL for the normal three-valued WHERE evaluation.
                    if let Some(value) = row.get(*col)
                        && matches!(
                            crate::eval::sqlite_affinity_cmp_values(value, true, *op, v, false)?,
                            Value::Bool(false)
                        )
                    {
                        return Ok(None);
                    }
                }
                Ok(Some(row))
            })?;
            if let Some(row) = matched {
                charge(super::row_bytes(&row), 1)?;
                rows.push(row);
            }
            Ok(true)
        })?;
        Ok(Some(rows))
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(super) fn read_page(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        order: SortOrder,
        outer_row: Option<&RowMap>,
        effective_scan: bool,
        ctes: &super::CteEnv,
        need_cursor: bool,
        params: &Params,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let mut skip = q.offset.unwrap_or_default();
        let limit = q.limit.expect("page requires LIMIT");
        if limit == 0 {
            return Ok(Vec::new());
        }
        let take = if need_cursor {
            limit.saturating_add(1)
        } else {
            limit
        };
        let view = session.view(self);
        let db = &session.database;
        let reverse = order == SortOrder::Desc;
        if !reverse
            && outer_row.is_none()
            && q.filter.is_none()
            && tbl.ttl_column.is_none()
            && q.alias.is_none()
            && matches!(plan, AccessPlan::FullScan)
        {
            return Self::scan_table_rows_window(view, db, tbl, skip, take);
        }
        let data = Self::data_table_name(db, &tbl.name);
        let now = now_micros();
        let mut rows = Vec::with_capacity(take.min(32));
        let done = std::cell::Cell::new(false);
        let mut sub_cache = super::subquery::SubqueryCache::default();
        let filter_has_subq = q.filter.as_ref().is_some_and(expr_has_subquery);
        let need_qual = q.alias.is_some() || outer_row.is_some() || filter_has_subq;
        let mut visit = |_: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
            if skip > 0 && q.filter.is_none() && tbl.ttl_column.is_none() {
                skip -= 1;
                return Ok(true);
            }
            let kept = hpql_core::budget::temporary(|| {
                let mut row = decode_row_for_table(tbl, raw)?;
                if Self::is_expired(tbl, &row, now) {
                    return Ok(None);
                }
                super::attach_rowid_alias(tbl, &mut row);
                if need_qual {
                    qualify_base_rows(
                        std::slice::from_mut(&mut row),
                        &tbl.name,
                        q.alias.as_deref(),
                        outer_row,
                    )?;
                }
                if let Some(filter) = &q.filter
                    && !self.eval_filter_with_ctes(
                        session,
                        tbl,
                        filter,
                        &row,
                        params,
                        effective_scan,
                        Some(&mut sub_cache),
                        ctes,
                    )?
                {
                    return Ok(None);
                }
                if skip > 0 {
                    skip -= 1;
                    return Ok(None);
                }
                Ok(Some(row))
            })?;
            if let Some(row) = kept {
                charge(size_of::<RowMap>() + super::row_bytes(&row), 0)?;
                rows.push(row);
            }
            let finished = rows.len() >= take;
            if finished {
                done.set(true);
            }
            Ok(!finished)
        };
        match plan {
            AccessPlan::PkPrefixScan { prefix_bytes, .. } => {
                let end_key = super::next_key_prefix(prefix_bytes);
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data,
                        index: None,
                        start_key: prefix_bytes,
                        end_key: end_key.as_deref(),
                        reverse,
                    },
                    &mut visit,
                )?;
            }
            AccessPlan::PkRangeScan {
                start_key, end_key, ..
            } => {
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data,
                        index: None,
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse,
                    },
                    &mut visit,
                )?;
            }
            AccessPlan::IndexRangeScan {
                index_name,
                start_key,
                end_key,
                ..
            } => {
                let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data,
                        index: Some(&idx_tbl),
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse,
                    },
                    &mut visit,
                )?;
            }
            AccessPlan::IndexScan {
                index_name: name,
                prefix_vals,
                ..
            } => {
                let idx_tbl = Self::idx_table_name(db, &tbl.name, name);
                let idx_orders = Self::index_column_orders(tbl, name);
                let prefix = Self::encode_index_prefix_vals(prefix_vals, &idx_orders);
                view.walk_rows(
                    RowScan {
                        data: &data,
                        index: Some((&idx_tbl, &prefix)),
                        reverse,
                    },
                    &mut visit,
                )?;
            }
            AccessPlan::IndexMultiScan {
                index_name,
                prefixes,
            } => {
                let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                for prefix in prefixes {
                    view.walk_rows(
                        RowScan {
                            data: &data,
                            index: Some((&idx_tbl, prefix)),
                            reverse,
                        },
                        &mut visit,
                    )?;
                    if done.get() {
                        break;
                    }
                }
            }
            _ => {
                view.walk_rows(
                    RowScan {
                        data: &data,
                        index: None,
                        reverse,
                    },
                    &mut visit,
                )?;
            }
        }
        Ok(rows)
    }
}

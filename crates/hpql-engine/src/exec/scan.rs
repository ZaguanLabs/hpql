//! Shortcuts that can finish before materializing the entire candidate set.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::sync::Arc;

use hpql_core::budget::charge;
use hpql_core::{ColumnType, HpqlError, Row, SortOrder, TableDef, Value};
use hpql_lang::ast::{BinOp, ColRef, Expr, GetQuery, JoinKind, SelectItem};
use hpql_storage::packed::zonemap::{MAX_ZONEMAP_COLS, str_prefix8_lo};
use hpql_storage::{BlockZoneMap, ColZoneBounds, RowRangeScan, RowScan, ZonePredicate};

use super::row_codec::IndexedRowView;
use super::{
    AccessPlan, Engine, JoinedSchema, Params, QueryResult, RowMap, Session,
    decode_positional_for_table, decode_row_for_table, expr_has_subquery, has_aggregates,
    now_micros, qualifier_matches_table, qualify_base_rows,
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
    traversal_with_unique(table, suffix, false, q)
}

fn traversal_with_unique(
    table: &TableDef,
    suffix: &[(String, SortOrder)],
    suffix_strictly_unique: bool,
    q: &GetQuery,
) -> Option<SortOrder> {
    if q.order_by.is_empty() {
        return Some(SortOrder::Asc);
    }
    let pk_cols = Engine::pk_cols(table).ok()?;
    let mut eff_order: Vec<&hpql_lang::ast::OrderItem> = Vec::with_capacity(q.order_by.len());
    let mut seen_cols: Vec<&str> = Vec::with_capacity(q.order_by.len());
    for item in &q.order_by {
        if let Expr::Col(col) = &item.expr
            && qualifier_matches_table(col.qualifier.as_deref(), &table.name, q.alias.as_deref())
            && let Some(resolved) = table.resolve_column_name(&col.name)
        {
            if seen_cols.contains(&resolved) {
                continue;
            }
            seen_cols.push(resolved);
        }
        eff_order.push(item);
    }
    for (direction, reverse) in [(SortOrder::Asc, false), (SortOrder::Desc, true)] {
        let mut matched = true;
        for (i, item) in eff_order.iter().enumerate() {
            if (suffix_strictly_unique && i == suffix.len()) || i == suffix.len() + pk_cols.len() {
                // All rows are already strictly unique on the matched prefix; remaining
                // ORDER BY terms can never break a tie.
                break;
            }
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
    let idx_strictly_unique = idx.unique
        && idx.where_sql.is_none()
        && idx.columns.iter().all(|(col_name, _)| {
            table
                .columns
                .iter()
                .find(|c| &c.name == col_name)
                .is_some_and(|c| !c.nullable)
        });
    if !idx.has_expr_keys() {
        return traversal_with_unique(
            table,
            idx.columns.get(prefix_len..)?,
            idx_strictly_unique,
            q,
        );
    }
    if q.order_by.is_empty() {
        return Some(SortOrder::Asc);
    }
    let pk_cols = Engine::pk_cols(table).ok()?;
    let mut eff_order: Vec<&hpql_lang::ast::OrderItem> = Vec::with_capacity(q.order_by.len());
    let mut seen_exprs: Vec<Expr> = Vec::with_capacity(q.order_by.len());
    for item in &q.order_by {
        if let Some(canon) =
            super::canonicalize_table_expr(&item.expr, &table.name, q.alias.as_deref())
        {
            if seen_exprs.contains(&canon) {
                continue;
            }
            seen_exprs.push(canon);
        }
        eff_order.push(item);
    }
    let suffix_len = idx.columns.len().saturating_sub(prefix_len);
    for (direction, reverse) in [(SortOrder::Asc, false), (SortOrder::Desc, true)] {
        let mut matched = true;
        for (i, item) in eff_order.iter().enumerate() {
            let slot = prefix_len + i;
            if (idx_strictly_unique && slot == idx.columns.len()) || i == suffix_len + pk_cols.len()
            {
                break;
            }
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

pub(super) fn can_stream_base(q: &GetQuery) -> bool {
    (q.limit.is_some() || q.limit_expr.is_some())
        && q.table_func.is_none()
        && q.ctes.is_empty()
        && q.set_ops.is_empty()
        && !q.for_update
        && !q.distinct
        && q.after.is_none()
        && q.group_by.is_empty()
        && q.having.is_none()
        && !q
            .order_by
            .iter()
            .any(hpql_lang::ast::OrderItem::has_non_default_nulls)
        && !has_aggregates(&q.select)
        && !super::has_window_functions(&q.select)
        && q.joins.iter().all(|j| {
            j.kind == JoinKind::Left
                && j.subquery.is_none()
                && j.table_func.is_none()
                && j.index_hint.is_none()
        })
}

pub(super) fn can_stream(q: &GetQuery) -> bool {
    q.joins.is_empty() && can_stream_base(q)
}

pub(super) fn page_order_for_base(
    q: &GetQuery,
    table: &TableDef,
    plan: &AccessPlan,
) -> Option<SortOrder> {
    if !can_stream_base(q) {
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

pub(super) fn page_order(q: &GetQuery, table: &TableDef, plan: &AccessPlan) -> Option<SortOrder> {
    if !can_stream(q) {
        return None;
    }
    page_order_for_base(q, table, plan)
}

pub(super) enum LeftPkProbeKey {
    Col(ColRef),
    Expr { expr: Expr, has_subquery: bool },
}

pub(super) struct LeftPkJoinStep {
    pub(super) right_tbl: Arc<TableDef>,
    pub(super) right_prefix: String,
    pub(super) unaliased_table: Option<String>,
    pub(super) right_cols: Vec<String>,
    pub(super) schema_cols: Vec<String>,
    pub(super) pk_col_name: String,
    pub(super) pk_col_type: ColumnType,
    pub(super) probe_key: LeftPkProbeKey,
    pub(super) pre_probe_guard: Option<Expr>,
    pub(super) residual_on: Option<Expr>,
    pub(super) needed_right_cols: Option<Vec<usize>>,
}

pub(super) struct LeftPkJoinStreamSpec {
    pub(super) order: SortOrder,
    pub(super) steps: Vec<LeftPkJoinStep>,
    pub(super) base_only_filter: Option<Expr>,
    pub(super) needed_base_cols: Option<Vec<usize>>,
}

const MINMAX_VAL_PARAM: &str = "__hpql_minmax_val";

pub(super) struct MinMaxTarget {
    pub(super) outputs: Vec<(String, Option<Expr>)>,
    pub(super) col_idx: usize,
    pub(super) col_name: String,
    pub(super) is_max: bool,
}

pub(super) struct MinMaxSpec {
    pub(super) outputs: Vec<(String, Option<Expr>)>,
    pub(super) col_idx: usize,
    pub(super) index_name: Option<String>,
    pub(super) is_max: bool,
    pub(super) reverse: bool,
}

/// Walks a `SELECT` expression and extracts references to a single shared `MIN(col)` or
/// `MAX(col)` aggregate wrapped in zero or more pure scalar expressions (e.g. `MAX(v) + 1`,
/// `COALESCE(MAX(v), 0)`), replacing each matching aggregate node with
/// `Expr::Param(MINMAX_VAL_PARAM)`. Returns `None` if there is any conflicting aggregate,
/// bare column reference outside the aggregate, or subquery/window/filtered aggregate.
#[allow(clippy::too_many_lines)]
fn extract_wrapped_minmax(
    expr: &Expr,
    table: &TableDef,
    table_alias: Option<&str>,
    found: &mut Option<(usize, bool, String)>,
) -> Option<Expr> {
    match expr {
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::VecLit(_)
        | Expr::Param(_) => Some(expr.clone()),
        Expr::Not(inner) => Some(Expr::Not(Box::new(extract_wrapped_minmax(
            inner,
            table,
            table_alias,
            found,
        )?))),
        Expr::Collate {
            expr: inner,
            nocase,
        } => Some(Expr::Collate {
            expr: Box::new(extract_wrapped_minmax(inner, table, table_alias, found)?),
            nocase: *nocase,
        }),
        Expr::IsNull {
            expr: inner,
            negated,
        } => Some(Expr::IsNull {
            expr: Box::new(extract_wrapped_minmax(inner, table, table_alias, found)?),
            negated: *negated,
        }),
        Expr::Binary { left, op, right } => Some(Expr::Binary {
            left: Box::new(extract_wrapped_minmax(left, table, table_alias, found)?),
            op: *op,
            right: Box::new(extract_wrapped_minmax(right, table, table_alias, found)?),
        }),
        Expr::InList {
            expr: inner,
            list,
            negated,
        } => {
            let new_inner = extract_wrapped_minmax(inner, table, table_alias, found)?;
            let mut new_list = Vec::with_capacity(list.len());
            for item in list {
                new_list.push(extract_wrapped_minmax(item, table, table_alias, found)?);
            }
            Some(Expr::InList {
                expr: Box::new(new_inner),
                list: new_list,
                negated: *negated,
            })
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            let new_subject = match subject {
                Some(s) => Some(Box::new(extract_wrapped_minmax(
                    s,
                    table,
                    table_alias,
                    found,
                )?)),
                None => None,
            };
            let mut new_branches = Vec::with_capacity(branches.len());
            for (c, v) in branches {
                new_branches.push((
                    extract_wrapped_minmax(c, table, table_alias, found)?,
                    extract_wrapped_minmax(v, table, table_alias, found)?,
                ));
            }
            let new_else = match else_expr {
                Some(e) => Some(Box::new(extract_wrapped_minmax(
                    e,
                    table,
                    table_alias,
                    found,
                )?)),
                None => None,
            };
            Some(Expr::Case {
                subject: new_subject,
                branches: new_branches,
                else_expr: new_else,
            })
        }
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => {
            let upper = name.to_ascii_uppercase();
            if matches!(
                upper.as_str(),
                "COUNT" | "SUM" | "AVG" | "TOTAL" | "JSON_GROUP_ARRAY" | "JSON_GROUP_OBJECT"
            ) {
                return None;
            }
            if matches!(upper.as_str(), "MIN" | "MAX") && args.len() <= 1 {
                if *distinct {
                    return None;
                }
                let [Expr::Col(col)] = args.as_slice() else {
                    return None;
                };
                if !qualifier_matches_table(col.qualifier.as_deref(), &table.name, table_alias) {
                    return None;
                }
                let col_idx = table.resolve_column_index(&col.name)?;
                let is_max = upper == "MAX";
                if let Some((prev_idx, prev_max, _)) = found.as_ref() {
                    if *prev_idx != col_idx || *prev_max != is_max {
                        return None;
                    }
                } else {
                    *found = Some((col_idx, is_max, col.name.clone()));
                }
                return Some(Expr::Param(MINMAX_VAL_PARAM.to_owned()));
            }
            if *distinct {
                return None;
            }
            let mut new_args = Vec::with_capacity(args.len());
            for arg in args {
                new_args.push(extract_wrapped_minmax(arg, table, table_alias, found)?);
            }
            Some(Expr::FuncCall {
                name: name.clone(),
                distinct: false,
                args: new_args,
            })
        }
        _ => None,
    }
}

/// Extracts `MinMaxTarget` when every item in `q.select` depends solely on a single shared
/// `MIN(col)` or `MAX(col)` aggregate (optionally wrapped in pure scalar expressions like
/// `COALESCE(MAX(col), -1), MAX(col) + 1`) without `GROUP BY`, `HAVING`, `JOIN`, `ORDER BY`,
/// `NEAR`, `AFTER`, `FOR UPDATE`, `TTL`, or subquery predicates, on an ordered column.
pub(super) fn single_minmax_target(q: &GetQuery, table: &TableDef) -> Option<MinMaxTarget> {
    if q.select.is_empty()
        || q.filter.as_ref().is_some_and(expr_has_subquery)
        || table.ttl_column.is_some()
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
    let mut found = None;
    let mut raw_outputs = Vec::with_capacity(q.select.len());
    for (i, item) in q.select.iter().enumerate() {
        let SelectItem::Expr { expr, alias } = item else {
            return None;
        };
        let substituted = extract_wrapped_minmax(expr, table, q.alias.as_deref(), &mut found)?;
        let is_bare = matches!(substituted, Expr::Param(ref p) if p == MINMAX_VAL_PARAM);
        raw_outputs.push((i, expr, alias.as_deref(), is_bare, substituted));
    }
    let (col_idx, is_max, raw_col_name) = found?;
    let col_def = &table.columns[col_idx];
    if !super::is_ordered_column_type(&col_def.col_type) {
        return None;
    }
    let mut outputs = Vec::with_capacity(raw_outputs.len());
    for (i, expr, alias, is_bare, substituted) in raw_outputs {
        let out_col = alias.map_or_else(
            || {
                if is_bare {
                    format!("{}({})", if is_max { "max" } else { "min" }, raw_col_name)
                } else if let Expr::FuncCall { name, .. } = expr {
                    name.to_ascii_lowercase()
                } else {
                    format!("col_{i}")
                }
            },
            str::to_owned,
        );
        outputs.push((out_col, (!is_bare).then_some(substituted)));
    }
    Some(MinMaxTarget {
        outputs,
        col_idx,
        col_name: col_def.name.clone(),
        is_max,
    })
}

/// Detects an unfiltered `SELECT MIN(col)` or `SELECT MAX(col)` (including scalar wrappers)
/// that can be answered in O(1) by reading the first non-null key from the primary key or a
/// non-partial secondary index.
pub(super) fn minmax_spec(q: &GetQuery, table: &TableDef) -> Option<MinMaxSpec> {
    if q.filter.is_some() {
        return None;
    }
    let target = single_minmax_target(q, table)?;
    let is_leading_pk = table
        .pk_column_names()
        .first()
        .is_some_and(|first| *first == target.col_name);

    match Engine::resolve_index_hint(table, q.index_hint.as_ref()).ok()? {
        super::ResolvedIndexHint::NotIndexed | super::ResolvedIndexHint::PrimaryKey => {
            if is_leading_pk {
                return Some(MinMaxSpec {
                    outputs: target.outputs,
                    col_idx: target.col_idx,
                    index_name: None,
                    is_max: target.is_max,
                    reverse: target.is_max,
                });
            }
            return None;
        }
        super::ResolvedIndexHint::NamedIndex(hint_name) => {
            for idx in Engine::all_indexes(table) {
                if idx.name != hint_name || idx.where_sql.is_some() {
                    continue;
                }
                if idx.key_expr_at(0).is_none()
                    && let Some((first_col, idx_ord)) = idx.columns.first()
                    && first_col == &target.col_name
                {
                    let reverse = target.is_max ^ (*idx_ord == SortOrder::Desc);
                    return Some(MinMaxSpec {
                        outputs: target.outputs,
                        col_idx: target.col_idx,
                        index_name: Some(idx.name),
                        is_max: target.is_max,
                        reverse,
                    });
                }
            }
            return None;
        }
        super::ResolvedIndexHint::None => {}
    }

    if is_leading_pk {
        return Some(MinMaxSpec {
            outputs: target.outputs,
            col_idx: target.col_idx,
            index_name: None,
            is_max: target.is_max,
            reverse: target.is_max,
        });
    }
    for idx in Engine::all_indexes(table) {
        if idx.where_sql.is_some() {
            continue;
        }
        if idx.key_expr_at(0).is_none()
            && let Some((first_col, idx_ord)) = idx.columns.first()
            && first_col == &target.col_name
        {
            let reverse = target.is_max ^ (*idx_ord == SortOrder::Desc);
            return Some(MinMaxSpec {
                outputs: target.outputs,
                col_idx: target.col_idx,
                index_name: Some(idx.name),
                is_max: target.is_max,
                reverse,
            });
        }
    }
    None
}

pub(super) struct FilteredMinMaxSpec {
    pub outputs: Vec<(String, Option<Expr>)>,
    pub col_name: String,
    pub col_idx: usize,
    pub is_max: bool,
    pub reverse: bool,
}

/// Detects a filtered `SELECT MIN(col)` or `SELECT MAX(col)` (including scalar wrappers) whose
/// `AccessPlan` streams candidate rows in strict `col` order (`FullScan` on leading PK,
/// `PkRangeScan`, `IndexRangeScan`, or `IndexScan` whose next key column is `col`), allowing
/// O(log N) early stop on the first matching row.
pub(super) fn filtered_minmax_spec(
    q: &GetQuery,
    table: &TableDef,
    plan: &AccessPlan,
) -> Option<FilteredMinMaxSpec> {
    let _ = q.filter.as_ref()?;
    let target = single_minmax_target(q, table)?;

    let reverse = match plan {
        AccessPlan::FullScan => {
            let is_leading_pk = table
                .pk_column_names()
                .first()
                .is_some_and(|first| *first == target.col_name);
            if !is_leading_pk {
                return None;
            }
            target.is_max
        }
        AccessPlan::PkRangeScan { .. } if !table.is_composite_pk() => {
            let pk = Engine::pk_col(table).ok()?;
            if pk.name != target.col_name {
                return None;
            }
            target.is_max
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
            if slot_col != &target.col_name {
                return None;
            }
            target.is_max ^ (*slot_ord == SortOrder::Desc)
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
            if slot_col != &target.col_name {
                return None;
            }
            target.is_max ^ (*slot_ord == SortOrder::Desc)
        }
        _ => return None,
    };

    Some(FilteredMinMaxSpec {
        outputs: target.outputs,
        col_name: target.col_name,
        col_idx: target.col_idx,
        is_max: target.is_max,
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
        params: &Params,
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
                    let val = if !tbl.has_virtual_generated_columns()
                        && let Some(iv) = IndexedRowView::parse(raw)
                    {
                        iv.decode_col(spec.col_idx)?
                    } else {
                        decode_positional_for_table(tbl, raw)?
                            .get(spec.col_idx)
                            .cloned()
                            .unwrap_or(Value::Null)
                    };
                    if matches!(val, Value::Null) {
                        // NULL always encodes with tag 0x00 (smallest in ASC, inverted to 0xFF =
                        // largest in DESC). MAX scans largest-to-smallest (reverse=true on ASC,
                        // reverse=false on DESC) so NULL sits at the end and seeing NULL first
                        // means every row is NULL. MIN scans smallest-to-largest (reverse=false
                        // on ASC, reverse=true on DESC) so NULLs come first and must be skipped.
                        if spec.index_name.is_some() && spec.is_max {
                            return Ok(false);
                        }
                        return Ok(true);
                    }
                    result = val;
                    Ok(false)
                },
            )?;
        }
        let columns: Vec<String> = spec.outputs.iter().map(|(c, _)| c.clone()).collect();
        let rows = if q.limit == Some(0) || q.offset.unwrap_or_default() > 0 {
            vec![]
        } else {
            let mut eval_params_opt: Option<Params> = None;
            let mut values = Vec::with_capacity(spec.outputs.len());
            for (_, wrapper) in &spec.outputs {
                let val = if let Some(w) = wrapper {
                    let ep = eval_params_opt.get_or_insert_with(|| {
                        let mut p = params.clone();
                        p.insert(MINMAX_VAL_PARAM.to_owned(), result.clone());
                        p
                    });
                    super::eval_expr(w, None, ep)?
                } else {
                    result.clone()
                };
                values.push(val);
            }
            vec![Row { values }]
        };
        Ok(QueryResult::Rows {
            columns,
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
            let mut fast_preds = Vec::new();
            let use_fast_preds = outer_row.is_none()
                && !tbl.has_virtual_generated_columns()
                && super::fast_read::compile_filter(tbl, q, filter, params, &mut fast_preds)?;
            let view = session.view(self);
            let data = Self::data_table_name(&session.database, &tbl.name);
            let mut visit = |_: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
                hpql_core::budget::temporary(|| {
                    // Fast NULL check + PosPred filter before allocating a RowMap:
                    // NULL sorts at the end of MAX scans (stop immediately) and start of MIN scans (skip).
                    if !tbl.has_virtual_generated_columns()
                        && let Some(iv) = IndexedRowView::parse(raw)
                    {
                        if iv.col_is_null(spec.col_idx) {
                            return Ok(!spec.is_max);
                        }
                        if use_fast_preds {
                            if !super::fast_read::matches_preds_indexed(&fast_preds, &iv)? {
                                return Ok(true);
                            }
                            result = iv.decode_col(spec.col_idx)?;
                            return Ok(false);
                        }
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
        let columns: Vec<String> = spec.outputs.iter().map(|(c, _)| c.clone()).collect();
        let rows = if q.limit == Some(0) || q.offset.unwrap_or_default() > 0 {
            vec![]
        } else {
            let mut eval_params_opt: Option<Params> = None;
            let mut values = Vec::with_capacity(spec.outputs.len());
            for (_, wrapper) in &spec.outputs {
                let val = if let Some(w) = wrapper {
                    let ep = eval_params_opt.get_or_insert_with(|| {
                        let mut p = params.clone();
                        p.insert(MINMAX_VAL_PARAM.to_owned(), result.clone());
                        p
                    });
                    super::eval_expr(w, None, ep)?
                } else {
                    result.clone()
                };
                values.push(val);
            }
            vec![Row { values }]
        };
        Ok(QueryResult::Rows {
            columns,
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

        let mut fast_preds = Vec::new();
        let use_fast_preds = !tbl.has_virtual_generated_columns()
            && super::fast_read::compile_filter_for_alias(
                tbl,
                alias,
                filter,
                params,
                &mut fast_preds,
            )?;

        let mut count = 0_u64;
        let mut visit = |_: &[u8], raw: &[u8]| {
            hpql_core::budget::temporary(|| {
                if use_fast_preds && let Some(iv) = IndexedRowView::parse(raw) {
                    if super::fast_read::matches_preds_indexed(&fast_preds, &iv)? {
                        count = count
                            .checked_add(1)
                            .ok_or_else(|| HpqlError::Storage("row count overflow".into()))?;
                    }
                    return Ok(true);
                }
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
        let zone_pred = Self::extract_zone_predicate(tbl, alias, filter, params, true);
        self.walk_candidates(session, tbl, plan, zone_pred.as_ref(), &mut visit)?;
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

    /// Extracts a sound, zero-false-negative [`ZonePredicate`] from `expr` for
    /// pre-decompression `PackedStorage` block pruning on full-table scans.
    pub(super) fn extract_zone_predicate(
        tbl: &TableDef,
        alias: Option<&str>,
        expr: &Expr,
        params: &Params,
        single_table: bool,
    ) -> Option<ZonePredicate> {
        if !crate::opt::plan_opt_enabled() || tbl.has_virtual_generated_columns() {
            return None;
        }
        extract_zone_pred_inner(tbl, alias, expr, params, single_table)
    }

    fn walk_candidates(
        &self,
        session: &Session,
        tbl: &TableDef,
        plan: &AccessPlan,
        zone_pred: Option<&ZonePredicate>,
        visit: &mut hpql_storage::RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let view = session.view(self);
        let data = Self::data_table_name(&session.database, &tbl.name);
        let mut walk = |index: Option<(&str, &[u8])>| -> Result<(), HpqlError> {
            if index.is_none()
                && let Some(pred) = zone_pred
            {
                let stats = view.walk_rows_pruned(
                    RowScan {
                        data: &data,
                        index: None,
                        reverse: false,
                    },
                    pred,
                    visit,
                )?;
                crate::opt::record_zonemap_stats(stats);
                return Ok(());
            }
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
    #[allow(clippy::too_many_lines)]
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
        let ttl_idx = Self::ttl_col_idx(tbl);
        let now = if ttl_idx.is_some() { now_micros() } else { 0 };
        let mut rows = Vec::new();
        let zone_pred = q.filter.as_ref().and_then(|f| {
            Self::extract_zone_predicate(tbl, q.alias.as_deref(), f, params, q.joins.is_empty())
        });
        self.walk_candidates(session, tbl, plan, zone_pred.as_ref(), &mut |_, raw| {
            let matched = hpql_core::budget::temporary(|| {
                if !tbl.has_virtual_generated_columns()
                    && let Some(iv) = IndexedRowView::parse(raw)
                {
                    if Self::is_expired_indexed(&iv, ttl_idx, now) {
                        return Ok(None);
                    }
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
                    return Ok(Some(row));
                }
                let row = decode_row_for_table(tbl, raw)?;
                if ttl_idx.is_some() && Self::is_expired(tbl, &row, now) {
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

    /// Late-materialized bounded Top-N execution for unindexed single-table
    /// `ORDER BY <col> [ASC|DESC] LIMIT k [OFFSET m]` queries.
    ///
    /// Maintains an `O(k)` max-heap of `(sort_key, scan_seq, payload)` entries
    /// and rejects incoming rows against the live `TopNBoundary` by decoding
    /// ONLY the 1 sort column from `IndexedRowView` (`0x04`/`0x05`). Wide
    /// `SELECT` columns are hydrated ONLY for the final `<= limit` winning rows
    /// (skipping `OFFSET` rows completely).
    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        clippy::items_after_statements
    )]
    pub(super) fn try_exec_top_n_scan(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        effective_scan: bool,
        ctes: &super::CteEnv,
        need_cursor: bool,
        params: &Params,
    ) -> Result<Option<Vec<RowMap>>, HpqlError> {
        const MAX_TOP_N_WINDOW: usize = 4096;
        const WIDE_ROW_LATE_FETCH_BYTES: usize = 512;

        if !crate::opt::plan_opt_enabled()
            || !can_stream(q)
            || q.order_by.len() != 1
            || tbl.has_virtual_generated_columns()
            || !matches!(
                plan,
                AccessPlan::FullScan
                    | AccessPlan::IndexScan { .. }
                    | AccessPlan::IndexMultiScan { .. }
                    | AccessPlan::PkPrefixScan { .. }
                    | AccessPlan::PkRangeScan { .. }
                    | AccessPlan::IndexRangeScan { .. }
            )
        {
            return Ok(None);
        }
        let Some(limit) = q.limit else {
            return Ok(None);
        };
        let offset = q.offset.unwrap_or_default();
        let take = offset
            .saturating_add(limit)
            .saturating_add(usize::from(need_cursor));
        if take > MAX_TOP_N_WINDOW {
            return Ok(None);
        }
        if limit == 0 {
            return Ok(Some(Vec::new()));
        }

        let order_item = &q.order_by[0];
        let Expr::Col(order_col) = &order_item.expr else {
            return Ok(None);
        };
        if !qualifier_matches_table(
            order_col.qualifier.as_deref(),
            &tbl.name,
            q.alias.as_deref(),
        ) {
            return Ok(None);
        }
        let Some(sort_col_idx) = tbl.resolve_column_index(&order_col.name) else {
            return Ok(None);
        };
        if q.filter.as_ref().is_some_and(expr_has_subquery)
            || q.select.iter().any(
                |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
            )
        {
            return Ok(None);
        }

        let desc = order_item.order == SortOrder::Desc;
        let can_late_fetch_by_pk = matches!(
            plan,
            AccessPlan::FullScan | AccessPlan::PkPrefixScan { .. } | AccessPlan::PkRangeScan { .. }
        );

        // Determine if WHERE filter is completely pure/infallible so we can safely check
        // the live TopNBoundary BEFORE decoding or evaluating filter columns.
        let mut filter_conjuncts = Vec::new();
        let filter_is_pure = match &q.filter {
            None => true,
            Some(f) => {
                super::runtime_filter::flatten_and_conjuncts(f, &mut filter_conjuncts);
                filter_conjuncts
                    .iter()
                    .all(|c| super::runtime_filter::is_pure_reorderable_conjunct(c))
            }
        };

        // Precompute minimal column subset needed to evaluate WHERE + TTL.
        let filter_cols: Option<Vec<usize>> = if q.filter.is_some() || tbl.ttl_column.is_some() {
            let mut cols = Vec::new();
            let mut complete = true;
            if let Some(ref ttl) = tbl.ttl_column
                && let Some(idx) = tbl.resolve_column_index(ttl)
            {
                cols.push(idx);
            }
            if let Some(f) = &q.filter
                && !collect_table_col_indices(f, tbl, q.alias.as_deref(), false, &mut cols)
            {
                complete = false;
            }
            if complete && cols.len() < tbl.columns.len() {
                Some(cols)
            } else {
                None
            }
        } else {
            Some(Vec::new())
        };

        enum WinnerPayload {
            InlineRaw(Vec<u8>),
            PkKey(Vec<u8>),
        }

        enum TieKey {
            Seq(u64),
            Pk(Vec<u8>),
        }

        struct TopNEntry {
            sort_val: Value,
            tie: TieKey,
            desc: bool,
            payload: WinnerPayload,
        }

        impl TopNEntry {
            #[inline]
            fn cmp_order(&self, other: &Self) -> Ordering {
                let ord = crate::eval::compare_values(&self.sort_val, &other.sort_val);
                let directed = if self.desc { ord.reverse() } else { ord };
                directed.then_with(|| match (&self.tie, &other.tie) {
                    (TieKey::Seq(a), TieKey::Seq(b)) => a.cmp(b),
                    (TieKey::Pk(a), TieKey::Pk(b)) => a.cmp(b),
                    _ => Ordering::Equal,
                })
            }

            #[inline]
            fn beats_with_tie(&self, cand_val: &Value, cand_pk: Option<&[u8]>) -> bool {
                let ord = crate::eval::compare_values(cand_val, &self.sort_val);
                let directed = if self.desc { ord.reverse() } else { ord };
                match directed {
                    Ordering::Less => true,
                    Ordering::Greater => false,
                    Ordering::Equal => match (&self.tie, cand_pk) {
                        (TieKey::Pk(worst_pk), Some(cpk)) => cpk < worst_pk.as_slice(),
                        // Monotonic scan sequence is always strictly greater than worst.seq.
                        _ => false,
                    },
                }
            }
        }

        impl PartialEq for TopNEntry {
            fn eq(&self, other: &Self) -> bool {
                self.cmp_order(other) == Ordering::Equal
            }
        }
        impl Eq for TopNEntry {}
        impl PartialOrd for TopNEntry {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }
        impl Ord for TopNEntry {
            fn cmp(&self, other: &Self) -> Ordering {
                self.cmp_order(other)
            }
        }

        let now = now_micros();
        let need_qual = q.alias.is_some();
        let use_reordered_full_scan = matches!(plan, AccessPlan::FullScan)
            && sort_col_idx < MAX_ZONEMAP_COLS
            && filter_is_pure;
        let zone_pred = q
            .filter
            .as_ref()
            .and_then(|f| Self::extract_zone_predicate(tbl, q.alias.as_deref(), f, params, true));
        let heap = std::cell::RefCell::new(BinaryHeap::<TopNEntry>::with_capacity(take + 1));
        let mut seq = 0u64;
        let mut adaptive = if filter_is_pure && filter_conjuncts.len() >= 2 {
            Some(super::runtime_filter::AdaptiveFilter::new(
                &filter_conjuncts,
            ))
        } else {
            None
        };

        let mut visit_row = |key: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
            charge(32, 1)?;
            let row_seq = seq;
            seq = seq.saturating_add(1);

            let maybe_entry: Option<TopNEntry> = hpql_core::budget::temporary(|| {
                let iv_opt = IndexedRowView::parse(raw);

                let mut eval_ttl_and_filter =
                    |iv_ref: Option<&IndexedRowView<'_>>| -> Result<bool, HpqlError> {
                        if q.filter.is_none() && tbl.ttl_column.is_none() {
                            return Ok(true);
                        }
                        let mut frow =
                            if let (Some(iv), Some(fcols)) = (iv_ref, filter_cols.as_deref()) {
                                let mut m = RowMap::new();
                                for &cidx in fcols {
                                    if let Some(cdef) = tbl.columns.get(cidx) {
                                        m.insert(cdef.name.clone(), iv.decode_col(cidx)?);
                                    }
                                }
                                m
                            } else {
                                decode_row_for_table(tbl, raw)?
                            };
                        if Self::is_expired(tbl, &frow, now) {
                            return Ok(false);
                        }
                        if let Some(filter) = &q.filter {
                            super::attach_rowid_alias(tbl, &mut frow);
                            if need_qual {
                                qualify_base_rows(
                                    std::slice::from_mut(&mut frow),
                                    &tbl.name,
                                    q.alias.as_deref(),
                                    None,
                                )?;
                            }
                            if let Some(af) = adaptive.as_mut() {
                                return af.eval_row(|cid| {
                                    self.eval_filter_with_ctes(
                                        session,
                                        tbl,
                                        filter_conjuncts[cid],
                                        &frow,
                                        params,
                                        effective_scan,
                                        None,
                                        ctes,
                                    )
                                });
                            }
                            return self.eval_filter_with_ctes(
                                session,
                                tbl,
                                filter,
                                &frow,
                                params,
                                effective_scan,
                                None,
                                ctes,
                            );
                        }
                        Ok(true)
                    };

                let cand_pk = use_reordered_full_scan.then_some(key);
                let sort_val = if filter_is_pure {
                    let sv = if let Some(ref iv) = iv_opt {
                        iv.decode_col(sort_col_idx)?
                    } else {
                        let full = decode_row_for_table(tbl, raw)?;
                        full.get(&tbl.columns[sort_col_idx].name)
                            .cloned()
                            .unwrap_or(Value::Null)
                    };
                    {
                        let h = heap.borrow();
                        if h.len() == take
                            && let Some(worst) = h.peek()
                            && !worst.beats_with_tie(&sv, cand_pk)
                        {
                            return Ok(None);
                        }
                    }
                    if !eval_ttl_and_filter(iv_opt.as_ref())? {
                        return Ok(None);
                    }
                    sv
                } else {
                    if !eval_ttl_and_filter(iv_opt.as_ref())? {
                        return Ok(None);
                    }
                    let sv = if let Some(ref iv) = iv_opt {
                        iv.decode_col(sort_col_idx)?
                    } else {
                        let full = decode_row_for_table(tbl, raw)?;
                        full.get(&tbl.columns[sort_col_idx].name)
                            .cloned()
                            .unwrap_or(Value::Null)
                    };
                    {
                        let h = heap.borrow();
                        if h.len() == take
                            && let Some(worst) = h.peek()
                            && !worst.beats_with_tie(&sv, cand_pk)
                        {
                            return Ok(None);
                        }
                    }
                    sv
                };

                let payload = if can_late_fetch_by_pk && raw.len() > WIDE_ROW_LATE_FETCH_BYTES {
                    WinnerPayload::PkKey(key.to_vec())
                } else {
                    WinnerPayload::InlineRaw(raw.to_vec())
                };
                let tie = if use_reordered_full_scan {
                    TieKey::Pk(key.to_vec())
                } else {
                    TieKey::Seq(row_seq)
                };
                Ok(Some(TopNEntry {
                    sort_val,
                    tie,
                    desc,
                    payload,
                }))
            })?;

            if let Some(entry) = maybe_entry {
                let mut h = heap.borrow_mut();
                if h.len() == take {
                    let _ = h.pop();
                }
                charge(64 + super::heap_bytes(&entry.sort_val), 1)?;
                h.push(entry);
            }
            Ok(true)
        };

        if use_reordered_full_scan {
            let view = session.view(self);
            let data = Self::data_table_name(&session.database, &tbl.name);
            let mut can_skip_block = |zm: &BlockZoneMap| -> bool {
                let h = heap.borrow();
                if h.len() < take {
                    return false;
                }
                let Some(worst) = h.peek() else {
                    return false;
                };
                block_strictly_worse_than_cutoff(zm, sort_col_idx, desc, &worst.sort_val)
            };
            let stats = view.walk_rows_top_n_ordered(
                RowScan {
                    data: &data,
                    index: None,
                    reverse: false,
                },
                sort_col_idx,
                desc,
                zone_pred.as_ref(),
                &mut can_skip_block,
                &mut visit_row,
            )?;
            crate::opt::record_zonemap_stats(stats);
        } else {
            self.walk_candidates(session, tbl, plan, zone_pred.as_ref(), &mut visit_row)?;
        }

        let mut winners = heap.into_inner().into_sorted_vec();
        let drop_n = offset.min(winners.len());
        winners.drain(..drop_n);

        // Late-materialize ONLY the final <= limit (+1 for cursor) winning rows!
        let needed_cols = compute_needed_table_cols(tbl, q, q.alias.as_deref(), true);
        let view = session.view(self);
        let data = Self::data_table_name(&session.database, &tbl.name);
        let mut out_rows = Vec::with_capacity(winners.len());
        for entry in winners {
            let mut row = match entry.payload {
                WinnerPayload::InlineRaw(raw) => {
                    decode_selected_or_full(tbl, &raw, needed_cols.as_deref())?
                }
                WinnerPayload::PkKey(pk_bytes) => {
                    let Some(raw) = view.get(&data, &pk_bytes)? else {
                        continue;
                    };
                    decode_selected_or_full(tbl, &raw, needed_cols.as_deref())?
                }
            };
            super::attach_rowid_alias(tbl, &mut row);
            if need_qual {
                qualify_base_rows(
                    std::slice::from_mut(&mut row),
                    &tbl.name,
                    q.alias.as_deref(),
                    None,
                )?;
            }
            charge(size_of::<RowMap>() + super::row_bytes(&row), 0)?;
            out_rows.push(row);
        }
        Ok(Some(out_rows))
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
        let ttl_idx = Self::ttl_col_idx(tbl);
        let now = if ttl_idx.is_some() { now_micros() } else { 0 };
        let mut rows = Vec::with_capacity(take.min(32));
        let done = std::cell::Cell::new(false);
        let mut sub_cache = super::subquery::SubqueryCache::default();
        let filter_has_subq = q.filter.as_ref().is_some_and(expr_has_subquery);
        let need_qual = q.alias.is_some() || outer_row.is_some() || filter_has_subq;
        let needed_cols = compute_needed_table_cols(tbl, q, q.alias.as_deref(), true);
        let mut fast_preds = Vec::new();
        let use_fast_preds = outer_row.is_none()
            && !filter_has_subq
            && !tbl.has_virtual_generated_columns()
            && match &q.filter {
                Some(f) => super::fast_read::compile_filter(tbl, q, f, params, &mut fast_preds)?,
                None => true,
            };
        let mut visit = |_: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
            if skip > 0 && q.filter.is_none() && ttl_idx.is_none() {
                skip -= 1;
                return Ok(true);
            }
            let kept = hpql_core::budget::temporary(|| {
                if use_fast_preds && let Some(iv) = IndexedRowView::parse(raw) {
                    if Self::is_expired_indexed(&iv, ttl_idx, now) {
                        return Ok(None);
                    }
                    if !fast_preds.is_empty()
                        && !super::fast_read::matches_preds_indexed(&fast_preds, &iv)?
                    {
                        return Ok(None);
                    }
                    if skip > 0 {
                        skip -= 1;
                        return Ok(None);
                    }
                    let mut row = decode_selected_or_full(tbl, raw, needed_cols.as_deref())?;
                    super::attach_rowid_alias(tbl, &mut row);
                    if need_qual {
                        qualify_base_rows(
                            std::slice::from_mut(&mut row),
                            &tbl.name,
                            q.alias.as_deref(),
                            outer_row,
                        )?;
                    }
                    return Ok(Some(row));
                }
                let mut row = decode_selected_or_full(tbl, raw, needed_cols.as_deref())?;
                if ttl_idx.is_some() && Self::is_expired(tbl, &row, now) {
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
                let zone_pred = q.filter.as_ref().and_then(|f| {
                    Self::extract_zone_predicate(tbl, q.alias.as_deref(), f, params, true)
                });
                if let Some(pred) = zone_pred {
                    let stats = view.walk_rows_pruned(
                        RowScan {
                            data: &data,
                            index: None,
                            reverse,
                        },
                        &pred,
                        &mut visit,
                    )?;
                    crate::opt::record_zonemap_stats(stats);
                } else {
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
        }
        Ok(rows)
    }

    /// Detects a streaming `ORDER BY ... LIMIT K` query over a base table with one or more
    /// 1-to-1 primary-key `LEFT JOIN`s, enabling lazy cached PK probes per base row and
    /// immediate early-exit once `offset + limit` rows satisfy `WHERE`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn left_pk_join_stream_spec(
        &self,
        session: &Session,
        base_tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        ctes: &super::CteEnv,
    ) -> Result<Option<LeftPkJoinStreamSpec>, HpqlError> {
        if q.joins.is_empty() || !crate::opt::plan_opt_enabled() {
            return Ok(None);
        }
        let Some(order) = page_order_for_base(q, base_tbl, plan) else {
            return Ok(None);
        };
        let mut steps = Vec::with_capacity(q.joins.len());
        let mut join_quals: Vec<String> = Vec::with_capacity(q.joins.len() * 2);
        for j in &q.joins {
            if j.kind != JoinKind::Left
                || j.subquery.is_some()
                || j.table_func.is_some()
                || j.index_hint.is_some()
                || ctes.contains_key(&j.table)
            {
                return Ok(None);
            }
            let right_tbl = self.session_table(session, &session.database, &j.table)?;
            if right_tbl.is_composite_pk() {
                return Ok(None);
            }
            let pk_col = Self::pk_col(&right_tbl)?;
            let pk_col_name = pk_col.name.clone();
            let pk_col_type = pk_col.col_type.clone();
            let right_prefix = j.alias.as_deref().unwrap_or(&j.table);
            let right_table_match = if j.alias.is_some() { "" } else { &j.table };
            let has_col = |name: &str| right_tbl.resolve_column_name(name).is_some();

            // Prefer bare `R.pk = left.col`; otherwise fall back to `R.pk = <expr/subquery>`
            // (e.g. `ON ? = 1 AND attempt.attempt_id = COALESCE((SELECT ...), ...)`).
            let (probe_key, raw_residual) = if let Some((left_col, right_col)) =
                super::extract_equijoin_cols(&j.on, right_prefix, right_table_match)
                && right_tbl.resolve_column_name(&right_col.name) == Some(pk_col_name.as_str())
            {
                let res = extract_residual_without_pk_col_eq(
                    &j.on,
                    right_prefix,
                    right_table_match,
                    &left_col,
                    &right_col,
                );
                (LeftPkProbeKey::Col(left_col), res)
            } else if let Some((_, probe_expr, residual_on, probe_idx)) =
                super::extract_right_index_probe(&j.on, right_prefix, right_table_match, &right_tbl)
                && matches!(probe_idx.access, super::join::Lookup::Primary)
            {
                let has_subquery = expr_has_subquery(&probe_expr);
                (
                    LeftPkProbeKey::Expr {
                        expr: probe_expr,
                        has_subquery,
                    },
                    residual_on,
                )
            } else {
                return Ok(None);
            };

            // Split residual ON conjuncts into a cheap pre-probe guard (conjuncts not referencing
            // the RHS table and without subqueries, e.g. `? = 1`) and post-probe residual ON.
            let (pre_probe_guard, residual_on) = split_pre_probe_guard(
                raw_residual.as_ref(),
                right_prefix,
                right_table_match,
                &has_col,
            );

            let right_cols: Vec<String> = right_tbl
                .columns
                .iter()
                .filter(|c| !c.hidden)
                .map(|c| c.name.clone())
                .collect();
            let schema_cols: Vec<String> = if j.using_cols.is_empty() {
                right_cols.clone()
            } else {
                right_cols
                    .iter()
                    .filter(|c| !j.using_cols.contains(c))
                    .cloned()
                    .collect()
            };
            let needed_right_cols =
                compute_needed_table_cols(&right_tbl, q, j.alias.as_deref(), false);
            join_quals.push(right_prefix.to_owned());
            if j.alias.is_none() {
                join_quals.push(j.table.clone());
            }
            steps.push(LeftPkJoinStep {
                right_tbl,
                right_prefix: right_prefix.to_owned(),
                unaliased_table: j.alias.is_none().then(|| j.table.clone()),
                right_cols,
                schema_cols,
                pk_col_name,
                pk_col_type,
                probe_key,
                pre_probe_guard,
                residual_on,
                needed_right_cols,
            });
        }

        let base_only_filter = q.filter.as_ref().and_then(|f| {
            let mut conjuncts = Vec::new();
            super::collect_and_conjuncts(f, &mut conjuncts);
            let mut terms = Vec::new();
            for c in conjuncts {
                if expr_has_subquery(c) {
                    continue;
                }
                if join_quals
                    .iter()
                    .any(|jq| super::expr_uses_qualifier(c, jq))
                {
                    continue;
                }
                // Only push conjuncts that don't have unqualified columns colliding with right tables.
                if expr_has_unqualified_col(c) {
                    continue;
                }
                terms.push(c.clone());
            }
            super::build_balanced_and(terms)
        });
        let needed_base_cols = compute_needed_table_cols(base_tbl, q, q.alias.as_deref(), true);
        Ok(Some(LeftPkJoinStreamSpec {
            order,
            steps,
            base_only_filter,
            needed_base_cols,
        }))
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(super) fn read_page_with_left_pk_joins(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        spec: &LeftPkJoinStreamSpec,
        outer_row: Option<&RowMap>,
        effective_scan: bool,
        ctes: &super::CteEnv,
        need_cursor: bool,
        params: &Params,
    ) -> Result<(Vec<RowMap>, Vec<JoinedSchema>), HpqlError> {
        let schemas: Vec<JoinedSchema> = spec
            .steps
            .iter()
            .map(|s| JoinedSchema {
                qualifier: s.right_prefix.clone(),
                unaliased_table: s.unaliased_table.clone(),
                columns: s.schema_cols.clone(),
            })
            .collect();
        let mut skip = q.offset.unwrap_or_default();
        let limit = q.limit.expect("page requires LIMIT");
        if limit == 0 {
            return Ok((Vec::new(), schemas));
        }
        let take = if need_cursor {
            limit.saturating_add(1)
        } else {
            limit
        };
        let view = session.view(self);
        let db = &session.database;
        let reverse = spec.order == SortOrder::Desc;
        let data = Self::data_table_name(db, &tbl.name);
        let ttl_idx = Self::ttl_col_idx(tbl);
        let rhs_ttl_idxs: Vec<Option<usize>> = spec
            .steps
            .iter()
            .map(|s| Self::ttl_col_idx(&s.right_tbl))
            .collect();
        let any_ttl = ttl_idx.is_some() || rhs_ttl_idxs.iter().any(Option::is_some);
        let now = if any_ttl { now_micros() } else { 0 };
        let mut rows = Vec::with_capacity(take.min(64));
        let done = std::cell::Cell::new(false);
        let mut sub_cache = super::subquery::SubqueryCache::default();
        let rhs_data_tables: Vec<String> = spec
            .steps
            .iter()
            .map(|s| Self::data_table_name(db, &s.right_tbl.name))
            .collect();
        let rhs_null_keys: Vec<Vec<String>> = spec
            .steps
            .iter()
            .map(|s| {
                s.right_cols
                    .iter()
                    .map(|col_name| format!("{}.{col_name}", s.right_prefix))
                    .collect()
            })
            .collect();
        let mut caches: Vec<HashMap<Vec<u8>, Option<Arc<RowMap>>>> =
            (0..spec.steps.len()).map(|_| HashMap::new()).collect();
        let mut fallback_scans: Vec<Option<Vec<Arc<RowMap>>>> = vec![None; spec.steps.len()];
        let mut pk_key_buf: Vec<u8> = Vec::with_capacity(32);
        let mut qual_buf: String = String::with_capacity(64);

        let mut visit = |_: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
            let kept = hpql_core::budget::temporary(|| {
                if ttl_idx.is_some()
                    && !tbl.has_virtual_generated_columns()
                    && let Some(iv) = IndexedRowView::parse(raw)
                    && Self::is_expired_indexed(&iv, ttl_idx, now)
                {
                    return Ok(None);
                }
                let mut row = decode_selected_or_full(tbl, raw, spec.needed_base_cols.as_deref())?;
                if ttl_idx.is_some() && Self::is_expired(tbl, &row, now) {
                    return Ok(None);
                }
                super::attach_rowid_alias(tbl, &mut row);
                qualify_base_rows(
                    std::slice::from_mut(&mut row),
                    &tbl.name,
                    q.alias.as_deref(),
                    outer_row,
                )?;
                if let Some(bf) = &spec.base_only_filter
                    && !super::is_truthy(&super::eval_expr(bf, Some(&row), params)?)
                {
                    return Ok(None);
                }
                for (step_idx, step) in spec.steps.iter().enumerate() {
                    let guard_ok = match &step.pre_probe_guard {
                        Some(guard) => {
                            super::is_truthy(&super::eval_expr(guard, Some(&row), params)?)
                        }
                        None => true,
                    };
                    let mut matched_rrow: Option<Arc<RowMap>> = None;
                    if guard_ok {
                        let lv_owned;
                        let lv: &Value = match &step.probe_key {
                            LeftPkProbeKey::Col(left_col) => {
                                crate::eval::resolve_col_ref(left_col, Some(&row))
                            }
                            LeftPkProbeKey::Expr { expr, has_subquery } => {
                                lv_owned = if *has_subquery {
                                    self.eval_expr_with_subquery_and_ctes(
                                        session,
                                        expr,
                                        &row,
                                        params,
                                        effective_scan,
                                        Some(&mut sub_cache),
                                        ctes,
                                    )?
                                } else {
                                    super::eval_expr(expr, Some(&row), params)?
                                };
                                &lv_owned
                            }
                        };
                        if !matches!(lv, Value::Null) {
                            if super::join::probe_key_for_pk_into(
                                lv,
                                &step.pk_col_type,
                                &mut pk_key_buf,
                            ) {
                                if let Some(cached) = caches[step_idx].get(pk_key_buf.as_slice()) {
                                    matched_rrow = cached.as_ref().map(Arc::clone);
                                } else {
                                    let mut fetched: Option<Arc<RowMap>> = None;
                                    let r_ttl = rhs_ttl_idxs[step_idx];
                                    let _ = view.get_with(
                                        &rhs_data_tables[step_idx],
                                        &pk_key_buf,
                                        &mut |raw_rhs| {
                                            if r_ttl.is_some()
                                                && !step.right_tbl.has_virtual_generated_columns()
                                                && let Some(riv) = IndexedRowView::parse(raw_rhs)
                                                && Self::is_expired_indexed(&riv, r_ttl, now)
                                            {
                                                return Ok(());
                                            }
                                            let mut rr = decode_selected_or_full(
                                                &step.right_tbl,
                                                raw_rhs,
                                                step.needed_right_cols.as_deref(),
                                            )?;
                                            if r_ttl.is_some()
                                                && Self::is_expired(&step.right_tbl, &rr, now)
                                            {
                                                return Ok(());
                                            }
                                            if step.right_tbl.hidden_rowid_col().is_none()
                                                && step.right_tbl.rowid_column_name().is_some()
                                            {
                                                super::attach_rowid_alias(&step.right_tbl, &mut rr);
                                            }
                                            fetched = Some(Arc::new(rr));
                                            Ok(())
                                        },
                                    )?;
                                    if caches[step_idx].len() < 4096 {
                                        caches[step_idx].insert(
                                            pk_key_buf.clone(),
                                            fetched.as_ref().map(Arc::clone),
                                        );
                                    }
                                    matched_rrow = fetched;
                                }
                            } else {
                                // Cross-type fallback (e.g. string vs integer comparison on PK).
                                if fallback_scans[step_idx].is_none() {
                                    let mut scanned =
                                        Self::scan_table_rows(view, db, &step.right_tbl)?;
                                    if step.right_tbl.hidden_rowid_col().is_none()
                                        && step.right_tbl.rowid_column_name().is_some()
                                    {
                                        for r in &mut scanned {
                                            super::attach_rowid_alias(&step.right_tbl, r);
                                        }
                                    }
                                    fallback_scans[step_idx] =
                                        Some(scanned.into_iter().map(Arc::new).collect());
                                }
                                if let Some(scanned) = &fallback_scans[step_idx] {
                                    let probe_is_col = match &step.probe_key {
                                        LeftPkProbeKey::Col(_) => true,
                                        LeftPkProbeKey::Expr { expr, .. } => {
                                            crate::eval::expr_has_col_affinity(expr)
                                        }
                                    };
                                    for cand in scanned {
                                        charge(0, 1)?;
                                        if cand.get(&step.pk_col_name).is_some_and(|pv| {
                                            crate::eval::sqlite_affinity_values_equal(
                                                pv,
                                                true,
                                                lv,
                                                probe_is_col,
                                            )
                                        }) {
                                            matched_rrow = Some(Arc::clone(cand));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let mut joined = false;
                    if let Some(rrow) = matched_rrow {
                        if let Some(res_on) = &step.residual_on {
                            let mut trial = row.clone();
                            for (k, v) in rrow.iter() {
                                qual_buf.clear();
                                qual_buf.push_str(&step.right_prefix);
                                qual_buf.push('.');
                                qual_buf.push_str(k);
                                trial.insert(qual_buf.clone(), v.clone());
                                trial.entry(k.clone()).or_insert_with(|| v.clone());
                            }
                            if self.eval_join_on(
                                session,
                                res_on,
                                &trial,
                                params,
                                effective_scan,
                                &mut sub_cache,
                                ctes,
                            )? {
                                row = trial;
                                joined = true;
                            }
                        } else {
                            for (k, v) in rrow.iter() {
                                qual_buf.clear();
                                qual_buf.push_str(&step.right_prefix);
                                qual_buf.push('.');
                                qual_buf.push_str(k);
                                row.insert(qual_buf.clone(), v.clone());
                                row.entry(k.clone()).or_insert_with(|| v.clone());
                            }
                            joined = true;
                        }
                    }
                    if !joined {
                        for qk in &rhs_null_keys[step_idx] {
                            row.insert(qk.clone(), Value::Null);
                        }
                    }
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
                let zone_pred = q.filter.as_ref().and_then(|f| {
                    Self::extract_zone_predicate(tbl, q.alias.as_deref(), f, params, true)
                });
                if let Some(pred) = zone_pred {
                    let stats = view.walk_rows_pruned(
                        RowScan {
                            data: &data,
                            index: None,
                            reverse,
                        },
                        &pred,
                        &mut visit,
                    )?;
                    crate::opt::record_zonemap_stats(stats);
                } else {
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
        }
        Ok((rows, schemas))
    }
}

/// Returns `true` ONLY when every row in `zm` is guaranteed to sort STRICTLY worse
/// than `worst_val` for `sort_col` (`ASC` / `DESC`), allowing safe pre-decompression
/// block skipping during Top-N execution without dropping tie-breaking winners.
fn block_strictly_worse_than_cutoff(
    zm: &BlockZoneMap,
    sort_col: usize,
    desc: bool,
    worst_val: &Value,
) -> bool {
    let Some(c) = zm.col(sort_col) else {
        return false;
    };
    if desc {
        // DESC: NULL sorts largest/last. If worst_val is NULL, nothing is strictly worse.
        if matches!(worst_val, Value::Null) {
            return false;
        }
        if !c.has_non_null() {
            return true;
        }
        match (c.bounds(), worst_val) {
            (ColZoneBounds::Int { max, .. }, Value::I64(w) | Value::Timestamp(w)) => max < *w,
            (ColZoneBounds::Int { max, .. }, Value::I32(w) | Value::Date(w)) => max < i64::from(*w),
            (ColZoneBounds::Float { max, .. }, Value::F64(w)) => !w.is_nan() && max < *w,
            (ColZoneBounds::StrPrefix { max, .. }, Value::Str(w)) => {
                max < str_prefix8_lo(w.as_bytes())
            }
            _ => false,
        }
    } else {
        // ASC: NULL sorts smallest. If block has any NULL, it cannot be strictly worse.
        if c.has_null() || !c.has_non_null() {
            return false;
        }
        match (c.bounds(), worst_val) {
            (ColZoneBounds::Int { min, .. }, Value::I64(w) | Value::Timestamp(w)) => min > *w,
            (ColZoneBounds::Int { min, .. }, Value::I32(w) | Value::Date(w)) => min > i64::from(*w),
            (ColZoneBounds::Float { min, .. }, Value::F64(w)) => !w.is_nan() && min > *w,
            (ColZoneBounds::StrPrefix { min, .. }, Value::Str(w)) => {
                min > str_prefix8_lo(w.as_bytes())
            }
            _ => false,
        }
    }
}

#[allow(clippy::too_many_lines)]
fn extract_zone_pred_inner(
    tbl: &TableDef,
    alias: Option<&str>,
    expr: &Expr,
    params: &Params,
    single_table: bool,
) -> Option<ZonePredicate> {
    let resolve_col_for_zm = |c: &ColRef| -> Option<(usize, &ColumnType)> {
        if !single_table && c.qualifier.is_none() {
            return None;
        }
        if !qualifier_matches_table(c.qualifier.as_deref(), &tbl.name, alias) {
            return None;
        }
        let idx = tbl.resolve_column_index(&c.name)?;
        if idx >= MAX_ZONEMAP_COLS {
            return None;
        }
        let cdef = tbl.columns.get(idx)?;
        if cdef.is_virtual_generated() {
            return None;
        }
        Some((idx, &cdef.col_type))
    };

    match expr {
        Expr::IsNull {
            expr: inner,
            negated,
        } => {
            let Expr::Col(c) = inner.as_ref() else {
                return None;
            };
            let (col, _) = resolve_col_for_zm(c)?;
            Some(if *negated {
                ZonePredicate::IsNotNull { col }
            } else {
                ZonePredicate::IsNull { col }
            })
        }
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            let l = extract_zone_pred_inner(tbl, alias, left, params, single_table);
            let r = extract_zone_pred_inner(tbl, alias, right, params, single_table);
            match (l, r) {
                (Some(a), Some(b)) => Some(ZonePredicate::And(vec![a, b])),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            }
        }
        Expr::Binary {
            left,
            op: BinOp::Or,
            right,
        } => {
            let l = extract_zone_pred_inner(tbl, alias, left, params, single_table)?;
            let r = extract_zone_pred_inner(tbl, alias, right, params, single_table)?;
            Some(ZonePredicate::Or(vec![l, r]))
        }
        Expr::InList {
            expr: inner,
            list,
            negated: false,
        } if !list.is_empty() && list.len() <= 64 => {
            let Expr::Col(c) = inner.as_ref() else {
                return None;
            };
            let (col, ctype) = resolve_col_for_zm(c)?;
            let mut branches = Vec::with_capacity(list.len());
            for item in list {
                let val = super::eval_expr(item, None, params).ok()?;
                if matches!(val, Value::Null) {
                    continue;
                }
                branches.push(make_cmp_zone_pred(col, ctype, BinOp::Eq, &val)?);
            }
            if branches.is_empty() {
                None
            } else if branches.len() == 1 {
                branches.pop()
            } else {
                Some(ZonePredicate::Or(branches))
            }
        }
        Expr::Binary { left, op, right } => {
            let (col, ctype, eff_op, rhs_expr) = match (left.as_ref(), right.as_ref()) {
                (Expr::Col(c), rhs) => {
                    let (idx, ct) = resolve_col_for_zm(c)?;
                    (idx, ct, *op, rhs)
                }
                (lhs, Expr::Col(c)) => {
                    let flipped = match op {
                        BinOp::Eq => BinOp::Eq,
                        BinOp::Lt => BinOp::Gt,
                        BinOp::LtEq => BinOp::GtEq,
                        BinOp::Gt => BinOp::Lt,
                        BinOp::GtEq => BinOp::LtEq,
                        _ => return None,
                    };
                    let (idx, ct) = resolve_col_for_zm(c)?;
                    (idx, ct, flipped, lhs)
                }
                _ => return None,
            };
            if !matches!(
                rhs_expr,
                Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Bool(_) | Expr::Param(_)
            ) {
                return None;
            }
            let val = super::eval_expr(rhs_expr, None, params).ok()?;
            make_cmp_zone_pred(col, ctype, eff_op, &val)
        }
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn make_cmp_zone_pred(
    col: usize,
    ctype: &ColumnType,
    op: BinOp,
    val: &Value,
) -> Option<ZonePredicate> {
    match ctype {
        ColumnType::I16
        | ColumnType::U32
        | ColumnType::I32
        | ColumnType::I64
        | ColumnType::Date
        | ColumnType::Timestamp
        | ColumnType::Bool => {
            let iv = match (ctype, val) {
                (
                    ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64,
                    Value::I32(n),
                )
                | (ColumnType::Date, Value::Date(n)) => i64::from(*n),
                (
                    ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64,
                    Value::I64(n),
                )
                | (ColumnType::Timestamp, Value::Timestamp(n)) => *n,
                (ColumnType::Bool, Value::Bool(b)) => i64::from(*b),
                _ => return None,
            };
            match op {
                BinOp::Eq => Some(ZonePredicate::IntEq { col, val: iv }),
                BinOp::Gt => Some(ZonePredicate::IntRange {
                    col,
                    lo: Some((iv, false)),
                    hi: None,
                }),
                BinOp::GtEq => Some(ZonePredicate::IntRange {
                    col,
                    lo: Some((iv, true)),
                    hi: None,
                }),
                BinOp::Lt => Some(ZonePredicate::IntRange {
                    col,
                    lo: None,
                    hi: Some((iv, false)),
                }),
                BinOp::LtEq => Some(ZonePredicate::IntRange {
                    col,
                    lo: None,
                    hi: Some((iv, true)),
                }),
                _ => None,
            }
        }
        ColumnType::F64 => {
            let fv = match val {
                Value::F64(f) if f.is_finite() => *f,
                Value::I32(n) => f64::from(*n),
                _ => return None,
            };
            match op {
                BinOp::Eq => Some(ZonePredicate::FloatRange {
                    col,
                    lo: Some((fv, true)),
                    hi: Some((fv, true)),
                }),
                BinOp::Gt => Some(ZonePredicate::FloatRange {
                    col,
                    lo: Some((fv, false)),
                    hi: None,
                }),
                BinOp::GtEq => Some(ZonePredicate::FloatRange {
                    col,
                    lo: Some((fv, true)),
                    hi: None,
                }),
                BinOp::Lt => Some(ZonePredicate::FloatRange {
                    col,
                    lo: None,
                    hi: Some((fv, false)),
                }),
                BinOp::LtEq => Some(ZonePredicate::FloatRange {
                    col,
                    lo: None,
                    hi: Some((fv, true)),
                }),
                _ => None,
            }
        }
        ColumnType::Str { .. }
        | ColumnType::Char(_)
        | ColumnType::MediumText
        | ColumnType::LongText
        | ColumnType::Enum(_) => {
            let Value::Str(s) = val else {
                return None;
            };
            match op {
                BinOp::Eq => Some(ZonePredicate::StrRange {
                    col,
                    lo: Some((s.as_bytes().to_vec(), true)),
                    hi: Some((s.as_bytes().to_vec(), true)),
                }),
                BinOp::Gt => Some(ZonePredicate::StrRange {
                    col,
                    lo: Some((s.as_bytes().to_vec(), false)),
                    hi: None,
                }),
                BinOp::GtEq => Some(ZonePredicate::StrRange {
                    col,
                    lo: Some((s.as_bytes().to_vec(), true)),
                    hi: None,
                }),
                BinOp::Lt => Some(ZonePredicate::StrRange {
                    col,
                    lo: None,
                    hi: Some((s.as_bytes().to_vec(), false)),
                }),
                BinOp::LtEq => Some(ZonePredicate::StrRange {
                    col,
                    lo: None,
                    hi: Some((s.as_bytes().to_vec(), true)),
                }),
                BinOp::StartsWith => Some(ZonePredicate::StrPrefix {
                    col,
                    prefix: s.as_bytes().to_vec(),
                }),
                BinOp::Like if !crate::eval::is_sqlite_mode() => {
                    let prefix_end = s
                        .as_bytes()
                        .iter()
                        .position(|&b| b == b'%' || b == b'_')
                        .unwrap_or(s.len());
                    (prefix_end > 0).then(|| ZonePredicate::StrPrefix {
                        col,
                        prefix: s.as_bytes()[..prefix_end].to_vec(),
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn decode_selected_or_full(
    tbl: &TableDef,
    raw: &[u8],
    needed_cols: Option<&[usize]>,
) -> Result<RowMap, HpqlError> {
    if !tbl.has_virtual_generated_columns()
        && let Some(cols) = needed_cols
        && let Some(iv) = IndexedRowView::parse(raw)
    {
        let mut row = RowMap::new();
        for &col_idx in cols {
            if let Some(col_def) = tbl.columns.get(col_idx) {
                row.insert(col_def.name.clone(), iv.decode_col(col_idx)?);
            }
        }
        return Ok(row);
    }
    decode_row_for_table(tbl, raw)
}

fn compute_needed_table_cols(
    tbl: &TableDef,
    q: &GetQuery,
    alias: Option<&str>,
    include_pk: bool,
) -> Option<Vec<usize>> {
    let qual = alias.unwrap_or(&tbl.name);
    for item in &q.select {
        match item {
            SelectItem::Star | SelectItem::Nested(_) => return None,
            SelectItem::TableStar(ts) if ts == qual || (alias.is_none() && ts == &tbl.name) => {
                return None;
            }
            _ => {}
        }
    }

    let mut cols: Vec<usize> = Vec::new();
    let mut add = |idx: usize| {
        if !cols.contains(&idx) {
            cols.push(idx);
        }
    };
    if include_pk {
        for pk_name in tbl.pk_column_names() {
            if let Some(idx) = tbl.resolve_column_index(pk_name) {
                add(idx);
            }
        }
    }
    if let Some(ref ttl) = tbl.ttl_column
        && let Some(idx) = tbl.resolve_column_index(ttl)
    {
        add(idx);
    }
    if let Some(f) = &q.filter
        && !collect_table_col_indices(f, tbl, alias, false, &mut cols)
    {
        return None;
    }
    for o in &q.order_by {
        if !collect_table_col_indices(&o.expr, tbl, alias, false, &mut cols) {
            return None;
        }
    }
    for j in &q.joins {
        if let Some(sub) = &j.subquery
            && !collect_table_col_indices_in_subquery(sub, tbl, alias, &mut cols)
        {
            return None;
        }
        if !collect_table_col_indices(&j.on, tbl, alias, false, &mut cols) {
            return None;
        }
    }
    for item in &q.select {
        if let SelectItem::Expr { expr, .. } = item
            && !collect_table_col_indices(expr, tbl, alias, false, &mut cols)
        {
            return None;
        }
    }
    if cols.len() >= tbl.columns.len() {
        return None;
    }
    Some(cols)
}

fn collect_table_col_indices(
    expr: &Expr,
    tbl: &TableDef,
    alias: Option<&str>,
    outer_shadowed: bool,
    out: &mut Vec<usize>,
) -> bool {
    match expr {
        Expr::Col(c) => {
            let matches = match c.qualifier.as_deref() {
                Some(q) => !outer_shadowed && qualifier_matches_table(Some(q), &tbl.name, alias),
                None => true,
            };
            if matches
                && let Some(idx) = tbl.resolve_column_index(&c.name)
                && !out.contains(&idx)
            {
                out.push(idx);
            }
            true
        }
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            collect_table_col_indices(e, tbl, alias, outer_shadowed, out)
        }
        Expr::Binary { left, right, .. } => {
            collect_table_col_indices(left, tbl, alias, outer_shadowed, out)
                && collect_table_col_indices(right, tbl, alias, outer_shadowed, out)
        }
        Expr::InList { expr, list, .. } => {
            collect_table_col_indices(expr, tbl, alias, outer_shadowed, out)
                && list
                    .iter()
                    .all(|item| collect_table_col_indices(item, tbl, alias, outer_shadowed, out))
        }
        Expr::FuncCall { args, .. } => args
            .iter()
            .all(|a| collect_table_col_indices(a, tbl, alias, outer_shadowed, out)),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject
                .as_deref()
                .is_none_or(|s| collect_table_col_indices(s, tbl, alias, outer_shadowed, out))
                && branches.iter().all(|(c, v)| {
                    collect_table_col_indices(c, tbl, alias, outer_shadowed, out)
                        && collect_table_col_indices(v, tbl, alias, outer_shadowed, out)
                })
                && else_expr
                    .as_deref()
                    .is_none_or(|e| collect_table_col_indices(e, tbl, alias, outer_shadowed, out))
        }
        Expr::GroupConcat(gc) => {
            collect_table_col_indices(&gc.value, tbl, alias, outer_shadowed, out)
                && collect_table_col_indices(&gc.separator, tbl, alias, outer_shadowed, out)
                && gc
                    .order_by
                    .iter()
                    .all(|o| collect_table_col_indices(&o.expr, tbl, alias, outer_shadowed, out))
        }
        Expr::OrderedAgg(oa) => oa
            .expressions()
            .all(|e| collect_table_col_indices(e, tbl, alias, outer_shadowed, out)),
        Expr::FilteredAgg { agg, filter } => {
            collect_table_col_indices(agg, tbl, alias, outer_shadowed, out)
                && collect_table_col_indices(filter, tbl, alias, outer_shadowed, out)
        }
        Expr::Window { func, over } => {
            collect_table_col_indices(func, tbl, alias, outer_shadowed, out)
                && over
                    .partition_by
                    .iter()
                    .all(|p| collect_table_col_indices(p, tbl, alias, outer_shadowed, out))
                && over
                    .order_by
                    .iter()
                    .all(|o| collect_table_col_indices(&o.expr, tbl, alias, outer_shadowed, out))
        }
        Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
            collect_table_col_indices_in_subquery(sub, tbl, alias, out)
        }
        Expr::InSubquery { expr, subquery, .. } => {
            collect_table_col_indices(expr, tbl, alias, outer_shadowed, out)
                && collect_table_col_indices_in_subquery(subquery, tbl, alias, out)
        }
        Expr::TupleCmpSubquery { lhs, subquery, .. }
        | Expr::TupleInSubquery { lhs, subquery, .. } => {
            lhs.iter()
                .all(|e| collect_table_col_indices(e, tbl, alias, outer_shadowed, out))
                && collect_table_col_indices_in_subquery(subquery, tbl, alias, out)
        }
        Expr::Exists { .. } => false,
        _ => true,
    }
}

fn collect_table_col_indices_in_subquery(
    sub: &GetQuery,
    tbl: &TableDef,
    alias: Option<&str>,
    out: &mut Vec<usize>,
) -> bool {
    let qual = alias.unwrap_or(&tbl.name);
    let sub_base_qual = sub.alias.as_deref().unwrap_or(&sub.table);
    let mut shadowed = sub_base_qual == qual || (alias.is_none() && sub_base_qual == tbl.name);
    for j in &sub.joins {
        let jq = j.alias.as_deref().unwrap_or(&j.table);
        if jq == qual || (alias.is_none() && jq == tbl.name) {
            shadowed = true;
        }
    }
    for cte in &sub.ctes {
        if !collect_table_col_indices_in_subquery(&cte.query, tbl, alias, out) {
            return false;
        }
    }
    if let Some(d) = &sub.derived
        && !collect_table_col_indices_in_subquery(&d.query, tbl, alias, out)
    {
        return false;
    }
    if let Some(tf) = &sub.table_func
        && !tf
            .args
            .iter()
            .all(|a| collect_table_col_indices(a, tbl, alias, shadowed, out))
    {
        return false;
    }
    for j in &sub.joins {
        if let Some(jsub) = &j.subquery
            && !collect_table_col_indices_in_subquery(jsub, tbl, alias, out)
        {
            return false;
        }
        if let Some(tf) = &j.table_func
            && !tf
                .args
                .iter()
                .all(|a| collect_table_col_indices(a, tbl, alias, shadowed, out))
        {
            return false;
        }
        if !collect_table_col_indices(&j.on, tbl, alias, shadowed, out) {
            return false;
        }
    }
    if let Some(f) = &sub.filter
        && !collect_table_col_indices(f, tbl, alias, shadowed, out)
    {
        return false;
    }
    if let Some(h) = &sub.having
        && !collect_table_col_indices(h, tbl, alias, shadowed, out)
    {
        return false;
    }
    for g in &sub.group_by {
        if !collect_table_col_indices(g, tbl, alias, shadowed, out) {
            return false;
        }
    }
    for o in &sub.order_by {
        if !collect_table_col_indices(&o.expr, tbl, alias, shadowed, out) {
            return false;
        }
    }
    if let Some(le) = &sub.limit_expr
        && !collect_table_col_indices(le, tbl, alias, shadowed, out)
    {
        return false;
    }
    if let Some(oe) = &sub.offset_expr
        && !collect_table_col_indices(oe, tbl, alias, shadowed, out)
    {
        return false;
    }
    for item in &sub.select {
        match item {
            SelectItem::Expr { expr, .. }
                if !collect_table_col_indices(expr, tbl, alias, shadowed, out) =>
            {
                return false;
            }
            SelectItem::TableStar(ts)
                if !shadowed && (ts == qual || (alias.is_none() && ts == &tbl.name)) =>
            {
                return false;
            }
            SelectItem::Nested(_) => return false,
            _ => {}
        }
    }
    for b in &sub.set_ops {
        if !collect_table_col_indices_in_subquery(&b.query, tbl, alias, out) {
            return false;
        }
    }
    true
}

fn extract_residual_without_pk_col_eq(
    on: &Expr,
    right_prefix: &str,
    right_table: &str,
    left_col: &ColRef,
    right_col: &ColRef,
) -> Option<Expr> {
    let mut conjuncts = Vec::new();
    super::collect_and_conjuncts(on, &mut conjuncts);
    let mut dropped = false;
    let mut terms = Vec::new();
    for c in conjuncts {
        if !dropped
            && let Expr::Binary {
                left,
                op: BinOp::Eq,
                right,
            } = c
            && let (Expr::Col(a), Expr::Col(b)) = (left.as_ref(), right.as_ref())
        {
            let a_is_r = super::col_matches_right(a, right_prefix, right_table) && a == right_col;
            let b_is_r = super::col_matches_right(b, right_prefix, right_table) && b == right_col;
            if (a_is_r && b == left_col) || (b_is_r && a == left_col) {
                dropped = true;
                continue;
            }
        }
        terms.push(c.clone());
    }
    super::build_balanced_and(terms)
}

fn split_pre_probe_guard(
    residual: Option<&Expr>,
    right_prefix: &str,
    right_table: &str,
    right_has_col: &dyn Fn(&str) -> bool,
) -> (Option<Expr>, Option<Expr>) {
    let Some(res) = residual else {
        return (None, None);
    };
    let mut conjuncts = Vec::new();
    super::collect_and_conjuncts(res, &mut conjuncts);
    let mut guard_terms = Vec::new();
    let mut post_terms = Vec::new();
    for c in conjuncts {
        if !expr_has_subquery(c)
            && !super::expr_refs_right_cols(c, right_prefix, right_table, right_has_col, false)
        {
            guard_terms.push(c.clone());
        } else {
            post_terms.push(c.clone());
        }
    }
    (
        super::build_balanced_and(guard_terms),
        super::build_balanced_and(post_terms),
    )
}

fn expr_has_unqualified_col(expr: &Expr) -> bool {
    match expr {
        Expr::Col(c) => c.qualifier.is_none(),
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            expr_has_unqualified_col(e)
        }
        Expr::Binary { left, right, .. } => {
            expr_has_unqualified_col(left) || expr_has_unqualified_col(right)
        }
        Expr::InList { expr, list, .. } => {
            expr_has_unqualified_col(expr) || list.iter().any(expr_has_unqualified_col)
        }
        Expr::FuncCall { args, .. } => args.iter().any(expr_has_unqualified_col),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject.as_deref().is_some_and(expr_has_unqualified_col)
                || branches
                    .iter()
                    .any(|(c, v)| expr_has_unqualified_col(c) || expr_has_unqualified_col(v))
                || else_expr.as_deref().is_some_and(expr_has_unqualified_col)
        }
        _ => false,
    }
}

//! Subquery correlation analysis, `EXISTS` pushdown, and per-query result caching.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, TableDef, Value};
use hpql_lang::ast::{BinOp, ColRef, Expr, GetQuery, Grouping, SelectItem};

use super::compose::CteEnv;
use super::group::DistinctValue;
use super::{
    AggCtx, Engine, Params, QueryResult, RowMap, Session, eval_aggregate_expr, eval_expr,
    expr_has_subquery, has_aggregates, heap_bytes, join,
};

/// Number of correlated outer-row probes before upgrading an indexed correlated
/// subquery into an amortized `O(N + M)` single-pass decorrelated hash lookup.
pub(super) const DECORRELATE_INDEXED_THRESHOLD: usize = 32;

/// Cached decorrelated lookup table for correlated `EXISTS` / `NOT EXISTS`.
pub(super) enum DecorrelatedExistsState {
    Ineligible,
    Ready {
        outer_expr: Expr,
        /// `None` when inner scan returned 0 non-null keys (always false).
        family: Option<u8>,
        keys: HashSet<DistinctValue>,
    },
}

/// Cached decorrelated lookup table for correlated scalar aggregate subqueries
/// (`COUNT(*)`, `COUNT(x)`, `SUM(x)`, `MIN(x)`, `MAX(x)`, `AVG(x)`, etc.).
pub(super) enum DecorrelatedScalarState {
    Ineligible,
    Ready {
        outer_expr: Expr,
        family: Option<u8>,
        values: HashMap<DistinctValue, Value>,
        empty_default: Value,
    },
}

/// Per-query cache for uncorrelated `IN`, `EXISTS`, and scalar subqueries evaluated
/// across outer rows of a read-only `GET` query, plus memoized correlation checks,
/// `EXISTS` plans, and decorrelated hash tables for correlated subqueries.
#[derive(Default)]
pub(super) struct SubqueryCache {
    pub(super) in_sets: HashMap<usize, CachedInSubquery>,
    pub(super) exists: HashMap<usize, bool>,
    pub(super) scalars: HashMap<usize, Value>,
    pub(super) correlated: HashSet<usize>,
    pub(super) exists_plans: HashMap<usize, Option<Arc<GetQuery>>>,
    pub(super) corr_probe_counts: HashMap<usize, usize>,
    pub(super) decorr_exists: HashMap<usize, DecorrelatedExistsState>,
    pub(super) decorr_scalars: HashMap<usize, DecorrelatedScalarState>,
}

enum InSetStorage {
    FastSet {
        family: u8,
        set: HashSet<DistinctValue>,
    },
    Linear(Vec<Value>),
}

pub(super) struct CachedInSubquery {
    empty: bool,
    has_null: bool,
    storage: InSetStorage,
}

impl CachedInSubquery {
    pub(super) fn from_rows(rows: Vec<Row>) -> Result<Self, HpqlError> {
        let empty = rows.is_empty();
        let mut has_null = false;
        let mut family: Option<u8> = None;
        let mut fast: Option<HashSet<DistinctValue>> =
            Some(HashSet::with_capacity(rows.len().min(1024)));
        let mut linear: Vec<Value> = Vec::new();

        for row in rows {
            let val = row.values.into_iter().next().unwrap_or(Value::Null);
            if matches!(val, Value::Null) {
                has_null = true;
                continue;
            }
            if let Some(ref mut set) = fast {
                let f = join::hash_family(&val);
                if f > 9 || family.is_some_and(|prev| prev != f) {
                    if let Some(old_set) = fast.take() {
                        linear.reserve(old_set.len() + 1);
                        linear.extend(old_set.into_iter().map(|dv| dv.0));
                    }
                    linear.push(val);
                } else {
                    family = Some(f);
                    charge(64, 1)?;
                    if let Some(key) = DistinctValue::new(val) {
                        set.insert(key);
                    } else if let Some(old_set) = fast.take() {
                        linear.reserve(old_set.len());
                        linear.extend(old_set.into_iter().map(|dv| dv.0));
                    }
                }
            } else {
                linear.push(val);
            }
        }

        let storage = match (fast, family) {
            (Some(set), Some(family)) => InSetStorage::FastSet { family, set },
            (Some(_), None) => InSetStorage::Linear(Vec::new()),
            (None, _) => InSetStorage::Linear(linear),
        };
        Ok(Self {
            empty,
            has_null,
            storage,
        })
    }

    pub(super) fn eval(
        &self,
        lhs: Value,
        lhs_is_col: bool,
        nocase: bool,
        negated: bool,
    ) -> Result<Option<bool>, HpqlError> {
        if self.empty {
            return Ok(Some(negated));
        }
        if matches!(lhs, Value::Null) {
            return Ok(None);
        }
        let found = match &self.storage {
            InSetStorage::FastSet { family, set }
                if !nocase && join::hash_family(&lhs) == *family =>
            {
                DistinctValue::new(lhs).is_some_and(|key| set.contains(&key))
            }
            InSetStorage::FastSet { set, .. } => {
                let mut matched = false;
                for dv in set {
                    charge(0, 1)?;
                    let v = &dv.0;
                    let eq = if nocase && matches!((&lhs, v), (Value::Str(_), Value::Str(_))) {
                        crate::eval::values_equal_nocase(&lhs, v)?
                    } else {
                        crate::eval::sqlite_affinity_values_equal(&lhs, lhs_is_col, v, false)
                    };
                    if eq {
                        matched = true;
                        break;
                    }
                }
                matched
            }
            InSetStorage::Linear(values) => {
                let mut matched = false;
                for v in values {
                    charge(0, 1)?;
                    let eq = if nocase && matches!((&lhs, v), (Value::Str(_), Value::Str(_))) {
                        crate::eval::values_equal_nocase(&lhs, v)?
                    } else {
                        crate::eval::sqlite_affinity_values_equal(&lhs, lhs_is_col, v, false)
                    };
                    if eq {
                        matched = true;
                        break;
                    }
                }
                matched
            }
        };
        if found {
            Ok(Some(!negated))
        } else if self.has_null {
            Ok(None)
        } else {
            Ok(Some(negated))
        }
    }
}

/// Pushes `LIMIT 1` (and drops redundant column-only `ORDER BY`) onto an `EXISTS`
/// subquery whenever doing so preserves exact existence and locking semantics.
pub(super) fn exists_plan(sub: &GetQuery) -> Cow<'_, GetQuery> {
    if sub.for_update
        || sub.near.is_some()
        || sub.after.is_some()
        || !sub.group_by.is_empty()
        || sub.having.is_some()
        || has_aggregates(&sub.select)
        || !sub.set_ops.is_empty()
        || sub.limit == Some(0)
        || sub.limit_expr.is_some()
        || sub.offset_expr.is_some()
    {
        return Cow::Borrowed(sub);
    }
    let can_drop_order = sub.offset.is_none()
        && !sub.distinct
        && !sub.order_by.is_empty()
        && sub.order_by.iter().all(|o| matches!(o.expr, Expr::Col(_)));
    if sub.limit == Some(1) && !can_drop_order {
        return Cow::Borrowed(sub);
    }
    let mut rewritten = sub.clone();
    rewritten.limit = Some(1);
    if can_drop_order {
        rewritten.order_by.clear();
    }
    Cow::Owned(rewritten)
}

#[derive(Clone)]
enum ScopeTable {
    Physical(Arc<TableDef>),
    Columns(HashSet<String>),
}

impl ScopeTable {
    fn has_column(&self, name: &str) -> bool {
        match self {
            Self::Physical(tbl) => {
                tbl.columns.iter().any(|c| c.name == name)
                    || (hpql_core::is_rowid_alias(name) && tbl.rowid_column_name().is_some())
            }
            Self::Columns(cols) => cols.contains(name),
        }
    }

    fn visible_column_names(&self) -> Vec<String> {
        match self {
            Self::Physical(tbl) => tbl
                .columns
                .iter()
                .filter(|c| !c.hidden)
                .map(|c| c.name.clone())
                .collect(),
            Self::Columns(cols) => cols.iter().cloned().collect(),
        }
    }
}

struct LocalScope {
    tables: HashMap<String, ScopeTable>,
    allow_distance: bool,
    qualified_only: bool,
}

/// Conservatively returns `true` only when `sub` cannot reference any column from an
/// enclosing outer row and contains no non-deterministic generator functions.
pub(super) fn is_uncorrelated(
    engine: &Engine,
    session: &Session,
    sub: &GetQuery,
    outer_ctes: &CteEnv,
) -> bool {
    let mut scopes = Vec::new();
    let mut cte_scopes: HashMap<String, ScopeTable> = HashMap::with_capacity(outer_ctes.len());
    for (name, mat) in outer_ctes {
        let cols: HashSet<String> = mat.columns.iter().take(mat.visible_cols).cloned().collect();
        cte_scopes.insert(name.clone(), ScopeTable::Columns(cols));
    }
    check_query(engine, session, sub, &mut scopes, &cte_scopes)
}

/// Returns `true` when `sub` is independent of the current query's `current_tbl` / `current_joins`
/// and depends only on constants, bound parameters, its own tables/CTEs, and qualified columns
/// already materialized in `outer_row`.
#[allow(clippy::too_many_arguments)]
pub(super) fn is_foldable_for_outer(
    engine: &Engine,
    session: &Session,
    sub: &GetQuery,
    current_tbl: &TableDef,
    current_alias: Option<&str>,
    current_joins: &[hpql_lang::ast::JoinClause],
    outer_row: Option<&RowMap>,
    outer_ctes: &CteEnv,
) -> bool {
    let Some(outer) = outer_row else {
        return is_uncorrelated(engine, session, sub, outer_ctes);
    };
    let mut outer_tables: HashMap<String, HashSet<String>> = HashMap::new();
    for key in outer.keys() {
        let Some((qual, col)) = key.split_once('.') else {
            continue;
        };
        let collides_current =
            super::qualifier_matches_table(Some(qual), &current_tbl.name, current_alias)
                || current_joins.iter().any(|j| {
                    j.alias.as_deref().unwrap_or(&j.table) == qual
                        || (j.alias.is_none() && j.table == qual)
                });
        if collides_current {
            continue;
        }
        outer_tables
            .entry(qual.to_owned())
            .or_default()
            .insert(col.to_owned());
    }
    let mut scopes = Vec::with_capacity(2);
    if !outer_tables.is_empty() {
        let tables = outer_tables
            .into_iter()
            .map(|(k, cols)| (k, ScopeTable::Columns(cols)))
            .collect();
        scopes.push(LocalScope {
            tables,
            allow_distance: false,
            qualified_only: true,
        });
    }
    let mut cte_scopes: HashMap<String, ScopeTable> = HashMap::with_capacity(outer_ctes.len());
    for (name, mat) in outer_ctes {
        let cols: HashSet<String> = mat.columns.iter().take(mat.visible_cols).cloned().collect();
        cte_scopes.insert(name.clone(), ScopeTable::Columns(cols));
    }
    check_query(engine, session, sub, &mut scopes, &cte_scopes)
}

fn infer_select_columns(
    select: &[SelectItem],
    tables: &HashMap<String, ScopeTable>,
) -> Option<HashSet<String>> {
    let mut out = HashSet::new();
    for item in select {
        match item {
            SelectItem::Star => {
                for tbl in tables.values() {
                    out.extend(tbl.visible_column_names());
                }
            }
            SelectItem::TableStar(qual) => {
                let tbl = tables.get(qual)?;
                out.extend(tbl.visible_column_names());
            }
            SelectItem::Expr {
                alias: Some(alias), ..
            } => {
                out.insert(alias.clone());
            }
            SelectItem::Expr {
                expr: Expr::Col(col),
                alias: None,
            } => {
                out.insert(col.name.clone());
            }
            SelectItem::Expr { alias: None, .. } => {}
            SelectItem::Nested(_) => return None,
        }
    }
    Some(out)
}

fn build_local_tables(
    engine: &Engine,
    session: &Session,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> Option<HashMap<String, ScopeTable>> {
    let mut tables = HashMap::with_capacity(1 + q.joins.len());
    let base_qual = q.alias.as_deref().unwrap_or(&q.table);

    if let Some(derived) = &q.derived {
        let derived_cols =
            check_query_and_columns(engine, session, &derived.query, scopes, cte_scopes)?;
        tables.insert(base_qual.to_owned(), ScopeTable::Columns(derived_cols));
    } else if let Some(tf) = &q.table_func {
        if !tf
            .args
            .iter()
            .all(|a| check_expr(engine, session, a, scopes, cte_scopes))
        {
            return None;
        }
        // Table functions in FROM cannot safely reference outer row columns; reject
        // unqualified column args unless there are no outer scopes (unqualified args
        // inside a table_func like `json_each(outer_col)` evaluate against `outer_row`).
        if tf.args.iter().any(expr_has_col_ref) {
            return None;
        }
        let cols: HashSet<String> = super::table_func_columns(&tf.name)
            .ok()?
            .into_iter()
            .collect();
        tables.insert(base_qual.to_owned(), ScopeTable::Columns(cols));
    } else if let Some(cte_tbl) = cte_scopes.get(&q.table) {
        tables.insert(base_qual.to_owned(), cte_tbl.clone());
    } else {
        let base_tbl = engine
            .session_table(session, &session.database, &q.table)
            .ok()?;
        tables.insert(base_qual.to_owned(), ScopeTable::Physical(base_tbl));
    }

    for join in &q.joins {
        let qual = join.alias.as_deref().unwrap_or(&join.table);
        if let Some(jsub) = &join.subquery {
            let jcols = check_query_and_columns(engine, session, jsub, scopes, cte_scopes)?;
            tables.insert(qual.to_owned(), ScopeTable::Columns(jcols));
        } else if let Some(jtf) = &join.table_func {
            // Check join table-func args against preceding tables in THIS query + local scopes.
            scopes.push(LocalScope {
                tables: tables.clone(),
                allow_distance: false,
                qualified_only: false,
            });
            let args_ok = jtf
                .args
                .iter()
                .all(|a| check_expr_strict_unqualified(engine, session, a, scopes, cte_scopes));
            scopes.pop();
            if !args_ok {
                return None;
            }
            let cols: HashSet<String> = super::table_func_columns(&jtf.name)
                .ok()?
                .into_iter()
                .collect();
            tables.insert(qual.to_owned(), ScopeTable::Columns(cols));
        } else if let Some(cte_tbl) = cte_scopes.get(&join.table) {
            tables.insert(qual.to_owned(), cte_tbl.clone());
        } else {
            let jtbl = engine
                .session_table(session, &session.database, &join.table)
                .ok()?;
            tables.insert(qual.to_owned(), ScopeTable::Physical(jtbl));
        }
    }

    Some(tables)
}

fn check_query(
    engine: &Engine,
    session: &Session,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> bool {
    check_query_and_columns(engine, session, q, scopes, cte_scopes).is_some()
}

fn check_query_and_columns(
    engine: &Engine,
    session: &Session,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> Option<HashSet<String>> {
    if q.for_update {
        return None;
    }

    let mut local_ctes = if q.ctes.is_empty() {
        None
    } else {
        Some(cte_scopes.clone())
    };
    if let Some(ref mut ctes) = local_ctes {
        for cte in &q.ctes {
            if q.with_recursive && !cte.query.set_ops.is_empty() {
                // Anchor branch defines the recursive CTE's column schema when `cte.columns` is omitted.
                let mut anchor = cte.query.clone();
                anchor.set_ops.clear();
                let anchor_cols = check_query_and_columns(engine, session, &anchor, scopes, ctes)?;
                let schema_cols: HashSet<String> = if cte.columns.is_empty() {
                    anchor_cols
                } else {
                    cte.columns.iter().cloned().collect()
                };
                ctes.insert(cte.name.clone(), ScopeTable::Columns(schema_cols));
                for branch in &cte.query.set_ops {
                    if !check_query(engine, session, &branch.query, scopes, ctes) {
                        return None;
                    }
                }
                if !check_set_tail(
                    engine,
                    session,
                    &cte.query,
                    scopes,
                    ctes,
                    ctes.get(&cte.name),
                ) {
                    return None;
                }
            } else {
                let cols = check_query_and_columns(engine, session, &cte.query, scopes, ctes)?;
                let schema_cols = if cte.columns.is_empty() {
                    cols
                } else {
                    cte.columns.iter().cloned().collect()
                };
                ctes.insert(cte.name.clone(), ScopeTable::Columns(schema_cols));
            }
        }
    }
    let active_ctes = local_ctes.as_ref().unwrap_or(cte_scopes);

    let tables = build_local_tables(engine, session, q, scopes, active_ctes)?;
    let out_cols = infer_select_columns(&q.select, &tables)?;
    scopes.push(LocalScope {
        tables,
        allow_distance: q.near.is_some(),
        qualified_only: false,
    });
    let body_ok = check_query_clauses(engine, session, q, scopes, active_ctes);
    scopes.pop();
    if !body_ok {
        return None;
    }

    for branch in &q.set_ops {
        if !check_query(engine, session, &branch.query, scopes, active_ctes) {
            return None;
        }
    }
    let out_scope_tbl = ScopeTable::Columns(out_cols.clone());
    if !check_set_tail(
        engine,
        session,
        q,
        scopes,
        active_ctes,
        Some(&out_scope_tbl),
    ) {
        return None;
    }

    Some(out_cols)
}

fn check_set_tail(
    engine: &Engine,
    session: &Session,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
    out_tbl: Option<&ScopeTable>,
) -> bool {
    if let Some(le) = &q.set_limit_expr
        && !check_expr(engine, session, le, scopes, cte_scopes)
    {
        return false;
    }
    if let Some(oe) = &q.set_offset_expr
        && !check_expr(engine, session, oe, scopes, cte_scopes)
    {
        return false;
    }
    if !q.set_order_by.is_empty() {
        let mut tables = HashMap::new();
        if let Some(tbl) = out_tbl {
            tables.insert(String::new(), tbl.clone());
        }
        scopes.push(LocalScope {
            tables,
            allow_distance: false,
            qualified_only: false,
        });
        let ok = q
            .set_order_by
            .iter()
            .all(|o| check_expr(engine, session, &o.expr, scopes, cte_scopes));
        scopes.pop();
        if !ok {
            return false;
        }
    }
    true
}

fn check_query_clauses(
    engine: &Engine,
    session: &Session,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> bool {
    if !q
        .joins
        .iter()
        .all(|j| check_expr(engine, session, &j.on, scopes, cte_scopes))
    {
        return false;
    }
    if let Some(filter) = &q.filter
        && !check_expr(engine, session, filter, scopes, cte_scopes)
    {
        return false;
    }
    if let Some(near) = &q.near
        && !check_expr(engine, session, &near.query_vec, scopes, cte_scopes)
    {
        return false;
    }
    if !q
        .group_by
        .iter()
        .all(|c| check_expr(engine, session, c, scopes, cte_scopes))
    {
        return false;
    }
    if let Some(having) = &q.having
        && !check_expr(engine, session, having, scopes, cte_scopes)
    {
        return false;
    }
    if !q
        .order_by
        .iter()
        .all(|o| check_expr(engine, session, &o.expr, scopes, cte_scopes))
    {
        return false;
    }
    if let Some(le) = &q.limit_expr
        && !check_expr(engine, session, le, scopes, cte_scopes)
    {
        return false;
    }
    if let Some(oe) = &q.offset_expr
        && !check_expr(engine, session, oe, scopes, cte_scopes)
    {
        return false;
    }
    for item in &q.select {
        match item {
            SelectItem::Star => {}
            SelectItem::TableStar(qual) => {
                if !scopes
                    .last()
                    .is_some_and(|scope| scope.tables.contains_key(qual))
                {
                    return false;
                }
            }
            SelectItem::Expr { expr, .. } => {
                if !check_expr(engine, session, expr, scopes, cte_scopes) {
                    return false;
                }
            }
            SelectItem::Nested(_) => return false,
        }
    }
    true
}

fn check_col(col: &ColRef, scopes: &[LocalScope]) -> bool {
    let Some(qual) = col.qualifier.as_deref() else {
        return scopes.iter().rev().any(|scope| {
            !scope.qualified_only
                && scope.tables.values().any(|tbl| {
                    tbl.has_column(&col.name) || (scope.allow_distance && col.name == "_distance")
                })
        });
    };
    scopes.iter().rev().any(|scope| {
        scope.tables.get(qual).is_some_and(|tbl| {
            tbl.has_column(&col.name) || (scope.allow_distance && col.name == "_distance")
        })
    })
}

/// Stricter variant for `JOIN json_each(...)` arguments where every unqualified column
/// reference (even inside nested expressions) must explicitly belong to a preceding table in `scopes`.
fn check_expr_strict_unqualified(
    engine: &Engine,
    session: &Session,
    expr: &Expr,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> bool {
    all_unqualified_cols_in_scope(expr, scopes)
        && check_expr(engine, session, expr, scopes, cte_scopes)
}

fn all_unqualified_cols_in_scope(expr: &Expr, scopes: &[LocalScope]) -> bool {
    match expr {
        Expr::Col(col) if col.qualifier.is_none() => scopes
            .iter()
            .rev()
            .any(|scope| scope.tables.values().any(|tbl| tbl.has_column(&col.name))),
        Expr::Binary { left, right, .. } => {
            all_unqualified_cols_in_scope(left, scopes)
                && all_unqualified_cols_in_scope(right, scopes)
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            all_unqualified_cols_in_scope(inner, scopes)
        }
        Expr::InList { expr, list, .. } => {
            all_unqualified_cols_in_scope(expr, scopes)
                && list
                    .iter()
                    .all(|e| all_unqualified_cols_in_scope(e, scopes))
        }
        Expr::FuncCall { args, .. } => args
            .iter()
            .all(|e| all_unqualified_cols_in_scope(e, scopes)),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject
                .as_deref()
                .is_none_or(|s| all_unqualified_cols_in_scope(s, scopes))
                && branches.iter().all(|(c, v)| {
                    all_unqualified_cols_in_scope(c, scopes)
                        && all_unqualified_cols_in_scope(v, scopes)
                })
                && else_expr
                    .as_deref()
                    .is_none_or(|e| all_unqualified_cols_in_scope(e, scopes))
        }
        Expr::GroupConcat(g) => g
            .expressions()
            .all(|e| all_unqualified_cols_in_scope(e, scopes)),
        Expr::OrderedAgg(oa) => oa
            .expressions()
            .all(|e| all_unqualified_cols_in_scope(e, scopes)),
        Expr::FilteredAgg { agg, filter } => {
            all_unqualified_cols_in_scope(agg, scopes)
                && all_unqualified_cols_in_scope(filter, scopes)
        }
        _ => true,
    }
}

fn check_expr(
    engine: &Engine,
    session: &Session,
    expr: &Expr,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> bool {
    match expr {
        Expr::Col(col) => check_col(col, scopes),
        Expr::Binary { left, right, .. } => {
            check_expr(engine, session, left, scopes, cte_scopes)
                && check_expr(engine, session, right, scopes, cte_scopes)
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            check_expr(engine, session, inner, scopes, cte_scopes)
        }
        Expr::InList { expr, list, .. } => {
            check_expr(engine, session, expr, scopes, cte_scopes)
                && list
                    .iter()
                    .all(|item| check_expr(engine, session, item, scopes, cte_scopes))
        }
        Expr::GroupConcat(group) => group
            .expressions()
            .all(|arg| check_expr(engine, session, arg, scopes, cte_scopes)),
        Expr::OrderedAgg(oa) => oa
            .expressions()
            .all(|arg| check_expr(engine, session, arg, scopes, cte_scopes)),
        Expr::FilteredAgg { agg, filter } => {
            check_expr(engine, session, agg, scopes, cte_scopes)
                && check_expr(engine, session, filter, scopes, cte_scopes)
        }
        Expr::FuncCall { name, args, .. } => {
            if name.eq_ignore_ascii_case("uuid")
                || name.eq_ignore_ascii_case("uuid7")
                || name.eq_ignore_ascii_case("changes")
                || name.eq_ignore_ascii_case("total_changes")
                || name.eq_ignore_ascii_case("last_insert_rowid")
                || name.eq_ignore_ascii_case("raise")
            {
                return false;
            }
            args.iter()
                .all(|arg| check_expr(engine, session, arg, scopes, cte_scopes))
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject
                .as_deref()
                .is_none_or(|s| check_expr(engine, session, s, scopes, cte_scopes))
                && branches.iter().all(|(c, v)| {
                    check_expr(engine, session, c, scopes, cte_scopes)
                        && check_expr(engine, session, v, scopes, cte_scopes)
                })
                && else_expr
                    .as_deref()
                    .is_none_or(|e| check_expr(engine, session, e, scopes, cte_scopes))
        }
        Expr::InSubquery { expr, subquery, .. } => {
            check_expr(engine, session, expr, scopes, cte_scopes)
                && check_query(engine, session, subquery, scopes, cte_scopes)
        }
        Expr::TupleCmpSubquery { lhs, subquery, .. }
        | Expr::TupleInSubquery { lhs, subquery, .. } => {
            lhs.iter()
                .all(|e| check_expr(engine, session, e, scopes, cte_scopes))
                && check_query(engine, session, subquery, scopes, cte_scopes)
        }
        Expr::ExistsSubquery { subquery, .. } | Expr::ScalarSubquery(subquery) => {
            check_query(engine, session, subquery, scopes, cte_scopes)
        }
        Expr::Exists { .. } => false,
        _ => true,
    }
}

fn expr_has_col_ref(expr: &Expr) -> bool {
    match expr {
        Expr::Col(_)
        | Expr::Exists { .. }
        | Expr::InSubquery { .. }
        | Expr::TupleCmpSubquery { .. }
        | Expr::TupleInSubquery { .. }
        | Expr::ExistsSubquery { .. }
        | Expr::ScalarSubquery(_) => true,
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            expr_has_col_ref(inner)
        }
        Expr::Binary { left, right, .. } => expr_has_col_ref(left) || expr_has_col_ref(right),
        Expr::InList { expr, list, .. } => {
            expr_has_col_ref(expr) || list.iter().any(expr_has_col_ref)
        }
        Expr::FuncCall { args, .. } => args.iter().any(expr_has_col_ref),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject.as_deref().is_some_and(expr_has_col_ref)
                || branches
                    .iter()
                    .any(|(c, v)| expr_has_col_ref(c) || expr_has_col_ref(v))
                || else_expr.as_deref().is_some_and(expr_has_col_ref)
        }
        Expr::GroupConcat(g) => g.expressions().any(expr_has_col_ref),
        Expr::OrderedAgg(oa) => oa.expressions().any(expr_has_col_ref),
        Expr::FilteredAgg { agg, filter } => expr_has_col_ref(agg) || expr_has_col_ref(filter),
        _ => false,
    }
}

/// Extracted single-key equijoin correlation from an inner subquery `WHERE` clause:
/// `inner_col = outer_expr [AND residual_inner_filter]`.
struct CorrelatedEqPlan {
    inner_col: ColRef,
    outer_expr: Expr,
    residual_filter: Option<Expr>,
    inner_col_indexed: bool,
}

fn collect_and_parts<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            collect_and_parts(left, out);
            collect_and_parts(right, out);
        }
        other => out.push(other),
    }
}

fn expr_refs_inner_scope(
    expr: &Expr,
    inner_qual: &str,
    inner_tbl_name: &str,
    has_col: &dyn Fn(&str) -> bool,
) -> bool {
    match expr {
        Expr::Col(c) => match c.qualifier.as_deref() {
            Some(q) => q == inner_qual || q == inner_tbl_name,
            None => has_col(&c.name),
        },
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            expr_refs_inner_scope(e, inner_qual, inner_tbl_name, has_col)
        }
        Expr::Binary { left, right, .. } => {
            expr_refs_inner_scope(left, inner_qual, inner_tbl_name, has_col)
                || expr_refs_inner_scope(right, inner_qual, inner_tbl_name, has_col)
        }
        Expr::InList { expr, list, .. } => {
            expr_refs_inner_scope(expr, inner_qual, inner_tbl_name, has_col)
                || list
                    .iter()
                    .any(|i| expr_refs_inner_scope(i, inner_qual, inner_tbl_name, has_col))
        }
        Expr::FuncCall { args, .. } => args
            .iter()
            .any(|a| expr_refs_inner_scope(a, inner_qual, inner_tbl_name, has_col)),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject
                .as_deref()
                .is_some_and(|s| expr_refs_inner_scope(s, inner_qual, inner_tbl_name, has_col))
                || branches.iter().any(|(c, v)| {
                    expr_refs_inner_scope(c, inner_qual, inner_tbl_name, has_col)
                        || expr_refs_inner_scope(v, inner_qual, inner_tbl_name, has_col)
                })
                || else_expr
                    .as_deref()
                    .is_some_and(|e| expr_refs_inner_scope(e, inner_qual, inner_tbl_name, has_col))
        }
        Expr::InSubquery { .. }
        | Expr::TupleCmpSubquery { .. }
        | Expr::TupleInSubquery { .. }
        | Expr::ExistsSubquery { .. }
        | Expr::ScalarSubquery(_)
        | Expr::Exists { .. } => true,
        _ => false,
    }
}

fn is_inner_plain_col(
    expr: &Expr,
    inner_qual: &str,
    inner_tbl_name: &str,
    has_alias: bool,
    has_col: &dyn Fn(&str) -> bool,
) -> Option<ColRef> {
    let Expr::Col(c) = expr else {
        return None;
    };
    let matches_inner = match c.qualifier.as_deref() {
        Some(q) => q == inner_qual || (!has_alias && q == inner_tbl_name),
        None => has_col(&c.name),
    };
    (matches_inner && has_col(&c.name)).then(|| c.clone())
}

#[allow(clippy::too_many_lines)]
fn analyze_single_corr_eq(
    engine: &Engine,
    session: &Session,
    sub: &GetQuery,
    ctes: &CteEnv,
) -> Option<CorrelatedEqPlan> {
    if !sub.joins.is_empty()
        || !sub.ctes.is_empty()
        || !sub.set_ops.is_empty()
        || sub.derived.is_some()
        || sub.table_func.is_some()
        || sub.for_update
        || sub.near.is_some()
        || sub.after.is_some()
        || sub.offset.is_some()
        || sub.offset_expr.is_some()
        || sub.limit_expr.is_some()
        || !sub.group_by.is_empty()
        || sub.having.is_some()
    {
        return None;
    }
    let filter = sub.filter.as_ref()?;
    let inner_qual = sub.alias.as_deref().unwrap_or(&sub.table);
    let has_alias = sub.alias.is_some();

    let phys_tbl = if ctes.contains_key(&sub.table) {
        None
    } else {
        Some(
            engine
                .session_table(session, &session.database, &sub.table)
                .ok()?,
        )
    };
    let cte_cols: Option<HashSet<String>> = ctes
        .get(&sub.table)
        .map(|m| m.columns.iter().take(m.visible_cols).cloned().collect());

    let has_col = |name: &str| -> bool {
        if let Some(ref t) = phys_tbl {
            t.columns.iter().any(|c| c.name == name)
                || (hpql_core::is_rowid_alias(name) && t.rowid_column_name().is_some())
        } else if let Some(ref cols) = cte_cols {
            cols.contains(name)
        } else {
            false
        }
    };

    let mut parts = Vec::new();
    collect_and_parts(filter, &mut parts);

    let mut found_idx: Option<(usize, ColRef, Expr)> = None;
    for (i, part) in parts.iter().enumerate() {
        let Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } = part
        else {
            continue;
        };
        if crate::eval::expr_collation(left)
            .or_else(|| crate::eval::expr_collation(right))
            .unwrap_or(false)
        {
            continue;
        }
        let pair = if let Some(icol) =
            is_inner_plain_col(left, inner_qual, &sub.table, has_alias, &has_col)
            && !expr_refs_inner_scope(right, inner_qual, &sub.table, &has_col)
            && expr_has_col_ref(right)
            && !expr_has_subquery(right)
        {
            Some((icol, (**right).clone()))
        } else if let Some(icol) =
            is_inner_plain_col(right, inner_qual, &sub.table, has_alias, &has_col)
            && !expr_refs_inner_scope(left, inner_qual, &sub.table, &has_col)
            && expr_has_col_ref(left)
            && !expr_has_subquery(left)
        {
            Some((icol, (**left).clone()))
        } else {
            None
        };
        if let Some((icol, oexpr)) = pair {
            if found_idx.is_some() {
                // Multiple correlated equalities: fall back to row-by-row path.
                return None;
            }
            found_idx = Some((i, icol, oexpr));
        }
    }
    let (corr_i, inner_col, outer_expr) = found_idx?;

    let residual_parts: Vec<Expr> = parts
        .into_iter()
        .enumerate()
        .filter(|&(i, _)| i != corr_i)
        .map(|(_, part)| part.clone())
        .collect();
    let residual = super::build_balanced_and(residual_parts);

    let inner_col_indexed = phys_tbl
        .as_deref()
        .is_some_and(|t| join::has_index(t, &inner_col.name));

    Some(CorrelatedEqPlan {
        inner_col,
        outer_expr,
        residual_filter: residual,
        inner_col_indexed,
    })
}

fn combine_not_null_filter(inner_col: &ColRef, residual: Option<Expr>) -> Expr {
    let not_null = Expr::IsNull {
        expr: Box::new(Expr::Col(inner_col.clone())),
        negated: true,
    };
    match residual {
        None => not_null,
        Some(res) => Expr::Binary {
            left: Box::new(res),
            op: BinOp::And,
            right: Box::new(not_null),
        },
    }
}

/// Attempts to evaluate a correlated `EXISTS` / `NOT EXISTS` subquery in `O(1)`
/// via a cached single-pass decorrelated key set. Returns `Ok(Some(exists))`
/// when answered via the decorrelated hash set, or `Ok(None)` to run the
/// regular row-by-row correlated path.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn try_eval_decorrelated_exists(
    engine: &Engine,
    session: &Session,
    sub: &GetQuery,
    key: usize,
    row: &RowMap,
    params: &Params,
    allow_scan: bool,
    cache: &mut SubqueryCache,
    ctes: &CteEnv,
) -> Result<Option<bool>, HpqlError> {
    if !crate::opt::plan_opt_enabled()
        || !allow_scan
        || sub.limit == Some(0)
        || has_aggregates(&sub.select)
    {
        return Ok(None);
    }

    if !cache.decorr_exists.contains_key(&key) {
        let Some(plan) = analyze_single_corr_eq(engine, session, sub, ctes) else {
            cache
                .decorr_exists
                .insert(key, DecorrelatedExistsState::Ineligible);
            return Ok(None);
        };
        if plan.inner_col_indexed {
            let hits = cache.corr_probe_counts.entry(key).or_insert(0);
            *hits += 1;
            if *hits < DECORRELATE_INDEXED_THRESHOLD {
                return Ok(None);
            }
        }
        // Rewrite `EXISTS (GET inner WHERE residual AND inner_col = outer_expr)` into a
        // single uncorrelated query `GET inner WHERE residual AND inner_col IS NOT NULL SELECT inner_col`.
        let mut rewritten = sub.clone();
        rewritten.filter = Some(combine_not_null_filter(
            &plan.inner_col,
            plan.residual_filter,
        ));
        rewritten.select = vec![SelectItem::Expr {
            expr: Expr::Col(plan.inner_col),
            alias: None,
        }];
        rewritten.order_by.clear();
        rewritten.limit = None;
        rewritten.distinct = false;

        if !is_uncorrelated(engine, session, &rewritten, ctes) {
            cache
                .decorr_exists
                .insert(key, DecorrelatedExistsState::Ineligible);
            return Ok(None);
        }

        let QueryResult::Rows { rows, .. } = engine.exec_get_inner(
            session, &rewritten, None, params, allow_scan, ctes, None, false,
        )?
        else {
            cache
                .decorr_exists
                .insert(key, DecorrelatedExistsState::Ineligible);
            return Ok(None);
        };

        let mut family: Option<u8> = None;
        let mut keys = HashSet::with_capacity(rows.len().min(4096));
        let mut valid = true;
        for mut r in rows {
            let val = r.values.pop().unwrap_or(Value::Null);
            if matches!(val, Value::Null) {
                continue;
            }
            let f = join::hash_family(&val);
            if f > 9 || family.is_some_and(|prev| prev != f) {
                valid = false;
                break;
            }
            family = Some(f);
            charge(48 + heap_bytes(&val), 1)?;
            let Some(dv) = DistinctValue::new(val) else {
                valid = false;
                break;
            };
            keys.insert(dv);
        }
        let state = if valid {
            DecorrelatedExistsState::Ready {
                outer_expr: plan.outer_expr,
                family,
                keys,
            }
        } else {
            DecorrelatedExistsState::Ineligible
        };
        cache.decorr_exists.insert(key, state);
    }

    let Some(DecorrelatedExistsState::Ready {
        outer_expr,
        family,
        keys,
    }) = cache.decorr_exists.get(&key)
    else {
        return Ok(None);
    };

    let outer_val = eval_expr(outer_expr, Some(row), params)?;
    if matches!(outer_val, Value::Null) {
        return Ok(Some(false));
    }
    let Some(fam) = *family else {
        // Inner scan yielded 0 non-null matching keys -> EXISTS is always false!
        return Ok(Some(false));
    };
    if join::hash_family(&outer_val) != fam {
        // Cross-type affinity probe: fall back to row-by-row for exact SQLite affinity semantics.
        return Ok(None);
    }
    charge(0, 1)?;
    let found = DistinctValue::new(outer_val).is_some_and(|dv| keys.contains(&dv));
    Ok(Some(found))
}

/// Attempts to evaluate a correlated scalar aggregate subquery
/// (`SELECT COUNT(*)/SUM(...)/MIN(...)/MAX(...)/AVG(...) FROM inner WHERE inner.fk = outer.pk`)
/// in `O(1)` via a single-pass `GROUP BY inner.fk` hash map with exact empty-group defaults.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn try_eval_decorrelated_scalar_agg(
    engine: &Engine,
    session: &Session,
    sub: &GetQuery,
    key: usize,
    row: &RowMap,
    params: &Params,
    allow_scan: bool,
    cache: &mut SubqueryCache,
    ctes: &CteEnv,
) -> Result<Option<Value>, HpqlError> {
    if !crate::opt::plan_opt_enabled()
        || !allow_scan
        || sub.select.len() != 1
        || sub.limit.is_some()
        || !has_aggregates(&sub.select)
    {
        return Ok(None);
    }
    let SelectItem::Expr { expr: agg_expr, .. } = &sub.select[0] else {
        return Ok(None);
    };
    if expr_has_subquery(agg_expr) {
        return Ok(None);
    }

    if !cache.decorr_scalars.contains_key(&key) {
        let Some(plan) = analyze_single_corr_eq(engine, session, sub, ctes) else {
            cache
                .decorr_scalars
                .insert(key, DecorrelatedScalarState::Ineligible);
            return Ok(None);
        };
        if plan.inner_col_indexed {
            let hits = cache.corr_probe_counts.entry(key).or_insert(0);
            *hits += 1;
            if *hits < DECORRELATE_INDEXED_THRESHOLD {
                return Ok(None);
            }
        }

        // Compute the exact empty-group default (e.g. COUNT(*) -> 0, SUM -> NULL, COALESCE(SUM, 0) -> 0).
        let mut empty_sub_cache = SubqueryCache::default();
        let mut empty_ctx = AggCtx {
            engine,
            session,
            params,
            allow_scan,
            ctes,
            cache: &mut empty_sub_cache,
        };
        let Ok(empty_default) = eval_aggregate_expr(agg_expr, &[], &mut empty_ctx) else {
            cache
                .decorr_scalars
                .insert(key, DecorrelatedScalarState::Ineligible);
            return Ok(None);
        };

        // Rewrite into a single uncorrelated GROUP BY query:
        // GET inner WHERE residual AND inner_col IS NOT NULL GROUP BY inner_col SELECT inner_col, <agg_expr>
        let mut rewritten = sub.clone();
        rewritten.filter = Some(combine_not_null_filter(
            &plan.inner_col,
            plan.residual_filter,
        ));
        rewritten.group_by = vec![Expr::Col(plan.inner_col.clone())];
        rewritten.grouping = Grouping::Ordinary;
        rewritten.select = vec![
            SelectItem::Expr {
                expr: Expr::Col(plan.inner_col),
                alias: None,
            },
            SelectItem::Expr {
                expr: agg_expr.clone(),
                alias: None,
            },
        ];
        rewritten.order_by.clear();
        rewritten.distinct = false;

        if !is_uncorrelated(engine, session, &rewritten, ctes) {
            cache
                .decorr_scalars
                .insert(key, DecorrelatedScalarState::Ineligible);
            return Ok(None);
        }

        let QueryResult::Rows { rows, .. } = engine.exec_get_inner(
            session, &rewritten, None, params, allow_scan, ctes, None, false,
        )?
        else {
            cache
                .decorr_scalars
                .insert(key, DecorrelatedScalarState::Ineligible);
            return Ok(None);
        };

        let mut family: Option<u8> = None;
        let mut values = HashMap::with_capacity(rows.len().min(4096));
        let mut valid = true;
        for r in rows {
            let mut it = r.values.into_iter();
            let group_key = it.next().unwrap_or(Value::Null);
            let agg_val = it.next().unwrap_or(Value::Null);
            if matches!(group_key, Value::Null) {
                continue;
            }
            let f = join::hash_family(&group_key);
            if f > 9 || family.is_some_and(|prev| prev != f) {
                valid = false;
                break;
            }
            family = Some(f);
            charge(64 + heap_bytes(&group_key) + heap_bytes(&agg_val), 1)?;
            let Some(dv) = DistinctValue::new(group_key) else {
                valid = false;
                break;
            };
            values.insert(dv, agg_val);
        }
        let state = if valid {
            DecorrelatedScalarState::Ready {
                outer_expr: plan.outer_expr,
                family,
                values,
                empty_default,
            }
        } else {
            DecorrelatedScalarState::Ineligible
        };
        cache.decorr_scalars.insert(key, state);
    }

    let Some(DecorrelatedScalarState::Ready {
        outer_expr,
        family,
        values,
        empty_default,
    }) = cache.decorr_scalars.get(&key)
    else {
        return Ok(None);
    };

    let outer_val = eval_expr(outer_expr, Some(row), params)?;
    if matches!(outer_val, Value::Null) {
        return Ok(Some(empty_default.clone()));
    }
    let Some(fam) = *family else {
        return Ok(Some(empty_default.clone()));
    };
    if join::hash_family(&outer_val) != fam {
        return Ok(None);
    }
    charge(0, 1)?;
    let res = DistinctValue::new(outer_val)
        .and_then(|dv| values.get(&dv))
        .cloned()
        .unwrap_or_else(|| empty_default.clone());
    Ok(Some(res))
}

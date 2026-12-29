//! Subquery correlation analysis, `EXISTS` pushdown, and per-query result caching.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, TableDef, Value};
use hpql_lang::ast::{ColRef, Expr, GetQuery, SelectItem};

use super::compose::CteEnv;
use super::group::DistinctValue;
use super::{Engine, has_aggregates, join};

/// Per-query cache for uncorrelated `IN`, `EXISTS`, and scalar subqueries evaluated
/// across outer rows of a read-only `GET` query, plus memoized correlation checks and
/// `EXISTS` plans for correlated subqueries.
#[derive(Default)]
pub(super) struct SubqueryCache {
    pub(super) in_sets: HashMap<usize, CachedInSubquery>,
    pub(super) exists: HashMap<usize, bool>,
    pub(super) scalars: HashMap<usize, Value>,
    pub(super) correlated: HashSet<usize>,
    pub(super) exists_plans: HashMap<usize, Option<Arc<GetQuery>>>,
}

pub(super) struct CachedInSubquery {
    empty: bool,
    has_null: bool,
    values: Vec<Value>,
    fast_set: Option<(u8, HashSet<DistinctValue>)>,
}

impl CachedInSubquery {
    pub(super) fn from_rows(rows: Vec<Row>) -> Result<Self, HpqlError> {
        let empty = rows.is_empty();
        let mut has_null = false;
        let mut values = Vec::with_capacity(rows.len());
        let mut family: Option<u8> = None;
        let mut set: Option<HashSet<DistinctValue>> =
            Some(HashSet::with_capacity(rows.len().min(1024)));

        for row in rows {
            let val = row.values.into_iter().next().unwrap_or(Value::Null);
            if matches!(val, Value::Null) {
                has_null = true;
                continue;
            }
            if let Some(ref mut fast) = set {
                let f = join::hash_family(&val);
                if f > 9 || family.is_some_and(|prev| prev != f) {
                    set = None;
                } else {
                    family = Some(f);
                    charge(64, 1)?;
                    if let Some(key) = DistinctValue::new(val.clone()) {
                        fast.insert(key);
                    } else {
                        set = None;
                    }
                }
            }
            values.push(val);
        }

        let fast_set = set.zip(family).map(|(s, f)| (f, s));
        Ok(Self {
            empty,
            has_null,
            values,
            fast_set,
        })
    }

    pub(super) fn eval(&self, lhs: Value, lhs_is_col: bool, negated: bool) -> Option<bool> {
        if self.empty {
            return Some(negated);
        }
        if matches!(lhs, Value::Null) {
            return None;
        }
        let found = if let Some((fam, set)) = &self.fast_set
            && join::hash_family(&lhs) == *fam
        {
            DistinctValue::new(lhs).is_some_and(|key| set.contains(&key))
        } else {
            self.values
                .iter()
                .any(|v| crate::eval::sqlite_affinity_values_equal(&lhs, lhs_is_col, v, false))
        };
        if found {
            Some(!negated)
        } else if self.has_null {
            None
        } else {
            Some(negated)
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
}

/// Conservatively returns `true` only when `sub` cannot reference any column from an
/// enclosing outer row and contains no non-deterministic generator functions.
pub(super) fn is_uncorrelated(
    engine: &Engine,
    db: &str,
    sub: &GetQuery,
    outer_ctes: &CteEnv,
) -> bool {
    let mut scopes = Vec::new();
    let mut cte_scopes: HashMap<String, ScopeTable> = HashMap::with_capacity(outer_ctes.len());
    for (name, mat) in outer_ctes {
        let cols: HashSet<String> = mat.columns.iter().take(mat.visible_cols).cloned().collect();
        cte_scopes.insert(name.clone(), ScopeTable::Columns(cols));
    }
    check_query(engine, db, sub, &mut scopes, &cte_scopes)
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
    db: &str,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> Option<HashMap<String, ScopeTable>> {
    let mut tables = HashMap::with_capacity(1 + q.joins.len());
    let base_qual = q.alias.as_deref().unwrap_or(&q.table);

    if let Some(derived) = &q.derived {
        let derived_cols = check_query_and_columns(engine, db, &derived.query, scopes, cte_scopes)?;
        tables.insert(base_qual.to_owned(), ScopeTable::Columns(derived_cols));
    } else if let Some(tf) = &q.table_func {
        if !tf
            .args
            .iter()
            .all(|a| check_expr(engine, db, a, scopes, cte_scopes))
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
        let base_tbl = engine.get_table(db, &q.table).ok()?;
        tables.insert(base_qual.to_owned(), ScopeTable::Physical(base_tbl));
    }

    for join in &q.joins {
        let qual = join.alias.as_deref().unwrap_or(&join.table);
        if let Some(jsub) = &join.subquery {
            let jcols = check_query_and_columns(engine, db, jsub, scopes, cte_scopes)?;
            tables.insert(qual.to_owned(), ScopeTable::Columns(jcols));
        } else if let Some(jtf) = &join.table_func {
            // Check join table-func args against preceding tables in THIS query + local scopes.
            scopes.push(LocalScope {
                tables: tables.clone(),
                allow_distance: false,
            });
            let args_ok = jtf
                .args
                .iter()
                .all(|a| check_expr_strict_unqualified(engine, db, a, scopes, cte_scopes));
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
            let jtbl = engine.get_table(db, &join.table).ok()?;
            tables.insert(qual.to_owned(), ScopeTable::Physical(jtbl));
        }
    }

    Some(tables)
}

fn check_query(
    engine: &Engine,
    db: &str,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> bool {
    check_query_and_columns(engine, db, q, scopes, cte_scopes).is_some()
}

fn check_query_and_columns(
    engine: &Engine,
    db: &str,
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
                let anchor_cols = check_query_and_columns(engine, db, &anchor, scopes, ctes)?;
                let schema_cols: HashSet<String> = if cte.columns.is_empty() {
                    anchor_cols
                } else {
                    cte.columns.iter().cloned().collect()
                };
                ctes.insert(cte.name.clone(), ScopeTable::Columns(schema_cols));
                for branch in &cte.query.set_ops {
                    if !check_query(engine, db, &branch.query, scopes, ctes) {
                        return None;
                    }
                }
                if !check_set_tail(engine, db, &cte.query, scopes, ctes, ctes.get(&cte.name)) {
                    return None;
                }
            } else {
                let cols = check_query_and_columns(engine, db, &cte.query, scopes, ctes)?;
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

    let tables = build_local_tables(engine, db, q, scopes, active_ctes)?;
    let out_cols = infer_select_columns(&q.select, &tables)?;
    scopes.push(LocalScope {
        tables,
        allow_distance: q.near.is_some(),
    });
    let body_ok = check_query_clauses(engine, db, q, scopes, active_ctes);
    scopes.pop();
    if !body_ok {
        return None;
    }

    for branch in &q.set_ops {
        if !check_query(engine, db, &branch.query, scopes, active_ctes) {
            return None;
        }
    }
    let out_scope_tbl = ScopeTable::Columns(out_cols.clone());
    if !check_set_tail(engine, db, q, scopes, active_ctes, Some(&out_scope_tbl)) {
        return None;
    }

    Some(out_cols)
}

fn check_set_tail(
    engine: &Engine,
    db: &str,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
    out_tbl: Option<&ScopeTable>,
) -> bool {
    if let Some(le) = &q.set_limit_expr
        && !check_expr(engine, db, le, scopes, cte_scopes)
    {
        return false;
    }
    if let Some(oe) = &q.set_offset_expr
        && !check_expr(engine, db, oe, scopes, cte_scopes)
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
        });
        let ok = q
            .set_order_by
            .iter()
            .all(|o| check_expr(engine, db, &o.expr, scopes, cte_scopes));
        scopes.pop();
        if !ok {
            return false;
        }
    }
    true
}

fn check_query_clauses(
    engine: &Engine,
    db: &str,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> bool {
    if !q
        .joins
        .iter()
        .all(|j| check_expr(engine, db, &j.on, scopes, cte_scopes))
    {
        return false;
    }
    if let Some(filter) = &q.filter
        && !check_expr(engine, db, filter, scopes, cte_scopes)
    {
        return false;
    }
    if let Some(near) = &q.near
        && !check_expr(engine, db, &near.query_vec, scopes, cte_scopes)
    {
        return false;
    }
    if !q
        .group_by
        .iter()
        .all(|c| check_expr(engine, db, c, scopes, cte_scopes))
    {
        return false;
    }
    if let Some(having) = &q.having
        && !check_expr(engine, db, having, scopes, cte_scopes)
    {
        return false;
    }
    if !q
        .order_by
        .iter()
        .all(|o| check_expr(engine, db, &o.expr, scopes, cte_scopes))
    {
        return false;
    }
    if let Some(le) = &q.limit_expr
        && !check_expr(engine, db, le, scopes, cte_scopes)
    {
        return false;
    }
    if let Some(oe) = &q.offset_expr
        && !check_expr(engine, db, oe, scopes, cte_scopes)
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
                if !check_expr(engine, db, expr, scopes, cte_scopes) {
                    return false;
                }
            }
            SelectItem::Nested(_) => return false,
        }
    }
    true
}

fn check_col(col: &ColRef, scopes: &[LocalScope]) -> bool {
    // Unqualified columns are never inherited from `outer_row` in `qualify_base_rows`.
    let Some(qual) = col.qualifier.as_deref() else {
        return true;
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
    db: &str,
    expr: &Expr,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> bool {
    all_unqualified_cols_in_scope(expr, scopes) && check_expr(engine, db, expr, scopes, cte_scopes)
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
            branches,
            else_expr,
        } => {
            branches.iter().all(|(c, v)| {
                all_unqualified_cols_in_scope(c, scopes) && all_unqualified_cols_in_scope(v, scopes)
            }) && else_expr
                .as_deref()
                .is_none_or(|e| all_unqualified_cols_in_scope(e, scopes))
        }
        Expr::GroupConcat(g) => g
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
    db: &str,
    expr: &Expr,
    scopes: &mut Vec<LocalScope>,
    cte_scopes: &HashMap<String, ScopeTable>,
) -> bool {
    match expr {
        Expr::Col(col) => check_col(col, scopes),
        Expr::Binary { left, right, .. } => {
            check_expr(engine, db, left, scopes, cte_scopes)
                && check_expr(engine, db, right, scopes, cte_scopes)
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            check_expr(engine, db, inner, scopes, cte_scopes)
        }
        Expr::InList { expr, list, .. } => {
            check_expr(engine, db, expr, scopes, cte_scopes)
                && list
                    .iter()
                    .all(|item| check_expr(engine, db, item, scopes, cte_scopes))
        }
        Expr::GroupConcat(group) => group
            .expressions()
            .all(|arg| check_expr(engine, db, arg, scopes, cte_scopes)),
        Expr::FilteredAgg { agg, filter } => {
            check_expr(engine, db, agg, scopes, cte_scopes)
                && check_expr(engine, db, filter, scopes, cte_scopes)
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
                .all(|arg| check_expr(engine, db, arg, scopes, cte_scopes))
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches.iter().all(|(c, v)| {
                check_expr(engine, db, c, scopes, cte_scopes)
                    && check_expr(engine, db, v, scopes, cte_scopes)
            }) && else_expr
                .as_deref()
                .is_none_or(|e| check_expr(engine, db, e, scopes, cte_scopes))
        }
        Expr::InSubquery { expr, subquery, .. } => {
            check_expr(engine, db, expr, scopes, cte_scopes)
                && check_query(engine, db, subquery, scopes, cte_scopes)
        }
        Expr::ExistsSubquery { subquery, .. } | Expr::ScalarSubquery(subquery) => {
            check_query(engine, db, subquery, scopes, cte_scopes)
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
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, v)| expr_has_col_ref(c) || expr_has_col_ref(v))
                || else_expr.as_deref().is_some_and(expr_has_col_ref)
        }
        Expr::GroupConcat(g) => g.expressions().any(expr_has_col_ref),
        Expr::FilteredAgg { agg, filter } => expr_has_col_ref(agg) || expr_has_col_ref(filter),
        _ => false,
    }
}

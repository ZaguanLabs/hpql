//! Subquery correlation analysis, `EXISTS` pushdown, and per-query result caching.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, TableDef, Value};
use hpql_lang::ast::{ColRef, Expr, GetQuery, SelectItem};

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

struct LocalScope {
    tables: HashMap<String, Arc<TableDef>>,
    allow_distance: bool,
}

/// Conservatively returns `true` only when `sub` cannot reference any column from an
/// enclosing outer row and contains no non-deterministic generator functions.
pub(super) fn is_uncorrelated(engine: &Engine, db: &str, sub: &GetQuery) -> bool {
    let mut scopes = Vec::new();
    check_query(engine, db, sub, &mut scopes)
}

fn check_query(engine: &Engine, db: &str, q: &GetQuery, scopes: &mut Vec<LocalScope>) -> bool {
    if q.for_update || q.derived.is_some() || !q.ctes.is_empty() {
        return false;
    }
    if let Some(tf) = &q.table_func {
        if !q.joins.is_empty() || tf.args.iter().any(expr_has_col_ref) {
            return false;
        }
        if !tf.args.iter().all(|a| check_expr(engine, db, a, scopes)) {
            return false;
        }
        let Ok(cols) = super::table_func_columns(&tf.name) else {
            return false;
        };
        let synth = Arc::new(TableDef {
            name: q.table.clone(),
            columns: cols
                .into_iter()
                .map(|name| hpql_core::ColumnDef {
                    name,
                    col_type: hpql_core::ColumnType::Str { max_len: None },
                    nullable: true,
                    primary_key: false,
                    auto_increment: false,
                    unique: false,
                    hidden: false,
                    default_value: None,
                    foreign_key: None,
                })
                .collect(),
            primary_key_columns: Vec::new(),
            indexes: Vec::new(),
            vector_indexes: Vec::new(),
            fulltext_indexes: Vec::new(),
            ttl_column: None,
            triggers: Vec::new(),
        });
        let mut tables = HashMap::with_capacity(1);
        let base_qual = q.alias.as_deref().unwrap_or(&q.table);
        tables.insert(base_qual.to_owned(), synth);
        scopes.push(LocalScope {
            tables,
            allow_distance: false,
        });
        let ok = check_query_clauses(engine, db, q, scopes);
        scopes.pop();
        return ok;
    }
    let Ok(base_tbl) = engine.get_table(db, &q.table) else {
        return false;
    };
    let mut tables = HashMap::with_capacity(1 + q.joins.len());
    let base_qual = q.alias.as_deref().unwrap_or(&q.table);
    tables.insert(base_qual.to_owned(), base_tbl);
    for join in &q.joins {
        if join.subquery.is_some() || join.table_func.is_some() {
            return false;
        }
        let Ok(jtbl) = engine.get_table(db, &join.table) else {
            return false;
        };
        let qual = join.alias.as_deref().unwrap_or(&join.table);
        tables.insert(qual.to_owned(), jtbl);
    }
    scopes.push(LocalScope {
        tables,
        allow_distance: q.near.is_some(),
    });

    let ok = check_query_clauses(engine, db, q, scopes);
    scopes.pop();
    ok
}

fn check_query_clauses(
    engine: &Engine,
    db: &str,
    q: &GetQuery,
    scopes: &mut Vec<LocalScope>,
) -> bool {
    if !q
        .joins
        .iter()
        .all(|j| check_expr(engine, db, &j.on, scopes))
    {
        return false;
    }
    if let Some(filter) = &q.filter
        && !check_expr(engine, db, filter, scopes)
    {
        return false;
    }
    if let Some(near) = &q.near
        && !check_expr(engine, db, &near.query_vec, scopes)
    {
        return false;
    }
    if !q.group_by.iter().all(|c| check_expr(engine, db, c, scopes)) {
        return false;
    }
    if let Some(having) = &q.having
        && !check_expr(engine, db, having, scopes)
    {
        return false;
    }
    if !q
        .order_by
        .iter()
        .all(|o| check_expr(engine, db, &o.expr, scopes))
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
                if !check_expr(engine, db, expr, scopes) {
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
            tbl.columns.iter().any(|c| c.name == col.name)
                || (scope.allow_distance && col.name == "_distance")
        })
    })
}

fn check_expr(engine: &Engine, db: &str, expr: &Expr, scopes: &mut Vec<LocalScope>) -> bool {
    match expr {
        Expr::Col(col) => check_col(col, scopes),
        Expr::Binary { left, right, .. } => {
            check_expr(engine, db, left, scopes) && check_expr(engine, db, right, scopes)
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            check_expr(engine, db, inner, scopes)
        }
        Expr::InList { expr, list, .. } => {
            check_expr(engine, db, expr, scopes)
                && list.iter().all(|item| check_expr(engine, db, item, scopes))
        }
        Expr::GroupConcat(group) => group
            .expressions()
            .all(|arg| check_expr(engine, db, arg, scopes)),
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
            args.iter().all(|arg| check_expr(engine, db, arg, scopes))
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches.iter().all(|(c, v)| {
                check_expr(engine, db, c, scopes) && check_expr(engine, db, v, scopes)
            }) && else_expr
                .as_deref()
                .is_none_or(|e| check_expr(engine, db, e, scopes))
        }
        Expr::InSubquery { expr, subquery, .. } => {
            check_expr(engine, db, expr, scopes) && check_query(engine, db, subquery, scopes)
        }
        Expr::ExistsSubquery { subquery, .. } | Expr::ScalarSubquery(subquery) => {
            check_query(engine, db, subquery, scopes)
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
        _ => false,
    }
}

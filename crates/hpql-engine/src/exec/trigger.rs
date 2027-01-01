//! Transactional `AFTER INSERT` / `AFTER UPDATE [OF cols]` / `AFTER DELETE` trigger execution,
//! `OLD` / `NEW` row-reference binding, statement caching, and bounded recursion protection.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use hpql_core::budget::charge;
use hpql_core::{HpqlError, TableDef, TriggerDef, TriggerEvent, TriggerTiming, Value};
use hpql_lang::ast::{
    ConflictAction, DeleteQuery, Expr, GetQuery, GroupConcat, JoinClause, NestedSelect, OnConflict,
    OrderItem, PutQuery, SelectItem, SetOpBranch, Statement, TableFunc, UpdateQuery, WindowSpec,
};

use super::{
    CteEnv, Engine, Params, RowMap, Session, cached_partial_where_expr, eval_expr,
    expr_has_subquery, is_truthy,
};

use hpql_core::is_rowid_alias;

/// Resolves a column reference on `OLD` or `NEW` during trigger execution, including
/// `SQLite`'s implicit `rowid` / `_rowid_` / `oid` pseudo-column on non-`WITHOUT ROWID` tables.
fn resolve_trigger_col(tbl: &TableDef, row: &RowMap, col_name: &str) -> Result<Value, HpqlError> {
    if let Some(v) = row.get(col_name) {
        return Ok(v.clone());
    }
    if let Some(real) = tbl
        .columns
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(col_name))
    {
        return Ok(row.get(&real.name).cloned().unwrap_or(Value::Null));
    }
    if is_rowid_alias(col_name) {
        if tbl.without_rowid {
            return Err(HpqlError::Storage(format!(
                "no such column `{col_name}` on WITHOUT ROWID table `{}`",
                tbl.name
            )));
        }
        if let Some(h) = tbl.hidden_rowid_col() {
            return match row.get(&h.name) {
                Some(v) if !matches!(v, Value::Null) => Ok(v.clone()),
                _ => Ok(Value::I64(-1)),
            };
        }
        if !tbl.is_composite_pk()
            && let Ok(pk_col) = Engine::pk_col(tbl)
            && matches!(
                pk_col.col_type,
                hpql_core::ColumnType::I16
                    | hpql_core::ColumnType::I32
                    | hpql_core::ColumnType::I64
                    | hpql_core::ColumnType::U32
            )
        {
            match row.get(&pk_col.name) {
                Some(Value::I64(n)) => return Ok(Value::I64(*n)),
                Some(Value::I32(n)) => return Ok(Value::I64(i64::from(*n))),
                None | Some(Value::Null) => return Ok(Value::I64(-1)),
                _ => {}
            }
        }
        if tbl.pk_column_names().iter().any(|p| !row.contains_key(*p)) {
            return Ok(Value::I64(-1));
        }
        // Deterministic positive 63-bit synthetic rowid derived from the row's primary key bytes
        // so `OLD.rowid` and `NEW.rowid` match stably across INSERT, UPDATE, and DELETE.
        let pk_bytes = Engine::encode_pk_from_row(tbl, row)?;
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in &pk_bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        // SplitMix64 finalizer for strong avalanche.
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^= h >> 31;
        let positive = (h & 0x7FFF_FFFF_FFFF_FFFF).max(1);
        #[allow(clippy::cast_possible_wrap)]
        return Ok(Value::I64(positive as i64));
    }
    Ok(Value::Null)
}

/// Maximum nested trigger firing depth before failing closed with [`HpqlError::ResourceLimit`].
pub(super) const MAX_TRIGGER_DEPTH: usize = 16;

/// Result of firing `BEFORE` or `AFTER` triggers for a single row operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TriggerOutcome {
    Proceed,
    Ignore,
}

/// Fired DML event passed to [`Engine::fire_triggers`].
pub(super) enum FiredEvent<'a> {
    Insert,
    Update { updated_cols: &'a [String] },
    Delete,
}

fn cached_trigger_stmt(sql: &str) -> Result<Arc<Statement>, HpqlError> {
    static CACHE: OnceLock<RwLock<HashMap<String, Arc<Statement>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read()
        && let Some(stmt) = guard.get(sql)
    {
        return Ok(Arc::clone(stmt));
    }
    let parsed = Arc::new(hpql_lang::parse_statement(sql)?);
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= 1024 {
            guard.clear();
        }
        guard.insert(sql.to_owned(), Arc::clone(&parsed));
    }
    Ok(parsed)
}

/// Validates a [`TriggerDef`] at `CREATE TRIGGER` DDL time against `tbl`.
pub(super) fn validate_trigger_def(tbl: &TableDef, trigger: &TriggerDef) -> Result<(), HpqlError> {
    if let TriggerEvent::Update {
        columns: Some(cols),
    } = &trigger.event
    {
        for col in cols {
            if !tbl.columns.iter().any(|c| &c.name == col) {
                return Err(HpqlError::Storage(format!(
                    "trigger `{}` references unknown UPDATE OF column `{col}` on `{}`",
                    trigger.name, tbl.name
                )));
            }
        }
    }
    let allow_old = !matches!(trigger.event, TriggerEvent::Insert);
    let allow_new = !matches!(trigger.event, TriggerEvent::Delete);
    if let Some(when_sql) = &trigger.when_expr {
        let expr = cached_partial_where_expr(when_sql)?;
        validate_trigger_refs_expr(&expr, tbl, &trigger.name, allow_old, allow_new)?;
    }
    if trigger.body_statements.is_empty() {
        return Err(HpqlError::Storage(format!(
            "trigger `{}` body must contain at least one statement",
            trigger.name
        )));
    }
    for body_sql in &trigger.body_statements {
        let stmt = cached_trigger_stmt(body_sql)?;
        if !matches!(
            stmt.as_ref(),
            Statement::Put(_) | Statement::Update(_) | Statement::Delete(_) | Statement::Get(_)
        ) {
            return Err(HpqlError::Storage(format!(
                "trigger `{}` body statements must be PUT, UPDATE, DELETE, or GET",
                trigger.name
            )));
        }
        validate_trigger_refs_stmt(&stmt, tbl, &trigger.name, allow_old, allow_new)?;
    }
    Ok(())
}

fn validate_trigger_refs_stmt(
    stmt: &Statement,
    tbl: &TableDef,
    trigger_name: &str,
    allow_old: bool,
    allow_new: bool,
) -> Result<(), HpqlError> {
    match stmt {
        Statement::Put(q) => {
            for (_, e) in q.rows.iter().flatten() {
                validate_trigger_refs_expr(e, tbl, trigger_name, allow_old, allow_new)?;
            }
            if let Some((_, src)) = &q.source {
                validate_trigger_refs_get(src, tbl, trigger_name, allow_old, allow_new)?;
            }
            if let Some(oc) = &q.on_conflict {
                if let Some(tw) = &oc.target_where {
                    validate_trigger_refs_expr(tw, tbl, trigger_name, allow_old, allow_new)?;
                }
                if let ConflictAction::Update(ups) = &oc.action {
                    for (_, e) in ups {
                        validate_trigger_refs_expr(e, tbl, trigger_name, allow_old, allow_new)?;
                    }
                }
                if let Some(f) = &oc.filter {
                    validate_trigger_refs_expr(f, tbl, trigger_name, allow_old, allow_new)?;
                }
            }
            Ok(())
        }
        Statement::Update(q) => {
            validate_trigger_refs_expr(&q.filter, tbl, trigger_name, allow_old, allow_new)?;
            for (_, e) in &q.assignments {
                validate_trigger_refs_expr(e, tbl, trigger_name, allow_old, allow_new)?;
            }
            Ok(())
        }
        Statement::Delete(q) => {
            validate_trigger_refs_expr(&q.filter, tbl, trigger_name, allow_old, allow_new)
        }
        Statement::Get(q) => validate_trigger_refs_get(q, tbl, trigger_name, allow_old, allow_new),
        _ => Ok(()),
    }
}

fn validate_trigger_refs_get(
    q: &GetQuery,
    tbl: &TableDef,
    trigger_name: &str,
    allow_old: bool,
    allow_new: bool,
) -> Result<(), HpqlError> {
    for cte in &q.ctes {
        validate_trigger_refs_get(&cte.query, tbl, trigger_name, allow_old, allow_new)?;
    }
    if let Some(d) = &q.derived {
        validate_trigger_refs_get(&d.query, tbl, trigger_name, allow_old, allow_new)?;
    }
    if let Some(tf) = &q.table_func {
        for arg in &tf.args {
            validate_trigger_refs_expr(arg, tbl, trigger_name, allow_old, allow_new)?;
        }
    }
    for j in &q.joins {
        if let Some(sub) = &j.subquery {
            validate_trigger_refs_get(sub, tbl, trigger_name, allow_old, allow_new)?;
        }
        if let Some(tf) = &j.table_func {
            for arg in &tf.args {
                validate_trigger_refs_expr(arg, tbl, trigger_name, allow_old, allow_new)?;
            }
        }
        validate_trigger_refs_expr(&j.on, tbl, trigger_name, allow_old, allow_new)?;
    }
    if let Some(f) = &q.filter {
        validate_trigger_refs_expr(f, tbl, trigger_name, allow_old, allow_new)?;
    }
    for g in &q.group_by {
        validate_trigger_refs_expr(g, tbl, trigger_name, allow_old, allow_new)?;
    }
    if let Some(h) = &q.having {
        validate_trigger_refs_expr(h, tbl, trigger_name, allow_old, allow_new)?;
    }
    for o in &q.order_by {
        validate_trigger_refs_expr(&o.expr, tbl, trigger_name, allow_old, allow_new)?;
    }
    for item in &q.select {
        if let SelectItem::Expr { expr, .. } = item {
            validate_trigger_refs_expr(expr, tbl, trigger_name, allow_old, allow_new)?;
        }
    }
    for b in &q.set_ops {
        validate_trigger_refs_get(&b.query, tbl, trigger_name, allow_old, allow_new)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_trigger_refs_expr(
    expr: &Expr,
    tbl: &TableDef,
    trigger_name: &str,
    allow_old: bool,
    allow_new: bool,
) -> Result<(), HpqlError> {
    match expr {
        Expr::Col(col) => {
            if let Some(q) = &col.qualifier {
                let is_old = q.eq_ignore_ascii_case("OLD");
                let is_new = q.eq_ignore_ascii_case("NEW");
                if is_old && !allow_old {
                    return Err(HpqlError::Storage(format!(
                        "trigger `{trigger_name}` cannot reference OLD.{} on INSERT",
                        col.name
                    )));
                }
                if is_new && !allow_new {
                    return Err(HpqlError::Storage(format!(
                        "trigger `{trigger_name}` cannot reference NEW.{} on DELETE",
                        col.name
                    )));
                }
                if (is_old || is_new)
                    && !tbl
                        .columns
                        .iter()
                        .any(|c| c.name.eq_ignore_ascii_case(&col.name))
                    && (tbl.without_rowid || !is_rowid_alias(&col.name))
                {
                    return Err(HpqlError::Storage(format!(
                        "trigger `{trigger_name}` references unknown column `{q}.{}` on `{}`",
                        col.name, tbl.name
                    )));
                }
            }
            Ok(())
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            validate_trigger_refs_expr(inner, tbl, trigger_name, allow_old, allow_new)
        }
        Expr::Binary { left, right, .. } => {
            validate_trigger_refs_expr(left, tbl, trigger_name, allow_old, allow_new)?;
            validate_trigger_refs_expr(right, tbl, trigger_name, allow_old, allow_new)
        }
        Expr::InList { expr, list, .. } => {
            validate_trigger_refs_expr(expr, tbl, trigger_name, allow_old, allow_new)?;
            for item in list {
                validate_trigger_refs_expr(item, tbl, trigger_name, allow_old, allow_new)?;
            }
            Ok(())
        }
        Expr::FuncCall { args, .. } => {
            for arg in args {
                validate_trigger_refs_expr(arg, tbl, trigger_name, allow_old, allow_new)?;
            }
            Ok(())
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            if let Some(s) = subject {
                validate_trigger_refs_expr(s, tbl, trigger_name, allow_old, allow_new)?;
            }
            for (c, v) in branches {
                validate_trigger_refs_expr(c, tbl, trigger_name, allow_old, allow_new)?;
                validate_trigger_refs_expr(v, tbl, trigger_name, allow_old, allow_new)?;
            }
            if let Some(e) = else_expr {
                validate_trigger_refs_expr(e, tbl, trigger_name, allow_old, allow_new)?;
            }
            Ok(())
        }
        Expr::InSubquery { expr, subquery, .. } => {
            validate_trigger_refs_expr(expr, tbl, trigger_name, allow_old, allow_new)?;
            validate_trigger_refs_get(subquery, tbl, trigger_name, allow_old, allow_new)
        }
        Expr::TupleCmpSubquery { lhs, subquery, .. }
        | Expr::TupleInSubquery { lhs, subquery, .. } => {
            for e in lhs {
                validate_trigger_refs_expr(e, tbl, trigger_name, allow_old, allow_new)?;
            }
            validate_trigger_refs_get(subquery, tbl, trigger_name, allow_old, allow_new)
        }
        Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
            validate_trigger_refs_get(sub, tbl, trigger_name, allow_old, allow_new)
        }
        Expr::Window { func, over } => {
            validate_trigger_refs_expr(func, tbl, trigger_name, allow_old, allow_new)?;
            for p in &over.partition_by {
                validate_trigger_refs_expr(p, tbl, trigger_name, allow_old, allow_new)?;
            }
            for o in &over.order_by {
                validate_trigger_refs_expr(&o.expr, tbl, trigger_name, allow_old, allow_new)?;
            }
            Ok(())
        }
        Expr::GroupConcat(g) => {
            for e in g.expressions() {
                validate_trigger_refs_expr(e, tbl, trigger_name, allow_old, allow_new)?;
            }
            Ok(())
        }
        Expr::OrderedAgg(oa) => {
            for e in oa.expressions() {
                validate_trigger_refs_expr(e, tbl, trigger_name, allow_old, allow_new)?;
            }
            Ok(())
        }
        Expr::FilteredAgg { agg, filter } => {
            validate_trigger_refs_expr(agg, tbl, trigger_name, allow_old, allow_new)?;
            validate_trigger_refs_expr(filter, tbl, trigger_name, allow_old, allow_new)
        }
        _ => Ok(()),
    }
}

struct TriggerBinder<'a> {
    tbl: &'a TableDef,
    old: Option<&'a RowMap>,
    new: Option<&'a RowMap>,
    params: Params,
    next_id: usize,
}

impl<'a> TriggerBinder<'a> {
    fn new(tbl: &'a TableDef, old: Option<&'a RowMap>, new: Option<&'a RowMap>) -> Self {
        Self {
            tbl,
            old,
            new,
            params: Params::new(),
            next_id: 0,
        }
    }

    fn bind_value(&mut self, val: Value) -> Expr {
        let name = format!("__trg_{}", self.next_id);
        self.next_id += 1;
        self.params.insert(name.clone(), val);
        Expr::Param(name)
    }

    #[allow(clippy::too_many_lines)]
    fn rewrite_expr(&mut self, expr: &Expr) -> Result<Expr, HpqlError> {
        charge(32, 1)?;
        match expr {
            Expr::Col(col) => {
                if let Some(q) = &col.qualifier {
                    if q.eq_ignore_ascii_case("OLD") {
                        let Some(row) = self.old else {
                            return Err(HpqlError::Storage(format!(
                                "OLD.{} is not available in INSERT triggers",
                                col.name
                            )));
                        };
                        let val = resolve_trigger_col(self.tbl, row, &col.name)?;
                        return Ok(self.bind_value(val));
                    }
                    if q.eq_ignore_ascii_case("NEW") {
                        let Some(row) = self.new else {
                            return Err(HpqlError::Storage(format!(
                                "NEW.{} is not available in DELETE triggers",
                                col.name
                            )));
                        };
                        let val = resolve_trigger_col(self.tbl, row, &col.name)?;
                        return Ok(self.bind_value(val));
                    }
                }
                Ok(expr.clone())
            }
            Expr::Not(inner) => Ok(Expr::Not(Box::new(self.rewrite_expr(inner)?))),
            Expr::Collate {
                expr: inner,
                nocase,
            } => Ok(Expr::Collate {
                expr: Box::new(self.rewrite_expr(inner)?),
                nocase: *nocase,
            }),
            Expr::IsNull {
                expr: inner,
                negated,
            } => Ok(Expr::IsNull {
                expr: Box::new(self.rewrite_expr(inner)?),
                negated: *negated,
            }),
            Expr::Binary { left, op, right } => Ok(Expr::Binary {
                left: Box::new(self.rewrite_expr(left)?),
                op: *op,
                right: Box::new(self.rewrite_expr(right)?),
            }),
            Expr::InList {
                expr: inner,
                list,
                negated,
            } => Ok(Expr::InList {
                expr: Box::new(self.rewrite_expr(inner)?),
                list: list
                    .iter()
                    .map(|e| self.rewrite_expr(e))
                    .collect::<Result<Vec<_>, _>>()?,
                negated: *negated,
            }),
            Expr::InSubquery {
                expr: inner,
                subquery,
                negated,
            } => Ok(Expr::InSubquery {
                expr: Box::new(self.rewrite_expr(inner)?),
                subquery: Box::new(self.rewrite_get(subquery)?),
                negated: *negated,
            }),
            Expr::TupleCmpSubquery { lhs, op, subquery } => Ok(Expr::TupleCmpSubquery {
                lhs: lhs
                    .iter()
                    .map(|e| self.rewrite_expr(e))
                    .collect::<Result<Vec<_>, _>>()?,
                op: *op,
                subquery: Box::new(self.rewrite_get(subquery)?),
            }),
            Expr::TupleInSubquery {
                lhs,
                subquery,
                negated,
            } => Ok(Expr::TupleInSubquery {
                lhs: lhs
                    .iter()
                    .map(|e| self.rewrite_expr(e))
                    .collect::<Result<Vec<_>, _>>()?,
                subquery: Box::new(self.rewrite_get(subquery)?),
                negated: *negated,
            }),
            Expr::ScalarSubquery(sub) => Ok(Expr::ScalarSubquery(Box::new(self.rewrite_get(sub)?))),
            Expr::ExistsSubquery { subquery, negated } => Ok(Expr::ExistsSubquery {
                subquery: Box::new(self.rewrite_get(subquery)?),
                negated: *negated,
            }),
            Expr::Case {
                subject,
                branches,
                else_expr,
            } => {
                let new_subject = subject
                    .as_deref()
                    .map(|s| self.rewrite_expr(s))
                    .transpose()?
                    .map(Box::new);
                let mut new_branches = Vec::with_capacity(branches.len());
                for (c, v) in branches {
                    new_branches.push((self.rewrite_expr(c)?, self.rewrite_expr(v)?));
                }
                let new_else = else_expr
                    .as_deref()
                    .map(|e| self.rewrite_expr(e))
                    .transpose()?
                    .map(Box::new);
                Ok(Expr::Case {
                    subject: new_subject,
                    branches: new_branches,
                    else_expr: new_else,
                })
            }
            Expr::FuncCall {
                name,
                distinct,
                args,
            } => Ok(Expr::FuncCall {
                name: name.clone(),
                distinct: *distinct,
                args: args
                    .iter()
                    .map(|a| self.rewrite_expr(a))
                    .collect::<Result<Vec<_>, _>>()?,
            }),
            Expr::Window { func, over } => Ok(Expr::Window {
                func: Box::new(self.rewrite_expr(func)?),
                over: WindowSpec {
                    partition_by: over
                        .partition_by
                        .iter()
                        .map(|e| self.rewrite_expr(e))
                        .collect::<Result<Vec<_>, _>>()?,
                    order_by: self.rewrite_order_list(&over.order_by)?,
                    frame: over.frame,
                },
            }),
            Expr::GroupConcat(g) => Ok(Expr::GroupConcat(Box::new(GroupConcat {
                distinct: g.distinct,
                value: self.rewrite_expr(&g.value)?,
                order_by: self.rewrite_order_list(&g.order_by)?,
                separator: self.rewrite_expr(&g.separator)?,
            }))),
            Expr::OrderedAgg(oa) => Ok(Expr::OrderedAgg(Box::new(hpql_lang::ast::OrderedAgg {
                name: oa.name.clone(),
                distinct: oa.distinct,
                args: oa
                    .args
                    .iter()
                    .map(|e| self.rewrite_expr(e))
                    .collect::<Result<Vec<_>, _>>()?,
                order_by: self.rewrite_order_list(&oa.order_by)?,
            }))),
            Expr::FilteredAgg { agg, filter } => Ok(Expr::FilteredAgg {
                agg: Box::new(self.rewrite_expr(agg)?),
                filter: Box::new(self.rewrite_expr(filter)?),
            }),
            Expr::Exists { relation, filter } => Ok(Expr::Exists {
                relation: relation.clone(),
                filter: filter
                    .as_deref()
                    .map(|e| self.rewrite_expr(e))
                    .transpose()?
                    .map(Box::new),
            }),
            other => Ok(other.clone()),
        }
    }

    fn rewrite_order_list(&mut self, items: &[OrderItem]) -> Result<Vec<OrderItem>, HpqlError> {
        items
            .iter()
            .map(|o| {
                Ok(OrderItem {
                    expr: self.rewrite_expr(&o.expr)?,
                    order: o.order,
                    nulls: o.nulls,
                })
            })
            .collect()
    }

    fn rewrite_select_items(&mut self, items: &[SelectItem]) -> Result<Vec<SelectItem>, HpqlError> {
        items
            .iter()
            .map(|item| match item {
                SelectItem::Star => Ok(SelectItem::Star),
                SelectItem::TableStar(t) => Ok(SelectItem::TableStar(t.clone())),
                SelectItem::Expr { expr, alias } => Ok(SelectItem::Expr {
                    expr: self.rewrite_expr(expr)?,
                    alias: alias.clone(),
                }),
                SelectItem::Nested(n) => Ok(SelectItem::Nested(NestedSelect {
                    relation: n.relation.clone(),
                    filter: n
                        .filter
                        .as_ref()
                        .map(|e| self.rewrite_expr(e))
                        .transpose()?,
                    order_by: self.rewrite_order_list(&n.order_by)?,
                    limit: n.limit,
                    items: self.rewrite_select_items(&n.items)?,
                })),
            })
            .collect()
    }

    fn rewrite_table_func(&mut self, tf: &TableFunc) -> Result<TableFunc, HpqlError> {
        Ok(TableFunc {
            name: tf.name.clone(),
            args: tf
                .args
                .iter()
                .map(|a| self.rewrite_expr(a))
                .collect::<Result<Vec<_>, _>>()?,
        })
    }

    fn rewrite_get(&mut self, q: &GetQuery) -> Result<GetQuery, HpqlError> {
        let mut out = q.clone();
        for cte in &mut out.ctes {
            cte.query = self.rewrite_get(&cte.query)?;
        }
        if let Some(d) = &mut out.derived {
            d.query = self.rewrite_get(&d.query)?;
        }
        if let Some(tf) = &q.table_func {
            out.table_func = Some(self.rewrite_table_func(tf)?);
        }
        out.joins = q
            .joins
            .iter()
            .map(|j| {
                Ok(JoinClause {
                    kind: j.kind,
                    table: j.table.clone(),
                    subquery: j
                        .subquery
                        .as_deref()
                        .map(|s| self.rewrite_get(s))
                        .transpose()?
                        .map(Box::new),
                    table_func: j
                        .table_func
                        .as_ref()
                        .map(|tf| self.rewrite_table_func(tf))
                        .transpose()?,
                    alias: j.alias.clone(),
                    index_hint: j.index_hint.clone(),
                    on: self.rewrite_expr(&j.on)?,
                    using_cols: j.using_cols.clone(),
                })
            })
            .collect::<Result<Vec<_>, HpqlError>>()?;
        out.filter = q
            .filter
            .as_ref()
            .map(|e| self.rewrite_expr(e))
            .transpose()?;
        out.group_by = q
            .group_by
            .iter()
            .map(|e| self.rewrite_expr(e))
            .collect::<Result<Vec<_>, _>>()?;
        out.having = q
            .having
            .as_ref()
            .map(|e| self.rewrite_expr(e))
            .transpose()?;
        out.order_by = self.rewrite_order_list(&q.order_by)?;
        out.limit_expr = q
            .limit_expr
            .as_ref()
            .map(|e| self.rewrite_expr(e))
            .transpose()?;
        out.offset_expr = q
            .offset_expr
            .as_ref()
            .map(|e| self.rewrite_expr(e))
            .transpose()?;
        out.select = self.rewrite_select_items(&q.select)?;
        out.set_ops = q
            .set_ops
            .iter()
            .map(|b| {
                Ok(SetOpBranch {
                    op: b.op,
                    query: self.rewrite_get(&b.query)?,
                })
            })
            .collect::<Result<Vec<_>, HpqlError>>()?;
        out.set_order_by = self.rewrite_order_list(&q.set_order_by)?;
        out.set_limit_expr = q
            .set_limit_expr
            .as_ref()
            .map(|e| self.rewrite_expr(e))
            .transpose()?;
        out.set_offset_expr = q
            .set_offset_expr
            .as_ref()
            .map(|e| self.rewrite_expr(e))
            .transpose()?;
        Ok(out)
    }

    fn rewrite_stmt(&mut self, stmt: &Statement) -> Result<Statement, HpqlError> {
        match stmt {
            Statement::Put(q) => {
                let mut ctes = q.ctes.clone();
                for cte in &mut ctes {
                    cte.query = self.rewrite_get(&cte.query)?;
                }
                let mut rows = Vec::with_capacity(q.rows.len());
                for r in &q.rows {
                    let mut fields = Vec::with_capacity(r.len());
                    for (c, e) in r {
                        fields.push((c.clone(), self.rewrite_expr(e)?));
                    }
                    rows.push(fields);
                }
                let source = match &q.source {
                    Some((cols, src)) => Some((cols.clone(), Box::new(self.rewrite_get(src)?))),
                    None => None,
                };
                let on_conflict = match &q.on_conflict {
                    Some(oc) => {
                        let target_where = oc
                            .target_where
                            .as_ref()
                            .map(|tw| self.rewrite_expr(tw))
                            .transpose()?;
                        let action = match &oc.action {
                            ConflictAction::Nothing => ConflictAction::Nothing,
                            ConflictAction::Replace => ConflictAction::Replace,
                            ConflictAction::Update(ups) => {
                                let mut new_ups = Vec::with_capacity(ups.len());
                                for (c, e) in ups {
                                    new_ups.push((c.clone(), self.rewrite_expr(e)?));
                                }
                                ConflictAction::Update(new_ups)
                            }
                        };
                        let filter = oc
                            .filter
                            .as_ref()
                            .map(|f| self.rewrite_expr(f))
                            .transpose()?;
                        Some(OnConflict {
                            columns: oc.columns.clone(),
                            target_where,
                            action,
                            filter,
                        })
                    }
                    None => None,
                };
                Ok(Statement::Put(PutQuery {
                    with_recursive: q.with_recursive,
                    ctes,
                    conflict_policy: q.conflict_policy,
                    table: q.table.clone(),
                    rows,
                    source,
                    on_conflict,
                    returning: self.rewrite_select_items(&q.returning)?,
                }))
            }
            Statement::Update(q) => {
                let mut ctes = q.ctes.clone();
                for cte in &mut ctes {
                    cte.query = self.rewrite_get(&cte.query)?;
                }
                let mut assignments = Vec::with_capacity(q.assignments.len());
                for (c, e) in &q.assignments {
                    assignments.push((c.clone(), self.rewrite_expr(e)?));
                }
                Ok(Statement::Update(UpdateQuery {
                    with_recursive: q.with_recursive,
                    ctes,
                    conflict_policy: q.conflict_policy,
                    table: q.table.clone(),
                    alias: q.alias.clone(),
                    allow_scan: q.allow_scan,
                    filter: self.rewrite_expr(&q.filter)?,
                    assignments,
                    returning: self.rewrite_select_items(&q.returning)?,
                }))
            }
            Statement::Delete(q) => {
                let mut ctes = q.ctes.clone();
                for cte in &mut ctes {
                    cte.query = self.rewrite_get(&cte.query)?;
                }
                Ok(Statement::Delete(DeleteQuery {
                    with_recursive: q.with_recursive,
                    ctes,
                    table: q.table.clone(),
                    alias: q.alias.clone(),
                    allow_scan: q.allow_scan,
                    filter: self.rewrite_expr(&q.filter)?,
                    returning: self.rewrite_select_items(&q.returning)?,
                }))
            }
            Statement::Get(q) => Ok(Statement::Get(Box::new(self.rewrite_get(q)?))),
            other => Ok(other.clone()),
        }
    }
}

impl Engine {
    /// Fires all matching `BEFORE` or `AFTER` triggers registered on `tbl` inside the current
    /// active transaction, binding `OLD` and `NEW` references, refreshing live row state between
    /// chained `BEFORE` triggers when `pk_bytes` is provided, rolling back partial inner DML on
    /// `RAISE(IGNORE)`, handling `PRAGMA recursive_triggers`, and enforcing [`MAX_TRIGGER_DEPTH`].
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn fire_triggers(
        &self,
        session: &mut Session,
        tbl: &TableDef,
        timing: TriggerTiming,
        event: &FiredEvent<'_>,
        old: Option<&RowMap>,
        new: Option<&RowMap>,
        pk_bytes: Option<&[u8]>,
    ) -> Result<TriggerOutcome, HpqlError> {
        if tbl.triggers.is_empty() {
            return Ok(TriggerOutcome::Proceed);
        }
        let matching: Vec<&TriggerDef> = tbl
            .triggers
            .iter()
            .filter(|tr| {
                tr.timing == timing
                    && (session.recursive_triggers
                        || !session.active_triggers.iter().any(|n| n == &tr.name))
                    && match (&tr.event, event) {
                        (TriggerEvent::Insert, FiredEvent::Insert)
                        | (TriggerEvent::Delete, FiredEvent::Delete)
                        | (TriggerEvent::Update { columns: None }, FiredEvent::Update { .. }) => {
                            true
                        }
                        (
                            TriggerEvent::Update {
                                columns: Some(cols),
                            },
                            FiredEvent::Update { updated_cols },
                        ) => cols
                            .iter()
                            .any(|c| updated_cols.iter().any(|u| u.eq_ignore_ascii_case(c))),
                        _ => false,
                    }
            })
            .collect();
        if matching.is_empty() {
            return Ok(TriggerOutcome::Proceed);
        }
        if session.trigger_depth >= MAX_TRIGGER_DEPTH {
            return Err(HpqlError::ResourceLimit(format!(
                "trigger recursion depth limit ({MAX_TRIGGER_DEPTH}) exceeded on `{}`",
                tbl.name
            )));
        }

        let saved_last_changes = session.last_changes;
        let saved_last_rowid = session.last_insert_rowid;
        let db = session.database.clone();
        session.trigger_depth += 1;
        let run_result = (|| -> Result<TriggerOutcome, HpqlError> {
            let mut cur_old: Option<std::borrow::Cow<'_, RowMap>> =
                old.map(std::borrow::Cow::Borrowed);
            let mut cur_new: Option<std::borrow::Cow<'_, RowMap>> =
                new.map(std::borrow::Cow::Borrowed);
            for (tr_idx, tr) in matching.iter().enumerate() {
                // If an earlier BEFORE trigger mutated or deleted this target row in storage,
                // refresh OLD/NEW so subsequent BEFORE triggers never observe stale snapshots.
                if tr_idx > 0
                    && timing == TriggerTiming::Before
                    && cur_old.is_some()
                    && let Some(pk) = pk_bytes
                {
                    let Some(live) = Self::fetch_row_by_pk_bytes(session.view(self), &db, tbl, pk)?
                    else {
                        return Ok(TriggerOutcome::Ignore);
                    };
                    if cur_old.as_deref() != Some(&live) {
                        if let FiredEvent::Update { updated_cols } = event
                            && let Some(orig_new) = new
                        {
                            let mut merged = live.clone();
                            for col in *updated_cols {
                                if let Some(v) = orig_new.get(col) {
                                    merged.insert(col.clone(), v.clone());
                                }
                            }
                            if tbl.has_generated_columns() {
                                super::materialize_generated_columns(tbl, &mut merged)?;
                            }
                            cur_new = Some(std::borrow::Cow::Owned(merged));
                        }
                        cur_old = Some(std::borrow::Cow::Owned(live));
                    }
                }
                if let Some(when_sql) = &tr.when_expr {
                    let parsed_when = cached_partial_where_expr(when_sql)?;
                    let mut when_binder =
                        TriggerBinder::new(tbl, cur_old.as_deref(), cur_new.as_deref());
                    let bound_when = when_binder.rewrite_expr(&parsed_when)?;
                    if expr_has_subquery(&bound_when) {
                        self.authorize_expr(session, &tbl.name, &bound_when)?;
                    }
                    let cond_res = if expr_has_subquery(&bound_when) {
                        let empty_row = RowMap::new();
                        self.eval_filter_3vl(
                            session,
                            None,
                            &bound_when,
                            &empty_row,
                            &when_binder.params,
                            !session.strict_indexes,
                            None,
                            &CteEnv::new(),
                        )
                        .map(|b| b.unwrap_or(false))
                    } else {
                        eval_expr(&bound_when, None, &when_binder.params).map(|v| is_truthy(&v))
                    };
                    match cond_res {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(HpqlError::Storage(ref msg))
                            if msg == crate::eval::RAISE_IGNORE_SENTINEL =>
                        {
                            return Ok(TriggerOutcome::Ignore);
                        }
                        Err(e) => return Err(e),
                    }
                }
                session.active_triggers.push(tr.name.clone());
                let body_res = (|| -> Result<TriggerOutcome, HpqlError> {
                    for body_sql in &tr.body_statements {
                        let parsed_stmt = cached_trigger_stmt(body_sql)?;
                        let mut binder =
                            TriggerBinder::new(tbl, cur_old.as_deref(), cur_new.as_deref());
                        let bound_stmt = binder.rewrite_stmt(&parsed_stmt)?;
                        self.authorize(session, &bound_stmt)?;
                        let is_dml = matches!(
                            bound_stmt,
                            Statement::Put(_) | Statement::Update(_) | Statement::Delete(_)
                        );
                        let inner_sp = if is_dml && session.in_transaction() {
                            let sp_name = format!(
                                "__hpql_trg_dml_{}_{}",
                                session.trigger_depth, session.internal_sp_seq
                            );
                            session.internal_sp_seq = session.internal_sp_seq.wrapping_add(1);
                            self.savepoint_internal_tx_session(session, &sp_name)?;
                            Some(sp_name)
                        } else {
                            None
                        };
                        match self.execute_inner(session, &bound_stmt, &binder.params) {
                            Ok(_) => {
                                if let Some(sp) = inner_sp {
                                    self.release_savepoint_tx_session(session, &sp)?;
                                }
                            }
                            Err(HpqlError::Storage(ref msg))
                                if msg == crate::eval::RAISE_IGNORE_SENTINEL =>
                            {
                                if let Some(sp) = inner_sp {
                                    let _ = self.rollback_to_savepoint_tx_session(session, &sp);
                                    let _ = self.release_savepoint_tx_session(session, &sp);
                                }
                                return Ok(TriggerOutcome::Ignore);
                            }
                            Err(e) => {
                                if let Some(sp) = inner_sp {
                                    if !crate::eval::is_raise_fail(&e) {
                                        let _ = self.rollback_to_savepoint_tx_session(session, &sp);
                                    }
                                    let _ = self.release_savepoint_tx_session(session, &sp);
                                }
                                return Err(e);
                            }
                        }
                    }
                    Ok(TriggerOutcome::Proceed)
                })();
                session.active_triggers.pop();
                match body_res? {
                    TriggerOutcome::Proceed => {}
                    TriggerOutcome::Ignore => return Ok(TriggerOutcome::Ignore),
                }
            }
            Ok(TriggerOutcome::Proceed)
        })();
        session.trigger_depth -= 1;
        session.last_changes = saved_last_changes;
        session.last_insert_rowid = saved_last_rowid;
        crate::eval::update_session_dml_state(
            session.last_changes,
            session.last_insert_rowid.unwrap_or(0),
            session.total_changes,
            session.sqlite_mode,
        );
        run_result
    }
}

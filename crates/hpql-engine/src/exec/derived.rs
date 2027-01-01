//! SELECT over a materialized, ordered query result.
use super::{
    CteEnv, Engine, Expr, GetQuery, HpqlError, Params, QueryResult, Row, RowMap, SelectItem,
    Session, Value, charge, eval_expr, has_aggregates, heap_bytes, is_truthy, sort_rows,
};

fn invalid(reason: &str) -> HpqlError {
    HpqlError::Syntax {
        offset: 0,
        message: reason.to_owned(),
    }
}

fn project(
    expr: &Expr,
    row: &mut RowMap,
    params: &Params,
    counters: &mut RowMap,
) -> Result<Value, HpqlError> {
    match expr {
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            if let Some(subj_expr) = subject {
                let subj_val = project(subj_expr, row, params, counters)?;
                if !matches!(subj_val, Value::Null) {
                    for (when_expr, result) in branches {
                        let when_val = project(when_expr, row, params, counters)?;
                        if !matches!(when_val, Value::Null)
                            && crate::eval::values_equal(&subj_val, &when_val)
                        {
                            return project(result, row, params, counters);
                        }
                    }
                }
            } else {
                for (cond, result) in branches {
                    if is_truthy(&eval_expr(cond, Some(row), params)?) {
                        return project(result, row, params, counters);
                    }
                }
            }
            else_expr
                .as_ref()
                .map_or(Ok(Value::Null), |expr| project(expr, row, params, counters))
        }
        Expr::FuncCall { name, args, .. } if name == "increment_counter" => {
            let [Expr::Col(col)] = args.as_slice() else {
                return Err(invalid("expected a counter"));
            };
            let Some(Value::I64(n)) = counters.get_mut(&col.name) else {
                return Err(invalid("counter has no initializer"));
            };
            *n = n
                .checked_add(1)
                .ok_or_else(|| invalid("counter overflow"))?;
            row.insert(col.name.clone(), Value::I64(*n));
            Ok(Value::I64(*n))
        }
        _ => eval_expr(expr, Some(row), params),
    }
}

fn materialize(
    columns: &[String],
    input: Vec<Row>,
    q: &GetQuery,
    params: &Params,
    reject_duplicate_cols: bool,
) -> Result<Vec<RowMap>, HpqlError> {
    let mut rows = Vec::new();
    for row in input {
        charge(64 + columns.len() * 96, columns.len().max(1))?;
        let mut map = RowMap::new();
        for (c, v) in columns.iter().zip(row.values) {
            charge(c.len() + heap_bytes(&v), 1)?;
            if let Some(alias) = &q.alias {
                charge(96 + alias.len() + c.len() + heap_bytes(&v), 1)?;
                let qk = format!("{alias}.{c}");
                if reject_duplicate_cols {
                    map.insert(qk, v.clone());
                } else {
                    map.entry(qk).or_insert_with(|| v.clone());
                }
            }
            if reject_duplicate_cols {
                if map.insert(c.clone(), v).is_some() {
                    return Err(invalid("duplicate derived column"));
                }
            } else {
                map.entry(c.clone()).or_insert(v);
            }
        }
        if let Some(filter) = &q.filter
            && !is_truthy(&eval_expr(filter, Some(&map), params)?)
        {
            continue;
        }
        rows.push(map);
    }
    Ok(rows)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn execute(
    engine: &Engine,
    session: &Session,
    input: QueryResult,
    q: &GetQuery,
    names: &[String],
    params: &Params,
    allow_scan: bool,
    ctes: &CteEnv,
) -> Result<QueryResult, HpqlError> {
    if !q.joins.is_empty() || q.for_update || q.near.is_some() || q.after.is_some() {
        return Err(invalid("unsupported clause on derived table"));
    }
    let QueryResult::Rows { columns, rows, .. } = input else {
        return Err(invalid("expected derived rows"));
    };
    if session.sqlite_mode {
        super::validate_sqlite_derived_columns(&columns, q, None)?;
    }
    let mut effective_q = std::borrow::Cow::Borrowed(q);
    if let Some(inner_q) = &q.derived {
        let nocase_cols = engine.infer_query_nocase_cols(session, &inner_q.query, ctes);
        if nocase_cols.iter().any(|&b| b) {
            let mut specs = super::NocaseColSpecs::default();
            let qual = q.alias.as_deref().unwrap_or(&q.table).to_owned();
            for (c, &is_nc) in columns.iter().zip(&nocase_cols) {
                if is_nc {
                    specs.qualified.push((qual.clone(), c.clone()));
                    specs.unqualified.push(c.clone());
                }
            }
            if !specs.is_empty() {
                let mut tagged = q.clone();
                if let Some(f) = &tagged.filter {
                    tagged.filter = Some(super::tag_nocase_expr(f, &specs));
                }
                for o in &mut tagged.order_by {
                    o.expr = super::tag_nocase_expr(&o.expr, &specs);
                }
                for g in &mut tagged.group_by {
                    *g = super::tag_nocase_expr(g, &specs);
                }
                if let Some(h) = &tagged.having {
                    tagged.having = Some(super::tag_nocase_expr(h, &specs));
                }
                for item in &mut tagged.select {
                    if let SelectItem::Expr { expr, .. } = item {
                        *expr = super::tag_nocase_expr(expr, &specs);
                    }
                }
                effective_q = std::borrow::Cow::Owned(tagged);
            }
        }
    }
    let q = effective_q.as_ref();
    if names.is_empty()
        && q.group_by.is_empty()
        && q.having.is_none()
        && !has_aggregates(&q.select)
        && !super::has_window_functions(&q.select)
        && !q.filter.as_ref().is_some_and(super::expr_has_subquery)
        && !q.order_by.iter().any(|o| super::expr_has_subquery(&o.expr))
        && !q.select.iter().any(|item| {
            matches!(item, SelectItem::Nested(_))
                || matches!(item, SelectItem::Expr { expr, .. } if super::expr_has_subquery(expr))
        })
    {
        return super::compose::exec_positional_rows(
            &columns,
            columns.len(),
            &rows,
            q,
            params,
            !session.sqlite_mode,
        );
    }
    let mut rows = materialize(&columns, rows, q, params, !session.sqlite_mode)?;
    if !q.group_by.is_empty() || has_aggregates(&q.select) {
        if !names.is_empty() {
            return Err(invalid("cannot increment counters in an aggregate"));
        }
        return engine.exec_grouped(session, &rows, q, &columns, params, allow_scan, ctes);
    }
    if q.having.is_some() {
        return Err(invalid("HAVING requires grouping"));
    }
    let effective_select = if super::has_window_functions(&q.select) {
        super::evaluate_windows(&mut rows, &q.select, params, None)?
    } else {
        q.select.clone()
    };
    sort_rows(&mut rows, &q.order_by, params)?;
    let mut counters: RowMap = names
        .iter()
        .map(|n| (format!("@{n}"), Value::I64(0)))
        .collect();
    let mut result_columns = Vec::new();
    for (i, item) in effective_select.iter().enumerate() {
        match item {
            SelectItem::Star => {
                for col in &columns {
                    charge(size_of::<String>() + col.len(), 1)?;
                    result_columns.push(col.clone());
                }
            }
            SelectItem::Expr { expr, alias } => {
                let col = alias.clone().unwrap_or_else(|| match expr {
                    Expr::Col(c) => c.name.clone(),
                    _ => format!("col_{i}"),
                });
                charge(size_of::<String>() + col.len(), 1)?;
                result_columns.push(col);
            }
            _ => return Err(invalid("unsupported derived projection")),
        }
    }
    let mut projected = Vec::new();
    for mut row in rows {
        charge(
            result_columns.len() * size_of::<Value>() + counters.len() * 128,
            result_columns.len() + counters.len(),
        )?;
        row.extend(counters.clone());
        let mut values = Vec::with_capacity(result_columns.len());
        for item in &effective_select {
            match item {
                SelectItem::Star => {
                    for c in &columns {
                        charge(heap_bytes(&row[c]), 1)?;
                        values.push(row[c].clone());
                    }
                }
                SelectItem::Expr { expr, .. } => {
                    values.push(project(expr, &mut row, params, &mut counters)?);
                }
                _ => unreachable!(),
            }
        }
        projected.push(Row { values });
    }
    if q.distinct {
        super::group::deduplicate(&mut projected, None)?;
    }
    projected.drain(..q.offset.unwrap_or_default().min(projected.len()));
    if let Some(limit) = q.limit {
        projected.truncate(limit);
    }
    Ok(QueryResult::Rows {
        columns: result_columns,
        rows: projected,
        next_cursor: None,
        affected: 0,
        last_insert_id: None,
    })
}

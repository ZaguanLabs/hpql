//! Shortcuts that can finish before materializing the entire candidate set.

use hpql_core::budget::charge;
use hpql_core::{ColumnType, HpqlError, Row, SortOrder, TableDef, Value};
use hpql_lang::ast::{Expr, GetQuery, SelectItem};
use hpql_storage::RowScan;

use super::{
    AccessPlan, Engine, Params, QueryResult, RowMap, Session, decode_row_for_table,
    expr_has_subquery, has_aggregates, now_micros, qualifier_matches_table, qualify_base_rows,
};

/// An index key consists of an equality prefix, the remaining encoded columns
/// and finally the primary key. Only trust byte order for compatible encodings.
/// For reverse traversals require an explicit PK tie breaker so equal sort keys
/// retain the same order as the stable in-memory sort.
pub(super) fn traversal(
    table: &TableDef,
    suffix: &[(String, SortOrder)],
    q: &GetQuery,
) -> Option<SortOrder> {
    let Some(first) = q.order_by.first() else {
        return Some(SortOrder::Asc);
    };
    if first.order == SortOrder::Desc && q.order_by.len() != suffix.len() + 1 {
        return None;
    }
    let pk = Engine::pk_col(table).ok()?;
    for (i, item) in q.order_by.iter().enumerate() {
        let Expr::Col(col) = &item.expr else {
            return None;
        };
        if item.order != first.order
            || !qualifier_matches_table(col.qualifier.as_deref(), &table.name, q.alias.as_deref())
        {
            return None;
        }
        let definition = if let Some((name, _)) = suffix.get(i) {
            table.columns.iter().find(|c| &c.name == name)?
        } else if i == suffix.len() {
            pk
        } else {
            return None;
        };
        // Variable-width secondary keys have a delimiter. Their byte ordering
        // is ambiguous when data contains that same delimiter.
        let ordered = matches!(
            definition.col_type,
            ColumnType::I16
                | ColumnType::U32
                | ColumnType::I32
                | ColumnType::I64
                | ColumnType::Timestamp
                | ColumnType::Bool
                | ColumnType::Uuid
                | ColumnType::Uuid7
        ) || (i == suffix.len()
            && matches!(
                definition.col_type,
                ColumnType::Str { .. }
                    | ColumnType::Char(_)
                    | ColumnType::MediumText
                    | ColumnType::LongText
                    | ColumnType::Bytes
                    | ColumnType::Blob
                    | ColumnType::VarBinary(_)
            ));
        if !ordered || col.name != definition.name {
            return None;
        }
    }
    Some(first.order)
}

pub(super) fn can_stream(q: &GetQuery) -> bool {
    q.limit.is_some()
        && !q.for_update
        && !q.distinct
        && q.after.is_none()
        && q.joins.is_empty()
        && q.group_by.is_empty()
        && q.having.is_none()
        && !has_aggregates(&q.select)
        && !q.filter.as_ref().is_some_and(expr_has_subquery)
}

pub(super) fn page_order(q: &GetQuery, table: &TableDef, plan: &AccessPlan) -> Option<SortOrder> {
    if !can_stream(q) {
        return None;
    }
    match plan {
        AccessPlan::IndexScan { ordered, .. } => *ordered,
        AccessPlan::FullScan => traversal(table, &[], q),
        _ => None,
    }
}

pub(super) fn count_column<'a>(q: &'a GetQuery, table: &TableDef) -> Option<&'a str> {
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
        || q.filter.is_some()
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
    pub(super) fn table_count(
        &self,
        session: &Session,
        q: &GetQuery,
        column: &str,
    ) -> Result<QueryResult, HpqlError> {
        let count = session
            .view(self)
            .row_count(&Self::data_table_name(&session.database, &q.table))?;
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

    pub(super) fn read_page(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        order: SortOrder,
        params: &Params,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let mut skip = q.offset.unwrap_or_default();
        let take = q.limit.expect("page requires LIMIT").saturating_add(1);
        let view = session.view(self);
        let db = &session.database;
        let reverse = order == SortOrder::Desc;
        if !reverse && q.filter.is_none() && tbl.ttl_column.is_none() && q.alias.is_none() {
            return Self::scan_table_rows_window(view, db, tbl, skip, take);
        }
        let data = Self::data_table_name(db, &tbl.name);
        let index_name;
        let prefix;
        let index = if let AccessPlan::IndexScan {
            index_name: name,
            prefix_vals,
            ..
        } = plan
        {
            index_name = Self::idx_table_name(db, &tbl.name, name);
            prefix = Self::encode_index_prefix_vals(prefix_vals);
            Some((index_name.as_str(), prefix.as_slice()))
        } else {
            None
        };
        let now = now_micros();
        let mut rows = Vec::with_capacity(take.min(32));
        view.walk_rows(
            RowScan {
                data: &data,
                index,
                reverse,
            },
            &mut |_, raw| {
                if skip > 0 && q.filter.is_none() && tbl.ttl_column.is_none() {
                    skip -= 1;
                    return Ok(true);
                }
                let mut row = decode_row_for_table(tbl, raw)?;
                if Self::is_expired(tbl, &row, now) {
                    return Ok(true);
                }
                if q.alias.is_some() {
                    qualify_base_rows(
                        std::slice::from_mut(&mut row),
                        &tbl.name,
                        q.alias.as_deref(),
                        None,
                    )?;
                }
                if let Some(filter) = &q.filter
                    && !self.eval_filter(session, tbl, filter, &row, params)?
                {
                    return Ok(true);
                }
                if skip > 0 {
                    skip -= 1;
                } else {
                    charge(size_of::<RowMap>(), 0)?;
                    rows.push(row);
                }
                Ok(rows.len() < take)
            },
        )?;
        Ok(rows)
    }
}

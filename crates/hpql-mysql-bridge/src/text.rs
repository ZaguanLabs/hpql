//! Text protocol clients such as PDO send quoted numbers and arbitrary octets
//! in `COM_QUERY`. Separate the values before decoding the SQL as UTF-8.
use std::borrow::Cow;
use std::collections::HashMap;

use hpql_client::Client;
use hpql_core::{HpqlError, Value};
use hpql_lang::{
    Statement,
    ast::{BinOp, ConflictAction, Expr, SelectItem},
    parse_statement,
};
use hpql_wire::QueryResponse;

use crate::translate::{SegmentKind, scan_bytes, validate_ident};

pub(crate) fn bind_literals(body: &[u8]) -> Option<(Cow<'_, str>, Vec<Value>)> {
    let unchanged = || Some((Cow::Borrowed(std::str::from_utf8(body).ok()?), Vec::new()));
    let first = body
        .trim_ascii_start()
        .split(u8::is_ascii_whitespace)
        .next()?;
    if ![
        b"SELECT".as_slice(),
        b"INSERT",
        b"UPDATE",
        b"DELETE",
        b"REPLACE",
    ]
    .iter()
    .any(|kw| first.eq_ignore_ascii_case(kw))
        || !body.iter().any(|c| matches!(c, b'\'' | b'"'))
    {
        return unchanged();
    }
    let segments = scan_bytes(body);
    for seg in &segments {
        if seg.kind == SegmentKind::Code {
            let code = &body[seg.start..seg.end];
            if code.contains(&b'?')
                || code
                    .windows(18)
                    .any(|s| s.eq_ignore_ascii_case(b"information_schema"))
            {
                return unchanged();
            }
        }
    }
    let mut sql = String::with_capacity(body.len());
    let mut values = Vec::new();
    for seg in segments {
        let bytes = &body[seg.start..seg.end];
        if matches!(
            seg.kind,
            SegmentKind::SingleQuoted | SegmentKind::DoubleQuoted
        ) {
            if values.len() >= 4096 {
                return None;
            }
            let literal = unquote(bytes)?;
            values.push(match String::from_utf8(literal) {
                Ok(s) => Value::Str(s),
                Err(e) => Value::Bytes(e.into_bytes()),
            });
            sql.push('?');
        } else {
            sql.push_str(std::str::from_utf8(bytes).ok()?);
        }
    }
    Some((Cow::Owned(sql), values))
}

fn unquote(bytes: &[u8]) -> Option<Vec<u8>> {
    let (&quote, rest) = bytes.split_first()?;
    let mut it = rest.strip_suffix(&[quote])?.iter().copied();
    let mut value = Vec::with_capacity(it.len());
    while let Some(c) = it.next() {
        let byte = if c == quote {
            if it.next()? != quote {
                return None;
            }
            quote
        } else if c == b'\\' {
            match it.next()? {
                b'0' => 0,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'b' => 8,
                b'Z' => 26,
                x @ (b'%' | b'_') => {
                    value.push(b'\\');
                    x
                }
                x => x,
            }
        } else {
            c
        };
        value.push(byte);
    }
    Some(value)
}

type Types = HashMap<String, String>;

/// Resolve types on the authenticated connection. Never interpret a numeric
/// token as an integer just because its spelling looks like one.
pub(crate) async fn apply_column_types(
    client: &mut Client,
    sql: &str,
    params: &mut HashMap<String, Value>,
) -> Result<(), HpqlError> {
    let mut statement = parse_statement(sql)?;
    loop {
        // Bind predicates to the physical source. The outer SELECTs may reuse
        // the same column names for computed metrics with different types.
        if let Statement::Get(q) = &mut statement {
            while let Some(source) = q.derived.take() {
                **q = source.query;
            }
        }
        let table = match &statement {
            Statement::Get(q) => &q.table,
            Statement::Put(q) => &q.table,
            Statement::Update(q) => &q.table,
            Statement::Delete(q) => &q.table,
            _ => return Ok(()),
        };
        if validate_ident(table).is_none() {
            return Err(HpqlError::InvalidIdentifier(table.clone()));
        }
        // Virtual `_hpql_*` system tables are not physical catalog tables; let `hpqld`
        // authorize and evaluate them directly without a `SHOW COLUMNS` round-trip.
        if table.len() >= 6 && table.as_bytes()[..6].eq_ignore_ascii_case(b"_hpql_") {
            return Ok(());
        }
        let response = client
            .query(&format!("SHOW COLUMNS FROM `{table}`;"), HashMap::new())
            .await?;
        if let QueryResponse::Rows { rows, .. } = response {
            let mut types = Types::new();
            for row in rows {
                if let [Value::Str(name), Value::Str(ty), ..] = &row.values[..] {
                    types.insert(name.clone(), ty.clone());
                }
            }
            apply(&statement, &types, params);
        }
        // INSERT ... SELECT binds projected values using destination column
        // types, and predicates using the source table's types.
        if let Statement::Put(q) = statement
            && let Some((_, source)) = q.source
        {
            statement = Statement::Get(source);
        } else {
            return Ok(());
        }
    }
}

fn bind_value(ty: Option<&str>, expr: &Expr, params: &mut HashMap<String, Value>) {
    let (Some(ty), Expr::Param(p)) = (ty, expr) else {
        return;
    };
    let Some(value) = params.get_mut(p) else {
        return;
    };
    if let Value::Str(s) = value {
        match ty {
            "i16" | "i32" | "u32" | "i64" | "bool" => {
                if let Ok(n) = s.parse::<i64>() {
                    *value = Value::I64(n);
                }
            }
            "f64" => {
                if let Ok(n) = s.parse::<f64>()
                    && n.is_finite()
                {
                    *value = Value::F64(n);
                }
            }
            "numeric" => {
                if let Ok(n) = s.parse::<i64>() {
                    *value = Value::I64(n);
                } else if let Ok(n) = s.parse::<f64>()
                    && n.is_finite()
                {
                    *value = Value::F64(n);
                }
            }
            t if t == "bytes" || t == "blob" || t.starts_with("varbinary(") => {
                *value = Value::Bytes(std::mem::take(s).into_bytes());
            }
            _ => {}
        }
    }
}
fn apply(stmt: &Statement, types: &Types, params: &mut HashMap<String, Value>) {
    let mut bind = |ty: Option<&str>, expr: &Expr| bind_value(ty, expr, params);
    let column_type = |name: &str| types.get(name).map(String::as_str);
    // A computed expiry such as modified + lifetime has a numeric result
    // even though neither column is directly opposite the bound value.
    let operand_type = |expr: &Expr| match expr {
        Expr::Col(col)
            if matches!(stmt, Statement::Get(q) if !q.joins.is_empty()
            && col.qualifier.as_deref().is_none_or(|qual|qual != q.table && Some(qual) != q.alias.as_deref())) =>
        {
            None
        }
        Expr::Col(col) => column_type(&col.name),
        Expr::FuncCall { name, args, .. }
            if name.eq_ignore_ascii_case("unix_timestamp") && args.is_empty() =>
        {
            Some("i64")
        }
        Expr::Binary {
            op: BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::FloatDiv,
            ..
        } => Some("numeric"),
        _ => None,
    };
    let mut pending = Vec::new();
    let filter = match stmt {
        Statement::Get(q) => q.filter.as_ref(),
        Statement::Delete(q) => Some(&q.filter),
        Statement::Update(q) => {
            for (name, expr) in &q.assignments {
                bind(column_type(name), expr);
                pending.push(expr);
            }
            Some(&q.filter)
        }
        Statement::Put(q) => {
            if let Some((targets, source)) = &q.source
                && targets.len() == source.select.len()
            {
                for (target, item) in targets.iter().zip(&source.select) {
                    if let SelectItem::Expr { expr, .. } = item {
                        bind(column_type(target), expr);
                    }
                }
            }
            for (name, expr) in q.rows.iter().flatten() {
                bind(column_type(name), expr);
                pending.push(expr);
            }
            if let Some(ConflictAction::Update(assignments)) =
                q.on_conflict.as_ref().map(|c| &c.action)
            {
                for (name, expr) in assignments {
                    bind(column_type(name), expr);
                    pending.push(expr);
                }
            }
            None
        }
        _ => None,
    };
    pending.extend(filter);
    while let Some(expr) = pending.pop() {
        match expr {
            Expr::Binary { left, right, .. } => {
                bind(operand_type(left), right);
                bind(operand_type(right), left);
                pending.extend([left.as_ref(), right.as_ref()]);
            }
            Expr::Not(x) => pending.push(x),
            Expr::InList { expr, list, .. } => {
                for v in list {
                    bind(operand_type(expr), v);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::translate::{SqlPlan, plan_sql};

    #[test]
    fn pdo_binary_literals_are_bound_before_utf8_validation() {
        let (sql, values) = bind_literals(
            b"INSERT INTO visits (ip,name) VALUES ('\xff\\0\\Z\\'\\\\','it''s a ?;') /* 'ok' */",
        )
        .unwrap();
        assert_eq!(sql, "INSERT INTO visits (ip,name) VALUES (?,?) /* 'ok' */");
        assert_eq!(
            values,
            [
                Value::Bytes(vec![255, 0, 26, 39, 92]),
                Value::Str("it's a ?;".into())
            ]
        );
        assert!(bind_literals(b"UPDATE visits SET name='x\\'").is_none());
        assert!(bind_literals(b"SELECT * FROM \xff WHERE id='1'").is_none());
        assert!(bind_literals(b"SELECT * FROM visits WHERE name='a''").is_none());
        let (sql, _) =
            bind_literals(b"SELECT * FROM visits WHERE name='?;'; DELETE FROM visits").unwrap();
        assert!(matches!(plan_sql(&sql), SqlPlan::Unsupported(_)));
    }

    #[test]
    fn joined_predicates_only_use_the_base_tables_type_for_its_own_alias() {
        let stmt=parse_statement("GET visits AS v LEFT JOIN notes AS n ON v.id=n.id WHERE v.id IN ($p1) AND n.id=$p2 SELECT v.id;").unwrap();
        let mut params = HashMap::from([
            ("p1".into(), Value::Str("123".into())),
            ("p2".into(), Value::Str("0123".into())),
        ]);
        apply(
            &stmt,
            &Types::from([("id".into(), "i64".into())]),
            &mut params,
        );
        assert_eq!(params["p1"], Value::I64(123));
        assert_eq!(params["p2"], Value::Str("0123".into()));
    }

    #[test]
    fn quoted_lifetime_in_a_write_expression_is_numeric() {
        let (sql, values) = bind_literals(
            b"INSERT INTO locks (name,expiry_time) VALUES ('0004', (UNIX_TIMESTAMP() + '30'))",
        )
        .unwrap();
        let SqlPlan::Hpql(stmt) = plan_sql(&sql) else {
            panic!()
        };
        let mut params = HashMap::from([
            ("p1".into(), values[0].clone()),
            ("p2".into(), values[1].clone()),
        ]);
        let types = Types::from([
            ("name".into(), "str".into()),
            ("expiry_time".into(), "i64".into()),
        ]);
        apply(&parse_statement(&stmt).unwrap(), &types, &mut params);
        assert_eq!(params["p1"], Value::Str("0004".into()));
        assert_eq!(params["p2"], Value::I64(30));
    }

    #[test]
    fn quoted_session_expiry_is_compared_numerically() {
        let (sql, _) = bind_literals(
            b"SELECT data FROM sessions WHERE id='000123' AND modified + lifetime >= '1800000000'",
        )
        .unwrap();
        let SqlPlan::Hpql(stmt) = plan_sql(&sql) else {
            panic!()
        };
        let mut params = HashMap::from([
            ("p1".into(), Value::Str("000123".into())),
            ("p2".into(), Value::Str("1800000000".into())),
        ]);
        apply(
            &parse_statement(&stmt).unwrap(),
            &Types::from([("id".into(), "str".into())]),
            &mut params,
        );
        assert_eq!(params["p1"], Value::Str("000123".into()));
        assert_eq!(params["p2"], Value::I64(1_800_000_000));
    }

    #[test]
    fn pdo_column_hints_preserve_text_and_convert_only_the_target() {
        let types = Types::from([
            ("id".into(), "i64".into()),
            ("token".into(), "str".into()),
            ("ip".into(), "varbinary(16)".into()),
            ("n".into(), "f64".into()),
        ]);
        let (sql, bound) = bind_literals(
            b"UPDATE visits SET token='0003', n='2.5' WHERE id IN ('1','4') AND ip='1234'",
        )
        .unwrap();
        let SqlPlan::Hpql(stmt) = plan_sql(&sql) else {
            panic!()
        };
        let mut params = bound
            .into_iter()
            .enumerate()
            .map(|(i, v)| (format!("p{}", i + 1), v))
            .collect();
        apply(&parse_statement(&stmt).unwrap(), &types, &mut params);
        assert_eq!(params["p1"], Value::Str("0003".into()));
        assert_eq!(params["p2"], Value::F64(2.5));
        assert_eq!(params["p3"], Value::I64(1));
        assert_eq!(params["p4"], Value::I64(4));
        assert_eq!(params["p5"], Value::Bytes(b"1234".to_vec()));
    }
}

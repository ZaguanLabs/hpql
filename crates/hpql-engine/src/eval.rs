#![forbid(unsafe_code)]

//! Expression evaluation, type validation, and value comparison helpers.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use hpql_core::{ColumnType, HpqlError, Value};
use hpql_lang::ast::{BinOp, ColRef, Expr};
use uuid::Uuid;

/// Named row map (`column_name` or `alias.column_name` -> `Value`).
pub type RowMap = BTreeMap<String, Value>;
/// Bound query parameters (`param_name` -> `Value`).
pub type Params = HashMap<String, Value>;

/// Returns current UTC timestamp in microseconds since Unix epoch.
#[must_use]
pub fn now_micros() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_micros()).unwrap_or(i64::MAX)
}

/// Evaluates an [`Expr`] against an optional row map and bound parameters.
pub fn eval_expr(
    expr: &Expr,
    row: Option<&RowMap>,
    params: &Params,
) -> Result<Value, HpqlError> {
    match expr {
        Expr::Null => Ok(Value::Null),
        Expr::Bool(b) => Ok(Value::Bool(*b)),
        Expr::Int(v) => Ok(Value::I64(*v)),
        Expr::Float(v) => Ok(Value::F64(*v)),
        Expr::Str(s) => Ok(Value::Str(s.clone())),
        Expr::VecLit(v) => Ok(Value::VecF32(v.clone())),
        Expr::Param(name) => params
            .get(name)
            .cloned()
            .ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!("unbound parameter `${name}`"),
            }),
        Expr::Col(col) => Ok(resolve_col(col, row)),
        Expr::Not(inner) => match eval_expr(inner, row, params)? {
            Value::Bool(b) => Ok(Value::Bool(!b)),
            Value::Null => Ok(Value::Null),
            other => Err(HpqlError::TypeMismatch {
                expected: "bool".to_owned(),
                actual: format!("{other:?}"),
            }),
        },
        Expr::IsNull { expr, negated } => {
            let is_null = matches!(eval_expr(expr, row, params)?, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let lhs = eval_expr(expr, row, params)?;
            let mut matched = false;
            for item in list {
                let rhs = eval_expr(item, row, params)?;
                if values_equal(&lhs, &rhs) {
                    matched = true;
                    break;
                }
            }
            Ok(Value::Bool(if *negated { !matched } else { matched }))
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (cond, result) in branches {
                if is_truthy(&eval_expr(cond, row, params)?) {
                    return eval_expr(result, row, params);
                }
            }
            match else_expr {
                Some(fallback) => eval_expr(fallback, row, params),
                None => Ok(Value::Null),
            }
        }
        Expr::Binary { left, op, right } => eval_binary(left, *op, right, row, params),
        Expr::FuncCall { name, args, .. } => eval_func(name, args, row, params),
        Expr::Exists { .. }
        | Expr::InSubquery { .. }
        | Expr::ScalarSubquery(_)
        | Expr::ExistsSubquery { .. } => Err(HpqlError::Syntax {
            offset: 0,
            message: "subquery must be evaluated by query executor".to_owned(),
        }),
        _ => Err(HpqlError::Syntax {
            offset: 0,
            message: "unsupported expression".to_owned(),
        }),
    }
}

/// Resolves a column reference against a row map (checking `qualifier.name` first, then `name`).
#[must_use]
pub fn resolve_col(col: &ColRef, row: Option<&RowMap>) -> Value {
    let Some(map) = row else {
        return Value::Null;
    };
    if let Some(q) = &col.qualifier {
        let qualified = format!("{q}.{}", col.name);
        if let Some(v) = map.get(&qualified) {
            return v.clone();
        }
    }
    map.get(&col.name).cloned().unwrap_or(Value::Null)
}

fn eval_binary(
    left: &Expr,
    op: BinOp,
    right: &Expr,
    row: Option<&RowMap>,
    params: &Params,
) -> Result<Value, HpqlError> {
    if op == BinOp::And {
        let l = eval_expr(left, row, params)?;
        if matches!(l, Value::Bool(false)) {
            return Ok(Value::Bool(false));
        }
        let r = eval_expr(right, row, params)?;
        return Ok(Value::Bool(is_truthy(&l) && is_truthy(&r)));
    }
    if op == BinOp::Or {
        let l = eval_expr(left, row, params)?;
        if matches!(l, Value::Bool(true)) {
            return Ok(Value::Bool(true));
        }
        let r = eval_expr(right, row, params)?;
        return Ok(Value::Bool(is_truthy(&l) || is_truthy(&r)));
    }

    let l = eval_expr(left, row, params)?;
    let r = eval_expr(right, row, params)?;

    match op {
        BinOp::Eq => Ok(Value::Bool(values_equal(&l, &r))),
        BinOp::NotEq => Ok(Value::Bool(!values_equal(&l, &r))),
        BinOp::Lt => Ok(Value::Bool(compare_values(&l, &r) == Ordering::Less)),
        BinOp::LtEq => Ok(Value::Bool(compare_values(&l, &r) != Ordering::Greater)),
        BinOp::Gt => Ok(Value::Bool(compare_values(&l, &r) == Ordering::Greater)),
        BinOp::GtEq => Ok(Value::Bool(compare_values(&l, &r) != Ordering::Less)),
        BinOp::Contains => match (&l, &r) {
            (Value::Str(hay), Value::Str(needle)) => Ok(Value::Bool(hay.contains(needle.as_str()))),
            _ => Ok(Value::Bool(false)),
        },
        BinOp::StartsWith => match (&l, &r) {
            (Value::Str(hay), Value::Str(prefix)) => {
                Ok(Value::Bool(hay.starts_with(prefix.as_str())))
            }
            _ => Ok(Value::Bool(false)),
        },
        BinOp::Like => match (&l, &r) {
            (Value::Str(hay), Value::Str(pat)) => Ok(Value::Bool(sql_like_match(hay, pat, false))),
            _ => Ok(Value::Bool(false)),
        },
        BinOp::ILike => match (&l, &r) {
            (Value::Str(hay), Value::Str(pat)) => Ok(Value::Bool(sql_like_match(hay, pat, true))),
            _ => Ok(Value::Bool(false)),
        },
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => eval_arith(&l, op, &r),
        BinOp::And | BinOp::Or => unreachable!(),
    }
}

fn eval_arith(l: &Value, op: BinOp, r: &Value) -> Result<Value, HpqlError> {
    match (l, r) {
        (Value::I64(a), Value::I64(b)) => {
            let res = match op {
                BinOp::Add => a.checked_add(*b),
                BinOp::Sub => a.checked_sub(*b),
                BinOp::Mul => a.checked_mul(*b),
                BinOp::Div => a.checked_div(*b),
                _ => None,
            }
            .ok_or_else(|| HpqlError::Storage("integer arithmetic overflow or division by zero".to_owned()))?;
            Ok(Value::I64(res))
        }
        (Value::I32(a), Value::I32(b)) => {
            let res = match op {
                BinOp::Add => a.checked_add(*b),
                BinOp::Sub => a.checked_sub(*b),
                BinOp::Mul => a.checked_mul(*b),
                BinOp::Div => a.checked_div(*b),
                _ => None,
            }
            .ok_or_else(|| HpqlError::Storage("integer arithmetic overflow or division by zero".to_owned()))?;
            Ok(Value::I32(res))
        }
        (Value::F64(a), Value::F64(b)) => Ok(Value::F64(match op {
            BinOp::Add => a + b,
            BinOp::Sub => a - b,
            BinOp::Mul => a * b,
            BinOp::Div => a / b,
            _ => 0.0,
        })),
        _ => Err(HpqlError::TypeMismatch {
            expected: "numeric".to_owned(),
            actual: format!("{l:?} and {r:?}"),
        }),
    }
}

fn eval_func(
    name: &str,
    args: &[Expr],
    row: Option<&RowMap>,
    params: &Params,
) -> Result<Value, HpqlError> {
    match name.to_ascii_lowercase().as_str() {
        "now" => Ok(Value::Timestamp(now_micros())),
        "uuid7" => Ok(Value::Uuid(Uuid::now_v7())),
        "uuid" => Ok(Value::Uuid(Uuid::new_v4())),
        "coalesce" | "ifnull" => {
            for arg in args {
                let v = eval_expr(arg, row, params)?;
                if !matches!(v, Value::Null) {
                    return Ok(v);
                }
            }
            Ok(Value::Null)
        }
        "lower" => {
            let arg = args
                .first()
                .ok_or_else(|| HpqlError::Syntax {
                    offset: 0,
                    message: "lower() expects 1 argument".to_owned(),
                })?;
            match eval_expr(arg, row, params)? {
                Value::Str(s) => Ok(Value::Str(s.to_lowercase())),
                other => Err(HpqlError::TypeMismatch {
                    expected: "str".to_owned(),
                    actual: format!("{other:?}"),
                }),
            }
        }
        "upper" => {
            let arg = args
                .first()
                .ok_or_else(|| HpqlError::Syntax {
                    offset: 0,
                    message: "upper() expects 1 argument".to_owned(),
                })?;
            match eval_expr(arg, row, params)? {
                Value::Str(s) => Ok(Value::Str(s.to_uppercase())),
                other => Err(HpqlError::TypeMismatch {
                    expected: "str".to_owned(),
                    actual: format!("{other:?}"),
                }),
            }
        }
        _ => Err(HpqlError::Syntax {
            offset: 0,
            message: format!("unknown function `{name}`"),
        }),
    }
}

/// Linear-time wildcard matcher for SQL `LIKE` / `ILIKE` (`%` = any sequence, `_` = any char).
#[must_use]
pub fn sql_like_match(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = if case_insensitive {
        text.to_lowercase().chars().collect()
    } else {
        text.chars().collect()
    };
    let p: Vec<char> = if case_insensitive {
        pattern.to_lowercase().chars().collect()
    } else {
        pattern.chars().collect()
    };

    let (mut text_idx, mut pat_idx) = (0usize, 0usize);
    let mut wildcard_pat: Option<usize> = None;
    let mut match_pos = 0usize;

    while text_idx < t.len() {
        if pat_idx < p.len() && (p[pat_idx] == '_' || p[pat_idx] == t[text_idx]) {
            text_idx += 1;
            pat_idx += 1;
        } else if pat_idx < p.len() && p[pat_idx] == '%' {
            wildcard_pat = Some(pat_idx);
            pat_idx += 1;
            match_pos = text_idx;
        } else if let Some(wp) = wildcard_pat {
            pat_idx = wp + 1;
            match_pos += 1;
            text_idx = match_pos;
        } else {
            return false;
        }
    }
    while pat_idx < p.len() && p[pat_idx] == '%' {
        pat_idx += 1;
    }
    pat_idx == p.len()
}

/// Returns whether a value evaluates to boolean true.
#[must_use]
pub const fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::I64(n) => *n != 0,
        Value::I32(n) => *n != 0,
        _ => false,
    }
}

/// Checks semantic equality between two [`Value`]s (handling `I32`/`I64`, `Bool`/`0|1`, and `Uuid`/`Str`).
#[must_use]
pub fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::I32(x), Value::I64(y)) => i64::from(*x) == *y,
        (Value::I64(x), Value::I32(y)) => *x == i64::from(*y),
        (Value::Bool(b), Value::I64(n)) | (Value::I64(n), Value::Bool(b)) => *b == (*n != 0),
        (Value::Bool(b), Value::I32(n)) | (Value::I32(n), Value::Bool(b)) => *b == (*n != 0),
        (Value::Uuid(u), Value::Str(s)) | (Value::Str(s), Value::Uuid(u)) => {
            Uuid::parse_str(s).is_ok_and(|parsed| parsed == *u)
        }
        (Value::Timestamp(t), Value::I64(n)) | (Value::I64(n), Value::Timestamp(t)) => *t == *n,
        _ => a == b,
    }
}

/// Total ordering between two [`Value`]s for `ORDER BY` and range comparisons.
#[must_use]
pub fn compare_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Bool(x), Value::I64(y)) => i64::from(*x).cmp(y),
        (Value::I64(x), Value::Bool(y)) => x.cmp(&i64::from(*y)),
        (Value::Bool(x), Value::I32(y)) => i32::from(*x).cmp(y),
        (Value::I32(x), Value::Bool(y)) => x.cmp(&i32::from(*y)),
        (Value::I32(x), Value::I32(y)) | (Value::Date(x), Value::Date(y)) => x.cmp(y),
        (Value::I64(x) | Value::Timestamp(x), Value::I64(y) | Value::Timestamp(y)) => x.cmp(y),
        (Value::I32(x), Value::I64(y)) => i64::from(*x).cmp(y),
        (Value::I64(x), Value::I32(y)) => x.cmp(&i64::from(*y)),
        (Value::F64(x), Value::F64(y)) => x.total_cmp(y),
        (Value::Str(x), Value::Str(y)) => x.cmp(y),
        (Value::Uuid(x), Value::Uuid(y)) => x.as_bytes().cmp(y.as_bytes()),
        (Value::Bytes(x), Value::Bytes(y)) => x.cmp(y),
        _ => format!("{a:?}").cmp(&format!("{b:?}")),
    }
}

/// Validates and coerces a value into the target [`ColumnType`].
pub fn coerce_value(
    val: Value,
    col_type: &ColumnType,
    nullable: bool,
    col_name: &str,
) -> Result<Value, HpqlError> {
    if matches!(val, Value::Null) {
        if nullable {
            return Ok(Value::Null);
        }
        return Err(HpqlError::TypeMismatch {
            expected: format!("non-null {col_type:?} for `{col_name}`"),
            actual: "null".to_owned(),
        });
    }

    match (col_type, val) {
        (ColumnType::Bool, Value::Bool(b)) => Ok(Value::Bool(b)),
        (ColumnType::Bool, Value::I64(v)) => Ok(Value::Bool(v != 0)),
        (ColumnType::Bool, Value::I32(v)) => Ok(Value::Bool(v != 0)),
        (ColumnType::I32, Value::I32(v)) => Ok(Value::I32(v)),
        (ColumnType::I32, Value::I64(v)) => i32::try_from(v)
            .map(Value::I32)
            .map_err(|_| HpqlError::TypeMismatch {
                expected: "i32".to_owned(),
                actual: format!("out-of-range i64 `{v}`"),
            }),
        (ColumnType::I64, Value::I64(v)) => Ok(Value::I64(v)),
        (ColumnType::I64, Value::I32(v)) => Ok(Value::I64(i64::from(v))),
        (ColumnType::F64, Value::F64(v)) => Ok(Value::F64(v)),
        #[allow(clippy::cast_precision_loss)]
        (ColumnType::F64, Value::I64(v)) => Ok(Value::F64(v as f64)),
        (ColumnType::Timestamp, Value::Timestamp(v) | Value::I64(v)) => Ok(Value::Timestamp(v)),
        (ColumnType::Date, Value::Date(v)) => Ok(Value::Date(v)),
        (ColumnType::Date, Value::I64(v)) => i32::try_from(v)
            .map(Value::Date)
            .map_err(|_| HpqlError::TypeMismatch {
                expected: "date".to_owned(),
                actual: format!("{v}"),
            }),
        (ColumnType::Str { max_len }, Value::Str(s)) => {
            if let Some(limit) = max_len
                && s.chars().count() > *limit as usize
            {
                return Err(HpqlError::TypeMismatch {
                    expected: format!("str({limit})"),
                    actual: format!("string of length {}", s.chars().count()),
                });
            }
            Ok(Value::Str(s))
        }
        (ColumnType::Bytes, Value::Bytes(b)) => Ok(Value::Bytes(b)),
        (ColumnType::Bytes, Value::Str(s)) => Ok(Value::Bytes(s.into_bytes())),
        (ColumnType::Uuid | ColumnType::Uuid7, Value::Uuid(u)) => Ok(Value::Uuid(u)),
        (ColumnType::Uuid | ColumnType::Uuid7, Value::Str(s)) => Uuid::parse_str(&s)
            .map(Value::Uuid)
            .map_err(|_| HpqlError::TypeMismatch {
                expected: "uuid".to_owned(),
                actual: format!("invalid uuid `{s}`"),
            }),
        (ColumnType::Enum(variants), Value::Str(s)) => {
            if variants.contains(&s) {
                Ok(Value::Str(s))
            } else {
                Err(HpqlError::TypeMismatch {
                    expected: format!("enum({})", variants.join(", ")),
                    actual: format!("`{s}`"),
                })
            }
        }
        (ColumnType::Json, Value::Json(j) | Value::Str(j)) => {
            serde_json::from_str::<serde_json::Value>(&j).map_err(|_| HpqlError::TypeMismatch {
                expected: "valid json".to_owned(),
                actual: j.clone(),
            })?;
            Ok(Value::Json(j))
        }
        (ColumnType::VecF32(dim), Value::VecF32(v)) => {
            if v.len() != *dim as usize {
                return Err(HpqlError::TypeMismatch {
                    expected: format!("vec<f32, {dim}>"),
                    actual: format!("vec<f32, {}>", v.len()),
                });
            }
            Ok(Value::VecF32(v))
        }
        (expected, actual) => Err(HpqlError::TypeMismatch {
            expected: format!("{expected:?} for `{col_name}`"),
            actual: format!("{actual:?}"),
        }),
    }
}

/// Encodes a [`Value`] into an order-preserving key byte sequence for B-tree lookups.
#[must_use]
pub fn encode_key_value(val: &Value) -> Vec<u8> {
    match val {
        Value::Null => vec![0x00],
        Value::Bool(b) => vec![0x01, u8::from(*b)],
        Value::I32(v) => {
            let mut out = Vec::with_capacity(5);
            out.push(0x02);
            let bits = u32::from_be_bytes(v.to_be_bytes()) ^ 0x8000_0000;
            out.extend_from_slice(&bits.to_be_bytes());
            out
        }
        Value::I64(v) | Value::Timestamp(v) => {
            let mut out = Vec::with_capacity(9);
            out.push(0x03);
            let bits = u64::from_be_bytes(v.to_be_bytes()) ^ 0x8000_0000_0000_0000;
            out.extend_from_slice(&bits.to_be_bytes());
            out
        }
        Value::Str(s) => {
            let mut out = Vec::with_capacity(1 + s.len());
            out.push(0x06);
            out.extend_from_slice(s.as_bytes());
            out
        }
        Value::Uuid(u) => {
            let mut out = Vec::with_capacity(17);
            out.push(0x08);
            out.extend_from_slice(u.as_bytes());
            out
        }
        Value::Bytes(b) => {
            let mut out = Vec::with_capacity(1 + b.len());
            out.push(0x07);
            out.extend_from_slice(b);
            out
        }
        other => format!("{other:?}").into_bytes(),
    }
}

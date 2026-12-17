#![forbid(unsafe_code)]

//! Expression evaluation, type validation, and value comparison helpers.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use hpql_core::budget::charge;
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

pub(crate) fn heap_bytes(value: &Value) -> usize {
    match value {
        Value::Str(s) | Value::Json(s) => s.len(),
        Value::Bytes(b) => b.len(),
        Value::VecF32(v) => v.len() * 4,
        Value::NestedRows(rows) => rows
            .iter()
            .map(|r| {
                24 + r
                    .values
                    .iter()
                    .map(|v| size_of::<Value>() + heap_bytes(v))
                    .sum::<usize>()
            })
            .sum(),
        _ => 0,
    }
}

/// Evaluates an [`Expr`] against an optional row map and bound parameters.
pub fn eval_expr(expr: &Expr, row: Option<&RowMap>, params: &Params) -> Result<Value, HpqlError> {
    charge(0, 1)?;
    match expr {
        Expr::Null => Ok(Value::Null),
        Expr::Bool(b) => Ok(Value::Bool(*b)),
        Expr::Int(v) => Ok(Value::I64(*v)),
        Expr::Float(v) => Ok(Value::F64(*v)),
        Expr::Str(s) => {
            charge(s.len(), 0)?;
            Ok(Value::Str(s.clone()))
        }
        Expr::VecLit(v) => {
            charge(v.len() * 4, 0)?;
            Ok(Value::VecF32(v.clone()))
        }
        Expr::Param(name) => {
            let value = params.get(name).ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!("unbound parameter `${name}`"),
            })?;
            charge(heap_bytes(value), 0)?;
            Ok(value.clone())
        }
        Expr::Col(col) => {
            let value = resolve_col(col, row);
            charge(heap_bytes(&value), 0)?;
            Ok(value)
        }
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
            (Value::Str(hay), Value::Str(pat)) => Ok(Value::Bool(checked_like(hay, pat, false)?)),
            _ => Ok(Value::Bool(false)),
        },
        BinOp::ILike => match (&l, &r) {
            (Value::Str(hay), Value::Str(pat)) => Ok(Value::Bool(checked_like(hay, pat, true)?)),
            _ => Ok(Value::Bool(false)),
        },
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => eval_arith(&l, op, &r),
        BinOp::And | BinOp::Or => unreachable!(),
    }
}

fn eval_arith(l: &Value, op: BinOp, r: &Value) -> Result<Value, HpqlError> {
    match (l, r) {
        // MySQL clients bind counters as 64-bit integers even for INT columns.
        // Widen before arithmetic. Assignment still checks the target column.
        (Value::I32(a), Value::I64(_)) => eval_arith(&Value::I64(i64::from(*a)), op, r),
        (Value::I64(_), Value::I32(b)) => eval_arith(l, op, &Value::I64(i64::from(*b))),
        (Value::I64(a), Value::I64(b)) => {
            let res = match op {
                BinOp::Add => a.checked_add(*b),
                BinOp::Sub => a.checked_sub(*b),
                BinOp::Mul => a.checked_mul(*b),
                BinOp::Div => a.checked_div(*b),
                _ => None,
            }
            .ok_or_else(|| {
                HpqlError::Storage("integer arithmetic overflow or division by zero".to_owned())
            })?;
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
            .ok_or_else(|| {
                HpqlError::Storage("integer arithmetic overflow or division by zero".to_owned())
            })?;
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

pub(crate) fn first_non_null(
    args: &[Expr],
    mut evaluate: impl FnMut(&Expr) -> Result<Value, HpqlError>,
) -> Result<Value, HpqlError> {
    for arg in args {
        let value = evaluate(arg)?;
        if !matches!(value, Value::Null) {
            return Ok(value);
        }
    }
    Ok(Value::Null)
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
        "coalesce" | "ifnull" => first_non_null(args, |arg| eval_expr(arg, row, params)),
        "lower" => {
            let arg = args.first().ok_or_else(|| HpqlError::Syntax {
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
            let arg = args.first().ok_or_else(|| HpqlError::Syntax {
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

/// Wildcard matcher for SQL `LIKE` / `ILIKE` (`%` = any sequence, `_` = any char).
#[must_use]
pub fn sql_like_match(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    checked_like(text, pattern, case_insensitive).unwrap_or(false)
}

fn checked_like(text: &str, pattern: &str, case_insensitive: bool) -> Result<bool, HpqlError> {
    charge(
        (text.len() + pattern.len()).saturating_mul(if case_insensitive { 8 } else { 4 }),
        0,
    )?;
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
        charge(0, 1)?;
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
            return Ok(false);
        }
    }
    while pat_idx < p.len() && p[pat_idx] == '%' {
        pat_idx += 1;
    }
    Ok(pat_idx == p.len())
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
        (Value::Timestamp(t), Value::Str(s)) | (Value::Str(s), Value::Timestamp(t)) => {
            parse_iso_timestamp_micros(s).is_some_and(|parsed| parsed == *t)
        }
        (Value::Date(d), Value::Str(s)) | (Value::Str(s), Value::Date(d)) => {
            parse_iso_date_days(s).is_some_and(|parsed| parsed == *d)
        }
        (
            Value::Decimal {
                mantissa: m1,
                scale: s1,
            },
            Value::Decimal {
                mantissa: m2,
                scale: s2,
            },
        ) => decimal_cmp(*m1, *s1, *m2, *s2) == Ordering::Equal,
        (Value::Decimal { mantissa, scale }, Value::Str(s))
        | (Value::Str(s), Value::Decimal { mantissa, scale }) => {
            parse_decimal_mantissa(s, *scale).is_some_and(|m2| m2 == *mantissa)
        }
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
        (Value::Date(x), Value::Str(s)) => {
            parse_iso_date_days(s).map_or(Ordering::Less, |y| x.cmp(&y))
        }
        (Value::Str(s), Value::Date(y)) => {
            parse_iso_date_days(s).map_or(Ordering::Greater, |x| x.cmp(y))
        }
        (Value::I64(x) | Value::Timestamp(x), Value::I64(y) | Value::Timestamp(y)) => x.cmp(y),
        (Value::Timestamp(x), Value::Str(s)) => {
            parse_iso_timestamp_micros(s).map_or(Ordering::Less, |y| x.cmp(&y))
        }
        (Value::Str(s), Value::Timestamp(y)) => {
            parse_iso_timestamp_micros(s).map_or(Ordering::Greater, |x| x.cmp(y))
        }
        (Value::I32(x), Value::I64(y)) => i64::from(*x).cmp(y),
        (Value::I64(x), Value::I32(y)) => x.cmp(&i64::from(*y)),
        (Value::F64(x), Value::F64(y)) => x.total_cmp(y),
        (
            Value::Decimal {
                mantissa: m1,
                scale: s1,
            },
            Value::Decimal {
                mantissa: m2,
                scale: s2,
            },
        ) => decimal_cmp(*m1, *s1, *m2, *s2),
        (Value::Str(x), Value::Str(y)) => x.cmp(y),
        (Value::Uuid(x), Value::Uuid(y)) => x.as_bytes().cmp(y.as_bytes()),
        (Value::Bytes(x), Value::Bytes(y)) => x.cmp(y),
        _ => format!("{a:?}").cmp(&format!("{b:?}")),
    }
}

fn width_error(column: &str, ty: &str) -> HpqlError {
    HpqlError::TypeMismatch {
        expected: format!("{ty} for `{column}`"),
        actual: "value out of range".into(),
    }
}

fn coerce_string(val: Value, col_type: &ColumnType, col_name: &str) -> Result<Value, HpqlError> {
    match (col_type, val) {
        (ColumnType::Char(n), Value::Str(s)) => {
            if s.chars().nth(usize::from(*n)).is_some() {
                return Err(width_error(col_name, "char"));
            }
            Ok(Value::Str(s))
        }
        (ColumnType::MediumText, Value::Str(s)) if s.len() > 0xff_ffff => {
            Err(width_error(col_name, "mediumtext"))
        }
        (ColumnType::LongText, Value::Str(s)) if u32::try_from(s.len()).is_err() => {
            Err(width_error(col_name, "longtext"))
        }
        (ColumnType::MediumText | ColumnType::LongText, Value::Str(s)) => Ok(Value::Str(s)),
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
        (ColumnType::Bytes | ColumnType::Blob | ColumnType::VarBinary(_), Value::Str(s)) => {
            coerce_string(Value::Bytes(s.into_bytes()), col_type, col_name)
        }
        (ColumnType::VarBinary(n), Value::Bytes(b)) if b.len() > usize::from(*n) => {
            Err(width_error(col_name, "varbinary"))
        }
        (ColumnType::Blob, Value::Bytes(b)) if u16::try_from(b.len()).is_err() => {
            Err(width_error(col_name, "blob"))
        }
        (ColumnType::Bytes | ColumnType::Blob | ColumnType::VarBinary(_), Value::Bytes(b)) => {
            Ok(Value::Bytes(b))
        }

        (expected, _) => Err(HpqlError::TypeMismatch {
            expected: format!("{expected:?} for `{col_name}`"),
            actual: "incompatible value".into(),
        }),
    }
}

fn coerce_integer(col_type: &ColumnType, v: i64, col_name: &str) -> Result<Value, HpqlError> {
    // Use existing wire encodings. Unsigned 32-bit values need the wider
    // representation even when the supplied value is small.
    match col_type {
        ColumnType::I16 => i16::try_from(v)
            .map(|n| Value::I32(i32::from(n)))
            .map_err(|_| width_error(col_name, "i16")),
        ColumnType::U32 => u32::try_from(v)
            .map(|n| Value::I64(i64::from(n)))
            .map_err(|_| width_error(col_name, "u32")),
        ColumnType::I32 => i32::try_from(v)
            .map(Value::I32)
            .map_err(|_| width_error(col_name, "i32")),
        ColumnType::I64 => Ok(Value::I64(v)),
        _ => Err(width_error(col_name, "integer")),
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
        (ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64, Value::I32(v)) => {
            coerce_integer(col_type, i64::from(v), col_name)
        }
        (ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64, Value::I64(v)) => {
            coerce_integer(col_type, v, col_name)
        }
        (ColumnType::F64, Value::F64(v)) => Ok(Value::F64(v)),
        #[allow(clippy::cast_precision_loss)]
        (ColumnType::F64, Value::I64(v)) => Ok(Value::F64(v as f64)),
        (ColumnType::F64, Value::I32(v)) => Ok(Value::F64(f64::from(v))),
        (ColumnType::Decimal { scale, .. }, v) => coerce_decimal(v, *scale, col_name),
        (ColumnType::Timestamp, Value::Timestamp(v) | Value::I64(v)) => Ok(Value::Timestamp(v)),
        (ColumnType::Timestamp, Value::Str(s)) => parse_iso_timestamp_micros(&s)
            .map(Value::Timestamp)
            .ok_or_else(|| HpqlError::TypeMismatch {
                expected: format!("timestamp for `{col_name}`"),
                actual: format!("`{s}`"),
            }),
        (ColumnType::Date, Value::Date(v)) => Ok(Value::Date(v)),
        (ColumnType::Date, Value::I64(v)) => {
            i32::try_from(v)
                .map(Value::Date)
                .map_err(|_| HpqlError::TypeMismatch {
                    expected: "date".to_owned(),
                    actual: format!("{v}"),
                })
        }
        (ColumnType::Date, Value::Str(s)) => {
            parse_iso_date_days(&s)
                .map(Value::Date)
                .ok_or_else(|| HpqlError::TypeMismatch {
                    expected: format!("date for `{col_name}`"),
                    actual: format!("`{s}`"),
                })
        }
        (
            ColumnType::Str { .. }
            | ColumnType::Char(_)
            | ColumnType::MediumText
            | ColumnType::LongText
            | ColumnType::Bytes
            | ColumnType::VarBinary(_)
            | ColumnType::Blob,
            value,
        ) => coerce_string(value, col_type, col_name),
        (ColumnType::Uuid | ColumnType::Uuid7, Value::Uuid(u)) => Ok(Value::Uuid(u)),
        (ColumnType::Uuid | ColumnType::Uuid7, Value::Str(s)) => Uuid::parse_str(&s)
            .map(Value::Uuid)
            .map_err(|_| HpqlError::TypeMismatch {
                expected: "uuid".to_owned(),
                actual: format!("invalid uuid `{s}`"),
            }),
        (ColumnType::Enum(variants), Value::Str(s)) if variants.contains(&s) => Ok(Value::Str(s)),
        (ColumnType::Enum(variants), Value::Str(s)) => Err(HpqlError::TypeMismatch {
            expected: format!("enum({})", variants.join(", ")),
            actual: format!("`{s}`"),
        }),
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

fn coerce_decimal(val: Value, scale: u8, col_name: &str) -> Result<Value, HpqlError> {
    match val {
        Value::Decimal { mantissa, scale: s } => Ok(rescale_decimal(mantissa, s, scale)),
        Value::I64(v) => Ok(Value::Decimal {
            mantissa: i128::from(v) * pow10_i128(scale),
            scale,
        }),
        Value::I32(v) => Ok(Value::Decimal {
            mantissa: i128::from(v) * pow10_i128(scale),
            scale,
        }),
        Value::F64(v) => {
            let formatted = format!("{v:.prec$}", prec = usize::from(scale));
            parse_decimal_mantissa(&formatted, scale)
                .map(|mantissa| Value::Decimal { mantissa, scale })
                .ok_or_else(|| HpqlError::TypeMismatch {
                    expected: format!("decimal(scale={scale}) for `{col_name}`"),
                    actual: format!("{v}"),
                })
        }
        Value::Str(s) => parse_decimal_mantissa(&s, scale)
            .map(|mantissa| Value::Decimal { mantissa, scale })
            .ok_or_else(|| HpqlError::TypeMismatch {
                expected: format!("decimal(scale={scale}) for `{col_name}`"),
                actual: format!("`{s}`"),
            }),
        actual => Err(HpqlError::TypeMismatch {
            expected: format!("decimal(scale={scale}) for `{col_name}`"),
            actual: format!("{actual:?}"),
        }),
    }
}

fn pow10_i128(exp: u8) -> i128 {
    10_i128.saturating_pow(u32::from(exp))
}

fn decimal_cmp(m1: i128, s1: u8, m2: i128, s2: u8) -> Ordering {
    match s1.cmp(&s2) {
        Ordering::Equal => m1.cmp(&m2),
        Ordering::Less => m1.saturating_mul(pow10_i128(s2 - s1)).cmp(&m2),
        Ordering::Greater => m1.cmp(&m2.saturating_mul(pow10_i128(s1 - s2))),
    }
}

fn rescale_decimal(mantissa: i128, from_scale: u8, to_scale: u8) -> Value {
    let adjusted = match from_scale.cmp(&to_scale) {
        Ordering::Equal => mantissa,
        Ordering::Less => mantissa.saturating_mul(pow10_i128(to_scale - from_scale)),
        Ordering::Greater => mantissa / pow10_i128(from_scale - to_scale),
    };
    Value::Decimal {
        mantissa: adjusted,
        scale: to_scale,
    }
}

fn parse_decimal_mantissa(raw: &str, scale: u8) -> Option<i128> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, body) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };
    let (int_part, frac_part) = match body.split_once('.') {
        Some((i, f)) => (i, f),
        None => (body, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    let int_val: i128 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().ok()?
    };
    let sc = usize::from(scale);
    let mut frac_buf = String::with_capacity(sc);
    for ch in frac_part.chars().take(sc) {
        if !ch.is_ascii_digit() {
            return None;
        }
        frac_buf.push(ch);
    }
    while frac_buf.len() < sc {
        frac_buf.push('0');
    }
    let frac_val: i128 = if frac_buf.is_empty() {
        0
    } else {
        frac_buf.parse().ok()?
    };
    let combined = int_val
        .checked_mul(pow10_i128(scale))?
        .checked_add(frac_val)?;
    Some(if neg { -combined } else { combined })
}

/// Parses `YYYY-MM-DD` (or an ISO-8601 prefix) into days since `1970-01-01`.
fn parse_iso_date_days(raw: &str) -> Option<i32> {
    let s = raw.trim();
    if s.len() < 10 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    i32::try_from(days_from_civil(year, month, day)).ok()
}

/// Parses `YYYY-MM-DD[T| ]HH:MM:SS[.ffffff][Z]` into UTC microseconds since Unix epoch.
fn parse_iso_timestamp_micros(raw: &str) -> Option<i64> {
    let s = raw.trim().trim_end_matches('Z').trim_end_matches('z');
    if let Ok(n) = s.parse::<i64>() {
        return Some(n);
    }
    let days = i64::from(parse_iso_date_days(s)?);
    if s.len() <= 10 {
        return Some(days * 86_400_000_000);
    }
    let sep = s.as_bytes()[10];
    if sep != b' ' && sep != b'T' && sep != b't' {
        return None;
    }
    let time_part = &s[11..];
    if time_part.len() < 8 || time_part.as_bytes()[2] != b':' || time_part.as_bytes()[5] != b':' {
        return None;
    }
    let hour: i64 = time_part[0..2].parse().ok()?;
    let min: i64 = time_part[3..5].parse().ok()?;
    let sec: i64 = time_part[6..8].parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }
    let mut micros: i64 = 0;
    if let Some(frac) = time_part.get(8..).and_then(|r| r.strip_prefix('.')) {
        let digits: String = frac
            .chars()
            .take_while(char::is_ascii_digit)
            .take(6)
            .collect();
        if !digits.is_empty() {
            let mut padded = digits;
            while padded.len() < 6 {
                padded.push('0');
            }
            micros = padded.parse().ok()?;
        }
    }
    let total_secs = days * 86_400 + hour * 3_600 + min * 60 + sec;
    Some(total_secs * 1_000_000 + micros)
}

const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 {
        month as i64 - 3
    } else {
        month as i64 + 9
    };
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

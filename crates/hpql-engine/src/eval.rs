#![forbid(unsafe_code)]

//! Expression evaluation, type validation, and value comparison helpers.

pub(crate) mod datetime;
mod json1;
pub mod jsonb;
mod strings;
pub(crate) use strings::value_to_text;

pub(crate) use json1::{
    CompiledJsonPath, RowJsonCache, ScopedJsonCacheGuard, compile_json_path, extract_from_parsed,
    hpql_to_json_value, serialize_json_value,
};
pub use json1::{JSON_EACH_COLUMNS, eval_json_each, eval_json_tree};

use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

/// Internal error message sentinel raised by `RAISE(IGNORE)` inside a trigger body and
/// intercepted by [`crate::exec::Engine::fire_triggers`].
pub(crate) const RAISE_IGNORE_SENTINEL: &str = "\0__hpql_trigger_raise_ignore__\0";
/// Internal error message prefix raised by `RAISE(ROLLBACK, msg)` or `OR ROLLBACK` so
/// transaction dispatch rolls back the entire enclosing transaction before stripping the prefix.
pub(crate) const RAISE_ROLLBACK_PREFIX: &str = "\0__hpql_trigger_raise_rollback__\0";
/// Internal error message prefix raised by `RAISE(FAIL, msg)` or `OR FAIL` so the statement
/// savepoint keeps prior row mutations within the statement before stripping the prefix.
pub(crate) const RAISE_FAIL_PREFIX: &str = "\0__hpql_trigger_raise_fail__\0";

pub(crate) fn is_raise_rollback(err: &HpqlError) -> bool {
    matches!(err, HpqlError::Storage(msg) if msg.starts_with(RAISE_ROLLBACK_PREFIX))
}

pub(crate) fn is_raise_fail(err: &HpqlError) -> bool {
    matches!(err, HpqlError::Storage(msg) if msg.starts_with(RAISE_FAIL_PREFIX))
}

pub(crate) fn wrap_raise_rollback(err: HpqlError) -> HpqlError {
    match err {
        HpqlError::Storage(msg) if msg.starts_with(RAISE_ROLLBACK_PREFIX) => {
            HpqlError::Storage(msg)
        }
        HpqlError::Storage(msg) => HpqlError::Storage(format!("{RAISE_ROLLBACK_PREFIX}{msg}")),
        other => HpqlError::Storage(format!("{RAISE_ROLLBACK_PREFIX}{other}")),
    }
}

pub(crate) fn wrap_raise_fail(err: HpqlError) -> HpqlError {
    match err {
        HpqlError::Storage(msg) if msg.starts_with(RAISE_FAIL_PREFIX) => HpqlError::Storage(msg),
        HpqlError::Storage(msg) => HpqlError::Storage(format!("{RAISE_FAIL_PREFIX}{msg}")),
        other => HpqlError::Storage(format!("{RAISE_FAIL_PREFIX}{other}")),
    }
}

pub(crate) fn strip_raise_prefix(err: HpqlError) -> HpqlError {
    match err {
        HpqlError::Storage(msg) => {
            if let Some(rest) = msg.strip_prefix(RAISE_ROLLBACK_PREFIX) {
                HpqlError::Storage(rest.to_owned())
            } else if let Some(rest) = msg.strip_prefix(RAISE_FAIL_PREFIX) {
                HpqlError::Storage(rest.to_owned())
            } else {
                HpqlError::Storage(msg)
            }
        }
        other => other,
    }
}

thread_local! {
    static SESSION_DML_STATE: Cell<(u64, i64, u64, bool)> = const { Cell::new((0, 0, 0, false)) };
    static FOREIGN_KEYS_ENABLED: Cell<bool> = const { Cell::new(true) };
}

/// Scoped RAII guard controlling whether foreign key checks/cascades run for the active statement.
pub(crate) struct ScopedFkGuard {
    prev: bool,
}

impl ScopedFkGuard {
    pub(crate) fn enter(enabled: bool) -> Self {
        let prev = FOREIGN_KEYS_ENABLED.replace(enabled);
        Self { prev }
    }
}

impl Drop for ScopedFkGuard {
    fn drop(&mut self) {
        FOREIGN_KEYS_ENABLED.set(self.prev);
    }
}

pub(crate) fn foreign_keys_enabled() -> bool {
    FOREIGN_KEYS_ENABLED.get()
}

/// Scoped RAII guard exposing a session's `changes()`, `last_insert_rowid()`,
/// `total_changes()`, and `SQLite` compatibility mode flag to expression evaluation.
pub(crate) struct SessionDmlGuard {
    prev: (u64, i64, u64, bool),
}

impl SessionDmlGuard {
    pub(crate) fn enter(
        changes: u64,
        last_insert_rowid: i64,
        total_changes: u64,
        sqlite_mode: bool,
    ) -> Self {
        let prev =
            SESSION_DML_STATE.replace((changes, last_insert_rowid, total_changes, sqlite_mode));
        Self { prev }
    }
}

impl Drop for SessionDmlGuard {
    fn drop(&mut self) {
        SESSION_DML_STATE.set(self.prev);
    }
}

pub(crate) fn update_session_dml_state(
    changes: u64,
    last_insert_rowid: i64,
    total_changes: u64,
    sqlite_mode: bool,
) {
    SESSION_DML_STATE.set((changes, last_insert_rowid, total_changes, sqlite_mode));
}

pub(crate) fn is_sqlite_mode() -> bool {
    SESSION_DML_STATE.get().3
}

thread_local! {
    static STRICT_UNBOUND_PARAMS: Cell<bool> = const { Cell::new(false) };
}

/// Scoped RAII guard forcing unbound `$param` references to error even in `SQLite` mode
/// (used by `EXPLAIN` subquery pushdown to detect unprovided parameters).
pub(crate) struct StrictUnboundParamsGuard {
    prev: bool,
}

impl StrictUnboundParamsGuard {
    pub(crate) fn enter() -> Self {
        let prev = STRICT_UNBOUND_PARAMS.replace(true);
        Self { prev }
    }
}

impl Drop for StrictUnboundParamsGuard {
    fn drop(&mut self) {
        STRICT_UNBOUND_PARAMS.set(self.prev);
    }
}

pub(crate) fn strict_unbound_params() -> bool {
    STRICT_UNBOUND_PARAMS.get()
}

/// Parses a well-formed `SQLite` numeric string (optional ASCII whitespace, sign, digits,
/// optional fractional/scientific notation; rejects trailing garbage, hex, `NaN`, and `inf`)
/// into `Value::I64` (preserving full 64-bit integer precision) or `Value::F64`.
pub(crate) fn parse_sqlite_numeric_str(input: &str) -> Option<Value> {
    let trimmed =
        input.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'));
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(int_val) = trimmed.parse::<i64>() {
        return Some(Value::I64(int_val));
    }
    let bytes = trimmed.as_bytes();
    let mut pos = 0usize;
    if pos < bytes.len() && matches!(bytes[pos], b'+' | b'-') {
        pos += 1;
    }
    let int_start = pos;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    let has_int = pos > int_start;
    let mut has_frac = false;
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        has_frac = pos > frac_start;
    }
    if !has_int && !has_frac {
        return None;
    }
    if pos < bytes.len() && matches!(bytes[pos], b'e' | b'E') {
        pos += 1;
        if pos < bytes.len() && matches!(bytes[pos], b'+' | b'-') {
            pos += 1;
        }
        let exp_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == exp_start {
            return None;
        }
    }
    if pos != bytes.len() {
        return None;
    }
    let float_val = trimmed.parse::<f64>().ok()?;
    if !float_val.is_finite() {
        return None;
    }
    if float_val.fract() == 0.0
        && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&float_val)
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
        let int_val = float_val as i64;
        #[allow(clippy::cast_precision_loss, clippy::float_cmp)]
        if (int_val as f64) == float_val {
            return Some(Value::I64(int_val));
        }
    }
    Some(Value::F64(float_val))
}

/// Canonical `SQLite` text representation of a numeric [`Value`] (`1.0` -> `"1.0"`,
/// `-0.0` -> `"0.0"`, `1` -> `"1"`).
pub(crate) fn sqlite_num_to_text(v: &Value) -> Option<String> {
    match v {
        Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_owned()),
        Value::I32(n) => Some(n.to_string()),
        Value::I64(n) => Some(n.to_string()),
        Value::F64(f) => Some(format_sqlite_f64(*f)),
        Value::Decimal { .. } => strings::value_to_text(v).ok(),
        _ => None,
    }
}

/// Formats an `f64` using `SQLite` `CAST(real AS TEXT)` conventions (`-0.0` -> `"0.0"`,
/// exact integer values get `.0`, e.g. `1.0` -> `"1.0"`).
pub(crate) fn format_sqlite_f64(f: f64) -> String {
    if f == 0.0 {
        return "0.0".to_owned();
    }
    if f.is_infinite() {
        return if f.is_sign_negative() {
            "-Inf".to_owned()
        } else {
            "Inf".to_owned()
        };
    }
    if f.is_nan() {
        return "NaN".to_owned();
    }
    let abs = f.abs();
    if !(1e-4..1e15).contains(&abs) {
        let s = format!("{f:.14e}");
        if let Some((mant, exp)) = s.split_once('e') {
            let trimmed_mant = if let Some((int_p, frac_p)) = mant.split_once('.') {
                let ftrim = frac_p.trim_end_matches('0');
                if ftrim.is_empty() {
                    format!("{int_p}.0")
                } else {
                    format!("{int_p}.{ftrim}")
                }
            } else {
                mant.to_owned()
            };
            let exp_val: i32 = exp.parse().unwrap_or(0);
            let sign = if exp_val < 0 { "-" } else { "+" };
            return format!("{trimmed_mant}e{sign}{:02}", exp_val.abs());
        }
    }
    let s = format!("{f}");
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        format!("{s}.0")
    } else {
        s
    }
}

/// Exact probe coercion result for PK / secondary index equality & `IN` lookups.
pub(crate) enum EqProbe {
    /// Value coerced cleanly to the column's exact storage type.
    Match(Value),
    /// No stored row in this column can ever equal the probe (e.g. `1.5` vs `INTEGER`,
    /// or `2^53 + 1` vs `F64`).
    Impossible,
    /// Value could not be coerced cleanly (non-numeric cross-type fallback).
    Passthrough(Value),
}

/// Coerces an equality / `IN` lookup probe against `col_type` without losing precision or
/// emitting mismatched key-type tags (`0x04` F64 vs `0x03` I64).
pub(crate) fn coerce_exact_eq_probe(
    val: &Value,
    col_type: &ColumnType,
    nullable: bool,
    col_name: &str,
) -> EqProbe {
    if matches!(val, Value::Null) {
        return EqProbe::Impossible;
    }
    let candidate = apply_sqlite_numeric_affinity(val, col_type).unwrap_or_else(|| val.clone());
    if is_sqlite_mode()
        && matches!(
            col_type,
            ColumnType::Str { .. }
                | ColumnType::Char(_)
                | ColumnType::MediumText
                | ColumnType::LongText
        )
        && is_numeric_value(&candidate)
        && let Some(text) = sqlite_num_to_text(&candidate)
    {
        return match coerce_value(Value::Str(text), col_type, nullable, col_name) {
            Ok(v) => EqProbe::Match(v),
            Err(_) => EqProbe::Impossible,
        };
    }
    match (col_type, &candidate) {
        (ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64, Value::F64(f)) => {
            if !f.is_finite()
                || f.fract() != 0.0
                || *f < -9_223_372_036_854_775_808.0
                || *f >= 9_223_372_036_854_775_808.0
            {
                return EqProbe::Impossible;
            }
            #[allow(clippy::cast_possible_truncation)]
            let n = *f as i64;
            match coerce_value(Value::I64(n), col_type, nullable, col_name) {
                Ok(v) => EqProbe::Match(v),
                Err(_) => EqProbe::Impossible,
            }
        }
        (ColumnType::F64, Value::I64(n)) => {
            #[allow(clippy::cast_precision_loss)]
            let f = *n as f64;
            if compare_decimal_f64(i128::from(*n), 0, f) != Ordering::Equal {
                return EqProbe::Impossible;
            }
            EqProbe::Match(Value::F64(f))
        }
        _ => match coerce_value(candidate, col_type, nullable, col_name) {
            Ok(v) => EqProbe::Match(v),
            Err(_) => EqProbe::Passthrough(val.clone()),
        },
    }
}

/// Applies `SQLite` `INTEGER`/`REAL`/`NUMERIC` column affinity to a string comparison probe
/// when `SQLite` compatibility mode is active.
pub(crate) fn apply_sqlite_numeric_affinity(val: &Value, col_type: &ColumnType) -> Option<Value> {
    if !is_sqlite_mode() {
        return None;
    }
    let Value::Str(s) = val else {
        return None;
    };
    if matches!(
        col_type,
        ColumnType::I16
            | ColumnType::U32
            | ColumnType::I32
            | ColumnType::I64
            | ColumnType::F64
            | ColumnType::Decimal { .. }
            | ColumnType::Bool
    ) {
        parse_sqlite_numeric_str(s)
    } else {
        None
    }
}

/// Parses a leading `SQLite` numeric prefix (`cast_real` rules) for truthiness and `SUM`/`AVG`
/// string coercion. Non-numeric text yields `0.0`.
pub(crate) fn parse_sqlite_leading_f64(raw: &str) -> f64 {
    let s = raw.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let bytes = s.as_bytes();
    let mut i = 0usize;
    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
        i += 1;
    }
    let mut has_digit = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digit = true;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digit = true;
            i += 1;
        }
    }
    if has_digit && i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        let save = i;
        i += 1;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            i = save;
        }
    }
    if !has_digit {
        return 0.0;
    }
    s[..i].parse::<f64>().unwrap_or(0.0)
}

/// Returns `true` when an expression carries `SQLite` column/CAST affinity.
pub(crate) fn expr_has_col_affinity(expr: &Expr) -> bool {
    match expr {
        Expr::Col(_) => true,
        Expr::Collate { expr, .. } => expr_has_col_affinity(expr),
        Expr::FuncCall { name, .. } => matches!(
            name.to_ascii_lowercase().as_str(),
            "cast_signed" | "cast_int" | "cast_real" | "cast_numeric" | "cast_text"
        ),
        _ => false,
    }
}

pub(crate) fn sqlite_affinity_values_equal(
    l: &Value,
    left_is_col: bool,
    r: &Value,
    right_is_col: bool,
) -> bool {
    if is_sqlite_mode() {
        if left_is_col
            && is_numeric_value(l)
            && let Value::Str(s) = r
            && let Some(coerced) = parse_sqlite_numeric_str(s)
        {
            return values_equal(l, &coerced);
        }
        if right_is_col
            && is_numeric_value(r)
            && let Value::Str(s) = l
            && let Some(coerced) = parse_sqlite_numeric_str(s)
        {
            return values_equal(&coerced, r);
        }
        if left_is_col
            && !right_is_col
            && matches!(l, Value::Str(_) | Value::Json(_))
            && is_numeric_value(r)
            && let Some(text) = sqlite_num_to_text(r)
        {
            return values_equal(l, &Value::Str(text));
        }
        if right_is_col
            && !left_is_col
            && matches!(r, Value::Str(_) | Value::Json(_))
            && is_numeric_value(l)
            && let Some(text) = sqlite_num_to_text(l)
        {
            return values_equal(&Value::Str(text), r);
        }
    }
    values_equal(l, r)
}

pub(crate) fn sqlite_affinity_cmp_values(
    l: &Value,
    left_is_col: bool,
    op: BinOp,
    r: &Value,
    right_is_col: bool,
) -> Result<Value, HpqlError> {
    if is_sqlite_mode()
        && matches!(
            op,
            BinOp::Eq
                | BinOp::NotEq
                | BinOp::Is
                | BinOp::IsNot
                | BinOp::Lt
                | BinOp::LtEq
                | BinOp::Gt
                | BinOp::GtEq
        )
    {
        if left_is_col
            && is_numeric_value(l)
            && let Value::Str(s) = r
            && let Some(coerced) = parse_sqlite_numeric_str(s)
        {
            return eval_binary_values(l, op, &coerced);
        }
        if right_is_col
            && is_numeric_value(r)
            && let Value::Str(s) = l
            && let Some(coerced) = parse_sqlite_numeric_str(s)
        {
            return eval_binary_values(&coerced, op, r);
        }
        if left_is_col
            && !right_is_col
            && matches!(l, Value::Str(_) | Value::Json(_))
            && is_numeric_value(r)
            && let Some(text) = sqlite_num_to_text(r)
        {
            return eval_binary_values(l, op, &Value::Str(text));
        }
        if right_is_col
            && !left_is_col
            && matches!(r, Value::Str(_) | Value::Json(_))
            && is_numeric_value(l)
            && let Some(text) = sqlite_num_to_text(l)
        {
            return eval_binary_values(&Value::Str(text), op, r);
        }
    }
    eval_binary_values(l, op, r)
}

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

/// Row-lookup abstraction enabling zero-`RowMap` positional tuple evaluation
/// directly over `&[Value]` + a query-scoped schema.
pub trait RowLookup {
    fn resolve_col(&self, col: &ColRef) -> Value;
}

impl RowLookup for Option<&RowMap> {
    #[inline]
    fn resolve_col(&self, col: &ColRef) -> Value {
        resolve_col(col, *self)
    }
}

/// Evaluates an [`Expr`] against an optional row map and bound parameters.
pub fn eval_expr(expr: &Expr, row: Option<&RowMap>, params: &Params) -> Result<Value, HpqlError> {
    eval_expr_with_lookup(expr, row, params)
}

/// Evaluates an [`Expr`] against any [`RowLookup`] implementation (either `Option<&RowMap>`
/// or a zero-allocation positional tuple slice) and bound parameters.
pub fn eval_expr_with_lookup<R: RowLookup + Copy>(
    expr: &Expr,
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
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
            if let Some(value) = params.get(name) {
                charge(heap_bytes(value), 0)?;
                Ok(value.clone())
            } else if is_sqlite_mode() && !strict_unbound_params() {
                Ok(Value::Null)
            } else {
                Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!("unbound parameter `${name}`"),
                })
            }
        }
        Expr::Col(col) => {
            let value = row.resolve_col(col);
            charge(heap_bytes(&value), 0)?;
            Ok(value)
        }
        Expr::Not(inner) => match as_tribool(&eval_expr_with_lookup(inner, row, params)?) {
            Some(b) => Ok(Value::Bool(!b)),
            None => Ok(Value::Null),
        },
        Expr::Collate { expr, .. } => eval_expr_with_lookup(expr, row, params),
        Expr::IsNull { expr, negated } => {
            let is_null = matches!(eval_expr_with_lookup(expr, row, params)?, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let nocase = matches!(expr.as_ref(), Expr::Collate { nocase: true, .. });
            let lhs_is_col = expr_has_col_affinity(expr);
            let lhs = eval_expr_with_lookup(expr, row, params)?;
            eval_in_list_collated(&lhs, lhs_is_col, list, *negated, nocase, &mut |item| {
                eval_expr_with_lookup(item, row, params)
            })
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            if let Some(subj_expr) = subject {
                let subj_val = eval_expr_with_lookup(subj_expr, row, params)?;
                if !matches!(subj_val, Value::Null) {
                    for (when_expr, result) in branches {
                        let when_val = eval_expr_with_lookup(when_expr, row, params)?;
                        if !matches!(when_val, Value::Null) && values_equal(&subj_val, &when_val) {
                            return eval_expr_with_lookup(result, row, params);
                        }
                    }
                }
            } else {
                for (cond, result) in branches {
                    if is_truthy(&eval_expr_with_lookup(cond, row, params)?) {
                        return eval_expr_with_lookup(result, row, params);
                    }
                }
            }
            match else_expr {
                Some(fallback) => eval_expr_with_lookup(fallback, row, params),
                None => Ok(Value::Null),
            }
        }
        Expr::Binary { left, op, right } => eval_binary(left, *op, right, row, params),
        Expr::FuncCall { name, args, .. } => eval_func(name, args, row, params),
        Expr::Exists { .. }
        | Expr::InSubquery { .. }
        | Expr::TupleCmpSubquery { .. }
        | Expr::TupleInSubquery { .. }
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

/// Looks up a qualified key `"{q}.{suffix}"` in `map` using a stack buffer when it fits
/// (eliminating per-row `format!` heap allocations on qualified column access).
#[inline]
fn map_get_qualified<'a>(map: &'a RowMap, q: &str, suffix: &str) -> Option<&'a Value> {
    let total = q.len() + 1 + suffix.len();
    if total <= 128 {
        let mut buf = [0u8; 128];
        buf[..q.len()].copy_from_slice(q.as_bytes());
        buf[q.len()] = b'.';
        buf[q.len() + 1..total].copy_from_slice(suffix.as_bytes());
        if let Ok(key) = std::str::from_utf8(&buf[..total]) {
            return map.get(key);
        }
    }
    let mut key = String::with_capacity(total);
    key.push_str(q);
    key.push('.');
    key.push_str(suffix);
    map.get(&key)
}

/// Resolves a column reference against a row map without cloning the value or
/// heap-allocating `qualifier.name` strings (checking `qualifier.name` first, then `name`).
#[must_use]
pub fn resolve_col_ref<'a>(col: &ColRef, row: Option<&'a RowMap>) -> &'a Value {
    static NULL_VAL: Value = Value::Null;
    let Some(map) = row else {
        return &NULL_VAL;
    };
    if let Some(q) = &col.qualifier {
        if let Some(v) = map_get_qualified(map, q, &col.name) {
            return v;
        }
        if hpql_core::is_rowid_alias(&col.name) {
            if let Some(v) = map_get_qualified(map, q, hpql_core::HIDDEN_ROWID_COLUMN) {
                return v;
            }
            if !col.name.eq_ignore_ascii_case("rowid")
                && let Some(v) = map_get_qualified(map, q, "__hpql_rowid_alias")
            {
                return v;
            }
            if let Some(v) = map_get_qualified(map, q, "rowid") {
                return v;
            }
        }
        // Never silently resolve a wrong qualifier against another table's unqualified
        // column once rows have been qualified (e.g. aliases, JOINs, or subqueries).
        if map.keys().any(|k| k.contains('.')) {
            return &NULL_VAL;
        }
    }
    if let Some(v) = map.get(&col.name) {
        return v;
    }
    if hpql_core::is_rowid_alias(&col.name) {
        if let Some(v) = map.get(hpql_core::HIDDEN_ROWID_COLUMN) {
            return v;
        }
        if !col.name.eq_ignore_ascii_case("rowid")
            && let Some(v) = map.get("__hpql_rowid_alias")
        {
            return v;
        }
        if let Some(v) = map.get("rowid") {
            return v;
        }
    }
    &NULL_VAL
}

/// Resolves a column reference against a row map (checking `qualifier.name` first, then `name`).
#[must_use]
pub fn resolve_col(col: &ColRef, row: Option<&RowMap>) -> Value {
    resolve_col_ref(col, row).clone()
}

fn eval_binary<R: RowLookup + Copy>(
    left: &Expr,
    op: BinOp,
    right: &Expr,
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
    eval_binary_with(left, op, right, &mut |e| {
        eval_expr_with_lookup(e, row, params)
    })
}

pub(crate) fn as_tribool(v: &Value) -> Option<bool> {
    match v {
        Value::Null => None,
        other => Some(is_truthy(other)),
    }
}

pub(crate) fn eval_in_list_collated<F>(
    lhs: &Value,
    lhs_is_col: bool,
    list: &[Expr],
    negated: bool,
    nocase: bool,
    eval: &mut F,
) -> Result<Value, HpqlError>
where
    F: FnMut(&Expr) -> Result<Value, HpqlError>,
{
    if list.is_empty() {
        return Ok(Value::Bool(negated));
    }
    if matches!(lhs, Value::Null) {
        for item in list {
            let _ = eval(item)?;
        }
        return Ok(Value::Null);
    }
    let mut saw_null = false;
    for item in list {
        let rhs = eval(item)?;
        if matches!(rhs, Value::Null) {
            saw_null = true;
        } else {
            let item_nocase = nocase || expr_collation(item).unwrap_or(false);
            let eq = if item_nocase && matches!(lhs, Value::Str(_)) && matches!(rhs, Value::Str(_))
            {
                values_equal_nocase(lhs, &rhs)?
            } else {
                sqlite_affinity_values_equal(lhs, lhs_is_col, &rhs, expr_has_col_affinity(item))
            };
            if eq {
                return Ok(Value::Bool(!negated));
            }
        }
    }
    if saw_null {
        Ok(Value::Null)
    } else {
        Ok(Value::Bool(negated))
    }
}

pub(crate) fn expr_collation(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Collate { nocase, .. } => Some(*nocase),
        _ => None,
    }
}

pub(crate) fn values_equal_nocase(l: &Value, r: &Value) -> Result<bool, HpqlError> {
    if let (Value::Str(a) | Value::Json(a), Value::Str(b) | Value::Json(b)) = (l, r) {
        charge(a.len() + b.len(), 1)?;
        if is_sqlite_mode() {
            return Ok(a.eq_ignore_ascii_case(b));
        }
        return Ok(a.to_lowercase() == b.to_lowercase());
    }
    Ok(values_equal(l, r))
}

fn sql_compare_nocase(l: &Value, r: &Value) -> Result<Option<Ordering>, HpqlError> {
    if let (Value::Str(a) | Value::Json(a), Value::Str(b) | Value::Json(b)) = (l, r) {
        charge(a.len() + b.len(), 1)?;
        if is_sqlite_mode() {
            return Ok(Some(
                a.as_bytes()
                    .iter()
                    .map(u8::to_ascii_lowercase)
                    .cmp(b.as_bytes().iter().map(u8::to_ascii_lowercase)),
            ));
        }
        return Ok(Some(a.to_lowercase().cmp(&b.to_lowercase())));
    }
    Ok(sql_compare_values(l, r))
}

pub(crate) fn eval_binary_with<F>(
    left: &Expr,
    op: BinOp,
    right: &Expr,
    eval: &mut F,
) -> Result<Value, HpqlError>
where
    F: FnMut(&Expr) -> Result<Value, HpqlError>,
{
    if op == BinOp::And {
        let l = eval(left)?;
        if as_tribool(&l) == Some(false) {
            return Ok(Value::Bool(false));
        }
        let r = eval(right)?;
        return Ok(match (as_tribool(&l), as_tribool(&r)) {
            (Some(true), Some(true)) => Value::Bool(true),
            (_, Some(false)) => Value::Bool(false),
            _ => Value::Null,
        });
    }
    if op == BinOp::Or {
        let l = eval(left)?;
        if as_tribool(&l) == Some(true) {
            return Ok(Value::Bool(true));
        }
        let r = eval(right)?;
        return Ok(match (as_tribool(&l), as_tribool(&r)) {
            (_, Some(true)) => Value::Bool(true),
            (Some(false), Some(false)) => Value::Bool(false),
            _ => Value::Null,
        });
    }

    let l = eval(left)?;
    let r = eval(right)?;
    if is_sqlite_mode()
        && matches!(op, BinOp::Is | BinOp::IsNot)
        && let Expr::Bool(expected) = right
    {
        let matched = as_tribool(&l) == Some(*expected);
        return Ok(Value::Bool(if op == BinOp::Is {
            matched
        } else {
            !matched
        }));
    }
    let nocase = expr_collation(left)
        .or_else(|| expr_collation(right))
        .unwrap_or(false);
    let left_is_col = expr_has_col_affinity(left);
    let right_is_col = expr_has_col_affinity(right);
    if nocase
        && matches!(
            op,
            BinOp::Eq
                | BinOp::NotEq
                | BinOp::Is
                | BinOp::IsNot
                | BinOp::Lt
                | BinOp::LtEq
                | BinOp::Gt
                | BinOp::GtEq
        )
        && matches!((&l, &r), (Value::Str(_), Value::Str(_)))
    {
        return eval_binary_values_nocase(&l, op, &r);
    }
    sqlite_affinity_cmp_values(&l, left_is_col, op, &r, right_is_col)
}

pub(crate) fn eval_binary_values_nocase(
    l: &Value,
    op: BinOp,
    r: &Value,
) -> Result<Value, HpqlError> {
    match op {
        BinOp::Is => match (l, r) {
            (Value::Null, Value::Null) => Ok(Value::Bool(true)),
            (Value::Null, _) | (_, Value::Null) => Ok(Value::Bool(false)),
            _ => Ok(Value::Bool(values_equal_nocase(l, r)?)),
        },
        BinOp::IsNot => match (l, r) {
            (Value::Null, Value::Null) => Ok(Value::Bool(false)),
            (Value::Null, _) | (_, Value::Null) => Ok(Value::Bool(true)),
            _ => Ok(Value::Bool(!values_equal_nocase(l, r)?)),
        },
        _ if matches!(l, Value::Null) || matches!(r, Value::Null) => Ok(Value::Null),
        BinOp::Eq => Ok(Value::Bool(values_equal_nocase(l, r)?)),
        BinOp::NotEq => Ok(Value::Bool(!values_equal_nocase(l, r)?)),
        BinOp::Lt => Ok(Value::Bool(
            sql_compare_nocase(l, r)? == Some(Ordering::Less),
        )),
        BinOp::LtEq => Ok(Value::Bool(matches!(
            sql_compare_nocase(l, r)?,
            Some(Ordering::Less | Ordering::Equal)
        ))),
        BinOp::Gt => Ok(Value::Bool(
            sql_compare_nocase(l, r)? == Some(Ordering::Greater),
        )),
        BinOp::GtEq => Ok(Value::Bool(matches!(
            sql_compare_nocase(l, r)?,
            Some(Ordering::Greater | Ordering::Equal)
        ))),
        _ => eval_binary_values(l, op, r),
    }
}

fn bit_int(v: &Value) -> Result<i64, HpqlError> {
    match v {
        Value::I64(n) => Ok(*n),
        Value::I32(n) => Ok(i64::from(*n)),
        Value::Bool(b) => Ok(i64::from(*b)),
        _ => Err(HpqlError::TypeMismatch {
            expected: "integer".into(),
            actual: "non-integer bitwise operand".into(),
        }),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn eval_binary_values(l: &Value, op: BinOp, r: &Value) -> Result<Value, HpqlError> {
    match op {
        BinOp::Is => {
            return Ok(Value::Bool(match (l, r) {
                (Value::Null, Value::Null) => true,
                (Value::Null, _) | (_, Value::Null) => false,
                _ => values_equal(l, r),
            }));
        }
        BinOp::IsNot => {
            return Ok(Value::Bool(match (l, r) {
                (Value::Null, Value::Null) => false,
                (Value::Null, _) | (_, Value::Null) => true,
                _ => !values_equal(l, r),
            }));
        }
        _ => {}
    }
    if matches!(l, Value::Null) || matches!(r, Value::Null) {
        return Ok(Value::Null);
    }
    match op {
        BinOp::Eq => Ok(Value::Bool(values_equal(l, r))),
        BinOp::NotEq => Ok(Value::Bool(!values_equal(l, r))),
        BinOp::Lt => Ok(Value::Bool(
            sql_compare_values(l, r) == Some(Ordering::Less),
        )),
        BinOp::LtEq => Ok(Value::Bool(matches!(
            sql_compare_values(l, r),
            Some(Ordering::Less | Ordering::Equal)
        ))),
        BinOp::Gt => Ok(Value::Bool(
            sql_compare_values(l, r) == Some(Ordering::Greater),
        )),
        BinOp::GtEq => Ok(Value::Bool(matches!(
            sql_compare_values(l, r),
            Some(Ordering::Greater | Ordering::Equal)
        ))),
        BinOp::Contains => match (l, r) {
            (Value::Str(hay) | Value::Json(hay), Value::Str(needle) | Value::Json(needle)) => {
                Ok(Value::Bool(hay.contains(needle.as_str())))
            }
            _ => Ok(Value::Bool(false)),
        },
        BinOp::StartsWith => match (l, r) {
            (Value::Str(hay) | Value::Json(hay), Value::Str(prefix) | Value::Json(prefix)) => {
                Ok(Value::Bool(hay.starts_with(prefix.as_str())))
            }
            _ => Ok(Value::Bool(false)),
        },
        BinOp::Like => {
            if is_sqlite_mode() {
                let hay = strings::value_to_text(l)?;
                let pat = strings::value_to_text(r)?;
                Ok(Value::Bool(checked_like_mode(
                    &hay,
                    &pat,
                    LikeCase::AsciiInsensitive,
                )?))
            } else {
                match (l, r) {
                    (Value::Str(hay) | Value::Json(hay), Value::Str(pat) | Value::Json(pat)) => {
                        Ok(Value::Bool(checked_like(hay, pat, false)?))
                    }
                    _ => Ok(Value::Bool(false)),
                }
            }
        }
        BinOp::ILike => match (l, r) {
            (Value::Str(hay) | Value::Json(hay), Value::Str(pat) | Value::Json(pat)) => {
                Ok(Value::Bool(checked_like(hay, pat, true)?))
            }
            _ => Ok(Value::Bool(false)),
        },
        BinOp::Glob => {
            if is_sqlite_mode() {
                let hay = strings::value_to_text(l)?;
                let pat = strings::value_to_text(r)?;
                Ok(Value::Bool(strings::checked_glob(&hay, &pat)?))
            } else {
                match (l, r) {
                    (Value::Str(hay) | Value::Json(hay), Value::Str(pat) | Value::Json(pat)) => {
                        Ok(Value::Bool(strings::checked_glob(hay, pat)?))
                    }
                    _ => Ok(Value::Bool(false)),
                }
            }
        }
        BinOp::BitAnd => Ok(Value::I64(bit_int(l)? & bit_int(r)?)),
        BinOp::BitOr => Ok(Value::I64(bit_int(l)? | bit_int(r)?)),
        BinOp::Shl => {
            let a = bit_int(l)?;
            let s = bit_int(r)?;
            let out = if s >= 64 {
                0
            } else if s >= 0 {
                let shift = u32::try_from(s).unwrap_or(63);
                (a.cast_unsigned() << shift).cast_signed()
            } else if s <= -64 {
                if a < 0 { -1 } else { 0 }
            } else {
                let shift = u32::try_from(-s).unwrap_or(63);
                a >> shift
            };
            Ok(Value::I64(out))
        }
        BinOp::Shr => {
            let a = bit_int(l)?;
            let s = bit_int(r)?;
            let out = if s >= 64 {
                if a < 0 { -1 } else { 0 }
            } else if s >= 0 {
                let shift = u32::try_from(s).unwrap_or(63);
                a >> shift
            } else if s <= -64 {
                0
            } else {
                let shift = u32::try_from(-s).unwrap_or(63);
                (a.cast_unsigned() << shift).cast_signed()
            };
            Ok(Value::I64(out))
        }
        BinOp::Mod => {
            let a = bit_int(l)?;
            let b = bit_int(r)?;
            if b == 0 {
                Ok(Value::Null)
            } else if a == i64::MIN && b == -1 {
                Ok(Value::I64(0))
            } else {
                Ok(Value::I64(a % b))
            }
        }
        BinOp::Concat => {
            let ls = strings::value_to_text(l)?;
            let rs = strings::value_to_text(r)?;
            charge(ls.len().saturating_add(rs.len()), 1)?;
            let mut out = String::with_capacity(ls.len() + rs.len());
            out.push_str(&ls);
            out.push_str(&rs);
            Ok(Value::Str(out))
        }
        BinOp::FloatDiv => {
            let result = float_number(l)? / float_number(r)?;
            Ok(if result.is_finite() {
                Value::F64(result)
            } else {
                Value::Null
            })
        }
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => eval_arith(l, op, r),
        BinOp::And | BinOp::Or | BinOp::Is | BinOp::IsNot => unreachable!(),
    }
}

#[allow(clippy::cast_precision_loss)]
fn float_number(value: &Value) -> Result<f64, HpqlError> {
    match value {
        Value::Bool(b) => Ok(f64::from(u8::from(*b))),
        Value::I64(n) => Ok(*n as f64),
        Value::I32(n) => Ok(f64::from(*n)),
        Value::F64(n) => Ok(*n),
        Value::Decimal { mantissa, scale } => Ok(*mantissa as f64 / 10_f64.powi(i32::from(*scale))),
        _ => Err(HpqlError::TypeMismatch {
            expected: "numeric".into(),
            actual: "non-numeric operand".into(),
        }),
    }
}

fn eval_arith(l: &Value, op: BinOp, r: &Value) -> Result<Value, HpqlError> {
    match (l, r) {
        (Value::Bool(a), _) => eval_arith(&Value::I64(i64::from(*a)), op, r),
        (_, Value::Bool(b)) => eval_arith(l, op, &Value::I64(i64::from(*b))),
        // MySQL clients bind counters as 64-bit integers even for INT columns.
        // Widen before arithmetic. Assignment still checks the target column.
        (Value::I32(a), Value::I64(_)) => eval_arith(&Value::I64(i64::from(*a)), op, r),
        (Value::I64(_), Value::I32(b)) => eval_arith(l, op, &Value::I64(i64::from(*b))),
        (Value::F64(_), Value::I32(_) | Value::I64(_) | Value::Decimal { .. }) => {
            eval_arith(l, op, &Value::F64(float_number(r)?))
        }
        (Value::I32(_) | Value::I64(_) | Value::Decimal { .. }, Value::F64(_)) => {
            eval_arith(&Value::F64(float_number(l)?), op, r)
        }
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
        (Value::F64(a), Value::F64(b)) => {
            let res = match op {
                BinOp::Add => a + b,
                BinOp::Sub => a - b,
                BinOp::Mul => a * b,
                BinOp::Div => a / b,
                _ => 0.0,
            };
            if !res.is_finite() {
                return Err(HpqlError::Storage(
                    "floating-point overflow or division by zero".to_owned(),
                ));
            }
            Ok(Value::F64(res))
        }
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

pub(crate) fn eval_round(
    args: &[Expr],
    mut evaluate: impl FnMut(&Expr) -> Result<Value, HpqlError>,
) -> Result<Value, HpqlError> {
    let digits = match args {
        [_] => 0,
        [_, scale] => match evaluate(scale)? {
            Value::Null => return Ok(Value::Null),
            Value::I64(n) => n,
            Value::I32(n) => i64::from(n),
            Value::F64(f) if is_sqlite_mode() => {
                #[allow(clippy::cast_possible_truncation)]
                let n = f.trunc() as i64;
                n
            }
            Value::Str(s) if is_sqlite_mode() => {
                #[allow(clippy::cast_possible_truncation)]
                let n = parse_sqlite_leading_f64(&s).trunc() as i64;
                n
            }
            _ => {
                return Err(HpqlError::TypeMismatch {
                    expected: "integer precision".into(),
                    actual: "non-integer precision".into(),
                });
            }
        },
        _ => {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: "round() expects 1 or 2 arguments".into(),
            });
        }
    };
    let value = evaluate(&args[0])?;
    if is_sqlite_mode() {
        let digits = digits.max(0);
        let f = match value {
            Value::Null => return Ok(Value::Null),
            Value::F64(v) => v,
            #[allow(clippy::cast_precision_loss)]
            Value::I64(v) => v as f64,
            Value::I32(v) => f64::from(v),
            Value::Bool(b) => f64::from(u8::from(b)),
            Value::Str(ref s) | Value::Json(ref s) => parse_sqlite_leading_f64(s),
            Value::Bytes(ref b) => parse_sqlite_leading_f64(&String::from_utf8_lossy(b)),
            other => float_number(&other)?,
        };
        let exponent = i32::try_from(digits.clamp(0, 308)).unwrap_or(0);
        let scale = 10f64.powi(exponent);
        let scaled = f * scale;
        if !scaled.is_finite() {
            return Ok(Value::F64(f));
        }
        let result = scaled.round() / scale;
        return Ok(Value::F64(if result == 0.0 { 0.0 } else { result }));
    }
    match value {
        Value::Null => Ok(Value::Null),
        Value::F64(v) => {
            let exponent = i32::try_from(digits.clamp(-308, 308)).unwrap_or_default();
            let scale = 10f64.powi(exponent);
            let scaled = v * scale;
            if !scaled.is_finite() {
                return Ok(value);
            }
            let result = scaled.round() / scale;
            if !result.is_finite() {
                return Err(HpqlError::Storage("rounded number out of range".into()));
            }
            Ok(Value::F64(result))
        }
        Value::I32(_) | Value::I64(_) if digits >= 0 => Ok(value),
        _ => Err(HpqlError::TypeMismatch {
            expected: "floating point value or integer with nonnegative precision".into(),
            actual: "unsupported round() operand".into(),
        }),
    }
}

fn eval_concat<R: RowLookup + Copy>(
    args: &[Expr],
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
    if args.is_empty() {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "concat() expects at least one argument".into(),
        });
    }
    let sqlite_mode = is_sqlite_mode();
    let mut out = String::new();
    for arg in args {
        let val = eval_expr_with_lookup(arg, row, params)?;
        if matches!(val, Value::Null) {
            if sqlite_mode {
                continue;
            }
            return Ok(Value::Null);
        }
        let part = if sqlite_mode {
            strings::value_to_text(&val)?
        } else {
            match val {
                Value::Str(s) | Value::Json(s) => s,
                Value::Bool(v) => u8::from(v).to_string(),
                Value::I32(v) => v.to_string(),
                Value::I64(v) => v.to_string(),
                Value::F64(v) => v.to_string(),
                _ => {
                    return Err(HpqlError::TypeMismatch {
                        expected: "string or number".into(),
                        actual: "unsupported concat() operand".into(),
                    });
                }
            }
        };
        charge(part.len(), 1)?;
        out.push_str(&part);
    }
    Ok(Value::Str(out))
}

fn eval_conditional<R: RowLookup + Copy>(
    op: &str,
    args: &[Expr],
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
    let [first, second, third] = args else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "IF expects three arguments".into(),
        });
    };
    let value = eval_expr_with_lookup(first, row, params)?;
    if op == "if" {
        return eval_expr_with_lookup(if is_truthy(&value) { second } else { third }, row, params);
    }
    let cmp = if op == "if_eq_else_value" {
        BinOp::Eq
    } else {
        BinOp::Lt
    };
    let test = eval_expr_with_lookup(second, row, params)?;
    if is_truthy(&eval_binary_values(&value, cmp, &test)?) {
        eval_expr_with_lookup(third, row, params)
    } else {
        Ok(value)
    }
}

fn eval_between<R: RowLookup + Copy>(
    args: &[Expr],
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
    let [expr, lower, upper] = args else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "between() requires three arguments".into(),
        });
    };
    let lhs_is_col = expr_has_col_affinity(expr);
    let lhs_coll = expr_collation(expr);
    let value = eval_expr_with_lookup(expr, row, params)?;
    let lo_val = eval_expr_with_lookup(lower, row, params)?;
    let hi_val = eval_expr_with_lookup(upper, row, params)?;
    let low_nocase = lhs_coll.or_else(|| expr_collation(lower)).unwrap_or(false);
    let high_nocase = lhs_coll.or_else(|| expr_collation(upper)).unwrap_or(false);
    let low = if low_nocase && matches!(value, Value::Str(_)) && matches!(lo_val, Value::Str(_)) {
        eval_binary_values_nocase(&value, BinOp::GtEq, &lo_val)?
    } else {
        sqlite_affinity_cmp_values(
            &value,
            lhs_is_col,
            BinOp::GtEq,
            &lo_val,
            expr_has_col_affinity(lower),
        )?
    };
    let high = if high_nocase && matches!(value, Value::Str(_)) && matches!(hi_val, Value::Str(_)) {
        eval_binary_values_nocase(&value, BinOp::LtEq, &hi_val)?
    } else {
        sqlite_affinity_cmp_values(
            &value,
            lhs_is_col,
            BinOp::LtEq,
            &hi_val,
            expr_has_col_affinity(upper),
        )?
    };
    Ok(match (low, high) {
        (Value::Bool(false), _) | (_, Value::Bool(false)) => Value::Bool(false),
        (Value::Bool(true), Value::Bool(true)) => Value::Bool(true),
        _ => Value::Null,
    })
}

fn eval_time<R: RowLookup + Copy>(
    op: &str,
    args: &[Expr],
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
    let error = || HpqlError::Syntax {
        offset: 0,
        message: format!("invalid time arguments for {op}"),
    };
    if op == "hour" {
        let [arg] = args else { return Err(error()) };
        let hour = match eval_expr_with_lookup(arg, row, params)? {
            Value::Null => return Ok(Value::Null),
            Value::Timestamp(t) => t.div_euclid(3_600_000_000).rem_euclid(24),
            Value::Str(s) => {
                let t = s.rsplit([' ', 'T']).next().ok_or_else(error)?;
                let (h, _) = t.split_once(':').ok_or_else(error)?;
                h.parse::<i64>().map_err(|_| error())?
            }
            _ => return Err(error()),
        };
        return Ok(Value::I64(hour));
    }
    let [base, offset] = args else {
        return Err(error());
    };
    let t = match eval_expr_with_lookup(base, row, params)? {
        Value::Null => return Ok(Value::Null),
        Value::Timestamp(t) => t,
        _ => return Err(error()),
    };
    let seconds = match eval_expr_with_lookup(offset, row, params)? {
        Value::Null => return Ok(Value::Null),
        Value::I64(n) => n,
        Value::I32(n) => i64::from(n),
        _ => return Err(error()),
    };
    let micros = seconds.checked_mul(1_000_000).ok_or_else(error)?;
    let result = if op == "add_seconds" {
        t.checked_add(micros)
    } else {
        t.checked_sub(micros)
    };
    result.map(Value::Timestamp).ok_or_else(error)
}

fn eval_abs(value: Value) -> Result<Value, HpqlError> {
    let overflow = || HpqlError::Storage("absolute value overflow".into());
    match value {
        Value::Null => Ok(Value::Null),
        Value::I32(n) => Ok(Value::I64(i64::from(n).abs())),
        Value::I64(n) => Ok(Value::I64(n.checked_abs().ok_or_else(overflow)?)),
        Value::Decimal { mantissa, scale } => Ok(Value::Decimal {
            mantissa: mantissa.checked_abs().ok_or_else(overflow)?,
            scale,
        }),
        v => Ok(Value::F64(float_number(&v)?.abs())),
    }
}

enum SmallArgs {
    Stack([Value; 4], usize),
    Heap(Vec<Value>),
}

impl SmallArgs {
    #[inline]
    fn eval<R: RowLookup + Copy>(
        args: &[Expr],
        row: R,
        params: &Params,
    ) -> Result<Self, HpqlError> {
        if args.len() <= 4 {
            let mut arr = [Value::Null, Value::Null, Value::Null, Value::Null];
            for (slot, arg) in arr.iter_mut().zip(args) {
                *slot = eval_expr_with_lookup(arg, row, params)?;
            }
            Ok(Self::Stack(arr, args.len()))
        } else {
            let mut vec = Vec::with_capacity(args.len());
            for arg in args {
                vec.push(eval_expr_with_lookup(arg, row, params)?);
            }
            Ok(Self::Heap(vec))
        }
    }

    #[inline]
    fn as_slice(&self) -> &[Value] {
        match self {
            Self::Stack(arr, len) => &arr[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

#[allow(clippy::too_many_lines)]
fn eval_func<R: RowLookup + Copy>(
    name: &str,
    args: &[Expr],
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
    let mut stack_buf = [0u8; 32];
    let heap_lower;
    let op_str: &str = if name.is_ascii() && name.len() <= stack_buf.len() {
        for (dst, &b) in stack_buf.iter_mut().zip(name.as_bytes()) {
            *dst = b.to_ascii_lowercase();
        }
        std::str::from_utf8(&stack_buf[..name.len()]).unwrap_or("")
    } else {
        heap_lower = name.to_ascii_lowercase();
        heap_lower.as_str()
    };
    match op_str {
        op @ ("hour" | "add_seconds" | "sub_seconds") => eval_time(op, args, row, params),
        "now" => Ok(Value::Timestamp(now_micros())),
        "unix_timestamp" if args.is_empty() => Ok(Value::I64(now_micros() / 1_000_000)),
        "uuid7" => Ok(Value::Uuid(Uuid::now_v7())),
        "uuid" => Ok(Value::Uuid(Uuid::new_v4())),
        op @ ("if" | "iif" | "if_eq_else_value" | "if_lt_else_value") => {
            eval_conditional(if op == "iif" { "if" } else { op }, args, row, params)
        }
        "unary_plus" => {
            let [arg] = args else {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "unary_plus() expects 1 argument".to_owned(),
                });
            };
            eval_expr_with_lookup(arg, row, params)
        }
        "nullif" => {
            let [a, b] = args else {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "nullif() expects 2 arguments".to_owned(),
                });
            };
            let va = eval_expr_with_lookup(a, row, params)?;
            let vb = eval_expr_with_lookup(b, row, params)?;
            if !matches!(va, Value::Null) && !matches!(vb, Value::Null) {
                let nocase = expr_collation(a)
                    .or_else(|| expr_collation(b))
                    .unwrap_or(false);
                let eq = if nocase && matches!(va, Value::Str(_)) && matches!(vb, Value::Str(_)) {
                    values_equal_nocase(&va, &vb)?
                } else {
                    sqlite_affinity_values_equal(
                        &va,
                        expr_has_col_affinity(a),
                        &vb,
                        expr_has_col_affinity(b),
                    )
                };
                if eq {
                    return Ok(Value::Null);
                }
            }
            Ok(va)
        }
        op @ ("julianday" | "unixepoch" | "strftime" | "date" | "time" | "datetime") => {
            let values = SmallArgs::eval(args, row, params)?;
            datetime::evaluate(op, values.as_slice())
        }
        op @ ("json" | "json_valid" | "json_extract" | "json_arrow" | "json_arrow_text"
        | "json_type" | "json_array_length" | "json_object" | "json_array" | "json_set"
        | "json_insert" | "json_replace" | "json_remove" | "json_patch" | "json_quote") => {
            let values = SmallArgs::eval(args, row, params)?;
            json1::evaluate(op, values.as_slice())
        }
        op @ ("substring" | "substr" | "length" | "char_length" | "character_length"
        | "octet_length" | "locate" | "instr" | "trim" | "ltrim" | "rtrim" | "replace"
        | "hex" | "printf" | "randomblob" | "zeroblob" | "cast_signed" | "cast_int"
        | "cast_real" | "cast_text" | "cast_blob" | "cast_numeric") => {
            if op != "printf" && args.len() > 3 {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!("too many arguments to {op}()"),
                });
            }
            let values = SmallArgs::eval(args, row, params)?;
            strings::evaluate(op, values.as_slice())
        }
        "typeof" => {
            if args.len() != 1 {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "typeof() expects 1 argument".to_owned(),
                });
            }
            let val = eval_expr_with_lookup(&args[0], row, params)?;
            let kind = match val {
                Value::Null => "null",
                Value::Bool(_)
                | Value::I32(_)
                | Value::I64(_)
                | Value::Timestamp(_)
                | Value::Date(_) => "integer",
                Value::F64(_) | Value::Decimal { .. } => "real",
                Value::Bytes(_) => "blob",
                _ => "text",
            };
            Ok(Value::Str(kind.to_owned()))
        }
        "coalesce" | "ifnull" => {
            first_non_null(args, |arg| eval_expr_with_lookup(arg, row, params))
        }
        "char" => eval_char(args, row, params),
        "min" | "max" if args.len() >= 2 => {
            eval_scalar_min_max(name.eq_ignore_ascii_case("min"), args, row, params)
        }
        "changes" if args.is_empty() => {
            let (changes, _, _, _) = SESSION_DML_STATE.get();
            Ok(Value::I64(i64::try_from(changes).unwrap_or(i64::MAX)))
        }
        "total_changes" if args.is_empty() => {
            let (_, _, total, _) = SESSION_DML_STATE.get();
            Ok(Value::I64(i64::try_from(total).unwrap_or(i64::MAX)))
        }
        "last_insert_rowid" if args.is_empty() => {
            let (_, rowid, _, _) = SESSION_DML_STATE.get();
            Ok(Value::I64(rowid))
        }
        "raise" => eval_raise(args, row, params),
        op @ ("lower" | "upper") => {
            let arg = args.first().ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!("{op}() expects 1 argument"),
            })?;
            match eval_expr_with_lookup(arg, row, params)? {
                Value::Null => Ok(Value::Null),
                Value::Str(mut s) | Value::Json(mut s) => {
                    charge(s.len().saturating_mul(3), 1)?;
                    if s.is_ascii() {
                        if op == "lower" {
                            s.make_ascii_lowercase();
                        } else {
                            s.make_ascii_uppercase();
                        }
                        Ok(Value::Str(s))
                    } else {
                        Ok(Value::Str(if op == "lower" {
                            s.to_lowercase()
                        } else {
                            s.to_uppercase()
                        }))
                    }
                }
                other => Err(HpqlError::TypeMismatch {
                    expected: "str".to_owned(),
                    actual: format!("{other:?}"),
                }),
            }
        }
        "round" => eval_round(args, |arg| eval_expr_with_lookup(arg, row, params)),
        "abs" if args.len() == 1 => eval_abs(eval_expr_with_lookup(&args[0], row, params)?),
        "between" => eval_between(args, row, params),
        "floor" if args.len() == 1 => match eval_expr_with_lookup(&args[0], row, params)? {
            v @ (Value::I32(_) | Value::I64(_) | Value::Null) => Ok(v),
            v => Ok(Value::F64(float_number(&v)?.floor())),
        },
        "concat" => eval_concat(args, row, params),
        "crc32" => {
            let [arg] = args else {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "crc32() expects 1 argument".to_owned(),
                });
            };
            let input = eval_expr_with_lookup(arg, row, params)?;
            let bytes = match &input {
                Value::Null => return Ok(Value::Null),
                Value::Str(s) | Value::Json(s) => s.as_bytes(),
                Value::Bytes(b) => b.as_slice(),
                _ => {
                    return Err(HpqlError::TypeMismatch {
                        expected: "str or bytes".to_owned(),
                        actual: "non-string argument to crc32()".to_owned(),
                    });
                }
            };
            charge(0, 1 + bytes.len() / 64)?;
            Ok(Value::I64(i64::from(crc32fast::hash(bytes))))
        }
        "unhex" => {
            let arg = args.first().ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: "unhex() expects 1 argument".to_owned(),
            })?;
            match eval_expr_with_lookup(arg, row, params)? {
                Value::Null => Ok(Value::Null),
                Value::Str(s) => decode_hex_value(&s),
                other => Err(HpqlError::TypeMismatch {
                    expected: "hex str".to_owned(),
                    actual: format!("{other:?}"),
                }),
            }
        }
        _ => {
            let hint = hpql_core::suggest::format_did_you_mean(
                name,
                KNOWN_SCALAR_FUNCTIONS.iter().copied(),
            );
            Err(HpqlError::Syntax {
                offset: 0,
                message: format!("unknown function `{name}`{hint}"),
            })
        }
    }
}

const KNOWN_SCALAR_FUNCTIONS: &[&str] = &[
    "abs",
    "add_seconds",
    "between",
    "cast_blob",
    "cast_int",
    "cast_numeric",
    "cast_real",
    "cast_signed",
    "cast_text",
    "changes",
    "char",
    "char_length",
    "character_length",
    "coalesce",
    "concat",
    "crc32",
    "date",
    "datetime",
    "floor",
    "hex",
    "typeof",
    "hour",
    "if",
    "ifnull",
    "iif",
    "instr",
    "json",
    "json_array",
    "json_array_length",
    "json_arrow",
    "json_arrow_text",
    "json_extract",
    "json_insert",
    "json_object",
    "json_patch",
    "json_quote",
    "json_remove",
    "json_replace",
    "json_set",
    "json_type",
    "json_valid",
    "julianday",
    "last_insert_rowid",
    "length",
    "locate",
    "lower",
    "ltrim",
    "max",
    "min",
    "now",
    "nullif",
    "octet_length",
    "printf",
    "raise",
    "randomblob",
    "replace",
    "round",
    "rtrim",
    "strftime",
    "sub_seconds",
    "substr",
    "substring",
    "time",
    "total_changes",
    "trim",
    "unhex",
    "unix_timestamp",
    "unixepoch",
    "upper",
    "uuid",
    "uuid7",
    "zeroblob",
];

fn eval_char<R: RowLookup + Copy>(
    args: &[Expr],
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
    charge(args.len().saturating_mul(4), args.len().max(1))?;
    let mut out = String::with_capacity(args.len());
    for arg in args {
        let v = eval_expr_with_lookup(arg, row, params)?;
        let ch = match v {
            Value::Bool(b) => char::from(u8::from(b)),
            Value::I32(n) => u32::try_from(n)
                .ok()
                .and_then(char::from_u32)
                .unwrap_or('\u{FFFD}'),
            Value::I64(n) => u32::try_from(n)
                .ok()
                .and_then(char::from_u32)
                .unwrap_or('\u{FFFD}'),
            Value::F64(f) => {
                #[allow(clippy::cast_possible_truncation)]
                let n = f as i64;
                u32::try_from(n)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or('\u{FFFD}')
            }
            Value::Str(s) => {
                let n = s.trim().parse::<i64>().unwrap_or(0);
                u32::try_from(n)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or('\u{FFFD}')
            }
            _ => '\0',
        };
        out.push(ch);
    }
    Ok(Value::Str(out))
}

fn eval_scalar_min_max<R: RowLookup + Copy>(
    is_min: bool,
    args: &[Expr],
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
    let nocase = args.iter().find_map(expr_collation).unwrap_or(false);
    let mut best: Option<Value> = None;
    for arg in args {
        let v = eval_expr_with_lookup(arg, row, params)?;
        if matches!(v, Value::Null) {
            return Ok(Value::Null);
        }
        best = Some(match best {
            None => v,
            Some(curr) => {
                let ord = if nocase && matches!((&v, &curr), (Value::Str(_), Value::Str(_))) {
                    sql_compare_nocase(&v, &curr)?.unwrap_or(Ordering::Equal)
                } else {
                    compare_values(&v, &curr)
                };
                let take_new = if is_min {
                    ord == Ordering::Less
                } else {
                    ord == Ordering::Greater
                };
                if take_new { v } else { curr }
            }
        });
    }
    Ok(best.unwrap_or(Value::Null))
}

fn eval_raise<R: RowLookup + Copy>(
    args: &[Expr],
    row: R,
    params: &Params,
) -> Result<Value, HpqlError> {
    let action_expr = args.first().ok_or_else(|| HpqlError::Syntax {
        offset: 0,
        message: "RAISE() expects 1 or 2 arguments".to_owned(),
    })?;
    let action = match action_expr {
        Expr::Col(c) if c.qualifier.is_none() => c.name.to_ascii_uppercase(),
        Expr::Str(s) => s.to_ascii_uppercase(),
        _ => {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: "RAISE() first argument must be IGNORE, ABORT, ROLLBACK, or FAIL"
                    .to_owned(),
            });
        }
    };
    match action.as_str() {
        "IGNORE" => {
            if args.len() != 1 {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "RAISE(IGNORE) takes no message argument".to_owned(),
                });
            }
            Err(HpqlError::Storage(RAISE_IGNORE_SENTINEL.to_owned()))
        }
        "ABORT" | "ROLLBACK" | "FAIL" => {
            let msg_expr = args.get(1).ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!("RAISE({action}, message) requires an error message"),
            })?;
            let msg_val = eval_expr_with_lookup(msg_expr, row, params)?;
            let msg = match msg_val {
                Value::Str(s) | Value::Json(s) => s,
                Value::Null => String::new(),
                other => format!("{other:?}"),
            };
            let prefix = match action.as_str() {
                "ROLLBACK" => RAISE_ROLLBACK_PREFIX,
                "FAIL" => RAISE_FAIL_PREFIX,
                _ => "",
            };
            Err(HpqlError::Storage(format!(
                "{prefix}constraint failed: {msg}"
            )))
        }
        _ => Err(HpqlError::Syntax {
            offset: 0,
            message: format!("unknown RAISE() action `{action}`"),
        }),
    }
}

fn decode_hex_value(s: &str) -> Result<Value, HpqlError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(HpqlError::TypeMismatch {
            expected: "even-length hex string".to_owned(),
            actual: format!("len {}", bytes.len()),
        });
    }
    let out_len = bytes.len() / 2;
    charge(out_len, 1)?;
    let mut out = Vec::with_capacity(out_len);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| HpqlError::TypeMismatch {
            expected: "hex digit".to_owned(),
            actual: format!("{:?}", pair[0] as char),
        })?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| HpqlError::TypeMismatch {
            expected: "hex digit".to_owned(),
            actual: format!("{:?}", pair[1] as char),
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(Value::Bytes(out))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LikeCase {
    Sensitive,
    AsciiInsensitive,
    UnicodeInsensitive,
}

/// Wildcard matcher for SQL `LIKE` / `ILIKE` (`%` = any sequence, `_` = any char).
#[must_use]
pub fn sql_like_match(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    checked_like(text, pattern, case_insensitive).unwrap_or(false)
}

fn checked_like(text: &str, pattern: &str, case_insensitive: bool) -> Result<bool, HpqlError> {
    checked_like_mode(
        text,
        pattern,
        if case_insensitive {
            LikeCase::UnicodeInsensitive
        } else {
            LikeCase::Sensitive
        },
    )
}

fn checked_like_mode(text: &str, pattern: &str, mode: LikeCase) -> Result<bool, HpqlError> {
    if text.is_ascii() && pattern.is_ascii() {
        charge(text.len() + pattern.len(), 0)?;
        let tb = text.as_bytes();
        let pb = pattern.as_bytes();
        let ci = mode != LikeCase::Sensitive;
        let (mut ti, mut pi) = (0usize, 0usize);
        let mut wildcard_pat: Option<usize> = None;
        let mut match_pos = 0usize;
        while ti < tb.len() {
            charge(0, 1)?;
            if pi < pb.len() && pb[pi] == b'%' {
                wildcard_pat = Some(pi);
                pi += 1;
                match_pos = ti;
            } else if pi < pb.len()
                && (pb[pi] == b'_'
                    || if ci {
                        pb[pi].eq_ignore_ascii_case(&tb[ti])
                    } else {
                        pb[pi] == tb[ti]
                    })
            {
                ti += 1;
                pi += 1;
            } else if let Some(wp) = wildcard_pat {
                pi = wp + 1;
                match_pos += 1;
                ti = match_pos;
            } else {
                return Ok(false);
            }
        }
        while pi < pb.len() && pb[pi] == b'%' {
            pi += 1;
        }
        return Ok(pi == pb.len());
    }
    charge(
        (text.len() + pattern.len()).saturating_mul(if mode == LikeCase::Sensitive {
            4
        } else {
            8
        }),
        0,
    )?;
    let t: Vec<char> = match mode {
        LikeCase::UnicodeInsensitive => text.to_lowercase().chars().collect(),
        LikeCase::AsciiInsensitive => text.chars().map(|c| c.to_ascii_lowercase()).collect(),
        LikeCase::Sensitive => text.chars().collect(),
    };
    let p: Vec<char> = match mode {
        LikeCase::UnicodeInsensitive => pattern.to_lowercase().chars().collect(),
        LikeCase::AsciiInsensitive => pattern.chars().map(|c| c.to_ascii_lowercase()).collect(),
        LikeCase::Sensitive => pattern.chars().collect(),
    };

    let (mut text_idx, mut pat_idx) = (0usize, 0usize);
    let mut wildcard_pat: Option<usize> = None;
    let mut match_pos = 0usize;

    while text_idx < t.len() {
        charge(0, 1)?;
        if pat_idx < p.len() && p[pat_idx] == '%' {
            wildcard_pat = Some(pat_idx);
            pat_idx += 1;
            match_pos = text_idx;
        } else if pat_idx < p.len() && (p[pat_idx] == '_' || p[pat_idx] == t[text_idx]) {
            text_idx += 1;
            pat_idx += 1;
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
pub fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::I64(n) => *n != 0,
        Value::I32(n) => *n != 0,
        Value::F64(f) => *f != 0.0 && !f.is_nan(),
        Value::Decimal { mantissa, .. } => *mantissa != 0,
        Value::Str(s) | Value::Json(s) if is_sqlite_mode() => {
            let f = parse_sqlite_leading_f64(s);
            f != 0.0 && !f.is_nan()
        }
        Value::Bytes(b) if is_sqlite_mode() => {
            let s = String::from_utf8_lossy(b);
            let f = parse_sqlite_leading_f64(&s);
            f != 0.0 && !f.is_nan()
        }
        _ => false,
    }
}

const fn value_type_rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(_) | Value::I32(_) | Value::I64(_) | Value::F64(_) | Value::Decimal { .. } => 1,
        Value::Date(_) => 2,
        Value::Timestamp(_) => 3,
        Value::Str(_) => 4,
        Value::Uuid(_) => 5,
        Value::Bytes(_) => 6,
        Value::Json(_) => 7,
        Value::VecF32(_) => 8,
        Value::NestedRows(_) => 9,
        _ => 10,
    }
}

pub(crate) const fn is_numeric_value(v: &Value) -> bool {
    value_type_rank(v) == 1
}

/// Checks semantic equality between two [`Value`]s (handling numeric cross-types,
/// `Bool`/`0|1`, `Uuid`/`Str`, `Date`/`Str`, `Timestamp`/`I64|Str`, and `Decimal`/`Str`).
#[must_use]
pub fn values_equal(a: &Value, b: &Value) -> bool {
    if is_numeric_value(a) && is_numeric_value(b) {
        if matches!(a, Value::F64(f) if f.is_nan()) || matches!(b, Value::F64(f) if f.is_nan()) {
            return false;
        }
        return compare_numeric_values(a, b) == Ordering::Equal;
    }
    match (a, b) {
        (Value::Uuid(u), Value::Str(s)) | (Value::Str(s), Value::Uuid(u)) => {
            Uuid::parse_str(s).is_ok_and(|parsed| parsed == *u)
        }
        (Value::Timestamp(t), Value::I64(n)) | (Value::I64(n), Value::Timestamp(t)) => *t == *n,
        (Value::Timestamp(t), Value::I32(n)) | (Value::I32(n), Value::Timestamp(t)) => {
            *t == i64::from(*n)
        }
        (Value::Timestamp(t), Value::Str(s)) | (Value::Str(s), Value::Timestamp(t)) => {
            parse_iso_timestamp_micros(s).is_some_and(|parsed| parsed == *t)
        }
        (Value::Date(d), Value::Str(s)) | (Value::Str(s), Value::Date(d)) => {
            parse_iso_date_days(s).is_some_and(|parsed| parsed == *d)
        }
        (Value::Decimal { mantissa, scale }, Value::Str(s))
        | (Value::Str(s), Value::Decimal { mantissa, scale }) => parse_decimal_exact(s)
            .is_some_and(|(m2, s2)| decimal_cmp(*mantissa, *scale, m2, s2) == Ordering::Equal),
        (Value::Json(a), Value::Str(b)) | (Value::Str(b), Value::Json(a)) => a == b,
        _ => a == b,
    }
}

/// SQL comparison for `WHERE`, `ON`, and `HAVING` predicates.
///
/// Returns `None` when either operand is `Null`, `NaN`, or belongs to incompatible types.
#[must_use]
pub fn sql_compare_values(a: &Value, b: &Value) -> Option<Ordering> {
    if matches!(a, Value::Null) || matches!(b, Value::Null) {
        return None;
    }
    if matches!(a, Value::F64(f) if f.is_nan()) || matches!(b, Value::F64(f) if f.is_nan()) {
        return None;
    }
    match (a, b) {
        (Value::Date(x), Value::Str(s)) => parse_iso_date_days(s).map(|y| x.cmp(&y)),
        (Value::Str(s), Value::Date(y)) => parse_iso_date_days(s).map(|x| x.cmp(y)),
        (Value::Timestamp(x), Value::I64(y)) | (Value::I64(x), Value::Timestamp(y)) => {
            Some(x.cmp(y))
        }
        (Value::Timestamp(x), Value::I32(y)) => Some(x.cmp(&i64::from(*y))),
        (Value::I32(x), Value::Timestamp(y)) => Some(i64::from(*x).cmp(y)),
        (Value::Timestamp(x), Value::Str(s)) => parse_iso_timestamp_micros(s).map(|y| x.cmp(&y)),
        (Value::Str(s), Value::Timestamp(y)) => parse_iso_timestamp_micros(s).map(|x| x.cmp(y)),
        (Value::Decimal { mantissa, scale }, Value::Str(s)) => {
            parse_decimal_exact(s).map(|(m2, s2)| decimal_cmp(*mantissa, *scale, m2, s2))
        }
        (Value::Str(s), Value::Decimal { mantissa, scale }) => {
            parse_decimal_exact(s).map(|(m1, s1)| decimal_cmp(m1, s1, *mantissa, *scale))
        }
        (Value::Uuid(u), Value::Str(s)) => Uuid::parse_str(s)
            .ok()
            .map(|p| u.as_bytes().cmp(p.as_bytes())),
        (Value::Str(s), Value::Uuid(u)) => Uuid::parse_str(s)
            .ok()
            .map(|p| p.as_bytes().cmp(u.as_bytes())),
        (Value::Json(a), Value::Str(b)) | (Value::Str(a), Value::Json(b)) => Some(a.cmp(b)),
        _ if value_type_rank(a) == value_type_rank(b) => Some(compare_values(a, b)),
        _ if is_sqlite_mode() => Some(compare_values_sqlite(a, b)),
        _ => None,
    }
}

fn sqlite_type_rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(_) | Value::I32(_) | Value::I64(_) | Value::F64(_) | Value::Decimal { .. } => 1,
        Value::Date(_) => 2,
        Value::Timestamp(_) => 3,
        Value::Str(_) | Value::Json(_) => 4,
        Value::Uuid(_) => 5,
        Value::Bytes(_) => 6,
        Value::VecF32(_) => 8,
        Value::NestedRows(_) => 9,
        _ => 10,
    }
}

fn compare_values_sqlite(a: &Value, b: &Value) -> Ordering {
    let rank_ord = sqlite_type_rank(a).cmp(&sqlite_type_rank(b));
    if !rank_ord.is_eq() {
        return rank_ord;
    }
    match (a, b) {
        (Value::Json(x), Value::Str(y)) | (Value::Str(x), Value::Json(y)) => x.cmp(y),
        _ => compare_values(a, b),
    }
}

/// Strictly transitive total ordering between any two [`Value`]s for `ORDER BY`, `MIN`, and `MAX`.
#[must_use]
pub fn compare_values(a: &Value, b: &Value) -> Ordering {
    let rank_ord = value_type_rank(a).cmp(&value_type_rank(b));
    if !rank_ord.is_eq() {
        return rank_ord;
    }
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (x, y) if is_numeric_value(x) && is_numeric_value(y) => compare_numeric_values(x, y),
        (Value::Date(x), Value::Date(y)) => x.cmp(y),
        (Value::Timestamp(x), Value::Timestamp(y)) => x.cmp(y),
        (Value::Str(x), Value::Str(y)) | (Value::Json(x), Value::Json(y)) => x.cmp(y),
        (Value::Uuid(x), Value::Uuid(y)) => x.as_bytes().cmp(y.as_bytes()),
        (Value::Bytes(x), Value::Bytes(y)) => x.cmp(y),
        (Value::VecF32(x), Value::VecF32(y)) => {
            for (lx, ly) in x.iter().zip(y.iter()) {
                let ord = lx.total_cmp(ly);
                if !ord.is_eq() {
                    return ord;
                }
            }
            x.len().cmp(&y.len())
        }
        (Value::NestedRows(x), Value::NestedRows(y)) => {
            for (rx, ry) in x.iter().zip(y.iter()) {
                for (vx, vy) in rx.values.iter().zip(ry.values.iter()) {
                    let ord = compare_values(vx, vy);
                    if !ord.is_eq() {
                        return ord;
                    }
                }
                let len_ord = rx.values.len().cmp(&ry.values.len());
                if !len_ord.is_eq() {
                    return len_ord;
                }
            }
            x.len().cmp(&y.len())
        }
        _ => Ordering::Equal,
    }
}

fn as_decimal_parts(v: &Value) -> Option<(i128, u8)> {
    match v {
        Value::Bool(b) => Some((i128::from(*b), 0)),
        Value::I32(n) => Some((i128::from(*n), 0)),
        Value::I64(n) => Some((i128::from(*n), 0)),
        Value::Decimal { mantissa, scale } => Some((*mantissa, *scale)),
        _ => None,
    }
}

fn compare_numeric_values(lhs: &Value, rhs: &Value) -> Ordering {
    match (lhs, rhs) {
        (Value::F64(x), Value::F64(y)) => compare_f64_canonical(*x, *y),
        (Value::F64(f), other) => {
            let (mantissa, scale) = as_decimal_parts(other).unwrap_or((0, 0));
            compare_decimal_f64(mantissa, scale, *f).reverse()
        }
        (other, Value::F64(f)) => {
            let (mantissa, scale) = as_decimal_parts(other).unwrap_or((0, 0));
            compare_decimal_f64(mantissa, scale, *f)
        }
        _ => {
            let (m1, s1) = as_decimal_parts(lhs).unwrap_or((0, 0));
            let (m2, s2) = as_decimal_parts(rhs).unwrap_or((0, 0));
            decimal_cmp(m1, s1, m2, s2)
        }
    }
}

/// Strict weak ordering on `f64` where `-NaN < -Inf < reals < +Inf < +NaN` and `-0.0 == +0.0`.
fn compare_f64_canonical(x: f64, y: f64) -> Ordering {
    fn class(v: f64) -> i8 {
        if v.is_nan() {
            if v.is_sign_negative() { -2 } else { 2 }
        } else if v.is_infinite() {
            if v.is_sign_negative() { -1 } else { 1 }
        } else {
            0
        }
    }
    let cx = class(x);
    let cy = class(y);
    if cx != cy {
        return cx.cmp(&cy);
    }
    if cx != 0 {
        return Ordering::Equal;
    }
    if x == 0.0 && y == 0.0 {
        return Ordering::Equal;
    }
    x.partial_cmp(&y).unwrap_or(Ordering::Equal)
}

pub(crate) fn compare_decimal_f64(m: i128, s: u8, f: f64) -> Ordering {
    if f.is_nan() || f.is_infinite() {
        return if f.is_sign_negative() {
            Ordering::Greater
        } else {
            Ordering::Less
        };
    }
    if f == 0.0 {
        return m.cmp(&0);
    }
    if m == 0 {
        return if f > 0.0 {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let m_neg = m < 0;
    let f_neg = f < 0.0;
    if m_neg != f_neg {
        return if m_neg {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let mag = compare_pos_decimal_pos_f64(m.unsigned_abs(), s, f.abs());
    if m_neg { mag.reverse() } else { mag }
}

fn u256_mul_u128_u64(a: u128, b: u64) -> [u64; 4] {
    #[allow(clippy::cast_possible_truncation)]
    let a_lo = a as u64;
    let a_hi = (a >> 64) as u64;
    let p0 = u128::from(a_lo) * u128::from(b);
    let p1 = u128::from(a_hi) * u128::from(b) + (p0 >> 64);
    #[allow(clippy::cast_possible_truncation)]
    [p0 as u64, p1 as u64, (p1 >> 64) as u64, 0]
}

fn u256_msb(v: [u64; 4]) -> i32 {
    for i in (0..4).rev() {
        if v[i] != 0 {
            let bit = 63 - i32::try_from(v[i].leading_zeros()).unwrap_or(63);
            return i32::try_from(i).unwrap_or(0) * 64 + bit;
        }
    }
    -1
}

fn u256_shl(v: [u64; 4], shift: u32) -> [u64; 4] {
    let mut out = [0u64; 4];
    let word = (shift / 64) as usize;
    let bits = shift % 64;
    for (i, &limb) in v.iter().enumerate() {
        let dst = i + word;
        if dst < 4 {
            out[dst] |= limb << bits;
        }
        if bits != 0 && dst + 1 < 4 {
            out[dst + 1] |= limb >> (64 - bits);
        }
    }
    out
}

fn u256_cmp(a: [u64; 4], b: [u64; 4]) -> Ordering {
    for i in (0..4).rev() {
        let ord = a[i].cmp(&b[i]);
        if !ord.is_eq() {
            return ord;
        }
    }
    Ordering::Equal
}

fn biguint_mul_u64(limbs: &mut Vec<u64>, factor: u64) {
    let mut carry = 0_u128;
    for limb in limbs.iter_mut() {
        let prod = u128::from(*limb) * u128::from(factor) + carry;
        #[allow(clippy::cast_possible_truncation)]
        {
            *limb = prod as u64;
        }
        carry = prod >> 64;
    }
    if carry != 0 {
        #[allow(clippy::cast_possible_truncation)]
        limbs.push(carry as u64);
    }
}

fn biguint_msb(limbs: &[u64]) -> i32 {
    for (i, &w) in limbs.iter().enumerate().rev() {
        if w != 0 {
            let bit = 63 - i32::try_from(w.leading_zeros()).unwrap_or(63);
            return i32::try_from(i).unwrap_or(0) * 64 + bit;
        }
    }
    -1
}

fn biguint_shl(limbs: &[u64], shift: u32) -> Vec<u64> {
    let word = (shift / 64) as usize;
    let bits = shift % 64;
    let mut out = vec![0u64; limbs.len() + word + usize::from(bits != 0)];
    for (i, &w) in limbs.iter().enumerate() {
        out[i + word] |= w << bits;
        if bits != 0 {
            out[i + word + 1] |= w >> (64 - bits);
        }
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn biguint_cmp(a: &[u64], b: &[u64]) -> Ordering {
    let a_len = a.iter().rposition(|&w| w != 0).map_or(0, |i| i + 1);
    let b_len = b.iter().rposition(|&w| w != 0).map_or(0, |i| i + 1);
    a_len.cmp(&b_len).then_with(|| {
        for i in (0..a_len).rev() {
            let ord = a[i].cmp(&b[i]);
            if !ord.is_eq() {
                return ord;
            }
        }
        Ordering::Equal
    })
}

fn compare_pos_decimal_pos_f64(abs_m: u128, s: u8, abs_f: f64) -> Ordering {
    let bits = abs_f.to_bits();
    let raw_exp = i32::try_from((bits >> 52) & 0x7FF).unwrap_or(0);
    let raw_frac = bits & ((1_u64 << 52) - 1);
    let (sig, exp) = if raw_exp == 0 {
        (raw_frac, -1074_i32)
    } else {
        ((1_u64 << 52) | raw_frac, raw_exp - 1023 - 52)
    };
    let m_msb = 127 - i32::try_from(abs_m.leading_zeros()).unwrap_or(127);

    if s <= 38 {
        let ten_s = 10_u128.pow(u32::from(s));
        let rhs_base = u256_mul_u128_u64(ten_s, sig);
        let r_msb = u256_msb(rhs_base);
        let rhs_msb = r_msb + exp;
        if m_msb != rhs_msb {
            return m_msb.cmp(&rhs_msb);
        }
        #[allow(clippy::cast_possible_truncation)]
        let lhs_base = [abs_m as u64, (abs_m >> 64) as u64, 0, 0];
        return if exp >= 0 {
            let shift = u32::try_from(exp).unwrap_or(0);
            u256_cmp(lhs_base, u256_shl(rhs_base, shift))
        } else {
            let shift = u32::try_from(-exp).unwrap_or(0);
            u256_cmp(u256_shl(lhs_base, shift), rhs_base)
        };
    }

    // Synthetic scale > 38 fallback using exact arbitrary-precision limbs.
    let mut rhs_base = vec![sig];
    let mut remaining = usize::from(s);
    while remaining >= 19 {
        biguint_mul_u64(&mut rhs_base, 10_000_000_000_000_000_000);
        remaining -= 19;
    }
    if remaining > 0 {
        biguint_mul_u64(
            &mut rhs_base,
            10_u64.pow(u32::try_from(remaining).unwrap_or(0)),
        );
    }
    let rhs_msb = biguint_msb(&rhs_base) + exp;
    if m_msb != rhs_msb {
        return m_msb.cmp(&rhs_msb);
    }
    #[allow(clippy::cast_possible_truncation)]
    let lhs_base = [abs_m as u64, (abs_m >> 64) as u64];
    if exp >= 0 {
        let shift = u32::try_from(exp).unwrap_or(0);
        biguint_cmp(&lhs_base, &biguint_shl(&rhs_base, shift))
    } else {
        let shift = u32::try_from(-exp).unwrap_or(0);
        biguint_cmp(&biguint_shl(&lhs_base, shift), &rhs_base)
    }
}

fn width_error(column: &str, ty: &str) -> HpqlError {
    HpqlError::TypeMismatch {
        expected: format!("{ty} for `{column}`"),
        actual: "value out of range".into(),
    }
}

fn coerce_string(val: Value, col_type: &ColumnType, col_name: &str) -> Result<Value, HpqlError> {
    let val = match val {
        Value::Json(s) => Value::Str(s),
        other => other,
    };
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

fn coerce_vec_f32(v: Vec<f32>, dim: u32, col_name: &str) -> Result<Value, HpqlError> {
    if v.len() != dim as usize {
        return Err(HpqlError::TypeMismatch {
            expected: format!("vec<f32, {dim}>"),
            actual: format!("vec<f32, {}>", v.len()),
        });
    }
    if v.iter().any(|x| !x.is_finite()) {
        return Err(HpqlError::TypeMismatch {
            expected: format!("finite vec<f32, {dim}> for `{col_name}`"),
            actual: "vector contains NaN or Infinity".to_owned(),
        });
    }
    Ok(Value::VecF32(v))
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
        (ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64, Value::Bool(b)) => {
            coerce_integer(col_type, i64::from(b), col_name)
        }
        (ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64, Value::I32(v)) => {
            coerce_integer(col_type, i64::from(v), col_name)
        }
        (ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64, Value::I64(v)) => {
            coerce_integer(col_type, v, col_name)
        }
        (ColumnType::F64, Value::F64(v)) => {
            if !v.is_finite() {
                return Err(HpqlError::TypeMismatch {
                    expected: format!("finite f64 for `{col_name}`"),
                    actual: format!("{v}"),
                });
            }
            Ok(Value::F64(v))
        }
        #[allow(clippy::cast_precision_loss)]
        (ColumnType::F64, Value::I64(v)) => Ok(Value::F64(v as f64)),
        (ColumnType::F64, Value::I32(v)) => Ok(Value::F64(f64::from(v))),
        (ColumnType::Decimal { precision, scale }, v) => {
            coerce_decimal(v, *precision, *scale, col_name)
        }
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
            charge(j.len(), (j.len() / 64).max(1))?;
            serde_json::from_str::<serde::de::IgnoredAny>(&j).map_err(|_| {
                HpqlError::TypeMismatch {
                    expected: "valid json".to_owned(),
                    actual: j.clone(),
                }
            })?;
            Ok(Value::Json(j))
        }
        (ColumnType::VecF32(dim), Value::VecF32(v)) => coerce_vec_f32(v, *dim, col_name),
        (expected, actual) => Err(HpqlError::TypeMismatch {
            expected: format!("{expected:?} for `{col_name}`"),
            actual: format!("{actual:?}"),
        }),
    }
}

/// Encodes a [`Value`] into an order-preserving key byte sequence, appending into `out`.
pub fn encode_key_value_into(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.push(0x00),
        Value::Bool(b) => {
            out.push(0x01);
            out.push(u8::from(*b));
        }
        Value::I32(v) => {
            out.push(0x02);
            let bits = u32::from_be_bytes(v.to_be_bytes()) ^ 0x8000_0000;
            out.extend_from_slice(&bits.to_be_bytes());
        }
        Value::I64(v) | Value::Timestamp(v) => {
            out.push(0x03);
            let bits = u64::from_be_bytes(v.to_be_bytes()) ^ 0x8000_0000_0000_0000;
            out.extend_from_slice(&bits.to_be_bytes());
        }
        Value::F64(f) => {
            out.push(0x04);
            // Canonicalize -0.0 to +0.0 and NaN to a single quiet NaN so UNIQUE and ORDER match.
            let canon = if *f == 0.0 {
                0.0_f64
            } else if f.is_nan() {
                f64::NAN
            } else {
                *f
            };
            let bits = canon.to_bits();
            let ordered = if bits & (1_u64 << 63) != 0 {
                !bits
            } else {
                bits ^ (1_u64 << 63)
            };
            out.extend_from_slice(&ordered.to_be_bytes());
        }
        Value::Date(days) => {
            out.push(0x05);
            let bits = u32::from_be_bytes(days.to_be_bytes()) ^ 0x8000_0000;
            out.extend_from_slice(&bits.to_be_bytes());
        }
        Value::Str(s) | Value::Json(s) => {
            out.push(0x06);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Bytes(b) => {
            out.push(0x07);
            out.extend_from_slice(b);
        }
        Value::Uuid(u) => {
            out.push(0x08);
            out.extend_from_slice(u.as_bytes());
        }
        Value::Decimal { mantissa, scale } => {
            encode_decimal_key_into(*mantissa, *scale, out);
        }
        other => out.extend_from_slice(format!("{other:?}").as_bytes()),
    }
}

/// Encodes a [`Value`] into an order-preserving key byte sequence for B-tree lookups.
#[must_use]
pub fn encode_key_value(val: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    encode_key_value_into(val, &mut out);
    out
}

/// Encodes a decimal `(mantissa, scale)` into a canonical, scale-normalized,
/// strictly order-preserving byte sequence directly into `out` (zero heap allocation).
fn encode_decimal_key_into(mantissa: i128, scale: u8, out: &mut Vec<u8>) {
    if mantissa == 0 {
        out.extend_from_slice(&[0x09, 0x01]);
        return;
    }
    let neg = mantissa < 0;
    let mut abs = mantissa.unsigned_abs();
    let mut rev = [0u8; 40];
    let mut dlen = 0usize;
    while abs > 0 {
        rev[dlen] = b'0' + u8::try_from(abs % 10).unwrap_or(0);
        abs /= 10;
        dlen += 1;
    }
    // Reverse digits into forward order in stack buffer.
    let mut digits = [0u8; 40];
    for i in 0..dlen {
        digits[i] = rev[dlen - 1 - i];
    }
    let mut sig_len = dlen;
    while sig_len > 0 && digits[sig_len - 1] == b'0' {
        sig_len -= 1;
    }
    let sig = &digits[..sig_len];
    let exp = i16::try_from(dlen).unwrap_or(0) - 1 - i16::from(scale);
    let biased_exp = u16::from_be_bytes(exp.to_be_bytes()) ^ 0x8000;

    out.reserve(5 + sig.len());
    out.push(0x09);
    if neg {
        out.push(0x00);
        for b in biased_exp.to_be_bytes() {
            out.push(!b);
        }
        for &b in sig {
            out.push(!b);
        }
        out.push(0xFF);
    } else {
        out.push(0x02);
        out.extend_from_slice(&biased_exp.to_be_bytes());
        out.extend_from_slice(sig);
        out.push(0x00);
    }
}

#[inline]
fn push_escaped_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    // Fast path when no zero bytes appear (common for UTF-8 strings).
    if !bytes.contains(&0x00) {
        out.extend_from_slice(bytes);
        return;
    }
    for &byte in bytes {
        if byte == 0x00 {
            out.push(0x00);
            out.push(0xFF);
        } else {
            out.push(byte);
        }
    }
}

/// Encodes one secondary-index column value with `0x00 -> 0x00 0xFF` byte-stuffing
/// and `0x00 0x00` terminator (inverted for `DESC`), making composite keys prefix-free,
/// collision-free, and strictly order-preserving.
pub(crate) fn encode_index_component(val: &Value, order: hpql_core::SortOrder, out: &mut Vec<u8>) {
    let start = out.len();
    match val {
        Value::Null => {
            out.extend_from_slice(&[0x00, 0xFF, 0x00, 0x00]);
        }
        Value::Bool(b) => {
            if *b {
                out.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]);
            } else {
                out.extend_from_slice(&[0x01, 0x00, 0xFF, 0x00, 0x00]);
            }
        }
        Value::I32(v) => {
            let bits = u32::from_be_bytes(v.to_be_bytes()) ^ 0x8000_0000;
            out.reserve(12);
            out.push(0x02);
            push_escaped_bytes(&bits.to_be_bytes(), out);
            out.extend_from_slice(&[0x00, 0x00]);
        }
        Value::I64(v) | Value::Timestamp(v) => {
            let bits = u64::from_be_bytes(v.to_be_bytes()) ^ 0x8000_0000_0000_0000;
            out.reserve(20);
            out.push(0x03);
            push_escaped_bytes(&bits.to_be_bytes(), out);
            out.extend_from_slice(&[0x00, 0x00]);
        }
        Value::Date(days) => {
            let bits = u32::from_be_bytes(days.to_be_bytes()) ^ 0x8000_0000;
            out.reserve(12);
            out.push(0x05);
            push_escaped_bytes(&bits.to_be_bytes(), out);
            out.extend_from_slice(&[0x00, 0x00]);
        }
        Value::Str(s) | Value::Json(s) => {
            let bytes = s.as_bytes();
            out.reserve(bytes.len() + 3);
            out.push(0x06);
            push_escaped_bytes(bytes, out);
            out.extend_from_slice(&[0x00, 0x00]);
        }
        Value::Bytes(b) => {
            out.reserve(b.len() + 3);
            out.push(0x07);
            push_escaped_bytes(b, out);
            out.extend_from_slice(&[0x00, 0x00]);
        }
        Value::F64(f) => {
            let canon = if *f == 0.0 {
                0.0_f64
            } else if f.is_nan() {
                f64::NAN
            } else {
                *f
            };
            let bits = canon.to_bits();
            let ordered = if bits & (1_u64 << 63) != 0 {
                !bits
            } else {
                bits ^ (1_u64 << 63)
            };
            out.reserve(20);
            out.push(0x04);
            push_escaped_bytes(&ordered.to_be_bytes(), out);
            out.extend_from_slice(&[0x00, 0x00]);
        }
        Value::Uuid(u) => {
            out.reserve(24);
            out.push(0x08);
            push_escaped_bytes(u.as_bytes(), out);
            out.extend_from_slice(&[0x00, 0x00]);
        }
        _ => {
            let raw = encode_key_value(val);
            out.reserve(raw.len() + 4);
            push_escaped_bytes(&raw, out);
            out.extend_from_slice(&[0x00, 0x00]);
        }
    }
    if order == hpql_core::SortOrder::Desc {
        for b in &mut out[start..] {
            *b = !*b;
        }
    }
}

/// Returns `true` when `col_type` has a lossless, self-delimiting key encoding supported by
/// [`decode_key_value_typed`] and [`decode_index_component`].
#[inline]
pub(crate) fn is_decodable_index_type(col_type: &hpql_core::ColumnType) -> bool {
    use hpql_core::ColumnType;
    matches!(
        col_type,
        ColumnType::Bool
            | ColumnType::I16
            | ColumnType::I32
            | ColumnType::U32
            | ColumnType::I64
            | ColumnType::F64
            | ColumnType::Date
            | ColumnType::Timestamp
            | ColumnType::Str { .. }
            | ColumnType::Char(_)
            | ColumnType::MediumText
            | ColumnType::LongText
            | ColumnType::Bytes
            | ColumnType::VarBinary(_)
            | ColumnType::Blob
            | ColumnType::Uuid
            | ColumnType::Uuid7
    )
}

/// Decodes a key encoded by [`encode_key_value_into`] using the column's schema type.
pub(crate) fn decode_key_value_typed(
    raw: &[u8],
    col_type: &hpql_core::ColumnType,
) -> Option<Value> {
    let (&tag, payload) = raw.split_first()?;
    decode_typed_key_payload(tag, payload, col_type)
}

#[inline]
fn decode_typed_key_payload(
    tag: u8,
    payload: &[u8],
    col_type: &hpql_core::ColumnType,
) -> Option<Value> {
    match tag {
        0x00 if payload.is_empty() => Some(Value::Null),
        0x01 if payload.len() == 1 => Some(Value::Bool(payload[0] != 0)),
        0x02 if payload.len() == 4 => {
            let bits = u32::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000;
            Some(Value::I32(i32::from_be_bytes(bits.to_be_bytes())))
        }
        0x03 if payload.len() == 8 => {
            let bits = u64::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000_0000_0000;
            let v = i64::from_be_bytes(bits.to_be_bytes());
            if matches!(col_type, hpql_core::ColumnType::Timestamp) {
                Some(Value::Timestamp(v))
            } else {
                Some(Value::I64(v))
            }
        }
        0x04 if payload.len() == 8 => {
            let ordered = u64::from_be_bytes(payload.try_into().ok()?);
            let bits = if ordered & (1_u64 << 63) != 0 {
                ordered ^ (1_u64 << 63)
            } else {
                !ordered
            };
            Some(Value::F64(f64::from_bits(bits)))
        }
        0x05 if payload.len() == 4 => {
            let bits = u32::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000;
            Some(Value::Date(i32::from_be_bytes(bits.to_be_bytes())))
        }
        0x06 => std::str::from_utf8(payload)
            .ok()
            .map(|s| Value::Str(s.to_owned())),
        0x07 => Some(Value::Bytes(payload.to_vec())),
        0x08 if payload.len() == 16 => {
            let bytes: [u8; 16] = payload.try_into().ok()?;
            Some(Value::Uuid(uuid::Uuid::from_bytes(bytes)))
        }
        _ => None,
    }
}

/// Decodes one secondary-index key component encoded by [`encode_index_component`],
/// returning `(decoded_value, remaining_bytes)`.
pub(crate) fn decode_index_component<'a>(
    input: &'a [u8],
    col_type: &hpql_core::ColumnType,
    order: hpql_core::SortOrder,
) -> Option<(Value, &'a [u8])> {
    let xor = if order == hpql_core::SortOrder::Desc {
        0xFFu8
    } else {
        0x00u8
    };
    let tag = (*input.first()?) ^ xor;
    if tag == 0x00 {
        if input.len() >= 4
            && (input[1] ^ xor) == 0xFF
            && (input[2] ^ xor) == 0x00
            && (input[3] ^ xor) == 0x00
        {
            return Some((Value::Null, &input[4..]));
        }
        return None;
    }

    // Zero-scratch fast path for ASC UTF-8 strings containing no NUL byte (99.9%+ case).
    if tag == 0x06
        && xor == 0x00
        && let Some(zero_rel) = input[1..].iter().position(|&b| b == 0x00)
    {
        let term = 1 + zero_rel;
        if input.get(term + 1) == Some(&0x00) {
            let s = std::str::from_utf8(&input[1..term]).ok()?;
            return Some((Value::Str(s.to_owned()), &input[term + 2..]));
        }
    }

    // Stack-first unescaping avoids heap allocations for fixed-width types and short strings.
    let mut stack = [0u8; 64];
    let mut stack_len = 0usize;
    let mut heap: Option<Vec<u8>> = None;
    let mut pos = 1usize;
    let mut terminated = false;
    while pos < input.len() {
        let b = input[pos] ^ xor;
        if b == 0x00 {
            let next = (*input.get(pos + 1)?) ^ xor;
            if next == 0x00 {
                pos += 2;
                terminated = true;
                break;
            }
            if next == 0xFF {
                if let Some(ref mut v) = heap {
                    v.push(0x00);
                } else if stack_len < stack.len() {
                    stack[stack_len] = 0x00;
                    stack_len += 1;
                } else {
                    let mut v = Vec::with_capacity(96);
                    v.extend_from_slice(&stack);
                    v.push(0x00);
                    heap = Some(v);
                }
                pos += 2;
                continue;
            }
            return None;
        }
        if let Some(ref mut v) = heap {
            v.push(b);
        } else if stack_len < stack.len() {
            stack[stack_len] = b;
            stack_len += 1;
        } else {
            let mut v = Vec::with_capacity(96);
            v.extend_from_slice(&stack);
            v.push(b);
            heap = Some(v);
        }
        pos += 1;
    }
    if !terminated {
        return None;
    }
    let payload: &[u8] = heap.as_deref().unwrap_or(&stack[..stack_len]);
    let val = decode_typed_key_payload(tag, payload, col_type)?;
    Some((val, &input[pos..]))
}

/// Zero-copy decoded slot for a secondary-index key component, borrowing strings/bytes
/// directly from `idx_key` (fast path) or from a reusable per-scan `scratch` buffer.
#[derive(Debug, Clone, Copy)]
pub(crate) enum DecodedKeySlot {
    Null,
    Bool(bool),
    I32(i32),
    I64(i64),
    Timestamp(i64),
    Date(i32),
    F64(f64),
    Uuid(uuid::Uuid),
    /// Slice directly inside the borrowed `idx_key` (`start..end`).
    DirectStr(usize, usize),
    /// Slice directly inside the reusable `scratch` buffer (`start..end`).
    ScratchStr(usize, usize),
    /// Slice directly inside the borrowed `idx_key` (`start..end`).
    DirectBytes(usize, usize),
    /// Slice directly inside the reusable `scratch` buffer (`start..end`).
    ScratchBytes(usize, usize),
}

impl DecodedKeySlot {
    #[inline]
    pub(crate) fn as_str<'a>(&self, idx_key: &'a [u8], scratch: &'a [u8]) -> Option<&'a str> {
        match *self {
            Self::DirectStr(s, e) => std::str::from_utf8(idx_key.get(s..e)?).ok(),
            Self::ScratchStr(s, e) => std::str::from_utf8(scratch.get(s..e)?).ok(),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn as_bytes<'a>(&self, idx_key: &'a [u8], scratch: &'a [u8]) -> Option<&'a [u8]> {
        match *self {
            Self::DirectBytes(s, e) => idx_key.get(s..e),
            Self::ScratchBytes(s, e) => scratch.get(s..e),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::I64(v) | Self::Timestamp(v) => Some(v),
            Self::I32(v) | Self::Date(v) => Some(i64::from(v)),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn as_i32(&self) -> Option<i32> {
        match *self {
            Self::I32(v) | Self::Date(v) => Some(v),
            Self::I64(v) | Self::Timestamp(v) => i32::try_from(v).ok(),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::F64(f) => Some(f),
            Self::I32(v) => Some(f64::from(v)),
            #[allow(clippy::cast_precision_loss)]
            Self::I64(v) => Some(v as f64),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }

    #[inline]
    pub(crate) const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub(crate) fn to_value(self, idx_key: &[u8], scratch: &[u8]) -> Result<Value, HpqlError> {
        let err = || HpqlError::Storage("corrupt decoded index key slot".into());
        match self {
            Self::Null => Ok(Value::Null),
            Self::Bool(b) => Ok(Value::Bool(b)),
            Self::I32(v) => Ok(Value::I32(v)),
            Self::I64(v) => Ok(Value::I64(v)),
            Self::Timestamp(v) => Ok(Value::Timestamp(v)),
            Self::Date(v) => Ok(Value::Date(v)),
            Self::F64(f) => Ok(Value::F64(f)),
            Self::Uuid(u) => Ok(Value::Uuid(u)),
            Self::DirectStr(s, e) => {
                let bytes = idx_key.get(s..e).ok_or_else(err)?;
                let st = std::str::from_utf8(bytes).map_err(|_| err())?;
                Ok(Value::Str(st.to_owned()))
            }
            Self::ScratchStr(s, e) => {
                let bytes = scratch.get(s..e).ok_or_else(err)?;
                let st = std::str::from_utf8(bytes).map_err(|_| err())?;
                Ok(Value::Str(st.to_owned()))
            }
            Self::DirectBytes(s, e) => {
                Ok(Value::Bytes(idx_key.get(s..e).ok_or_else(err)?.to_vec()))
            }
            Self::ScratchBytes(s, e) => {
                Ok(Value::Bytes(scratch.get(s..e).ok_or_else(err)?.to_vec()))
            }
        }
    }
}

/// Decodes one secondary-index key component at `base_offset` inside `idx_key` with ZERO
/// per-row heap allocation (borrowing directly from `idx_key` for ASC strings/bytes without
/// NUL escapes, or appending into the reusable `scratch` buffer otherwise).
/// Returns `(slot, next_offset)`.
#[allow(clippy::too_many_lines)]
pub(crate) fn decode_index_component_slot(
    idx_key: &[u8],
    base_offset: usize,
    col_type: &hpql_core::ColumnType,
    order: hpql_core::SortOrder,
    scratch: &mut Vec<u8>,
) -> Option<(DecodedKeySlot, usize)> {
    let input = idx_key.get(base_offset..)?;
    let xor = if order == hpql_core::SortOrder::Desc {
        0xFFu8
    } else {
        0x00u8
    };
    let tag = (*input.first()?) ^ xor;
    if tag == 0x00 {
        if input.len() >= 4
            && (input[1] ^ xor) == 0xFF
            && (input[2] ^ xor) == 0x00
            && (input[3] ^ xor) == 0x00
        {
            return Some((DecodedKeySlot::Null, base_offset + 4));
        }
        return None;
    }

    // Zero-copy fast path for ASC strings & bytes containing no NUL byte (99.9%+ case).
    if (tag == 0x06 || tag == 0x07)
        && xor == 0x00
        && let Some(zero_rel) = input[1..].iter().position(|&b| b == 0x00)
    {
        let term = 1 + zero_rel;
        if input.get(term + 1) == Some(&0x00) {
            let start = base_offset + 1;
            let end = base_offset + term;
            if tag == 0x06 {
                let _ = std::str::from_utf8(&idx_key[start..end]).ok()?;
                return Some((
                    DecodedKeySlot::DirectStr(start, end),
                    base_offset + term + 2,
                ));
            }
            return Some((
                DecodedKeySlot::DirectBytes(start, end),
                base_offset + term + 2,
            ));
        }
    }

    let scratch_start = scratch.len();
    let mut pos = 1usize;
    let mut terminated = false;
    while pos < input.len() {
        let b = input[pos] ^ xor;
        if b == 0x00 {
            let next = (*input.get(pos + 1)?) ^ xor;
            if next == 0x00 {
                pos += 2;
                terminated = true;
                break;
            }
            if next == 0xFF {
                scratch.push(0x00);
                pos += 2;
                continue;
            }
            scratch.truncate(scratch_start);
            return None;
        }
        scratch.push(b);
        pos += 1;
    }
    if !terminated {
        scratch.truncate(scratch_start);
        return None;
    }
    let payload = &scratch[scratch_start..];
    let next_off = base_offset + pos;
    let slot = match tag {
        0x01 if payload.len() == 1 => {
            let b = payload[0] != 0;
            scratch.truncate(scratch_start);
            DecodedKeySlot::Bool(b)
        }
        0x02 if payload.len() == 4 => {
            let bits = u32::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000;
            scratch.truncate(scratch_start);
            DecodedKeySlot::I32(i32::from_be_bytes(bits.to_be_bytes()))
        }
        0x03 if payload.len() == 8 => {
            let bits = u64::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000_0000_0000;
            let v = i64::from_be_bytes(bits.to_be_bytes());
            scratch.truncate(scratch_start);
            if matches!(col_type, hpql_core::ColumnType::Timestamp) {
                DecodedKeySlot::Timestamp(v)
            } else {
                DecodedKeySlot::I64(v)
            }
        }
        0x04 if payload.len() == 8 => {
            let ordered = u64::from_be_bytes(payload.try_into().ok()?);
            let bits = if ordered & (1_u64 << 63) != 0 {
                ordered ^ (1_u64 << 63)
            } else {
                !ordered
            };
            scratch.truncate(scratch_start);
            DecodedKeySlot::F64(f64::from_bits(bits))
        }
        0x05 if payload.len() == 4 => {
            let bits = u32::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000;
            scratch.truncate(scratch_start);
            DecodedKeySlot::Date(i32::from_be_bytes(bits.to_be_bytes()))
        }
        0x06 => {
            let _ = std::str::from_utf8(payload).ok()?;
            DecodedKeySlot::ScratchStr(scratch_start, scratch.len())
        }
        0x07 => DecodedKeySlot::ScratchBytes(scratch_start, scratch.len()),
        0x08 if payload.len() == 16 => {
            let arr: [u8; 16] = payload.try_into().ok()?;
            scratch.truncate(scratch_start);
            DecodedKeySlot::Uuid(uuid::Uuid::from_bytes(arr))
        }
        _ => {
            scratch.truncate(scratch_start);
            return None;
        }
    };
    Some((slot, next_off))
}

fn checked_pow10_i128(exp: u8) -> Option<i128> {
    if exp > 38 {
        return None;
    }
    10_i128.checked_pow(u32::from(exp))
}

fn fits_decimal_precision(mantissa: i128, precision: u8) -> bool {
    if !(1..=38).contains(&precision) {
        return false;
    }
    mantissa.unsigned_abs() < 10_u128.pow(u32::from(precision))
}

fn decimal_overflow_err(precision: u8, scale: u8, col_name: &str, actual: String) -> HpqlError {
    HpqlError::TypeMismatch {
        expected: format!("decimal({precision},{scale}) for `{col_name}`"),
        actual,
    }
}

fn coerce_decimal(
    val: Value,
    precision: u8,
    scale: u8,
    col_name: &str,
) -> Result<Value, HpqlError> {
    if !(1..=38).contains(&precision) || scale > precision {
        return Err(HpqlError::Storage(format!(
            "invalid decimal({precision},{scale}) definition on `{col_name}`"
        )));
    }
    let scale_factor = checked_pow10_i128(scale).ok_or_else(|| {
        decimal_overflow_err(precision, scale, col_name, "scale out of range".into())
    })?;
    let mantissa = match val {
        Value::Decimal { mantissa, scale: s } => rescale_decimal_checked(mantissa, s, scale)
            .ok_or_else(|| {
                decimal_overflow_err(
                    precision,
                    scale,
                    col_name,
                    format!("decimal({mantissa}, scale={s}) out of range"),
                )
            })?,
        Value::I64(v) => i128::from(v)
            .checked_mul(scale_factor)
            .ok_or_else(|| decimal_overflow_err(precision, scale, col_name, v.to_string()))?,
        Value::I32(v) => i128::from(v)
            .checked_mul(scale_factor)
            .ok_or_else(|| decimal_overflow_err(precision, scale, col_name, v.to_string()))?,
        Value::F64(v) => {
            if !v.is_finite() {
                return Err(decimal_overflow_err(
                    precision,
                    scale,
                    col_name,
                    format!("{v}"),
                ));
            }
            let formatted = format!("{v:.prec$}", prec = usize::from(scale));
            parse_decimal_mantissa(&formatted, scale)
                .ok_or_else(|| decimal_overflow_err(precision, scale, col_name, format!("{v}")))?
        }
        Value::Str(s) => parse_decimal_mantissa(&s, scale)
            .ok_or_else(|| decimal_overflow_err(precision, scale, col_name, format!("`{s}`")))?,
        actual => {
            return Err(decimal_overflow_err(
                precision,
                scale,
                col_name,
                format!("{actual:?}"),
            ));
        }
    };
    if !fits_decimal_precision(mantissa, precision) {
        return Err(decimal_overflow_err(
            precision,
            scale,
            col_name,
            "value exceeds decimal precision".into(),
        ));
    }
    Ok(Value::Decimal { mantissa, scale })
}

pub(crate) fn decimal_cmp(m1: i128, s1: u8, m2: i128, s2: u8) -> Ordering {
    match s1.cmp(&s2) {
        Ordering::Equal => m1.cmp(&m2),
        Ordering::Less => {
            if m1 == 0 {
                return 0_i128.cmp(&m2);
            }
            let diff = s2 - s1;
            checked_pow10_i128(diff)
                .and_then(|factor| m1.checked_mul(factor))
                .map_or_else(
                    || {
                        if m1 > 0 {
                            Ordering::Greater
                        } else {
                            Ordering::Less
                        }
                    },
                    |scaled| scaled.cmp(&m2),
                )
        }
        Ordering::Greater => {
            if m2 == 0 {
                return m1.cmp(&0);
            }
            let diff = s1 - s2;
            checked_pow10_i128(diff)
                .and_then(|factor| m2.checked_mul(factor))
                .map_or_else(
                    || {
                        if m2 > 0 {
                            Ordering::Less
                        } else {
                            Ordering::Greater
                        }
                    },
                    |scaled| m1.cmp(&scaled),
                )
        }
    }
}

pub(crate) fn rescale_decimal_checked(
    mantissa: i128,
    from_scale: u8,
    to_scale: u8,
) -> Option<i128> {
    match from_scale.cmp(&to_scale) {
        Ordering::Equal => Some(mantissa),
        Ordering::Less => {
            if mantissa == 0 {
                return Some(0);
            }
            let factor = checked_pow10_i128(to_scale - from_scale)?;
            mantissa.checked_mul(factor)
        }
        Ordering::Greater => {
            let diff = from_scale - to_scale;
            match checked_pow10_i128(diff) {
                Some(factor) => Some(mantissa / factor),
                None => Some(0),
            }
        }
    }
}

fn parse_unsigned_digits_u128(s: &str) -> Option<u128> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc = 0_u128;
    for b in s.bytes() {
        acc = acc.checked_mul(10)?.checked_add(u128::from(b - b'0'))?;
    }
    Some(acc)
}

fn apply_sign_u128(mag: u128, neg: bool) -> Option<i128> {
    if neg {
        let min_mag = i128::MIN.unsigned_abs();
        if mag > min_mag {
            return None;
        }
        if mag == min_mag {
            return Some(i128::MIN);
        }
        i128::try_from(mag).ok()?.checked_neg()
    } else {
        i128::try_from(mag).ok()
    }
}

fn split_decimal_parts(raw: &str) -> Option<(bool, &str, &str)> {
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
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((neg, int_part, frac_part))
}

fn parse_decimal_exact(raw: &str) -> Option<(i128, u8)> {
    let (neg, int_part, frac_part) = split_decimal_parts(raw)?;
    let trimmed_frac = frac_part.trim_end_matches('0');
    let scale = u8::try_from(trimmed_frac.len()).ok()?;
    let scale_factor = 10_u128.checked_pow(u32::from(scale))?;
    let int_val = if int_part.is_empty() {
        0_u128
    } else {
        parse_unsigned_digits_u128(int_part)?
    };
    let frac_val = if trimmed_frac.is_empty() {
        0_u128
    } else {
        parse_unsigned_digits_u128(trimmed_frac)?
    };
    let combined = int_val.checked_mul(scale_factor)?.checked_add(frac_val)?;
    Some((apply_sign_u128(combined, neg)?, scale))
}

fn parse_decimal_mantissa(raw: &str, scale: u8) -> Option<i128> {
    let (neg, int_part, frac_part) = split_decimal_parts(raw)?;
    let scale_factor = 10_u128.checked_pow(u32::from(scale))?;
    let int_val = if int_part.is_empty() {
        0_u128
    } else {
        parse_unsigned_digits_u128(int_part)?
    };
    let sc = usize::from(scale);
    let mut frac_val = 0_u128;
    for (idx, b) in frac_part.bytes().enumerate() {
        if idx < sc {
            frac_val = frac_val
                .checked_mul(10)?
                .checked_add(u128::from(b - b'0'))?;
        }
    }
    if frac_part.len() < sc {
        let pad = u32::try_from(sc - frac_part.len()).ok()?;
        frac_val = frac_val.checked_mul(10_u128.checked_pow(pad)?)?;
    }
    let combined = int_val.checked_mul(scale_factor)?.checked_add(frac_val)?;
    apply_sign_u128(combined, neg)
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0_i64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    Some(acc)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_iso_date_prefix(bytes: &[u8]) -> Option<i32> {
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year = parse_ascii_digits(&bytes[0..4])?;
    let month = u32::try_from(parse_ascii_digits(&bytes[5..7])?).ok()?;
    let day = u32::try_from(parse_ascii_digits(&bytes[8..10])?).ok()?;
    let max_day = days_in_month(year, month);
    if max_day == 0 || !(1..=max_day).contains(&day) {
        return None;
    }
    i32::try_from(days_from_civil(year, month, day)).ok()
}

/// Parses `YYYY-MM-DD` (or a valid ISO-8601 datetime) into days since `1970-01-01`.
fn parse_iso_date_days(raw: &str) -> Option<i32> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    let days = parse_iso_date_prefix(bytes)?;
    if bytes.len() == 10 {
        return Some(days);
    }
    if matches!(bytes[10], b' ' | b'T' | b't') && parse_iso_timestamp_micros(s).is_some() {
        return Some(days);
    }
    None
}

fn parse_tz_offset_secs(rest: &[u8]) -> Option<i64> {
    if rest.is_empty() || matches!(rest, b"Z" | b"z") {
        return Some(0);
    }
    let sign = match *rest.first()? {
        b'+' => 1_i64,
        b'-' => -1_i64,
        _ => return None,
    };
    let tail = &rest[1..];
    let (h, m) = match tail.len() {
        2 => (parse_ascii_digits(tail)?, 0),
        4 => (
            parse_ascii_digits(&tail[0..2])?,
            parse_ascii_digits(&tail[2..4])?,
        ),
        5 if tail[2] == b':' => (
            parse_ascii_digits(&tail[0..2])?,
            parse_ascii_digits(&tail[3..5])?,
        ),
        _ => return None,
    };
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some(sign * (h * 3_600 + m * 60))
}

/// Parses `YYYY-MM-DD[T| ]HH:MM:SS[.ffffff][Z|±HH[:MM]]` into UTC microseconds since Unix epoch.
fn parse_iso_timestamp_micros(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if let Ok(n) = s.parse::<i64>() {
        return Some(n);
    }
    let bytes = s.as_bytes();
    let days = i64::from(parse_iso_date_prefix(bytes)?);
    if bytes.len() == 10 || (bytes.len() == 11 && matches!(bytes[10], b'Z' | b'z')) {
        return days.checked_mul(86_400_000_000);
    }
    if !matches!(bytes[10], b' ' | b'T' | b't') {
        return None;
    }
    let tb = &bytes[11..];
    if tb.len() < 8 || tb[2] != b':' || tb[5] != b':' {
        return None;
    }
    let hour = parse_ascii_digits(&tb[0..2])?;
    let min = parse_ascii_digits(&tb[3..5])?;
    let sec = parse_ascii_digits(&tb[6..8])?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }
    let mut pos = 8;
    let mut micros = 0_i64;
    if tb.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        let mut taken = 0_u32;
        while pos < tb.len() && tb[pos].is_ascii_digit() {
            if taken < 6 {
                micros = micros * 10 + i64::from(tb[pos] - b'0');
                taken += 1;
            }
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
        for _ in taken..6 {
            micros *= 10;
        }
    }
    let tz_offset_secs = parse_tz_offset_secs(&tb[pos..])?;
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)?
        .checked_sub(tz_offset_secs)?;
    total_secs.checked_mul(1_000_000)?.checked_add(micros)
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

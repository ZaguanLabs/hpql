#![forbid(unsafe_code)]

//! Ergonomic value conversion, row views, and typed `serde` deserialization for `hpql-embedded`.

use std::sync::Arc;

use hpql_core::{HpqlError, Row, Value};
use hpql_engine::StreamRow;
use serde::de::DeserializeOwned;
use serde_json::{Map, Number, Value as JsonValue};
use uuid::Uuid;

/// Converts Rust values into HPQL [`Value`] parameters.
pub trait IntoValue {
    fn into_value(self) -> Value;
}

impl IntoValue for Value {
    fn into_value(self) -> Value {
        self
    }
}

impl IntoValue for bool {
    fn into_value(self) -> Value {
        Value::Bool(self)
    }
}

impl IntoValue for i32 {
    fn into_value(self) -> Value {
        Value::I32(self)
    }
}

impl IntoValue for i64 {
    fn into_value(self) -> Value {
        Value::I64(self)
    }
}

impl IntoValue for f64 {
    fn into_value(self) -> Value {
        Value::F64(self)
    }
}

impl IntoValue for String {
    fn into_value(self) -> Value {
        Value::Str(self)
    }
}

impl IntoValue for &str {
    fn into_value(self) -> Value {
        Value::Str(self.to_owned())
    }
}

impl IntoValue for Vec<u8> {
    fn into_value(self) -> Value {
        Value::Bytes(self)
    }
}

impl IntoValue for &[u8] {
    fn into_value(self) -> Value {
        Value::Bytes(self.to_vec())
    }
}

impl IntoValue for Uuid {
    fn into_value(self) -> Value {
        Value::Uuid(self)
    }
}

impl IntoValue for Vec<f32> {
    fn into_value(self) -> Value {
        Value::VecF32(self)
    }
}

impl IntoValue for &[f32] {
    fn into_value(self) -> Value {
        Value::VecF32(self.to_vec())
    }
}

impl IntoValue for JsonValue {
    fn into_value(self) -> Value {
        Value::Json(self.to_string())
    }
}

impl IntoValue for &JsonValue {
    fn into_value(self) -> Value {
        Value::Json(self.to_string())
    }
}

impl<T: IntoValue> IntoValue for Option<T> {
    fn into_value(self) -> Value {
        self.map_or(Value::Null, IntoValue::into_value)
    }
}

/// Extracts a typed Rust value from a borrowed HPQL [`Value`].
pub trait FromValue: Sized {
    fn from_value(value: &Value) -> Result<Self, HpqlError>;

    /// Extracts a typed Rust value from an owned HPQL [`Value`], moving buffers
    /// when possible instead of cloning.
    fn from_owned_value(value: Value) -> Result<Self, HpqlError> {
        Self::from_value(&value)
    }
}

fn type_err(expected: &str, actual: &Value) -> HpqlError {
    HpqlError::TypeMismatch {
        expected: expected.to_owned(),
        actual: format!("{actual:?}"),
    }
}

impl FromValue for Value {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        Ok(value.clone())
    }

    fn from_owned_value(value: Value) -> Result<Self, HpqlError> {
        Ok(value)
    }
}

impl FromValue for bool {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        match value {
            Value::Bool(v) => Ok(*v),
            other => Err(type_err("bool", other)),
        }
    }
}

impl FromValue for i32 {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        match value {
            Value::I32(v) | Value::Date(v) => Ok(*v),
            Value::I64(v) => i32::try_from(*v).map_err(|_| type_err("i32", value)),
            other => Err(type_err("i32", other)),
        }
    }
}

impl FromValue for i64 {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        match value {
            Value::I64(v) | Value::Timestamp(v) => Ok(*v),
            Value::I32(v) | Value::Date(v) => Ok(i64::from(*v)),
            other => Err(type_err("i64", other)),
        }
    }
}

impl FromValue for f64 {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        match value {
            Value::F64(v) => Ok(*v),
            Value::I32(v) => Ok(f64::from(*v)),
            Value::I64(v) => {
                #[allow(clippy::cast_precision_loss)]
                let f = *v as f64;
                Ok(f)
            }
            other => Err(type_err("f64", other)),
        }
    }
}

impl FromValue for String {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        match value {
            Value::Str(s) | Value::Json(s) => Ok(s.clone()),
            Value::Uuid(u) => Ok(u.to_string()),
            other => Err(type_err("str", other)),
        }
    }

    fn from_owned_value(value: Value) -> Result<Self, HpqlError> {
        match value {
            Value::Str(s) | Value::Json(s) => Ok(s),
            Value::Uuid(u) => Ok(u.to_string()),
            other => Err(type_err("str", &other)),
        }
    }
}

impl FromValue for Vec<u8> {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        match value {
            Value::Bytes(b) => Ok(b.clone()),
            other => Err(type_err("bytes", other)),
        }
    }

    fn from_owned_value(value: Value) -> Result<Self, HpqlError> {
        match value {
            Value::Bytes(b) => Ok(b),
            other => Err(type_err("bytes", &other)),
        }
    }
}

impl FromValue for Uuid {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        match value {
            Value::Uuid(u) => Ok(*u),
            Value::Str(s) => Uuid::parse_str(s).map_err(|_| type_err("uuid", value)),
            other => Err(type_err("uuid", other)),
        }
    }
}

impl FromValue for Vec<f32> {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        match value {
            Value::VecF32(v) => Ok(v.clone()),
            other => Err(type_err("vec<f32>", other)),
        }
    }

    fn from_owned_value(value: Value) -> Result<Self, HpqlError> {
        match value {
            Value::VecF32(v) => Ok(v),
            other => Err(type_err("vec<f32>", &other)),
        }
    }
}

impl FromValue for JsonValue {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        Ok(value_to_json(value))
    }
}

impl<T: FromValue> FromValue for Option<T> {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        if matches!(value, Value::Null) {
            Ok(None)
        } else {
            T::from_value(value).map(Some)
        }
    }

    fn from_owned_value(value: Value) -> Result<Self, HpqlError> {
        if matches!(value, Value::Null) {
            Ok(None)
        } else {
            T::from_owned_value(value).map(Some)
        }
    }
}

fn format_decimal(mantissa: i128, scale: u8) -> String {
    if scale == 0 {
        return mantissa.to_string();
    }
    let sign = if mantissa < 0 { "-" } else { "" };
    let digits = mantissa.unsigned_abs().to_string();
    let scale_usize = usize::from(scale);
    if digits.len() <= scale_usize {
        let zeros = "0".repeat(scale_usize - digits.len());
        format!("{sign}0.{zeros}{digits}")
    } else {
        let split = digits.len() - scale_usize;
        format!("{sign}{}.{}", &digits[..split], &digits[split..])
    }
}

/// Converts an HPQL [`Value`] into a JSON representation suitable for `serde` deserialization.
#[must_use]
pub fn value_to_json(value: &Value) -> JsonValue {
    match value {
        Value::Bool(b) => JsonValue::Bool(*b),
        Value::I32(n) | Value::Date(n) => JsonValue::Number(Number::from(*n)),
        Value::I64(n) | Value::Timestamp(n) => JsonValue::Number(Number::from(*n)),
        Value::F64(f) => Number::from_f64(*f).map_or(JsonValue::Null, JsonValue::Number),
        Value::Decimal { mantissa, scale } => JsonValue::String(format_decimal(*mantissa, *scale)),
        Value::Str(s) => JsonValue::String(s.clone()),
        Value::Bytes(bytes) => JsonValue::Array(
            bytes
                .iter()
                .map(|&b| JsonValue::Number(Number::from(b)))
                .collect(),
        ),
        Value::Uuid(u) => JsonValue::String(u.to_string()),
        Value::Json(raw) => {
            serde_json::from_str(raw).unwrap_or_else(|_| JsonValue::String(raw.clone()))
        }
        Value::VecF32(vec) => JsonValue::Array(
            vec.iter()
                .map(|&v| Number::from_f64(f64::from(v)).map_or(JsonValue::Null, JsonValue::Number))
                .collect(),
        ),
        Value::NestedRows(rows) => JsonValue::Array(
            rows.iter()
                .map(|row| JsonValue::Array(row.values.iter().map(value_to_json).collect()))
                .collect(),
        ),
        Value::Null | _ => JsonValue::Null,
    }
}

#[derive(Debug, Clone, Copy)]
enum RowRefBacking<'a> {
    Values {
        columns: &'a [String],
        values: &'a [Value],
    },
    Stream(&'a StreamRow<'a>),
}

/// Borrowed view of a single row paired with its column names.
///
/// Inside `query_each*`, `RowRef` is backed directly by a zero-copy [`StreamRow`] over
/// storage block / covering-index byte slices. Use [`Self::str_col`], [`Self::i64_col`],
/// [`Self::i32_col`], [`Self::f64_col`], [`Self::bool_col`], [`Self::bytes_col`], and
/// [`Self::is_null_col`] to read columns with zero per-row heap allocations.
#[derive(Debug, Clone, Copy)]
pub struct RowRef<'a> {
    backing: RowRefBacking<'a>,
}

impl<'a> RowRef<'a> {
    pub(crate) const fn new(columns: &'a [String], values: &'a [Value]) -> Self {
        Self {
            backing: RowRefBacking::Values { columns, values },
        }
    }

    pub(crate) const fn from_stream(stream: &'a StreamRow<'a>) -> Self {
        Self {
            backing: RowRefBacking::Stream(stream),
        }
    }

    /// Column names for this result set.
    #[must_use]
    pub const fn columns(&self) -> &'a [String] {
        match self.backing {
            RowRefBacking::Values { columns, .. } => columns,
            RowRefBacking::Stream(sr) => sr.columns(),
        }
    }

    /// Number of projected columns in this row.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.columns().len()
    }

    /// Returns `true` when this row has zero projected columns.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.columns().is_empty()
    }

    /// Zero-copy borrowed UTF-8 string access for column `index` (returns `None` if `NULL` or not a string/JSON column).
    #[must_use]
    #[inline]
    pub fn str_col(&self, index: usize) -> Option<&'a str> {
        match self.backing {
            RowRefBacking::Values { values, .. } => match values.get(index)? {
                Value::Str(s) | Value::Json(s) => Some(s.as_str()),
                _ => None,
            },
            RowRefBacking::Stream(sr) => sr.str_col(index),
        }
    }

    /// Zero-copy borrowed byte-slice access for column `index` (returns `None` if `NULL` or not a bytes column).
    #[must_use]
    #[inline]
    pub fn bytes_col(&self, index: usize) -> Option<&'a [u8]> {
        match self.backing {
            RowRefBacking::Values { values, .. } => match values.get(index)? {
                Value::Bytes(b) => Some(b.as_slice()),
                _ => None,
            },
            RowRefBacking::Stream(sr) => sr.bytes_col(index),
        }
    }

    /// Zero-allocation `i64` extraction for column `index` (coerces `i32`/`Date`/`Timestamp` to `i64`).
    #[must_use]
    #[inline]
    pub fn i64_col(&self, index: usize) -> Option<i64> {
        match self.backing {
            RowRefBacking::Values { values, .. } => match values.get(index)? {
                Value::I64(n) | Value::Timestamp(n) => Some(*n),
                Value::I32(n) | Value::Date(n) => Some(i64::from(*n)),
                _ => None,
            },
            RowRefBacking::Stream(sr) => sr.i64_col(index),
        }
    }

    /// Zero-allocation `i32` extraction for column `index`.
    #[must_use]
    #[inline]
    pub fn i32_col(&self, index: usize) -> Option<i32> {
        match self.backing {
            RowRefBacking::Values { values, .. } => match values.get(index)? {
                Value::I32(n) | Value::Date(n) => Some(*n),
                Value::I64(n) | Value::Timestamp(n) => i32::try_from(*n).ok(),
                _ => None,
            },
            RowRefBacking::Stream(sr) => sr.i32_col(index),
        }
    }

    /// Zero-allocation `f64` extraction for column `index`.
    #[must_use]
    #[inline]
    pub fn f64_col(&self, index: usize) -> Option<f64> {
        match self.backing {
            RowRefBacking::Values { values, .. } => match values.get(index)? {
                Value::F64(f) => Some(*f),
                Value::I32(n) => Some(f64::from(*n)),
                #[allow(clippy::cast_precision_loss)]
                Value::I64(n) => Some(*n as f64),
                _ => None,
            },
            RowRefBacking::Stream(sr) => sr.f64_col(index),
        }
    }

    /// Zero-allocation `bool` extraction for column `index`.
    #[must_use]
    #[inline]
    pub fn bool_col(&self, index: usize) -> Option<bool> {
        match self.backing {
            RowRefBacking::Values { values, .. } => match values.get(index)? {
                Value::Bool(b) => Some(*b),
                _ => None,
            },
            RowRefBacking::Stream(sr) => sr.bool_col(index),
        }
    }

    /// Zero-allocation `NULL` check for column `index`.
    #[must_use]
    #[inline]
    pub fn is_null_col(&self, index: usize) -> bool {
        match self.backing {
            RowRefBacking::Values { values, .. } => {
                values.get(index).is_none_or(|v| matches!(v, Value::Null))
            }
            RowRefBacking::Stream(sr) => sr.is_null_col(index),
        }
    }

    /// Raw typed values in column order (lazily materialized if backed by a zero-copy stream).
    #[must_use]
    pub fn values(&self) -> &'a [Value] {
        match self.backing {
            RowRefBacking::Values { values, .. } => values,
            RowRefBacking::Stream(sr) => sr.values(),
        }
    }

    /// Returns the raw [`Value`] for `column`, if present.
    #[must_use]
    pub fn value(&self, column: &str) -> Option<&'a Value> {
        let idx = self.columns().iter().position(|c| c == column)?;
        self.values().get(idx)
    }

    /// Extracts a typed value by column name.
    pub fn get<T: FromValue>(&self, column: &str) -> Result<T, HpqlError> {
        let idx = self
            .columns()
            .iter()
            .position(|c| c == column)
            .ok_or_else(|| {
                HpqlError::Storage(format!("column `{column}` not found in result set"))
            })?;
        self.get_at(idx)
    }

    /// Extracts a typed value by 0-based column index.
    pub fn get_at<T: FromValue>(&self, index: usize) -> Result<T, HpqlError> {
        match self.backing {
            RowRefBacking::Values { values, .. } => {
                let val = values.get(index).ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "column index {index} out of bounds (len {})",
                        values.len()
                    ))
                })?;
                T::from_value(val)
            }
            RowRefBacking::Stream(sr) => {
                if let Some(vals) = sr.materialized() {
                    let val = vals.get(index).ok_or_else(|| {
                        HpqlError::Storage(format!(
                            "column index {index} out of bounds (len {})",
                            vals.len()
                        ))
                    })?;
                    return T::from_value(val);
                }
                let val = sr.decode_col(index)?;
                T::from_owned_value(val)
            }
        }
    }

    /// Converts this row into a JSON object keyed by column name.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let cols = self.columns();
        let vals = self.values();
        let mut obj = Map::with_capacity(cols.len());
        for (col, val) in cols.iter().zip(vals.iter()) {
            obj.insert(col.clone(), value_to_json(val));
        }
        JsonValue::Object(obj)
    }

    /// Deserializes this row into any `serde::Deserialize` struct.
    pub fn deserialize<T: DeserializeOwned>(&self) -> Result<T, HpqlError> {
        serde_json::from_value(self.to_json()).map_err(|e| HpqlError::TypeMismatch {
            expected: std::any::type_name::<T>().to_owned(),
            actual: e.to_string(),
        })
    }
}

/// Tabular query result returned by [`crate::Database::query`].
#[derive(Debug, Clone, PartialEq)]
pub struct Rows {
    columns: Arc<[String]>,
    items: Vec<Row>,
    next_cursor: Option<String>,
    affected: u64,
    last_insert_id: Option<i64>,
}

impl Rows {
    pub(crate) fn new(
        columns: Vec<String>,
        items: Vec<Row>,
        next_cursor: Option<String>,
        affected: u64,
        last_insert_id: Option<i64>,
    ) -> Self {
        Self {
            columns: Arc::from(columns),
            items,
            next_cursor,
            affected,
            last_insert_id,
        }
    }

    pub(crate) const fn new_shared(
        columns: Arc<[String]>,
        items: Vec<Row>,
        next_cursor: Option<String>,
        affected: u64,
        last_insert_id: Option<i64>,
    ) -> Self {
        Self {
            columns,
            items,
            next_cursor,
            affected,
            last_insert_id,
        }
    }

    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[must_use]
    pub fn next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }

    #[must_use]
    pub const fn affected(&self) -> u64 {
        self.affected
    }

    /// Normalizes row values for `SQLite`-SQL mode: converts `Bool` to `0`/`1` and `Json`
    /// strings to plain `Str` values.
    pub(crate) fn normalize_sqlite_values(&mut self) {
        for row in &mut self.items {
            for val in &mut row.values {
                match val {
                    Value::Bool(b) => *val = Value::I64(i64::from(*b)),
                    Value::Json(s) => *val = Value::Str(std::mem::take(s)),
                    _ => {}
                }
            }
        }
    }

    #[must_use]
    pub const fn last_insert_id(&self) -> Option<i64> {
        self.last_insert_id
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<RowRef<'_>> {
        self.items
            .get(index)
            .map(|row| RowRef::new(&self.columns, &row.values))
    }

    #[must_use]
    pub fn first(&self) -> Option<RowRef<'_>> {
        self.get(0)
    }

    /// Iterates over borrowed [`RowRef`] views.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = RowRef<'_>> {
        self.items
            .iter()
            .map(|row| RowRef::new(&self.columns, &row.values))
    }

    /// Deserializes every row into `T`.
    pub fn into_typed<T: DeserializeOwned>(self) -> Result<Vec<T>, HpqlError> {
        self.iter().map(|r| r.deserialize::<T>()).collect()
    }

    /// Deserializes the first row into `T`, or returns `Ok(None)` if empty.
    pub fn first_typed<T: DeserializeOwned>(&self) -> Result<Option<T>, HpqlError> {
        self.first().map(|r| r.deserialize::<T>()).transpose()
    }

    /// Consumes this result set and returns the raw `(columns, rows)` pair.
    #[must_use]
    pub fn into_raw(self) -> (Vec<String>, Vec<Row>) {
        (self.columns.to_vec(), self.items)
    }
}

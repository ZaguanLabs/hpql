#![forbid(unsafe_code)]

//! Ergonomic value conversion, row views, and typed `serde` deserialization for `hpql-embedded`.

use std::sync::Arc;

use hpql_core::{HpqlError, Row, Value};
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

impl<T: IntoValue> IntoValue for Option<T> {
    fn into_value(self) -> Value {
        self.map_or(Value::Null, IntoValue::into_value)
    }
}

/// Extracts a typed Rust value from a borrowed HPQL [`Value`].
pub trait FromValue: Sized {
    fn from_value(value: &Value) -> Result<Self, HpqlError>;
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
}

impl FromValue for Vec<u8> {
    fn from_value(value: &Value) -> Result<Self, HpqlError> {
        match value {
            Value::Bytes(b) => Ok(b.clone()),
            other => Err(type_err("bytes", other)),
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

/// Borrowed view of a single row paired with its column names.
#[derive(Debug, Clone, Copy)]
pub struct RowRef<'a> {
    columns: &'a [String],
    values: &'a [Value],
}

impl<'a> RowRef<'a> {
    pub(crate) fn new(columns: &'a [String], values: &'a [Value]) -> Self {
        Self { columns, values }
    }

    /// Column names for this result set.
    #[must_use]
    pub fn columns(&self) -> &'a [String] {
        self.columns
    }

    /// Raw typed values in column order.
    #[must_use]
    pub fn values(&self) -> &'a [Value] {
        self.values
    }

    /// Returns the raw [`Value`] for `column`, if present.
    #[must_use]
    pub fn value(&self, column: &str) -> Option<&'a Value> {
        let idx = self.columns.iter().position(|c| c == column)?;
        self.values.get(idx)
    }

    /// Extracts a typed value by column name.
    pub fn get<T: FromValue>(&self, column: &str) -> Result<T, HpqlError> {
        let val = self.value(column).ok_or_else(|| {
            HpqlError::Storage(format!("column `{column}` not found in result set"))
        })?;
        T::from_value(val)
    }

    /// Extracts a typed value by 0-based column index.
    pub fn get_at<T: FromValue>(&self, index: usize) -> Result<T, HpqlError> {
        let val = self.values.get(index).ok_or_else(|| {
            HpqlError::Storage(format!(
                "column index {index} out of bounds (len {})",
                self.values.len()
            ))
        })?;
        T::from_value(val)
    }

    /// Converts this row into a JSON object keyed by column name.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut obj = Map::with_capacity(self.columns.len());
        for (col, val) in self.columns.iter().zip(self.values.iter()) {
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

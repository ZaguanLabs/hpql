#![forbid(unsafe_code)]

//! Core domain types, schema definitions, values, and error taxonomy for `hpql`.

pub mod budget;
pub mod search;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Top-level error type shared across `hpql` library crates.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HpqlError {
    #[error("invalid identifier: {0}")]
    InvalidIdentifier(String),

    #[error("type mismatch: expected {expected}, got {actual}")]
    TypeMismatch { expected: String, actual: String },

    #[error("syntax error at byte {offset}: {message}")]
    Syntax { offset: usize, message: String },

    #[error("unindexed query rejected in strict mode on table `{table}` (hint: {hint})")]
    UnindexedQuery { table: String, hint: String },

    #[error("authentication failed")]
    AuthFailed,

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("resnapshot required: cursor is stale, foreign or unavailable")]
    Resnapshot,

    #[error("transaction conflict, retry the transaction")]
    TransactionConflict,

    #[error("transaction state error: {0}")]
    TransactionState(&'static str),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("corrupt database: {0}")]
    Corrupt(String),

    #[error("{0}")]
    ResourceLimit(String),

    #[error("wire protocol error: {0}")]
    Wire(String),
}

impl HpqlError {
    /// Distinguish quota exhaustion from admission failures. Only the former
    /// can be addressed by making a smaller read on the same connection.
    pub fn limit_kind(&self) -> Option<&'static str> {
        match self {
            Self::ResourceLimit(reason) => Some(budget::limit_kind(reason)),
            _ => None,
        }
    }
}

/// Supported column data types in HPQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ColumnType {
    Bool,
    I32,
    I64,
    F64,
    Decimal { precision: u8, scale: u8 },
    Str { max_len: Option<u32> },
    Bytes,
    Uuid,
    Uuid7,
    Timestamp,
    Date,
    Enum(Vec<String>),
    Json,
    VecF32(u32),
    VecF16(u32),
    // Append only. Legacy archives encode these discriminants positionally.
    I16,
    U32,
    Char(u8),
    VarBinary(u16),
    Blob,
    MediumText,
    LongText,
}

/// Distance metric for native HNSW vector indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum VectorMetric {
    Cosine,
    L2,
    Dot,
}

/// Referential integrity action for foreign keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FkAction {
    Restrict,
    Cascade,
    SetNull,
}

/// Foreign key reference attached to a column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeyDef {
    pub target_table: String,
    pub target_column: String,
    pub on_delete: FkAction,
    pub on_update: FkAction,
}

/// A constant schema default. Expressions are never evaluated on behalf
/// of another session when inserting rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColumnDefault {
    Null,
    Bool { value: bool, uppercase: bool },
    Integer(i64),
    Text(String),
}

impl ColumnDefault {
    /// Preserve the case used by schema introspection clients. Quote strings
    /// so the text 'NULL' is distinct from a declared SQL NULL.
    pub fn literal(&self) -> String {
        match self {
            Self::Null => "NULL".into(),
            Self::Bool {
                value,
                uppercase: true,
            } => value.to_string().to_ascii_uppercase(),
            Self::Bool { value, .. } => value.to_string(),
            Self::Integer(n) => n.to_string(),
            Self::Text(s) => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "''")),
        }
    }

    pub fn value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool { value, .. } => Value::Bool(*value),
            Self::Integer(n) => Value::I64(*n),
            Self::Text(s) => Value::Str(s.clone()),
        }
    }
}

/// Column definition within a table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ColumnDef {
    pub name: String,
    pub col_type: ColumnType,
    pub nullable: bool,
    pub primary_key: bool,
    #[serde(default)]
    pub auto_increment: bool,
    pub unique: bool,
    pub foreign_key: Option<ForeignKeyDef>,
    #[serde(default)]
    pub default_value: Option<ColumnDefault>,
}

/// Secondary B-tree index definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexDef {
    pub name: String,
    pub columns: Vec<(String, SortOrder)>,
    pub unique: bool,
    /// Optional non-key covering columns stored inline in the index value (`INCLUDE (...)`).
    #[serde(default)]
    pub include: Vec<String>,
    /// Optional partial-index filter predicate (`WHERE ...`) stored as HPQL expression text.
    #[serde(default)]
    pub where_sql: Option<String>,
}

/// Native vector index definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorIndexDef {
    pub name: String,
    pub column: String,
    pub metric: VectorMetric,
}

/// Persistent code-aware full-text (BM25F) index definition.
///
/// Weights are stored in tenths (`10` = weight `1.0`, `80` = weight `8.0`) to keep `Eq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FulltextIndexDef {
    pub name: String,
    pub columns: Vec<(String, u16)>,
}

/// Index / query sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortOrder {
    Asc,
    Desc,
}

/// Full table schema definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDef {
    pub name: String,
    pub columns: Vec<ColumnDef>,
    pub indexes: Vec<IndexDef>,
    pub vector_indexes: Vec<VectorIndexDef>,
    #[serde(default)]
    pub fulltext_indexes: Vec<FulltextIndexDef>,
    pub ttl_column: Option<String>,
}

/// A single row of typed HPQL values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub values: Vec<Value>,
}

/// Runtime typed value in HPQL queries, parameters, and result sets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Value {
    Null,
    Bool(bool),
    I32(i32),
    I64(i64),
    F64(f64),
    Decimal {
        mantissa: i128,
        scale: u8,
    },
    Str(String),
    Bytes(Vec<u8>),
    Uuid(Uuid),
    /// UTC microseconds since Unix epoch.
    Timestamp(i64),
    /// Days since `1970-01-01`.
    Date(i32),
    Json(String),
    VecF32(Vec<f32>),
    /// Tree-structured child rows for nested FK queries.
    NestedRows(Vec<Row>),
}

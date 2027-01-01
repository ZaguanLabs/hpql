#![forbid(unsafe_code)]

//! Core domain types, schema definitions, values, and error taxonomy for `hpql`.

pub mod budget;
pub mod observe;
pub mod search;
pub mod suggest;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Top-level error type shared across `hpql` library crates.
fn format_storage_error(msg: &str) -> std::borrow::Cow<'_, str> {
    if msg.starts_with("UNIQUE constraint failed:") {
        std::borrow::Cow::Borrowed(msg)
    } else {
        std::borrow::Cow::Owned(format!("storage error: {msg}"))
    }
}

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

    #[error("commit outcome unknown: {0}")]
    CommitOutcomeUnknown(String),

    #[error("transaction state error: {0}")]
    TransactionState(&'static str),

    #[error("{}", format_storage_error(.0))]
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
    NoAction,
}

/// Foreign key reference attached to a column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeyDef {
    pub target_table: String,
    pub target_column: String,
    pub on_delete: FkAction,
    pub on_update: FkAction,
}

/// A schema column default (constant literal, SQL current date/time, or deterministic scalar expression).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColumnDefault {
    Null,
    Bool { value: bool, uppercase: bool },
    Integer(i64),
    Text(String),
    CurrentTimestamp,
    CurrentDate,
    CurrentTime,
    Expr(String),
}

fn utc_now_ymdhms() -> (i32, u32, u32, u32, u32, u32) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hh = u32::try_from(rem / 3600).unwrap_or(0);
    let mm = u32::try_from((rem % 3600) / 60).unwrap_or(0);
    let ss = u32::try_from(rem % 60).unwrap_or(0);
    // Howard Hinnant civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (
        i32::try_from(year).unwrap_or(1970),
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
        hh,
        mm,
        ss,
    )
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
            Self::CurrentTimestamp => "CURRENT_TIMESTAMP".into(),
            Self::CurrentDate => "CURRENT_DATE".into(),
            Self::CurrentTime => "CURRENT_TIME".into(),
            Self::Expr(expr) => format!("({expr})"),
        }
    }

    pub fn value(&self) -> Value {
        match self {
            Self::Null | Self::Expr(_) => Value::Null,
            Self::Bool { value, .. } => Value::Bool(*value),
            Self::Integer(n) => Value::I64(*n),
            Self::Text(s) => Value::Str(s.clone()),
            Self::CurrentTimestamp => {
                let (y, m, d, hh, mm, ss) = utc_now_ymdhms();
                Value::Str(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}"))
            }
            Self::CurrentDate => {
                let (y, m, d, _, _, _) = utc_now_ymdhms();
                Value::Str(format!("{y:04}-{m:02}-{d:02}"))
            }
            Self::CurrentTime => {
                let (_, _, _, hh, mm, ss) = utc_now_ymdhms();
                Value::Str(format!("{hh:02}:{mm:02}:{ss:02}"))
            }
        }
    }
}

/// Name of the internal hidden monotonic rowid column synthesized for non-integer PK tables.
pub const HIDDEN_ROWID_COLUMN: &str = "__hpql_rowid";

/// Returns `true` when `name` is one of `SQLite`'s implicit rowid aliases
/// (`rowid`, `_rowid_`, or `oid`, ASCII case-insensitive).
#[must_use]
pub fn is_rowid_alias(name: &str) -> bool {
    name.eq_ignore_ascii_case("rowid")
        || name.eq_ignore_ascii_case("_rowid_")
        || name.eq_ignore_ascii_case("oid")
}

/// Storage mode for a `GENERATED ALWAYS AS (expr)` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub enum GeneratedStorage {
    /// Recomputed dynamically on read; persisted as `NULL` in the row slot.
    #[default]
    Virtual,
    /// Materialized and persisted on write (`PUT`, `UPDATE`, `ALTER TABLE`).
    Stored,
}

/// Generated / computed column definition persisted on [`ColumnDef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedColumnDef {
    pub expr_sql: String,
    #[serde(default)]
    pub storage: GeneratedStorage,
}

/// Table- or column-level `CHECK (expr)` validation constraint persisted on [`TableDef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckConstraintDef {
    #[serde(default)]
    pub name: Option<String>,
    pub expr_sql: String,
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
    /// When `true`, the column is hidden from `SELECT *`, `PRAGMA table_info`,
    /// `SHOW COLUMNS`, and positional `INSERT` column expansion (used for `SQLite`'s
    /// internal monotonic `rowid` on non-integer primary key tables).
    #[serde(default)]
    pub hidden: bool,
    pub foreign_key: Option<ForeignKeyDef>,
    #[serde(default)]
    pub default_value: Option<ColumnDefault>,
    /// Optional `GENERATED ALWAYS AS (expr) [STORED | VIRTUAL]` definition.
    #[serde(default)]
    pub generated: Option<GeneratedColumnDef>,
    /// When `true`, the column was declared with `COLLATE NOCASE`.
    #[serde(default)]
    pub collate_nocase: bool,
}

impl ColumnDef {
    /// Returns `true` if this column is computed (`GENERATED ALWAYS AS (...)`).
    #[must_use]
    pub const fn is_generated(&self) -> bool {
        self.generated.is_some()
    }

    /// Returns `true` if this column is a `VIRTUAL` generated column.
    #[must_use]
    pub const fn is_virtual_generated(&self) -> bool {
        matches!(
            self.generated,
            Some(GeneratedColumnDef {
                storage: GeneratedStorage::Virtual,
                ..
            })
        )
    }

    /// Returns `true` if this column is a `STORED` generated column.
    #[must_use]
    pub const fn is_stored_generated(&self) -> bool {
        matches!(
            self.generated,
            Some(GeneratedColumnDef {
                storage: GeneratedStorage::Stored,
                ..
            })
        )
    }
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
    /// Optional parallel list of expression SQL strings for functional/expression index keys.
    /// Empty on plain-column or legacy indexes; when `key_exprs.get(i)` is `Some(Some(sql))`,
    /// key slot `i` is evaluated from `sql` rather than reading a raw table column.
    #[serde(default)]
    pub key_exprs: Vec<Option<String>>,
}

impl IndexDef {
    /// Returns `true` when at least one key slot in this index is a functional expression.
    #[must_use]
    pub fn has_expr_keys(&self) -> bool {
        self.key_exprs.iter().any(Option::is_some)
    }

    /// Returns the expression SQL text for key slot `i`, or `None` if slot `i` is a plain column.
    #[must_use]
    pub fn key_expr_at(&self, i: usize) -> Option<&str> {
        self.key_exprs.get(i).and_then(Option::as_deref)
    }
}

/// Native vector index definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorIndexDef {
    pub name: String,
    pub column: String,
    pub metric: VectorMetric,
}

/// Tokenizer used by a persistent `FULLTEXT INDEX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FulltextTokenizer {
    /// Code-aware identifier/word tokenizer (`camelCase`, `PascalCase`, `snake_case`, Unicode alphanumerics).
    #[default]
    Code,
    /// Case- and diacritic-folded 3-character sliding-window trigram tokenizer for substring search.
    Trigram,
    /// Hybrid CJK bigram + Latin/code tokenizer matching Chinese, Japanese, and Korean without whitespace.
    UnicodeCjk,
}

/// Persistent full-text (BM25F) index definition.
///
/// Weights are stored in tenths (`10` = weight `1.0`, `80` = weight `8.0`) to keep `Eq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FulltextIndexDef {
    pub name: String,
    pub columns: Vec<(String, u16)>,
    #[serde(default)]
    pub tokenizer: FulltextTokenizer,
}

/// Index / query sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortOrder {
    Asc,
    Desc,
}

/// Trigger firing timing relative to the triggering DML event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TriggerTiming {
    After,
    Before,
}

/// Trigger DML event kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TriggerEvent {
    Insert,
    Update { columns: Option<Vec<String>> },
    Delete,
}

/// Transactional trigger definition persisted on [`TableDef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerDef {
    pub name: String,
    pub table: String,
    pub timing: TriggerTiming,
    pub event: TriggerEvent,
    #[serde(default)]
    pub when_expr: Option<String>,
    pub body_statements: Vec<String>,
}

/// Full table schema definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDef {
    pub name: String,
    pub columns: Vec<ColumnDef>,
    /// Ordered primary key column names (supports both single-column and composite PKs).
    /// When empty (e.g. legacy catalog records), falls back to columns with `primary_key == true`.
    #[serde(default)]
    pub primary_key_columns: Vec<String>,
    pub indexes: Vec<IndexDef>,
    pub vector_indexes: Vec<VectorIndexDef>,
    #[serde(default)]
    pub fulltext_indexes: Vec<FulltextIndexDef>,
    pub ttl_column: Option<String>,
    #[serde(default)]
    pub triggers: Vec<TriggerDef>,
    #[serde(default)]
    pub check_constraints: Vec<CheckConstraintDef>,
    /// When `true`, this table was declared `WITHOUT ROWID` and has no implicit rowid alias.
    #[serde(default)]
    pub without_rowid: bool,
    /// When `true`, this table was created as `TEMP` / `TEMPORARY` and is automatically
    /// purged on clean close (and on startup after crash recovery) and excluded from snapshots.
    #[serde(default)]
    pub temporary: bool,
}

impl TableDef {
    /// Returns `true` if any column in this table is a generated column.
    #[must_use]
    pub fn has_generated_columns(&self) -> bool {
        self.columns.iter().any(ColumnDef::is_generated)
    }

    /// Returns `true` if any column in this table is a `VIRTUAL` generated column.
    #[must_use]
    pub fn has_virtual_generated_columns(&self) -> bool {
        self.columns.iter().any(ColumnDef::is_virtual_generated)
    }

    /// Returns `true` if this table defines any `CHECK (...)` constraints.
    #[must_use]
    pub fn has_check_constraints(&self) -> bool {
        !self.check_constraints.is_empty()
    }
    /// Returns the ordered primary key column names for this table.
    #[must_use]
    pub fn pk_column_names(&self) -> Vec<&str> {
        if !self.primary_key_columns.is_empty() {
            return self
                .primary_key_columns
                .iter()
                .map(String::as_str)
                .collect();
        }
        self.columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.as_str())
            .collect()
    }

    /// Returns the ordered column indices of the primary key in `self.columns`.
    #[must_use]
    pub fn pk_col_indices(&self) -> Vec<usize> {
        if !self.primary_key_columns.is_empty() {
            return self
                .primary_key_columns
                .iter()
                .filter_map(|name| self.columns.iter().position(|c| &c.name == name))
                .collect();
        }
        self.columns
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.primary_key.then_some(i))
            .collect()
    }

    /// Returns `true` when this table has a multi-column composite primary key.
    #[must_use]
    pub fn is_composite_pk(&self) -> bool {
        if self.primary_key_columns.is_empty() {
            self.columns.iter().filter(|c| c.primary_key).count() > 1
        } else {
            self.primary_key_columns.len() > 1
        }
    }

    /// Returns the internal hidden monotonic `rowid` column if this table defines one.
    #[must_use]
    pub fn hidden_rowid_col(&self) -> Option<&ColumnDef> {
        self.columns
            .iter()
            .find(|c| c.hidden && c.name == HIDDEN_ROWID_COLUMN)
    }

    /// Returns the positional index of the internal hidden monotonic `rowid` column, if present.
    #[must_use]
    pub fn hidden_rowid_col_index(&self) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.hidden && c.name == HIDDEN_ROWID_COLUMN)
    }

    /// Returns the backing column name for `SQLite`'s implicit `rowid` pseudo-column
    /// (either `__hpql_rowid` or a single-column integer primary key), or `None` when
    /// the table has no integer rowid backing (e.g. `WITHOUT ROWID` or legacy table).
    #[must_use]
    pub fn rowid_column_name(&self) -> Option<&str> {
        if self.without_rowid {
            return None;
        }
        if let Some(h) = self.hidden_rowid_col() {
            return Some(h.name.as_str());
        }
        if !self.is_composite_pk() {
            let pk_idx = self.pk_col_indices();
            if let [idx] = pk_idx.as_slice()
                && let Some(pk) = self.columns.get(*idx)
                && matches!(
                    pk.col_type,
                    ColumnType::I16 | ColumnType::I32 | ColumnType::I64 | ColumnType::U32
                )
            {
                return Some(pk.name.as_str());
            }
        }
        None
    }

    /// Resolves a column name to its canonical backing column name in `self.columns`,
    /// mapping `SQLite` rowid aliases (`rowid`, `_rowid_`, `oid`) to the backing column
    /// when not shadowed by a user-defined column.
    #[must_use]
    pub fn resolve_column_name(&self, name: &str) -> Option<&str> {
        if let Some(c) = self.columns.iter().find(|c| c.name == name) {
            return Some(c.name.as_str());
        }
        if let Some(c) = self
            .columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
        {
            return Some(c.name.as_str());
        }
        if is_rowid_alias(name) {
            return self.rowid_column_name();
        }
        None
    }

    /// Resolves a column name to its positional index in `self.columns`, mapping
    /// `SQLite` rowid aliases (`rowid`, `_rowid_`, `oid`) when not shadowed.
    #[must_use]
    pub fn resolve_column_index(&self, name: &str) -> Option<usize> {
        if let Some(idx) = self.columns.iter().position(|c| c.name == name) {
            return Some(idx);
        }
        if let Some(idx) = self
            .columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
        {
            return Some(idx);
        }
        if is_rowid_alias(name)
            && let Some(real) = self.rowid_column_name()
        {
            return self.columns.iter().position(|c| c.name == real);
        }
        None
    }
}

/// Maximum recursion depth permitted when deserializing nested [`Value::NestedRows`].
pub const MAX_VALUE_NESTING_DEPTH: usize = 64;

thread_local! {
    static VALUE_DESER_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A single row of typed HPQL values.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Row {
    pub values: Vec<Value>,
}

impl<'de> Deserialize<'de> for Row {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename = "Row")]
        struct RawRow {
            values: Vec<Value>,
        }

        struct DepthGuard;
        impl Drop for DepthGuard {
            fn drop(&mut self) {
                VALUE_DESER_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
            }
        }

        let next = VALUE_DESER_DEPTH.with(|d| {
            let cur = d.get();
            d.set(cur.saturating_add(1));
            cur.saturating_add(1)
        });
        let _guard = DepthGuard;
        if next > MAX_VALUE_NESTING_DEPTH {
            return Err(serde::de::Error::custom(
                "Value::NestedRows nesting depth limit exceeded",
            ));
        }

        let raw = RawRow::deserialize(deserializer)?;
        Ok(Self { values: raw.values })
    }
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

//! Core workload IR, normalized value model, and mismatch classification types.

use std::cmp::Ordering;
use std::fmt::{self, Write as _};

use hpql_core::Value;
use hpql_embedded::QueryParams;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::plan::PlanSummary;

/// Storage configuration for an embedded HPQL run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Use authenticated `XChaCha20-Poly1305` encryption with a deterministic 32-byte key.
    pub encrypted: bool,
    /// Block cache size in bytes.
    pub cache_bytes: usize,
    /// Whether per-block zone maps are enabled.
    pub zone_maps: bool,
    /// Optional automatic compaction segment threshold.
    pub auto_compact_segments: Option<usize>,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            encrypted: false,
            cache_bytes: 2 * 1024 * 1024,
            zone_maps: true,
            auto_compact_segments: None,
        }
    }
}

/// A self-contained, deterministic differential workload replayable against `SQLite` and HPQL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Workload {
    /// Seed that generated this workload (0 for hand-crafted workloads).
    pub seed: u64,
    /// Initial `PRAGMA foreign_keys` state synchronized on both engines.
    pub initial_foreign_keys: bool,
    /// Initial `PRAGMA recursive_triggers` state synchronized on both engines.
    pub initial_recursive_triggers: bool,
    /// Initial HPQL storage options (encryption, cache, zone maps, auto-compact).
    pub storage: StorageConfig,
    /// Ordered sequence of SQL, mutation, PRAGMA, compaction, and reopen steps.
    pub steps: Vec<WorkloadStep>,
}

impl Workload {
    /// Returns the total serialized SQL complexity metric used by the minimizer.
    pub fn sql_bytes(&self) -> usize {
        self.steps
            .iter()
            .map(|s| match s {
                WorkloadStep::Sql(sql) => sql.sql.len() + sql.params.len() * 4,
                WorkloadStep::MutantQuery(m) => {
                    m.base_sql.len()
                        + m.mutant_sql.len()
                        + (m.base_params.len() + m.mutant_params.len()) * 4
                }
                WorkloadStep::Compact(_) => 8,
                WorkloadStep::Reopen(_) => 12,
            })
            .sum()
    }

    /// Renders the workload into a readable SQL + lifecycle transcript for bug reports.
    pub fn to_transcript(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "-- hpql-sqldiff workload (seed={}, steps={}, encrypted={}, cache={}, zone_maps={}, fk={}, recursive_triggers={})",
            self.seed,
            self.steps.len(),
            self.storage.encrypted,
            self.storage.cache_bytes,
            self.storage.zone_maps,
            self.initial_foreign_keys,
            self.initial_recursive_triggers
        );
        for (idx, step) in self.steps.iter().enumerate() {
            match step {
                WorkloadStep::Sql(s) => {
                    if s.params.is_empty() {
                        let _ = writeln!(out, "-- [{idx}] {:?}\n{};", s.kind, s.sql);
                    } else {
                        let _ = writeln!(
                            out,
                            "-- [{idx}] {:?} params={:?}\n{};",
                            s.kind, s.params, s.sql
                        );
                    }
                }
                WorkloadStep::MutantQuery(m) => {
                    let _ = writeln!(
                        out,
                        "-- [{idx}] MUTANT({} / {:?})\n--   base:   {}\n--   mutant: {}",
                        m.mutation_name, m.relation, m.base_sql, m.mutant_sql
                    );
                    if !m.base_params.is_empty() {
                        let _ = writeln!(out, "--   base_params: {:?}", m.base_params);
                    }
                    if !m.mutant_params.is_empty() {
                        let _ = writeln!(out, "--   mutant_params: {:?}", m.mutant_params);
                    }
                }
                WorkloadStep::Compact(kind) => {
                    let _ = writeln!(out, "-- [{idx}] [COMPACT: {kind:?}]");
                }
                WorkloadStep::Reopen(cfg) => {
                    let _ = writeln!(
                        out,
                        "-- [{idx}] [REOPEN cache={} zone_maps={} auto_compact={:?} fk={} rec_trig={}]",
                        cfg.cache_bytes,
                        cfg.zone_maps,
                        cfg.auto_compact_segments,
                        cfg.foreign_keys,
                        cfg.recursive_triggers
                    );
                }
            }
        }
        out
    }
}

/// High-level category of a SQL statement step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepKind {
    Ddl,
    Dml,
    Query,
    /// PRAGMA whose returned rows are compared identically against `SQLite`.
    PragmaChecked,
    /// Storage/lifecycle PRAGMA executed on both engines for side-effect parity (output may differ).
    PragmaSideEffect,
    TxControl,
}

/// Bound parameter for positional `?` `SQLite` parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v")]
pub enum SqlParam {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqlParam {
    /// Converts to an HPQL [`Value`].
    pub fn to_hpql(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Int(n) => Value::I64(*n),
            Self::Float(f) => Value::F64(*f),
            Self::Text(s) => Value::Str(s.clone()),
            Self::Blob(b) => Value::Bytes(b.clone()),
        }
    }

    /// Serializes into the wire JSON format understood by the Python `SQLite` worker.
    pub fn to_oracle_json(&self) -> serde_json::Value {
        match self {
            Self::Null => json!({"t": "null"}),
            Self::Int(n) => json!({"t": "int", "v": n}),
            Self::Float(f) => json!({"t": "float", "v": f}),
            Self::Text(s) => json!({"t": "text", "v": s}),
            Self::Blob(b) => json!({"t": "blob", "v": encode_hex(b)}),
        }
    }

    /// Renders as a SQL literal for parameter inlining during minimization.
    pub fn to_sql_literal(&self) -> String {
        match self {
            Self::Null => "NULL".to_owned(),
            Self::Int(n) => n.to_string(),
            Self::Float(f) => {
                if f.is_finite() {
                    let s = format!("{f:?}");
                    if s.contains('.') || s.contains('e') || s.contains('E') {
                        s
                    } else {
                        format!("{s}.0")
                    }
                } else {
                    "NULL".to_owned()
                }
            }
            Self::Text(s) => format!("'{}'", s.replace('\'', "''")),
            Self::Blob(b) => format!("X'{}'", encode_hex(b)),
        }
    }
}

/// Converts positional parameters into HPQL's 1-based parameter map (`"1"`, `"2"`, ...).
pub fn to_hpql_params(params: &[SqlParam]) -> QueryParams {
    let mut map = QueryParams::with_capacity(params.len());
    for (idx, param) in params.iter().enumerate() {
        map.insert((idx + 1).to_string(), param.to_hpql());
    }
    map
}

/// A single SQL execution step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlStep {
    pub sql: String,
    #[serde(default)]
    pub params: Vec<SqlParam>,
    pub kind: StepKind,
    /// When `true`, row ordering is deterministic and must match exactly (not just multiset).
    #[serde(default)]
    pub order_sensitive: bool,
    /// When `true`, also inspect `EXPLAIN QUERY PLAN` for cross-engine / lifecycle plan cliffs.
    #[serde(default)]
    pub check_plan: bool,
    /// When `true`, also verify `Database::prepare_sql` (`CompiledGet` fast path) parity.
    #[serde(default)]
    pub check_prepared: bool,
}

/// Expected metamorphic relation between `base_sql` and `mutant_sql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationRelation {
    /// Mutant must produce the exact same result (and must not suffer an HPQL plan cliff).
    Equivalent,
    /// Mutant is an adversarial/arbitrary query checked differentially against `SQLite`.
    Differential,
    /// Ternary-logic partition or `NoREC` check: mutant must equal base as a multiset.
    EquivalentMultiset,
}

/// A query-mutation step pairing a base query with a mutated variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutantQueryStep {
    pub mutation_name: String,
    pub relation: MutationRelation,
    pub base_sql: String,
    #[serde(default)]
    pub base_params: Vec<SqlParam>,
    pub mutant_sql: String,
    #[serde(default)]
    pub mutant_params: Vec<SqlParam>,
    #[serde(default)]
    pub order_sensitive: bool,
    #[serde(default)]
    pub check_plan: bool,
    #[serde(default)]
    pub check_prepared: bool,
}

/// Storage maintenance / compaction perturbation step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompactKind {
    /// HPQL online full compaction (`db.compact()`); `SQLite` no-op.
    FullCompact,
    /// HPQL size-tiered minor compaction (`db.compact_minor()`); `SQLite` no-op.
    MinorCompact,
    /// HPQL WAL flush (`db.flush()`); `SQLite` no-op.
    Flush,
    /// HPQL `db.checkpoint()`; `SQLite` `PRAGMA wal_checkpoint(TRUNCATE)`.
    Checkpoint,
    /// SQL `VACUUM` executed on both `SQLite` and HPQL.
    Vacuum,
    /// Reconfigures HPQL automatic compaction segment threshold.
    SetAutoCompact(Option<usize>),
}

/// Reopen configuration applied when closing and reopening both database handles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReopenSpec {
    pub cache_bytes: usize,
    pub zone_maps: bool,
    pub auto_compact_segments: Option<usize>,
    /// Post-reopen `PRAGMA foreign_keys` synced on both handles.
    pub foreign_keys: bool,
    /// Post-reopen `PRAGMA recursive_triggers` synced on both handles.
    pub recursive_triggers: bool,
}

/// Individual step inside a [`Workload`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WorkloadStep {
    Sql(SqlStep),
    MutantQuery(MutantQueryStep),
    Compact(CompactKind),
    Reopen(ReopenSpec),
}

/// Normalized value representation preserving `SQLite` storage classes for exact comparison.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", content = "v")]
pub enum NormVal {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl NormVal {
    /// Converts an HPQL [`Value`] into a normalized `SQLite`-comparable value.
    pub fn from_hpql(val: Value) -> Self {
        match val {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Int(i64::from(b)),
            Value::I32(n) | Value::Date(n) => Self::Int(i64::from(n)),
            Value::I64(n) | Value::Timestamp(n) => Self::Int(n),
            Value::F64(f) => {
                if f.is_nan() {
                    Self::Null
                } else if f.is_infinite() {
                    Self::Text(if f.is_sign_positive() {
                        "Inf".to_owned()
                    } else {
                        "-Inf".to_owned()
                    })
                } else {
                    Self::Float(normalize_float(f))
                }
            }
            Value::Str(s) | Value::Json(s) => Self::Text(s),
            Value::Bytes(b) => Self::Blob(b),
            other => Self::Text(format!("{other:?}")),
        }
    }

    /// Parses a tagged JSON value emitted by the Python `SQLite` oracle.
    pub fn from_oracle_json(v: &serde_json::Value) -> Self {
        match v.get("t").and_then(serde_json::Value::as_str) {
            Some("int") => Self::Int(v["v"].as_i64().unwrap_or(0)),
            Some("float") => Self::Float(normalize_float(v["v"].as_f64().unwrap_or(0.0))),
            Some("text") => Self::Text(v["v"].as_str().unwrap_or_default().to_owned()),
            Some("blob") => {
                let hex = v["v"].as_str().unwrap_or_default();
                Self::Blob(decode_hex(hex))
            }
            _ => Self::Null,
        }
    }

    const fn type_rank(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Int(_) => 1,
            Self::Float(_) => 2,
            Self::Text(_) => 3,
            Self::Blob(_) => 4,
        }
    }

    /// Exact-with-float-tolerance equality suitable for differential `SQLite` comparison.
    pub fn diff_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => float_approx_eq(*a, *b),
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Blob(a), Self::Blob(b)) => a == b,
            _ => false,
        }
    }

    /// Canonical total ordering used to sort rows for multiset comparison.
    pub fn canonical_cmp(&self, other: &Self) -> Ordering {
        self.type_rank()
            .cmp(&other.type_rank())
            .then_with(|| match (self, other) {
                (Self::Int(a), Self::Int(b)) => a.cmp(b),
                (Self::Float(a), Self::Float(b)) => {
                    if float_approx_eq(*a, *b) {
                        Ordering::Equal
                    } else {
                        a.total_cmp(b)
                    }
                }
                (Self::Text(a), Self::Text(b)) => a.cmp(b),
                (Self::Blob(a), Self::Blob(b)) => a.cmp(b),
                _ => Ordering::Equal,
            })
    }
}

impl PartialEq for NormVal {
    fn eq(&self, other: &Self) -> bool {
        self.diff_eq(other)
    }
}

impl Eq for NormVal {}

impl Ord for NormVal {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical_cmp(other)
    }
}

impl PartialOrd for NormVal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for NormVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL"),
            Self::Int(n) => write!(f, "{n}"),
            Self::Float(v) => write!(f, "{v}"),
            Self::Text(s) => write!(f, "{s:?}"),
            Self::Blob(b) => write!(f, "X'{}'", encode_hex(b)),
        }
    }
}

fn normalize_float(f: f64) -> f64 {
    if f == 0.0 { 0.0 } else { f }
}

fn float_approx_eq(a: f64, b: f64) -> bool {
    if a.is_nan() && b.is_nan() {
        return true;
    }
    if a == b {
        return true;
    }
    let diff = (a - b).abs();
    let scale = a.abs().max(b.abs()).max(1.0);
    diff <= 1e-9 * scale
}

/// Normalized result of executing a single SQL statement on one engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecResult {
    Rows {
        columns: usize,
        rows: Vec<Vec<NormVal>>,
    },
    OkNoRows,
    Err(String),
}

impl ExecResult {
    /// Returns a compact summary string for diagnostics.
    pub fn summary(&self) -> String {
        match self {
            Self::Rows { columns, rows } => format!("Rows(cols={columns}, len={})", rows.len()),
            Self::OkNoRows => "OkNoRows".to_owned(),
            Self::Err(e) => format!("Err({e})"),
        }
    }
}

/// Category of detected differential, metamorphic, or optimizer mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MismatchKind {
    /// Multiset of returned rows (or column count) differs between `SQLite` and HPQL
    /// (or between ad-hoc and prepared execution, or metamorphic equivalent query).
    RowSet,
    /// Multiset of rows is identical, but deterministic `ORDER BY` row order differs.
    Ordering,
    /// One engine succeeded while the other returned an error.
    Error,
    /// Query suffered a severe execution-plan regression (e.g. `SQLite` uses a declared index
    /// while HPQL falls back to `FULL_SCAN`, or an equivalence-preserving mutation/reopen/compact
    /// degrades HPQL from an indexed/streaming plan to `FULL_SCAN`).
    PlanCliff,
    /// HPQL panicked while executing a workload step.
    Panic,
}

/// Detailed diagnostic record for a detected mismatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mismatch {
    pub kind: MismatchKind,
    /// Index of the step in [`Workload::steps`] that triggered this mismatch.
    pub step_index: usize,
    /// Short machine-readable signature used by the minimizer to preserve the same bug class.
    pub signature: String,
    /// SQL statement (or lifecycle action) that triggered the mismatch.
    pub sql: String,
    /// Human-readable explanation of the mismatch.
    pub detail: String,
    /// Optional `SQLite` `EXPLAIN QUERY PLAN` summary.
    pub sqlite_plan: Option<PlanSummary>,
    /// Optional HPQL `EXPLAIN QUERY PLAN` summary.
    pub hpql_plan: Option<PlanSummary>,
    /// Sample `SQLite` rows (truncated for display).
    pub sqlite_sample: Option<Vec<Vec<NormVal>>>,
    /// Sample HPQL rows (truncated for display).
    pub hpql_sample: Option<Vec<Vec<NormVal>>>,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "[{:?}] step={} sig={}",
            self.kind, self.step_index, self.signature
        )?;
        writeln!(f, "  sql: {}", self.sql)?;
        writeln!(f, "  detail: {}", self.detail)?;
        if let Some(sp) = &self.sqlite_plan {
            writeln!(f, "  sqlite_plan: {:?} | {}", sp.tier, sp.raw)?;
        }
        if let Some(hp) = &self.hpql_plan {
            writeln!(f, "  hpql_plan:   {:?} | {}", hp.tier, hp.raw)?;
        }
        if let Some(sr) = &self.sqlite_sample {
            writeln!(f, "  sqlite_rows ({}): {:?}", sr.len(), sr)?;
        }
        if let Some(hr) = &self.hpql_sample {
            writeln!(f, "  hpql_rows   ({}): {:?}", hr.len(), hr)?;
        }
        Ok(())
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = hex_nibble(bytes[i]);
        let lo = hex_nibble(bytes[i + 1]);
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

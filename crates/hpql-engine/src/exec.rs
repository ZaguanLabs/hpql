#![forbid(unsafe_code)]

//! Deterministic planner and query executor for `hpql-engine`.

mod changes;
mod compact;
mod compose;
mod derived;
mod fast_exec;
pub mod fast_read;
mod fts;
mod group;
mod join;
pub(crate) mod live;
mod row_codec;
mod runtime_filter;
mod scan;
mod search;
mod sequence;
mod snapshot;
mod spill;
mod subquery;
pub(crate) mod sys_tables;
mod traverse;
mod trigger;
pub(crate) mod vector;
pub use fast_read::{CompiledGet, ParamLookup, StreamRow};
pub use fts::{FtsHit, FtsQueryMode, FtsSearchOptions};
pub use live::{
    FieldDiff, LiveEvent, LiveHub, LiveMessage, LiveOp, LiveSubscription, LiveSubscriptionInfo,
    compute_row_diff,
};
pub use snapshot::Snapshot;
pub use traverse::{PreparedTraverseI64, TraverseCacheStats};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use hpql_core::budget::{QueryLimits, charge};
use hpql_core::{
    ColumnDef, ColumnDefault, ColumnType, FkAction, HpqlError, IndexDef, Row, SortOrder, TableDef,
    Value, VectorMetric,
};
use hpql_crypto::{
    hash_password, mysql_native_hash, verify_mysql_native_scramble, verify_password,
};
use hpql_lang::ast::{
    AlterAction, BinOp, ColRef, ConflictAction, ConflictPolicy, CursorSpec, DeleteQuery, Expr,
    GetQuery, JoinKind, NestedSelect, NullsOrder, OrderItem, PutQuery, SelectItem, Statement,
    UpdateQuery,
};
use hpql_storage::{
    BatchOp, FlatKvTable, FlatVectorIndex, ReadView, RowScan, StorageEngine, VectorIndex,
};
use uuid::Uuid;

use crate::access::{Access, Identity};
use crate::catalog::{Catalog, DatabaseMeta, GrantRecord, Privilege, UserRecord};
use crate::eval::{
    DecodedKeySlot, Params, RowMap, as_tribool, coerce_value, compare_values,
    decode_index_component, decode_index_component_slot, decode_key_value_typed,
    encode_index_component, encode_key_value, encode_key_value_into, eval_binary_values,
    eval_binary_with, eval_expr, eval_in_list_collated, first_non_null, heap_bytes,
    is_decodable_index_type, is_truthy, now_micros, rescale_decimal_checked, resolve_col,
    values_equal,
};
use crate::locks::RowLockManager;
use crate::transaction::{ActiveTx, Locks};
use compose::{CteEnv, evaluate_windows, extract_top_n_window_hint, has_window_functions};

static NEXT_LOCAL_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Result returned by executing an HPQL statement.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum QueryResult {
    Message(String),
    Explain(String),
    Rows {
        columns: Vec<String>,
        rows: Vec<Row>,
        next_cursor: Option<String>,
        affected: u64,
        last_insert_id: Option<i64>,
    },
}

impl QueryResult {
    // Match the wire representation before committing a mutation with RETURN.
    // Counting into a sink avoids retaining a second encoded copy.
    fn check_returning(self) -> Result<Self, HpqlError> {
        if matches!(&self, Self::Rows { rows, .. } if !rows.is_empty())
            && hpql_core::budget::active()
        {
            let mut writer = hpql_core::budget::PayloadWriter::new(std::io::sink());
            if let Err(e) = serde_json::to_writer(&mut writer, &self) {
                if writer.oversized {
                    return Err(HpqlError::ResourceLimit(
                        "mutation result exceeds 16 MiB frame limit".into(),
                    ));
                }
                return Err(HpqlError::Wire(e.to_string()));
            }
        }
        Ok(self)
    }
}

/// Per-session execution state.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct Session {
    pub id: u64,
    pub database: String,
    pub strict_indexes: bool,
    /// Number of rows modified by the most recent top-level `PUT`, `UPDATE`, or `DELETE`
    /// statement in this session (backing `SQLite`'s `changes()`).
    pub last_changes: u64,
    /// Cumulative number of rows modified by top-level `PUT`, `UPDATE`, or `DELETE` statements
    /// in this session/connection (backing `SQLite`'s `total_changes()`).
    pub total_changes: u64,
    /// Last inserted integer primary key / rowid in this session (backing `SQLite`'s
    /// `last_insert_rowid()`).
    pub last_insert_rowid: Option<i64>,
    /// When `true`, `AUTO_INCREMENT` sequences follow `SQLite`'s transactional `sqlite_sequence`
    /// semantics (rolling back on `ROLLBACK` and `ROLLBACK TO SAVEPOINT`).
    pub sqlite_mode: bool,
    /// When `true` (default), triggers may fire themselves recursively up to `MAX_TRIGGER_DEPTH`.
    /// Controlled in `SQLite` compatibility mode via `PRAGMA recursive_triggers`.
    pub recursive_triggers: bool,
    /// When `true` (default), foreign key checks and cascades are enforced.
    /// Controlled in `SQLite` compatibility mode via `PRAGMA foreign_keys = ON|OFF`.
    pub foreign_keys: bool,
    tx: Option<ActiveTx>,
    snapshot: Option<hpql_storage::Transaction>,
    pinned: Option<vector::Pinned>,
    stats: Mutex<Option<vector::Stats>>,
    identity: Option<Identity>,
    trigger_depth: usize,
    active_triggers: Vec<String>,
    internal_sp_seq: u64,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            id: NEXT_LOCAL_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            database: "default".to_owned(),
            strict_indexes: true,
            last_changes: 0,
            total_changes: 0,
            last_insert_rowid: None,
            sqlite_mode: false,
            recursive_triggers: true,
            foreign_keys: true,
            tx: None,
            snapshot: None,
            pinned: None,
            stats: Mutex::default(),
            identity: None,
            trigger_depth: 0,
            active_triggers: Vec::new(),
            internal_sp_seq: 0,
        }
    }
}

impl Session {
    /// Returns the active unified [`hpql_lang::DialectPolicy`] for this session.
    #[must_use]
    pub const fn dialect_policy(&self) -> hpql_lang::DialectPolicy {
        if self.sqlite_mode {
            hpql_lang::DialectPolicy::SQLITE
        } else {
            hpql_lang::DialectPolicy::NATIVE_HPQL
        }
    }

    /// Applies a [`hpql_lang::DialectPolicy`] preset to this session, synchronizing
    /// `sqlite_mode` and `strict_indexes` with zero runtime overhead.
    pub const fn set_dialect_policy(&mut self, policy: hpql_lang::DialectPolicy) {
        self.sqlite_mode = policy.is_sqlite();
        self.strict_indexes = policy.strict_indexes_default;
    }

    /// Allocates a unique internal savepoint name for nested atomic statement execution.
    pub fn next_internal_savepoint_name(&mut self, prefix: &str) -> String {
        let name = format!("{prefix}{}", self.internal_sp_seq);
        self.internal_sp_seq = self.internal_sp_seq.wrapping_add(1);
        name
    }

    /// Network sessions always carry an identity. Only trusted embedded users
    /// should construct an unrestricted session with `Session::default()`.
    pub fn is_authenticated(&self) -> bool {
        self.identity.is_some()
    }

    fn user<'a>(&self, catalog: &'a Catalog) -> Result<Option<&'a UserRecord>, HpqlError> {
        self.identity
            .as_ref()
            .map(|id| id.current(catalog))
            .transpose()
    }

    pub fn in_transaction(&self) -> bool {
        self.tx.is_some()
    }

    pub(crate) fn has_pending_catalog(&self) -> bool {
        self.tx
            .as_ref()
            .is_some_and(|tx| tx.pending_catalog.is_some())
    }

    pub(crate) fn pending_catalog(&self) -> Option<&Catalog> {
        self.tx.as_ref().and_then(|tx| tx.pending_catalog.as_ref())
    }

    fn view<'a>(&'a self, engine: &'a Engine) -> &'a dyn ReadView {
        match (&self.tx, &self.snapshot) {
            (Some(tx), _) => &tx.data,
            (None, Some(snap)) => snap.snapshot(),
            (None, None) => engine.storage.as_ref(),
        }
    }

    fn writer(&mut self) -> Result<&mut ActiveTx, HpqlError> {
        self.tx
            .as_mut()
            .ok_or(HpqlError::TransactionState("no active transaction"))
    }
}

/// Chosen physical access path for a query.
#[derive(Debug, Clone)]
enum AccessPlan {
    PkLookup {
        key_val: Value,
    },
    CompositePkLookup {
        key_bytes: Vec<u8>,
    },
    PkMultiLookup {
        key_vals: Vec<Value>,
    },
    PkPrefixScan {
        prefix_bytes: Vec<u8>,
        prefix_len: usize,
        ordered: Option<SortOrder>,
    },
    PkRangeScan {
        start_key: Vec<u8>,
        end_key: Option<Vec<u8>>,
        ordered: Option<SortOrder>,
    },
    IndexScan {
        index_name: String,
        ordered: Option<SortOrder>,
        prefix_vals: Vec<Value>,
    },
    IndexRangeScan {
        index_name: String,
        prefix_len: usize,
        start_key: Vec<u8>,
        end_key: Option<Vec<u8>>,
        ordered: Option<SortOrder>,
    },
    IndexMultiScan {
        index_name: String,
        prefixes: Vec<Vec<u8>>,
    },
    MultiIndexOr {
        branches: Vec<AccessPlan>,
    },
    VectorSearch {
        source: Box<AccessPlan>,
        packed: bool,
        index_name: String,
        column: String,
        metric: VectorMetric,
        limit: usize,
    },
    FullScan,
}

struct CachedTableWriteMeta {
    data_table: String,
    resolved_indexes: Vec<ResolvedPositionalIndex>,
    resolved_fts: Vec<fts::ResolvedFulltextIndex>,
}

type VectorIndexMap = HashMap<(String, String, String), Arc<FlatVectorIndex>>;
type TableCacheMap = HashMap<String, HashMap<String, (u64, Arc<TableDef>)>>;
type WriteMetaCacheMap = HashMap<String, HashMap<String, (u64, Arc<CachedTableWriteMeta>)>>;

struct CommitSeqGuard<'a>(&'a AtomicU64);

struct BloomSlice {
    words: Vec<u64>,
    bit_mask: usize,
    inserted: usize,
    max_keys: usize,
}

impl BloomSlice {
    fn new(num_words: usize) -> Self {
        debug_assert!(num_words.is_power_of_two());
        let num_bits = num_words * 64;
        // ~12 bits/key with 5 probes => ~0.16% FP per slice before scaling.
        let max_keys = (num_bits / 12).max(1);
        Self {
            words: vec![0u64; num_words],
            bit_mask: num_bits - 1,
            inserted: 0,
            max_keys,
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn probe_positions(&self, h1: u64, h2: u64) -> [usize; 5] {
        let mask = self.bit_mask;
        [
            (h1 as usize) & mask,
            (h2 as usize) & mask,
            (h1.wrapping_add(h2) as usize) & mask,
            (h1.wrapping_add(h2.wrapping_mul(2)) as usize) & mask,
            (h1.wrapping_add(h2.wrapping_mul(3)) as usize) & mask,
        ]
    }

    #[inline]
    fn may_contain_hash(&self, h1: u64, h2: u64) -> bool {
        for p in self.probe_positions(h1, h2) {
            if (self.words[p >> 6] & (1u64 << (p & 63))) == 0 {
                return false;
            }
        }
        true
    }

    #[inline]
    fn insert_hash(&mut self, h1: u64, h2: u64) {
        for p in self.probe_positions(h1, h2) {
            self.words[p >> 6] |= 1u64 << (p & 63);
        }
        self.inserted += 1;
    }
}

/// Scalable Bloom filter starting at 128 KiB and doubling slices on demand up to 16 MiB/slice
/// so multi-million-row non-monotonic bulk loads keep a <1% false-positive rate instead of
/// saturating a fixed bitset.
struct CompactBloom {
    slices: Vec<BloomSlice>,
    had_prior_chunks: bool,
    /// When monotonic chunks 2..K skipped Bloom insertion to save RAM/CPU, records the highest
    /// untracked key so any later non-monotonic key `<= untracked_up_to` falls back to exact
    /// storage verification without false negatives.
    untracked_up_to: Option<Vec<u8>>,
}

impl CompactBloom {
    // 16_384 u64 words = 131_072 bytes (128 KiB) = 1_048_576 bits (2^20).
    const INITIAL_WORDS: usize = 16_384;
    // Cap per-slice growth at 16 MiB (2_097_152 u64 words = ~11.1M keys/slice).
    const MAX_WORDS: usize = 2_097_152;

    fn new() -> Self {
        Self {
            slices: vec![BloomSlice::new(Self::INITIAL_WORDS)],
            had_prior_chunks: false,
            untracked_up_to: None,
        }
    }

    #[inline]
    fn hashes(bytes: &[u8]) -> (u64, u64) {
        let h1 = hash_key_64(bytes);
        let h2 = h1.rotate_left(23).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (h1, h2)
    }

    #[inline]
    fn ensure_active_capacity(&mut self) {
        if let Some(last) = self.slices.last()
            && last.inserted >= last.max_keys
        {
            let next_words = (last.words.len().saturating_mul(2)).min(Self::MAX_WORDS);
            self.slices.push(BloomSlice::new(next_words));
        }
    }

    /// Inserts `bytes` into the scalable filter. Returns `true` if any slice already matched
    /// (indicating a possible cross-chunk duplicate requiring exact storage verification).
    #[inline]
    fn test_and_set(&mut self, bytes: &[u8]) -> bool {
        let (h1, h2) = Self::hashes(bytes);
        for slice in self.slices.iter().rev() {
            if slice.may_contain_hash(h1, h2) {
                return true;
            }
        }
        self.ensure_active_capacity();
        if let Some(active) = self.slices.last_mut() {
            active.insert_hash(h1, h2);
        }
        false
    }

    #[inline]
    fn set(&mut self, bytes: &[u8]) {
        let (h1, h2) = Self::hashes(bytes);
        self.ensure_active_capacity();
        if let Some(active) = self.slices.last_mut() {
            active.insert_hash(h1, h2);
        }
    }
}

pub struct BulkUniqueTracker {
    empty_at_start: std::collections::HashSet<String>,
    /// Tracks the highest committed key/prefix seen across all prior chunks for each table or
    /// unique index (never latched to `None`), so boundary inversions only check keys `<= prev_max`
    /// and subsequent chunks immediately resume the zero-probe monotonic fast path.
    monotonic_max: HashMap<String, Vec<u8>>,
    filters: HashMap<String, CompactBloom>,
}

impl std::fmt::Debug for BulkUniqueTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkUniqueTracker")
            .field("tracked_tables", &self.empty_at_start.len())
            .finish_non_exhaustive()
    }
}

impl Default for BulkUniqueTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl BulkUniqueTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            empty_at_start: std::collections::HashSet::new(),
            monotonic_max: HashMap::new(),
            filters: HashMap::new(),
        }
    }

    /// Releases per-table Bloom filters and monotonic bounds once all rows for `table`
    /// have been flushed to storage.
    pub fn release_table(&mut self, db: &str, table: &str) {
        let data_key = Engine::data_table_name(db, table);
        let idx_prefix = format!("db:{db}:idx:{table}:");
        self.empty_at_start.remove(&data_key);
        self.monotonic_max.remove(&data_key);
        self.filters.remove(&data_key);
        self.monotonic_max
            .retain(|k, _| !k.starts_with(&idx_prefix));
        self.filters.retain(|k, _| !k.starts_with(&idx_prefix));
    }
}

#[inline]
fn hash_key_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

#[derive(Clone)]
enum ResolvedIndexKey {
    Col(usize),
    JsonExtract {
        col: usize,
        path: crate::eval::CompiledJsonPath,
    },
    LowerCol(usize),
    UpperCol(usize),
    IsNull {
        col: usize,
        negated: bool,
    },
    Expr {
        expr: Arc<Expr>,
        cols: Vec<(usize, String)>,
    },
}

#[derive(Clone)]
struct ResolvedPositionalIndex {
    table: String,
    keys: Vec<(ResolvedIndexKey, SortOrder)>,
    include_cols: Vec<usize>,
    where_preds: Option<Vec<fast_read::PosPred>>,
    unique: bool,
    all_cols_non_null: bool,
}

impl ResolvedPositionalIndex {
    /// Encodes index key components from a full positional row slice into `out`, returning
    /// `true` if any key component evaluated to `Value::Null`.
    fn encode_prefix_from_slice(
        &self,
        vals: &[Value],
        out: &mut Vec<u8>,
    ) -> Result<bool, HpqlError> {
        let mut row_json = crate::eval::RowJsonCache::default();
        self.encode_prefix_from_slice_cached(vals, &mut row_json, out)
    }

    fn encode_prefix_from_slice_cached(
        &self,
        vals: &[Value],
        row_json: &mut crate::eval::RowJsonCache,
        out: &mut Vec<u8>,
    ) -> Result<bool, HpqlError> {
        let mut has_null = false;
        let empty_params = Params::new();
        for (key, order) in &self.keys {
            match key {
                ResolvedIndexKey::Col(col_i) => {
                    let v = vals.get(*col_i).unwrap_or(&Value::Null);
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(v, *order, out);
                }
                ResolvedIndexKey::JsonExtract { col, path } => {
                    let raw = vals.get(*col).unwrap_or(&Value::Null);
                    let v = match row_json.get_or_parse(*col, raw)? {
                        Some(doc) => crate::eval::extract_from_parsed(doc, path)?,
                        None => Value::Null,
                    };
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(&v, *order, out);
                }
                ResolvedIndexKey::LowerCol(col) => {
                    let v = match vals.get(*col).unwrap_or(&Value::Null) {
                        Value::Null => Value::Null,
                        Value::Str(s) => Value::Str(s.to_lowercase()),
                        other => {
                            return Err(HpqlError::TypeMismatch {
                                expected: "str".to_owned(),
                                actual: format!("{other:?}"),
                            });
                        }
                    };
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(&v, *order, out);
                }
                ResolvedIndexKey::UpperCol(col) => {
                    let v = match vals.get(*col).unwrap_or(&Value::Null) {
                        Value::Null => Value::Null,
                        Value::Str(s) => Value::Str(s.to_uppercase()),
                        other => {
                            return Err(HpqlError::TypeMismatch {
                                expected: "str".to_owned(),
                                actual: format!("{other:?}"),
                            });
                        }
                    };
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(&v, *order, out);
                }
                ResolvedIndexKey::IsNull { col, negated } => {
                    let is_null = matches!(vals.get(*col).unwrap_or(&Value::Null), Value::Null);
                    let v = Value::Bool(if *negated { !is_null } else { is_null });
                    encode_index_component(&v, *order, out);
                }
                ResolvedIndexKey::Expr { expr, cols } => {
                    let mut map = RowMap::new();
                    for (ci, cname) in cols {
                        map.insert(cname.clone(), vals.get(*ci).cloned().unwrap_or(Value::Null));
                    }
                    let v =
                        normalize_expr_index_val(expr, eval_expr(expr, Some(&map), &empty_params)?);
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(&v, *order, out);
                }
            }
        }
        Ok(has_null)
    }

    fn encode_prefix_from_lookup<F>(&self, lookup: &F, out: &mut Vec<u8>) -> Result<bool, HpqlError>
    where
        F: Fn(usize) -> Value,
    {
        let mut has_null = false;
        let empty_params = Params::new();
        let mut row_json = crate::eval::RowJsonCache::default();
        for (key, order) in &self.keys {
            match key {
                ResolvedIndexKey::Col(col_i) => {
                    let v = lookup(*col_i);
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(&v, *order, out);
                }
                ResolvedIndexKey::JsonExtract { col, path } => {
                    let raw = lookup(*col);
                    let v = match row_json.get_or_parse(*col, &raw)? {
                        Some(doc) => crate::eval::extract_from_parsed(doc, path)?,
                        None => Value::Null,
                    };
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(&v, *order, out);
                }
                ResolvedIndexKey::LowerCol(col) => {
                    let v = match lookup(*col) {
                        Value::Null => Value::Null,
                        Value::Str(s) => Value::Str(s.to_lowercase()),
                        other => {
                            return Err(HpqlError::TypeMismatch {
                                expected: "str".to_owned(),
                                actual: format!("{other:?}"),
                            });
                        }
                    };
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(&v, *order, out);
                }
                ResolvedIndexKey::UpperCol(col) => {
                    let v = match lookup(*col) {
                        Value::Null => Value::Null,
                        Value::Str(s) => Value::Str(s.to_uppercase()),
                        other => {
                            return Err(HpqlError::TypeMismatch {
                                expected: "str".to_owned(),
                                actual: format!("{other:?}"),
                            });
                        }
                    };
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(&v, *order, out);
                }
                ResolvedIndexKey::IsNull { col, negated } => {
                    let is_null = matches!(lookup(*col), Value::Null);
                    let v = Value::Bool(if *negated { !is_null } else { is_null });
                    encode_index_component(&v, *order, out);
                }
                ResolvedIndexKey::Expr { expr, cols } => {
                    let mut map = RowMap::new();
                    for (ci, cname) in cols {
                        map.insert(cname.clone(), lookup(*ci));
                    }
                    let v =
                        normalize_expr_index_val(expr, eval_expr(expr, Some(&map), &empty_params)?);
                    if matches!(v, Value::Null) {
                        has_null = true;
                    }
                    encode_index_component(&v, *order, out);
                }
            }
        }
        Ok(has_null)
    }

    fn key_references_any_col(&self, cols: &[usize]) -> bool {
        self.keys.iter().any(|(k, _)| match k {
            ResolvedIndexKey::Col(c)
            | ResolvedIndexKey::JsonExtract { col: c, .. }
            | ResolvedIndexKey::LowerCol(c)
            | ResolvedIndexKey::UpperCol(c)
            | ResolvedIndexKey::IsNull { col: c, .. } => cols.contains(c),
            ResolvedIndexKey::Expr { cols: ecols, .. } => {
                ecols.iter().any(|(c, _)| cols.contains(c))
            }
        })
    }

    fn collect_key_cols(&self, out: &mut Vec<usize>) {
        for (k, _) in &self.keys {
            match k {
                ResolvedIndexKey::Col(c)
                | ResolvedIndexKey::JsonExtract { col: c, .. }
                | ResolvedIndexKey::LowerCol(c)
                | ResolvedIndexKey::UpperCol(c)
                | ResolvedIndexKey::IsNull { col: c, .. } => {
                    if !out.contains(c) {
                        out.push(*c);
                    }
                }
                ResolvedIndexKey::Expr { cols, .. } => {
                    for (c, _) in cols {
                        if !out.contains(c) {
                            out.push(*c);
                        }
                    }
                }
            }
        }
    }
}

struct StreamingTableBuffer {
    table_name: String,
    tbl: Arc<TableDef>,
    schema_gen: u64,
    pk_indices: Arc<[usize]>,
    data_table: String,
    resolved_indexes: Arc<[ResolvedPositionalIndex]>,
    resolved_fts: Arc<[fts::ResolvedFulltextIndex]>,
    data_pairs: FlatKvTable,
    idx_pairs: Vec<FlatKvTable>,
    fts_pairs: Vec<FlatKvTable>,
    unique_prefixes: Vec<FlatKvTable>,
    max_auto_pk: Option<i64>,
    row_count: usize,
    use_fallback: bool,
    has_expr_eval: bool,
    finished: bool,
    fallback_rows: Vec<Vec<Value>>,
}

impl StreamingTableBuffer {
    fn byte_len(&self) -> usize {
        let mut total = self.data_pairs.byte_len();
        for t in &self.idx_pairs {
            total += t.byte_len();
        }
        for t in &self.fts_pairs {
            total += t.byte_len();
        }
        for t in &self.unique_prefixes {
            total += t.byte_len();
        }
        total += self.fallback_rows.len() * 128;
        total
    }
}

/// Streaming zero-fragmentation accumulator for [`Engine::flush_streaming_bulk`].
///
/// Immediately coerces and encodes incoming positional rows directly into contiguous
/// [`FlatKvTable`] arenas on the calling thread and drops each `Vec<Value>` immediately,
/// eliminating `Vec<Vec<Value>>` buffering and cross-thread allocator fragmentation.
pub struct StreamingBulkBatch {
    tables: Vec<StreamingTableBuffer>,
    pk_buf: Vec<u8>,
    key_buf: Vec<u8>,
    val_buf: Vec<u8>,
    fts_scratch: fts::FtsDocScratch,
    row_json: crate::eval::RowJsonCache,
    buffered_rows: usize,
    skip_fk_checks: bool,
    defer_sequence_advances: bool,
    deferred_sequences: BTreeMap<(String, String), i64>,
    first_err: Option<HpqlError>,
}

impl std::fmt::Debug for StreamingBulkBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingBulkBatch")
            .field("tables", &self.tables.len())
            .field("buffered_rows", &self.buffered_rows)
            .finish_non_exhaustive()
    }
}

impl Default for StreamingBulkBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingBulkBatch {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tables: Vec::new(),
            pk_buf: Vec::with_capacity(32),
            key_buf: Vec::with_capacity(128),
            val_buf: Vec::with_capacity(512),
            fts_scratch: fts::FtsDocScratch::default(),
            row_json: crate::eval::RowJsonCache::default(),
            buffered_rows: 0,
            skip_fk_checks: false,
            defer_sequence_advances: false,
            deferred_sequences: BTreeMap::new(),
            first_err: None,
        }
    }

    /// Controls whether foreign-key checks are bypassed during bulk migration of an
    /// already-consistent external database (enabling the parallel sorted bulk path on
    /// tables declaring `REFERENCES`).
    pub fn set_skip_fk_checks(&mut self, skip: bool) {
        self.skip_fk_checks = skip;
    }

    /// When enabled, accumulates `AUTO_INCREMENT` high-water marks in memory across
    /// intermediate `flush_streaming_bulk` chunks instead of persisting `_sys:meta` catalog
    /// WAL frames/segments on every chunk. Callers must persist the returned map via
    /// [`Engine::flush_deferred_sequences`] before publishing the deferred manifest.
    pub fn set_defer_sequence_advances(&mut self, defer: bool) {
        self.defer_sequence_advances = defer;
    }

    /// Takes all accumulated deferred `AUTO_INCREMENT` sequence watermarks.
    #[must_use]
    pub fn take_deferred_sequences(&mut self) -> BTreeMap<(String, String), i64> {
        std::mem::take(&mut self.deferred_sequences)
    }

    /// Marks `table` as complete so its flat arenas are dropped as soon as its remaining
    /// buffered rows are flushed (or immediately if already empty), preventing multi-table
    /// migrations from retaining `O(tables * chunk_bytes)` dead `Vec` capacity.
    ///
    /// Returns `true` if the table was already empty and immediately removed (safe to release
    /// its uniqueness tracker state right away).
    pub fn mark_table_finished(&mut self, table: &str) -> bool {
        if let Some(pos) = self.tables.iter().position(|t| t.table_name == table) {
            if self.tables[pos].row_count == 0 {
                self.tables.swap_remove(pos);
                return true;
            }
            self.tables[pos].finished = true;
            return false;
        }
        true
    }

    #[must_use]
    pub const fn buffered_rows(&self) -> usize {
        self.buffered_rows
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.buffered_rows == 0 && self.first_err.is_none()
    }

    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.tables.iter().map(StreamingTableBuffer::byte_len).sum()
    }

    fn get_or_init_table(
        &mut self,
        engine: &Engine,
        db: &str,
        table: &str,
    ) -> Result<usize, HpqlError> {
        if let Some(pos) = self.tables.iter().position(|t| t.table_name == table) {
            return Ok(pos);
        }
        let schema_gen = engine.schema_generation.load(Ordering::Acquire);
        let tbl = engine.get_table(db, table)?;
        let pk_indices = Engine::pk_col_indices(&tbl)?;
        let has_fk = !self.skip_fk_checks && tbl.columns.iter().any(|c| c.foreign_key.is_some());
        let is_change_tracked = engine.any_change_tracked.load(Ordering::Acquire)
            && changes::is_tracked(engine.storage.as_ref(), db, &tbl.name)?;
        let use_fallback = has_fk
            || tbl.ttl_column.is_some()
            || !tbl.vector_indexes.is_empty()
            || is_change_tracked;
        let data_table = Engine::data_table_name(db, &tbl.name);
        let resolved_indexes = if use_fallback {
            Vec::new()
        } else {
            Engine::resolve_positional_indexes(db, &tbl)?
        };
        let resolved_fts = if use_fallback {
            Vec::new()
        } else {
            fts::resolve_fulltext_indexes(db, &tbl)?
        };
        let has_expr_eval = resolved_indexes.iter().any(|idx| {
            idx.where_preds.is_some()
                || idx
                    .keys
                    .iter()
                    .any(|(k, _)| matches!(k, ResolvedIndexKey::Expr { .. }))
        });
        let idx_pairs = resolved_indexes
            .iter()
            .map(|_| FlatKvTable::new())
            .collect();
        let fts_pairs = resolved_fts.iter().map(|_| FlatKvTable::new()).collect();
        let unique_prefixes = resolved_indexes
            .iter()
            .map(|_| FlatKvTable::new())
            .collect();
        let pos = self.tables.len();
        self.tables.push(StreamingTableBuffer {
            table_name: table.to_owned(),
            tbl,
            schema_gen,
            pk_indices: pk_indices.into(),
            data_table,
            resolved_indexes: resolved_indexes.into(),
            resolved_fts: resolved_fts.into(),
            data_pairs: FlatKvTable::new(),
            idx_pairs,
            fts_pairs,
            unique_prefixes,
            max_auto_pk: None,
            row_count: 0,
            use_fallback,
            has_expr_eval,
            finished: false,
            fallback_rows: Vec::new(),
        });
        Ok(pos)
    }

    fn encode_one_row(
        &mut self,
        engine: &Engine,
        db: &str,
        pos: usize,
        mut vals: Vec<Value>,
        prevalidated_non_auto: bool,
    ) -> Result<(), HpqlError> {
        let tb = &mut self.tables[pos];
        if tb.use_fallback {
            tb.fallback_rows.push(vals);
            tb.row_count += 1;
            self.buffered_rows += 1;
            return Ok(());
        }
        if !prevalidated_non_auto {
            Engine::normalize_positional_row(&tb.tbl, &mut vals)?;
        }
        engine.coerce_positional_row_with_skip(
            db,
            &tb.tbl,
            &tb.pk_indices,
            &mut vals,
            &mut tb.max_auto_pk,
            None,
            false,
            prevalidated_non_auto,
        )?;
        self.pk_buf.clear();
        Engine::encode_pk_from_positional_into(&tb.tbl, &tb.pk_indices, &vals, &mut self.pk_buf);
        self.row_json.clear();
        let _json_guard = tb
            .has_expr_eval
            .then(crate::eval::ScopedJsonCacheGuard::enter);

        for (idx_pos, idx) in tb.resolved_indexes.iter().enumerate() {
            if let Some(preds) = &idx.where_preds
                && !fast_read::eval_delete_preds_slice(preds, &vals)?
            {
                continue;
            }
            self.key_buf.clear();
            let has_null =
                idx.encode_prefix_from_slice_cached(&vals, &mut self.row_json, &mut self.key_buf)?;
            if idx.unique && !idx.all_cols_non_null && !has_null {
                tb.unique_prefixes[idx_pos].push(&self.key_buf, &[])?;
            }
            self.key_buf.extend_from_slice(&self.pk_buf);
            if idx.include_cols.is_empty() {
                tb.idx_pairs[idx_pos].push(&self.key_buf, &self.pk_buf)?;
            } else {
                row_codec::encode_covering_index_value_into(
                    &self.pk_buf,
                    &vals,
                    &idx.include_cols,
                    &mut self.val_buf,
                )?;
                tb.idx_pairs[idx_pos].push(&self.key_buf, &self.val_buf)?;
            }
        }

        if !tb.resolved_fts.is_empty() && tb.pk_indices.len() == 1 {
            let pk_val = &vals[tb.pk_indices[0]];
            for (f_pos, fidx) in tb.resolved_fts.iter().enumerate() {
                self.fts_scratch.extract_into_flat(
                    fidx,
                    &vals,
                    pk_val,
                    &mut tb.fts_pairs[f_pos],
                )?;
            }
        }

        row_codec::encode_indexed_values_into(&vals, &mut self.val_buf)?;
        tb.data_pairs.push(&self.pk_buf, &self.val_buf)?;
        tb.row_count += 1;
        self.buffered_rows += 1;
        Ok(())
    }

    pub fn push_row(&mut self, engine: &Engine, db: &str, table: &str, row: Vec<Value>) {
        if self.first_err.is_some() {
            return;
        }
        if let Err(e) = hpql_core::budget::check_interrupt() {
            self.first_err = Some(e);
            return;
        }
        match self.get_or_init_table(engine, db, table) {
            Ok(pos) => {
                if let Err(e) = self.encode_one_row(engine, db, pos, row, false) {
                    self.first_err = Some(e);
                }
            }
            Err(e) => self.first_err = Some(e),
        }
    }

    pub fn push_rows(&mut self, engine: &Engine, db: &str, table: &str, mut rows: Vec<Vec<Value>>) {
        if rows.is_empty() || self.first_err.is_some() {
            return;
        }
        if let Err(e) = hpql_core::budget::check_interrupt_now() {
            self.first_err = Some(e);
            return;
        }
        let pos = match self.get_or_init_table(engine, db, table) {
            Ok(p) => p,
            Err(e) => {
                self.first_err = Some(e);
                return;
            }
        };
        if self.tables[pos].use_fallback {
            let n = rows.len();
            self.tables[pos].fallback_rows.extend(rows);
            self.tables[pos].row_count += n;
            self.buffered_rows += n;
            return;
        }
        // Pre-reserve contiguous AUTO_INCREMENT / hidden-rowid IDs in a single catalog update
        // (avoiding per-64-row catalog writes AND preserving exact input rowid order across
        // parallel workers). Also avoids redundant non-auto column re-coercion (e.g. JSON
        // re-validation) inside `encode_sorted_chunk` when `preassign_auto_sequences` already ran.
        let prevalidated_non_auto =
            match Self::preassign_auto_sequences(engine, db, &self.tables[pos].tbl, &mut rows) {
                Ok(done) => done,
                Err(e) => {
                    self.first_err = Some(e);
                    return;
                }
            };
        let count = rows.len();
        let workers = if count >= 256 {
            hpql_storage::work_pool::max_parallelism().min((count / 64).max(1))
        } else {
            1
        };
        if workers <= 1 {
            for row in rows {
                if let Err(e) = self.encode_one_row(engine, db, pos, row, prevalidated_non_auto) {
                    self.first_err = Some(e);
                    return;
                }
            }
            return;
        }

        let chunk_size = count.div_ceil(workers);
        let mut chunks: Vec<Vec<Vec<Value>>> = Vec::with_capacity(workers);
        while !rows.is_empty() {
            let split_at = rows.len().saturating_sub(chunk_size);
            chunks.push(rows.split_off(split_at));
        }
        chunks.reverse();

        let tb = &mut self.tables[pos];
        let tbl_arc = Arc::clone(&tb.tbl);
        let pk_arc = Arc::clone(&tb.pk_indices);
        let idx_arc = Arc::clone(&tb.resolved_indexes);
        let fts_arc = Arc::clone(&tb.resolved_fts);
        let part_results = hpql_storage::work_pool::map_parallel(chunks, move |chunk| {
            Engine::encode_sorted_chunk_static(
                &tbl_arc,
                &pk_arc,
                &idx_arc,
                &fts_arc,
                chunk,
                prevalidated_non_auto,
            )
        });
        let mut parts = Vec::with_capacity(part_results.len());
        for res in part_results {
            match res {
                Ok(p) => parts.push(p),
                Err(e) => {
                    self.first_err = Some(e);
                    return;
                }
            }
        }
        if let Err(e) = Self::merge_encoded_parts(tb, parts) {
            self.first_err = Some(e);
            return;
        }
        tb.row_count += count;
        self.buffered_rows += count;
    }

    #[allow(clippy::type_complexity)]
    fn merge_encoded_parts(
        tb: &mut StreamingTableBuffer,
        parts: Vec<(
            FlatKvTable,
            Vec<FlatKvTable>,
            Vec<FlatKvTable>,
            Vec<FlatKvTable>,
            Option<i64>,
        )>,
    ) -> Result<(), HpqlError> {
        let mut iter = parts.into_iter().peekable();
        if tb.data_pairs.is_empty()
            && let Some((dp, ip, fp, uq, mpk)) = iter.next()
        {
            tb.data_pairs = dp;
            tb.idx_pairs = ip;
            tb.fts_pairs = fp;
            tb.unique_prefixes = uq;
            if let Some(id) = mpk {
                tb.max_auto_pk = Some(tb.max_auto_pk.map_or(id, |cur| cur.max(id)));
            }
        }
        let rest: Vec<_> = iter.collect();
        if rest.is_empty() {
            return Ok(());
        }
        let extra_data_n: usize = rest.iter().map(|p| p.0.len()).sum();
        let extra_data_b: usize = rest.iter().map(|p| p.0.raw_bytes_len()).sum();
        tb.data_pairs.reserve(extra_data_n, extra_data_b);
        for i in 0..tb.idx_pairs.len() {
            let n: usize = rest.iter().map(|p| p.1[i].len()).sum();
            let b: usize = rest.iter().map(|p| p.1[i].raw_bytes_len()).sum();
            tb.idx_pairs[i].reserve(n, b);
        }
        for i in 0..tb.fts_pairs.len() {
            let n: usize = rest.iter().map(|p| p.2[i].len()).sum();
            let b: usize = rest.iter().map(|p| p.2[i].raw_bytes_len()).sum();
            tb.fts_pairs[i].reserve(n, b);
        }
        for i in 0..tb.unique_prefixes.len() {
            let n: usize = rest.iter().map(|p| p.3[i].len()).sum();
            let b: usize = rest.iter().map(|p| p.3[i].raw_bytes_len()).sum();
            tb.unique_prefixes[i].reserve(n, b);
        }
        for (dp, ip, fp, uq, mpk) in rest {
            tb.data_pairs.append_from(&dp)?;
            for (dst, src) in tb.idx_pairs.iter_mut().zip(&ip) {
                dst.append_from(src)?;
            }
            for (dst, src) in tb.fts_pairs.iter_mut().zip(&fp) {
                dst.append_from(src)?;
            }
            for (dst, src) in tb.unique_prefixes.iter_mut().zip(&uq) {
                dst.append_from(src)?;
            }
            if let Some(id) = mpk {
                tb.max_auto_pk = Some(tb.max_auto_pk.map_or(id, |cur| cur.max(id)));
            }
        }
        Ok(())
    }

    fn preassign_auto_sequences(
        engine: &Engine,
        db: &str,
        tbl: &TableDef,
        rows: &mut [Vec<Value>],
    ) -> Result<bool, HpqlError> {
        let Some(auto_col_idx) = tbl.columns.iter().position(|c| c.auto_increment) else {
            return Ok(false);
        };
        let mut need_seq = 0usize;
        for vals in rows.iter_mut() {
            Engine::normalize_positional_row(tbl, vals)?;
            // Validate non-auto columns up front so malformed batches never burn sequence IDs.
            for (ci, col) in tbl.columns.iter().enumerate() {
                if ci == auto_col_idx {
                    continue;
                }
                let v = &vals[ci];
                if (col.nullable && matches!(v, Value::Null))
                    || (fast_read::value_matches_col_type(v, &col.col_type)
                        && !matches!(
                            col.col_type,
                            ColumnType::Str { max_len: Some(_) } | ColumnType::Decimal { .. }
                        ))
                {
                    continue;
                }
                let raw = std::mem::replace(&mut vals[ci], Value::Null);
                vals[ci] = coerce_value(raw, &col.col_type, col.nullable, &col.name)?;
            }
            if matches!(vals.get(auto_col_idx), Some(Value::Null)) {
                need_seq += 1;
            }
        }
        if need_seq == 0 {
            return Ok(true);
        }
        let first_id = engine.reserve_sequence_batch(db, tbl, need_seq)?;
        let mut next_id = first_id;
        let col_type = &tbl.columns[auto_col_idx].col_type;
        for vals in rows.iter_mut() {
            if matches!(vals.get(auto_col_idx), Some(Value::Null)) {
                vals[auto_col_idx] = match col_type {
                    ColumnType::I32 | ColumnType::I16 => {
                        Value::I32(i32::try_from(next_id).map_err(|_| {
                            HpqlError::Storage("AUTO_INCREMENT overflow for integer column".into())
                        })?)
                    }
                    _ => Value::I64(next_id),
                };
                next_id += 1;
            }
        }
        Ok(true)
    }
}

type SortedTablePairs = Vec<(String, FlatKvTable)>;

struct ConflictMatch {
    pk_bytes: Vec<u8>,
    row: RowMap,
    columns: Vec<String>,
}

impl ConflictMatch {
    fn matches_target(&self, target_cols: &[String]) -> bool {
        if target_cols.is_empty() {
            return true;
        }
        let target: BTreeSet<&str> = target_cols.iter().map(String::as_str).collect();
        let matched: BTreeSet<&str> = self.columns.iter().map(String::as_str).collect();
        target.len() == target_cols.len() && target == matched
    }
}

#[derive(Clone)]
struct JoinedSchema {
    qualifier: String,
    unaliased_table: Option<String>,
    columns: Vec<String>,
}

struct IncomingFk {
    child_table: Arc<TableDef>,
    child_col: ColumnDef,
    target_col: String,
    on_delete: FkAction,
    on_update: FkAction,
}

enum NestedBuckets {
    Hashed {
        family: u8,
        buckets: HashMap<Vec<u8>, Vec<RowMap>>,
        remaining: HashMap<Vec<u8>, usize>,
    },
    Linear(Vec<RowMap>),
}

struct PrefetchedNested {
    child_tbl: Arc<TableDef>,
    source_col: String,
    target_col: String,
    buckets: NestedBuckets,
}

#[derive(Default)]
struct AlterPlan {
    changed_indexes: BTreeSet<String>,
    rebuild_vectors: bool,
    // Preserve the defaults at ADD time. A later SET DEFAULT in the
    // same statement affects future inserts, not the existing rows.
    backfill: BTreeMap<String, Option<ColumnDef>>,
    non_null_no_default: Option<String>,
    dropped_cols: BTreeSet<String>,
    renamed_cols: Vec<(String, String)>,
}

impl<'a> CommitSeqGuard<'a> {
    fn enter(seq: &'a AtomicU64) -> Self {
        seq.fetch_add(1, Ordering::AcqRel);
        Self(seq)
    }
}

impl Drop for CommitSeqGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

/// Core `hpql` execution engine.
pub struct Engine {
    storage: Arc<dyn StorageEngine>,
    catalog: RwLock<Catalog>,
    table_cache: RwLock<TableCacheMap>,
    write_meta_cache: RwLock<WriteMetaCacheMap>,
    vectors: RwLock<VectorIndexMap>,
    publication: RwLock<()>,
    background_search: Mutex<()>,
    scopes: Mutex<search::Scopes>,
    locks: Arc<RowLockManager>,
    ddl_mu: Mutex<()>,
    schema_generation: AtomicU64,
    schema_commit_seq: AtomicU64,
    data_write_generation: AtomicU64,
    any_foreign_keys: AtomicBool,
    any_change_tracked: Arc<AtomicBool>,
    sequences: sequence::Sequences,
    observer: RwLock<Arc<dyn hpql_core::observe::ExecutionObserver>>,
    observer_active: AtomicBool,
    live_hub: LiveHub,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

impl Engine {
    /// Opens an [`Engine`] backed by `storage`, loading catalog metadata and rebuilding vector indexes.
    pub fn open(storage: Arc<dyn StorageEngine>) -> Result<Self, HpqlError> {
        let read_only = storage.is_read_only();
        let catalog = Catalog::load(storage.as_ref())?;
        catalog.validate_open(read_only)?;
        let generation = Catalog::load_schema_generation(storage.as_ref())?;
        let needs_index_migration =
            catalog.index_encoding_version < crate::catalog::CURRENT_INDEX_ENCODING_VERSION;
        if read_only && needs_index_migration {
            return Err(HpqlError::Storage(
                "legacy index encoding v0 requires read-write open to migrate before read-only access"
                    .into(),
            ));
        }
        if !read_only {
            let req = catalog.required_storage_features();
            if req != hpql_storage::HeaderFeatures::ZERO {
                storage.ensure_header_features(req)?;
            }
        }
        let degraded: BTreeSet<String> = if storage.is_multi_db() {
            storage
                .degraded_databases()
                .into_iter()
                .map(|(db, _)| db)
                .collect()
        } else {
            BTreeSet::new()
        };
        let mut any_fk = false;
        let mut any_tracked = !degraded.is_empty();
        for (db_name, db_meta) in &catalog.databases {
            let db_degraded = degraded.contains(db_name);
            for (tbl_name, tbl_def) in &db_meta.tables {
                if !any_fk && tbl_def.columns.iter().any(|c| c.foreign_key.is_some()) {
                    any_fk = true;
                }
                if !any_tracked
                    && !db_degraded
                    && changes::is_tracked(storage.as_ref(), db_name, tbl_name)?
                {
                    any_tracked = true;
                }
            }
        }
        let engine = Self {
            storage,
            catalog: RwLock::new(catalog),
            table_cache: RwLock::new(HashMap::new()),
            write_meta_cache: RwLock::new(HashMap::new()),
            vectors: RwLock::new(HashMap::new()),
            publication: RwLock::default(),
            background_search: Mutex::default(),
            scopes: Mutex::default(),
            locks: Arc::default(),
            ddl_mu: Mutex::new(()),
            schema_generation: AtomicU64::new(generation),
            schema_commit_seq: AtomicU64::new(0),
            data_write_generation: AtomicU64::new(1),
            any_foreign_keys: AtomicBool::new(any_fk),
            any_change_tracked: Arc::new(AtomicBool::new(any_tracked)),
            sequences: sequence::Sequences::default(),
            observer: RwLock::new(Arc::new(hpql_core::observe::NoopObserver)),
            observer_active: AtomicBool::new(false),
            live_hub: LiveHub::new(),
        };
        if engine.storage.is_multi_db() {
            let degraded: BTreeSet<String> = engine
                .storage
                .degraded_databases()
                .into_iter()
                .map(|(db, _)| db)
                .collect();
            let dbs: Vec<String> = engine
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?
                .databases
                .keys()
                .cloned()
                .collect();
            for db in dbs {
                if !degraded.contains(&db) {
                    let _ = engine.storage.create_database(&db);
                }
            }
        }
        if needs_index_migration {
            engine.migrate_index_encoding()?;
        }
        engine.rebuild_vector_indexes()?;
        Ok(engine)
    }

    /// Returns `(database_name, reason)` for any quarantined/degraded databases.
    pub fn degraded_databases(&self) -> Vec<(String, String)> {
        self.storage.degraded_databases()
    }

    /// Reloads catalog metadata and clears cached table definitions after an external
    /// storage snapshot refresh (e.g. a concurrent read-only reader refreshing after DDL).
    pub fn reload_catalog(&self) -> Result<(), HpqlError> {
        let read_only = self.storage.is_read_only();
        let catalog = Catalog::load(self.storage.as_ref())?;
        catalog.validate_open(read_only)?;
        if read_only
            && catalog.index_encoding_version < crate::catalog::CURRENT_INDEX_ENCODING_VERSION
        {
            return Err(HpqlError::Storage(
                "legacy index encoding v0 requires read-write open to migrate before read-only access"
                    .into(),
            ));
        }
        let generation = Catalog::load_schema_generation(self.storage.as_ref())?;
        let mut any_fk = false;
        let mut any_tracked = false;
        for (db_name, db_meta) in &catalog.databases {
            for (tbl_name, tbl_def) in &db_meta.tables {
                if !any_fk && tbl_def.columns.iter().any(|c| c.foreign_key.is_some()) {
                    any_fk = true;
                }
                if !any_tracked && changes::is_tracked(self.storage.as_ref(), db_name, tbl_name)? {
                    any_tracked = true;
                }
            }
        }
        {
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            *cat = catalog;
        }
        if let Ok(mut cache) = self.table_cache.write() {
            cache.clear();
        }
        self.any_foreign_keys.store(any_fk, Ordering::Release);
        self.any_change_tracked
            .store(any_tracked, Ordering::Release);
        let prev = self.schema_generation.load(Ordering::Acquire);
        self.schema_generation
            .store(generation.max(prev.saturating_add(1)), Ordering::Release);
        self.bump_write_generation();
        self.rebuild_vector_indexes()?;
        Ok(())
    }

    /// One-time automatic migration for legacy v0 catalogs: rebuilds all secondary indexes
    /// (and re-keys any Date/F64/Decimal primary keys) into the v1 byte-stuffed binary encoding
    /// in bounded per-table chunks so large production databases migrate within tight RAM caps.
    /// Crash-safe: `index_encoding_version` is persisted last, so an interrupted run retries cleanly.
    fn migrate_index_encoding(&self) -> Result<(), HpqlError> {
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        if cat.index_encoding_version >= crate::catalog::CURRENT_INDEX_ENCODING_VERSION {
            return Ok(());
        }
        let now = now_micros();
        for (db_name, db_meta) in &cat.databases {
            for (tbl_name, tbl_def) in &db_meta.tables {
                self.migrate_table_indexes(db_name, tbl_name, tbl_def, now)?;
            }
        }
        let mut next = cat.clone();
        next.index_encoding_version = crate::catalog::CURRENT_INDEX_ENCODING_VERSION;
        next.sync_required_features();
        next.save(self.storage.as_ref())?;
        *cat = next;
        Ok(())
    }

    fn migrate_table_indexes(
        &self,
        db_name: &str,
        tbl_name: &str,
        tbl_def: &TableDef,
        now: i64,
    ) -> Result<(), HpqlError> {
        const CHUNK_ROWS: usize = 2048;
        const FLUSH_OPS: usize = 8192;
        const FLUSH_BYTES: usize = 8 * 1024 * 1024;

        let indexes = Self::all_indexes(tbl_def);
        let pk_col = Self::pk_col(tbl_def)?;
        let pk_needs_rekey = matches!(
            pk_col.col_type,
            ColumnType::Date | ColumnType::F64 | ColumnType::Decimal { .. }
        );
        if indexes.is_empty() && !pk_needs_rekey {
            return Ok(());
        }
        let data_tbl = Self::data_table_name(db_name, tbl_name);

        // 1. Re-key Date/F64/Decimal primary keys before rebuilding secondary indexes.
        if pk_needs_rekey {
            self.rekey_table_pks(&data_tbl, tbl_def, pk_col)?;
        }
        if indexes.is_empty() {
            return Ok(());
        }

        // 2. Clear existing v0 index entries in bounded chunks (frees redb pages between commits).
        for idx in &indexes {
            let idx_tbl = Self::idx_table_name(db_name, tbl_name, &idx.name);
            loop {
                let pairs = self.storage.scan_window(&idx_tbl, 0, FLUSH_OPS)?;
                if pairs.is_empty() {
                    break;
                }
                let del_ops: Vec<BatchOp> = pairs
                    .into_iter()
                    .map(|(key, _)| BatchOp::Delete {
                        table: idx_tbl.clone(),
                        key,
                    })
                    .collect();
                self.storage.apply_batch(&del_ops)?;
            }
        }

        // 3. Stream live rows in bounded windows and write v1 index entries without holding a snapshot open.
        let idx_tables: Vec<String> = indexes
            .iter()
            .map(|idx| Self::idx_table_name(db_name, tbl_name, &idx.name))
            .collect();
        let mut offset = 0usize;
        let mut ops = Vec::new();
        let mut ops_bytes = 0usize;
        loop {
            let pairs = self.storage.scan_window(&data_tbl, offset, CHUNK_ROWS)?;
            let count = pairs.len();
            if count == 0 {
                break;
            }
            offset = offset.saturating_add(count);
            for (raw_key, raw_val) in pairs {
                let row = decode_row_for_table(tbl_def, &raw_val)?;
                if Self::is_expired(tbl_def, &row, now) {
                    continue;
                }
                for (idx, idx_tbl) in indexes.iter().zip(&idx_tables) {
                    if !Self::index_matches_row_map(idx, &row)? {
                        continue;
                    }
                    let idx_key = Self::encode_index_key(idx, &row, &raw_key)?;
                    let idx_val = Self::encode_index_val_for_map(idx, &raw_key, &row)?;
                    ops_bytes += idx_tbl.len() + idx_key.len() + idx_val.len() + 64;
                    ops.push(BatchOp::Put {
                        table: idx_tbl.clone(),
                        key: idx_key,
                        value: idx_val,
                    });
                }
                if ops.len() >= FLUSH_OPS || ops_bytes >= FLUSH_BYTES {
                    self.storage.apply_batch(&ops)?;
                    ops.clear();
                    ops_bytes = 0;
                }
            }
            if count < CHUNK_ROWS {
                break;
            }
        }
        if !ops.is_empty() {
            self.storage.apply_batch(&ops)?;
        }
        Ok(())
    }

    fn rekey_table_pks(
        &self,
        data_tbl: &str,
        tbl_def: &TableDef,
        pk_col: &ColumnDef,
    ) -> Result<(), HpqlError> {
        let mut rekey_ops = Vec::new();
        self.storage.visit(data_tbl, &mut |raw_key, raw_val| {
            let row = decode_row_for_table(tbl_def, raw_val)?;
            let new_pk = row
                .get(&pk_col.name)
                .map_or_else(|| raw_key.to_vec(), encode_key_value);
            if new_pk != raw_key {
                rekey_ops.push(BatchOp::Delete {
                    table: data_tbl.to_owned(),
                    key: raw_key.to_vec(),
                });
                rekey_ops.push(BatchOp::Put {
                    table: data_tbl.to_owned(),
                    key: new_pk,
                    value: raw_val.to_vec(),
                });
            }
            Ok(())
        })?;
        if !rekey_ops.is_empty() {
            self.storage.apply_batch(&rekey_ops)?;
        }
        Ok(())
    }

    /// Creates a bootstrap admin user with `ALL ON *.*` if no users exist yet.
    pub fn ensure_bootstrap_admin(
        &self,
        username: &str,
        password: &str,
    ) -> Result<bool, HpqlError> {
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        if !cat.users.is_empty() {
            return Ok(false);
        }
        if username.is_empty() || password.is_empty() {
            return Err(HpqlError::AuthFailed);
        }
        let password_hash = hash_password(password)?;
        let key = Catalog::user_key(username, "%");
        let mut next = cat.clone();
        next.users.insert(
            key,
            UserRecord {
                username: username.to_owned(),
                host: "%".to_owned(),
                password_hash,
                mysql_native_hash: None,
                grants: vec![GrantRecord {
                    privilege: Privilege::All,
                    database: "*".to_owned(),
                    table: "*".to_owned(),
                }],
            },
        );
        self.commit_catalog_locked(&mut cat, next)?;
        Ok(true)
    }

    /// Select the most specific account before checking credentials, including
    /// on the verified-password cache path. A wildcard is never a fallback
    /// password for an existing local account.
    pub fn matching_user(
        &self,
        username: &str,
        client_host: &str,
    ) -> Result<UserRecord, HpqlError> {
        let canonical = canonicalize_host(client_host);
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        cat.users
            .values()
            .filter(|u| u.username == username && host_matches(&u.host, canonical.as_ref()))
            .max_by_key(|u| {
                (
                    u.host == canonical.as_ref(),
                    u.host == "localhost",
                    u.host.len(),
                )
            })
            .cloned()
            .ok_or(HpqlError::AuthFailed)
    }

    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
        client_host: &str,
    ) -> Result<UserRecord, HpqlError> {
        static DUMMY_HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let dummy = DUMMY_HASH
            .get_or_init(|| hash_password("hpql-constant-time-dummy-secret").unwrap_or_default());
        let Ok(user) = self.matching_user(username, client_host) else {
            // Equalize Argon2id latency when the username/host does not exist.
            let _ = verify_password(password, dummy);
            return Err(HpqlError::AuthFailed);
        };
        if password.is_empty() {
            let _ = verify_password(password, dummy);
            return Err(HpqlError::AuthFailed);
        }
        if verify_password(password, &user.password_hash).unwrap_or(false) {
            Ok(user)
        } else {
            Err(HpqlError::AuthFailed)
        }
    }

    pub fn authenticate_mysql_native(
        &self,
        username: &str,
        client_host: &str,
        salt: &[u8],
        scramble: &[u8],
    ) -> Result<UserRecord, HpqlError> {
        let user = self.matching_user(username, client_host)?;
        if user.allows_native_login()
            && let Some(ref stage2) = user.mysql_native_hash
            && verify_mysql_native_scramble(stage2, salt, scramble)
        {
            Ok(user)
        } else {
            Err(HpqlError::AuthFailed)
        }
    }

    /// Bind an authenticated account to a session without caching its grants.
    pub fn authenticated_session(
        &self,
        user: UserRecord,
        native: bool,
        database: Option<String>,
    ) -> Result<Session, HpqlError> {
        let identity = Identity::new(user, native);
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        let current = identity.current(&cat)?;
        if let Some(db) = &database {
            Self::authorize_db_access(current, db)?;
        }
        let mut session = Session {
            identity: Some(identity),
            ..Session::default()
        };
        if let Some(db) = database {
            session.database = db;
        }
        Ok(session)
    }

    /// Revalidate the caller before checking the live metadata tree and writer.
    /// Never read from the caller's transaction snapshot or copy the catalog.
    pub fn check_health(&self, session: &Session, metrics: bool) -> Result<bool, HpqlError> {
        {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let user = session.user(&cat)?.ok_or(HpqlError::AuthFailed)?;
            if metrics {
                let allowed = Self::authorize_table_privilege(user, "*", "*", Privilege::Admin)
                    .is_ok()
                    || Self::authorize_table_privilege(user, "*", "*", Privilege::Metrics).is_ok();
                if !allowed {
                    return Err(HpqlError::PermissionDenied(
                        "metrics require global ADMIN or METRICS".into(),
                    ));
                }
            }
        }
        let session_db_healthy = !self
            .degraded_databases()
            .iter()
            .any(|(db, _)| db == &session.database);
        Ok(self.storage.writer_healthy()
            && session_db_healthy
            && self
                .storage
                .row_count(crate::catalog::META_TABLE)
                .is_ok_and(|n| n > 0))
    }

    /// Verifies that `user` holds at least one grant covering `db` (or `*`).
    pub fn authorize_db_access(user: &UserRecord, db: &str) -> Result<(), HpqlError> {
        if user.sees_database(db) {
            Ok(())
        } else {
            Err(HpqlError::PermissionDenied(format!(
                "access denied for user `{}@{}` to database `{db}`",
                user.username, user.host
            )))
        }
    }

    /// Checks whether `user` holds `needed` privilege on `target_db.target_table`.
    pub fn authorize_table_privilege(
        user: &UserRecord,
        target_db: &str,
        target_table: &str,
        needed: Privilege,
    ) -> Result<(), HpqlError> {
        let allowed = user.grants.iter().any(|g| {
            let priv_ok = g.privilege == Privilege::All || g.privilege == needed;
            let db_ok = g.database == "*" || g.database == target_db;
            let tbl_ok = g.table == "*" || g.table == target_table;
            priv_ok && db_ok && tbl_ok
        });
        if allowed {
            Ok(())
        } else {
            Err(HpqlError::PermissionDenied(format!(
                "user `{}@{}` lacks {:?} privilege on `{target_db}.{target_table}`",
                user.username, user.host, needed
            )))
        }
    }

    // Authorization checks live catalog grants; transactions also validate
    // `schema_generation` and `SCHEMA_GEN_KEY` on commit so revocations and DDL
    // invalidate concurrent sessions without blocking on row locks.
    fn authorize(&self, session: &Session, stmt: &Statement) -> Result<(), HpqlError> {
        if let Some(identity) = &session.identity {
            if let Some(pending) = session.pending_catalog() {
                Access {
                    catalog: pending,
                    user: identity.current(pending)?,
                    db: &session.database,
                }
                .check(stmt)?;
                return Ok(());
            }
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            Access {
                catalog: &cat,
                user: identity.current(&cat)?,
                db: &session.database,
            }
            .check(stmt)?;
        }
        Ok(())
    }

    /// Clears all rows, secondary index entries, and full-text postings for `table`
    /// (used by `SQLite` FTS5 `'delete-all'` commands). Works both inside and outside transactions.
    pub fn fts_delete_all(&self, session: &mut Session, table: &str) -> Result<(), HpqlError> {
        let db = session.database.clone();
        let tbl = self.session_table(session, &db, table)?;
        if session.in_transaction() {
            let mut ops = Vec::new();
            let tx = session.writer()?;
            Self::stage_purge_in_tx(&tx.data, &tx.data, &db, &tbl, &mut ops)?;
            tx.data.stage(ops)?;
            return Ok(());
        }
        for attempt in 0..8u64 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(1 + (attempt % 5)));
            }
            let mut tx = self.storage.begin_transaction()?;
            let mut ops = Vec::new();
            Self::stage_purge_in_tx(&tx, tx.snapshot(), &db, &tbl, &mut ops)?;
            tx.stage(ops)?;
            match self.storage.commit(tx) {
                Ok(()) => {
                    self.bump_write_generation();
                    return Ok(());
                }
                Err(HpqlError::TransactionConflict) => {}
                Err(e) => return Err(e),
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    /// Rebuilds all `FULLTEXT INDEX` postings on `table` from its current table rows
    /// (used by `SQLite` FTS5 `'rebuild'` commands). Works both inside and outside transactions.
    pub fn fts_rebuild(&self, session: &mut Session, table: &str) -> Result<(), HpqlError> {
        let db = session.database.clone();
        let tbl = self.session_table(session, &db, table)?;
        if tbl.fulltext_indexes.is_empty() {
            return Ok(());
        }
        let pk_col = Self::pk_col(&tbl)?;
        let data_tbl = Self::data_table_name(&db, &tbl.name);

        let build_ops = |tx: &hpql_storage::Transaction,
                         view: &dyn ReadView|
         -> Result<Vec<BatchOp>, HpqlError> {
            let mut ops = Vec::new();
            tx.watch_prefix(&data_tbl, &[])?;
            for fidx in &tbl.fulltext_indexes {
                let fts_tbl = fts::fts_table_name(&db, &tbl.name, &fidx.name);
                tx.watch_prefix(&fts_tbl, &[])?;
                Self::stage_clear(view, &fts_tbl, &mut ops)?;
            }
            let now = now_micros();
            view.visit(&data_tbl, &mut |_key, raw| {
                let row = decode_row_for_table(&tbl, raw)?;
                if !Self::is_expired(&tbl, &row, now)
                    && let Some(pk_val) = row.get(&pk_col.name)
                {
                    fts::emit_fts_put_ops_map(&db, &tbl, pk_val, &row, None, &mut ops);
                }
                Ok(())
            })?;
            Ok(ops)
        };

        if session.in_transaction() {
            let tx = session.writer()?;
            let ops = build_ops(&tx.data, &tx.data)?;
            tx.data.stage(ops)?;
            return Ok(());
        }
        for attempt in 0..8u64 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(1 + (attempt % 5)));
            }
            let mut tx = self.storage.begin_transaction()?;
            let ops = build_ops(&tx, tx.snapshot())?;
            tx.stage(ops)?;
            match self.storage.commit(tx) {
                Ok(()) => return Ok(()),
                Err(HpqlError::TransactionConflict) => {}
                Err(e) => return Err(e),
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    /// Returns the effective [`Catalog`] snapshot visible to `session`, including any uncommitted
    /// transactional DDL staged inside `session`'s active transaction.
    pub fn session_catalog_snapshot(&self, session: &Session) -> Result<Catalog, HpqlError> {
        if let Some(pending) = session.pending_catalog() {
            return Ok(pending.clone());
        }
        self.catalog_snapshot()
    }

    /// Parses and executes a single HPQL statement string.
    pub fn execute_str(
        &self,
        session: &mut Session,
        sql: &str,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let stmt = hpql_lang::parse_statement(sql)?;
        self.execute(session, &stmt, params)
    }

    /// Run one server statement, retaining the reservation through COMMIT or
    /// ROLLBACK. Both control paths remain available when a budget runs out.
    pub fn execute_limited(
        &self,
        session: &mut Session,
        stmt: &Statement,
        params: &Params,
        limits: &QueryLimits,
    ) -> Result<QueryResult, HpqlError> {
        if matches!(
            stmt,
            Statement::Commit | Statement::Rollback | Statement::RollbackToSavepoint { .. }
        ) {
            return self.execute(session, stmt, params);
        }
        let budget = session
            .tx
            .as_mut()
            .and_then(|tx| tx.budget.take())
            .unwrap_or_else(|| limits.start());
        let (mut budget, result) = budget.run(|| self.execute(session, stmt, params));
        if let Some(tx) = &mut session.tx {
            // The executor already poisons failed writes and locking reads.
            // A plain read may be retried with a smaller page.
            budget.finish_statement();
            tx.budget = Some(budget);
        }
        result
    }

    /// Starts a transaction directly on `session` without re-parsing `"BEGIN;"`.
    pub fn begin_tx_session(&self, session: &mut Session) -> Result<(), HpqlError> {
        if session.in_transaction() {
            return Err(HpqlError::TransactionState("transaction already active"));
        }
        let generation = self.quiescent_generation()?;
        session.tx = Some(self.start_tx(&session.database, generation)?);
        Ok(())
    }

    /// Starts an exclusive/single-writer transaction with per-read OCC tracking disabled.
    ///
    /// Commits still validate the snapshot revision and fail closed with
    /// [`HpqlError::TransactionConflict`] if any concurrent commit intervened.
    pub fn begin_write_tx_session(&self, session: &mut Session) -> Result<(), HpqlError> {
        if session.in_transaction() {
            return Err(HpqlError::TransactionState("transaction already active"));
        }
        let generation = self.quiescent_generation()?;
        let mut active = self.start_tx(&session.database, generation)?;
        active.data.disable_read_tracking();
        session.tx = Some(active);
        Ok(())
    }

    /// Commits the active transaction on `session` without re-parsing `"COMMIT;"`.
    pub fn commit_tx_session(&self, session: &mut Session) -> Result<(), HpqlError> {
        let tx = session.tx.take().ok_or(HpqlError::TransactionState(
            "no active transaction to commit",
        ))?;
        self.commit(tx)
    }

    /// Rolls back the active transaction on `session` without re-parsing `"ROLLBACK;"`.
    pub fn rollback_tx_session(&self, session: &mut Session) -> Result<(), HpqlError> {
        session.tx.take().ok_or(HpqlError::TransactionState(
            "no active transaction to rollback",
        ))?;
        Ok(())
    }

    fn capture_engine_savepoint(tx: &ActiveTx, name: &str) -> crate::transaction::EngineSavepoint {
        crate::transaction::EngineSavepoint {
            name: name.to_owned(),
            vectors: tx.vectors.clone(),
            untracked: tx.untracked.clone(),
            ordinals: tx.ordinals.clone(),
            sequence_advances: tx.sequence_advances.clone(),
            tx_sequences: tx.tx_sequences.clone(),
            pending_catalog: tx.pending_catalog.clone(),
            pending_created_tables: tx.pending_created_tables.clone(),
            pending_vector_defs: tx.pending_vector_defs.clone(),
            live_events_len: tx.live_events.len(),
            live_events_bytes: tx.live_events_bytes,
            live_overflow: tx.live_overflow.clone(),
        }
    }

    /// Establishes a named savepoint on the active transaction of `session`.
    pub fn savepoint_tx_session(&self, session: &mut Session, name: &str) -> Result<(), HpqlError> {
        let current_gen = self.schema_generation.load(Ordering::Acquire);
        let tx = session.tx.as_mut().ok_or(HpqlError::TransactionState(
            "SAVEPOINT requires an active transaction",
        ))?;
        if tx.failed {
            return Err(HpqlError::TransactionState(
                "transaction failed, rollback required",
            ));
        }
        if tx.generation != current_gen {
            tx.failed = true;
            tx.locks = Locks::new(Arc::clone(&self.locks));
            return Err(HpqlError::TransactionConflict);
        }
        tx.data.savepoint(name)?;
        let sp = Self::capture_engine_savepoint(tx, name);
        tx.savepoints.push(sp);
        tx.first_statement = false;
        Ok(())
    }

    /// Establishes an ephemeral internal savepoint for per-statement or per-row atomicity
    /// without clearing `tx.first_statement` or charging permanent memory retention.
    pub fn savepoint_internal_tx_session(
        &self,
        session: &mut Session,
        name: &str,
    ) -> Result<(), HpqlError> {
        let tx = session.tx.as_mut().ok_or(HpqlError::TransactionState(
            "SAVEPOINT requires an active transaction",
        ))?;
        tx.data.savepoint_internal(name)?;
        let sp = Self::capture_engine_savepoint(tx, name);
        tx.savepoints.push(sp);
        Ok(())
    }

    /// Releases a named savepoint (and any inner savepoints) on the active transaction of `session`.
    pub fn release_savepoint_tx_session(
        &self,
        session: &mut Session,
        name: &str,
    ) -> Result<(), HpqlError> {
        let current_gen = self.schema_generation.load(Ordering::Acquire);
        let tx = session.tx.as_mut().ok_or(HpqlError::TransactionState(
            "RELEASE SAVEPOINT requires an active transaction",
        ))?;
        if tx.failed {
            return Err(HpqlError::TransactionState(
                "transaction failed, rollback required",
            ));
        }
        if tx.generation != current_gen {
            tx.failed = true;
            tx.locks = Locks::new(Arc::clone(&self.locks));
            return Err(HpqlError::TransactionConflict);
        }
        let Some(pos) = tx
            .savepoints
            .iter()
            .rposition(|sp| sp.name.eq_ignore_ascii_case(name))
        else {
            return Err(HpqlError::TransactionState("unknown savepoint"));
        };
        tx.data.release_savepoint(name)?;
        tx.savepoints.truncate(pos);
        Ok(())
    }

    /// Rolls back staged changes to the named savepoint on the active transaction of `session`.
    ///
    /// Keeps the named savepoint active (discarding inner savepoints), keeps acquired row
    /// locks until outer `COMMIT`/`ROLLBACK`, and clears a recoverable statement failure flag.
    pub fn rollback_to_savepoint_tx_session(
        &self,
        session: &mut Session,
        name: &str,
    ) -> Result<(), HpqlError> {
        let current_gen = self.schema_generation.load(Ordering::Acquire);
        let tx = session.tx.as_mut().ok_or(HpqlError::TransactionState(
            "ROLLBACK TO SAVEPOINT requires an active transaction",
        ))?;
        if tx.generation != current_gen {
            tx.failed = true;
            tx.locks = Locks::new(Arc::clone(&self.locks));
            return Err(HpqlError::TransactionConflict);
        }
        let Some(pos) = tx
            .savepoints
            .iter()
            .rposition(|sp| sp.name.eq_ignore_ascii_case(name))
        else {
            return Err(HpqlError::TransactionState("unknown savepoint"));
        };
        tx.data.rollback_to_savepoint(name)?;
        let sp = &tx.savepoints[pos];
        tx.vectors.clone_from(&sp.vectors);
        tx.untracked.clone_from(&sp.untracked);
        tx.ordinals.clone_from(&sp.ordinals);
        tx.sequence_advances.clone_from(&sp.sequence_advances);
        tx.tx_sequences.clone_from(&sp.tx_sequences);
        tx.pending_catalog.clone_from(&sp.pending_catalog);
        tx.pending_created_tables
            .clone_from(&sp.pending_created_tables);
        tx.pending_vector_defs.clone_from(&sp.pending_vector_defs);
        tx.live_events.truncate(sp.live_events_len);
        tx.live_events_bytes = sp.live_events_bytes;
        tx.live_overflow.clone_from(&sp.live_overflow);
        tx.savepoints.truncate(pos + 1);
        tx.failed = false;
        Ok(())
    }

    /// Returns the current live storage commit revision counter (monotonically incremented on writes).
    pub fn storage_revision(&self) -> Result<u64, HpqlError> {
        Ok(self
            .storage
            .begin_transaction()?
            .live_revision()
            .unwrap_or(0))
    }

    /// Installs a custom [`hpql_core::observe::ExecutionObserver`] on this engine.
    /// Installing a [`hpql_core::observe::NoopObserver`] disables timing overhead completely.
    pub fn set_observer(&self, observer: Arc<dyn hpql_core::observe::ExecutionObserver>) {
        let active = !observer.is_noop();
        if let Ok(mut guard) = self.observer.write() {
            *guard = observer;
            self.observer_active.store(active, Ordering::Release);
        }
    }

    /// Returns the currently installed [`hpql_core::observe::ExecutionObserver`].
    #[must_use]
    pub fn observer(&self) -> Arc<dyn hpql_core::observe::ExecutionObserver> {
        self.observer.read().map_or_else(
            |_| {
                Arc::new(hpql_core::observe::NoopObserver)
                    as Arc<dyn hpql_core::observe::ExecutionObserver>
            },
            |g| Arc::clone(&g),
        )
    }

    /// Returns a reference to this engine's off-write [`LiveHub`].
    #[must_use]
    pub fn live_hub(&self) -> &LiveHub {
        &self.live_hub
    }

    /// Subscribes to committed row diffs on `(db, table)` with a bounded non-blocking queue.
    #[must_use]
    pub fn subscribe_live(&self, db: &str, table: &str, capacity: usize) -> LiveSubscription {
        self.live_hub.subscribe(db, table, capacity)
    }

    #[inline]
    fn record_observer_event(&self, event: hpql_core::observe::ObserverEvent) {
        if !self.observer_active.load(Ordering::Acquire) {
            return;
        }
        // Clone the observer Arc and release the read guard BEFORE invoking the callback
        // so pluggable observers cannot self-deadlock on `set_observer()` or starve writers.
        let obs = self.observer.read().ok().map(|guard| Arc::clone(&guard));
        if let Some(obs) = obs {
            obs.record(event);
        }
    }

    fn publish_live_events(
        &self,
        events: Vec<live::PendingLiveEvent>,
        overflow: BTreeMap<(String, String), u64>,
    ) {
        if events.is_empty() && overflow.is_empty() {
            return;
        }
        let mut dropped = self.live_hub.publish_committed(events);
        for ((db, table), skipped) in overflow {
            dropped = dropped.saturating_add(self.live_hub.signal_resnapshot(&db, &table, skipped));
        }
        if dropped > 0 {
            self.record_observer_event(hpql_core::observe::ObserverEvent::LiveDropped {
                count: dropped,
            });
        }
    }

    fn classify_statement_plan(stmt: &Statement) -> hpql_core::observe::PlanKind {
        use hpql_core::observe::PlanKind;
        match stmt {
            Statement::Get(q) => {
                if q.table.starts_with("_hpql_") {
                    PlanKind::VirtualSystem
                } else if q.near.is_some() {
                    PlanKind::VectorSearch
                } else {
                    PlanKind::Read
                }
            }
            Statement::Put(_) | Statement::Update(_) | Statement::Delete(_) => PlanKind::Write,
            Statement::Traverse { .. } => PlanKind::Traverse,
            Statement::Search { .. } => PlanKind::FulltextSearch,
            Statement::Begin
            | Statement::Commit
            | Statement::Rollback
            | Statement::Savepoint { .. }
            | Statement::ReleaseSavepoint { .. }
            | Statement::RollbackToSavepoint { .. } => PlanKind::TransactionControl,
            _ if is_ddl_or_admin(stmt) => PlanKind::Ddl,
            _ => PlanKind::Read,
        }
    }

    /// Executes a parsed [`Statement`].
    pub fn execute(
        &self,
        session: &mut Session,
        stmt: &Statement,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        if !self.observer_active.load(Ordering::Relaxed) {
            return self.execute_dispatched(session, stmt, params);
        }
        let started = std::time::Instant::now();
        let res = self.execute_dispatched(session, stmt, params);
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let rows = match &res {
            Ok(QueryResult::Rows { rows, affected, .. }) => (rows.len() as u64).max(*affected),
            _ => 0,
        };
        self.record_observer_event(hpql_core::observe::ObserverEvent::QueryCompleted {
            phase: hpql_core::observe::QueryPhase::Execute,
            plan: Self::classify_statement_plan(stmt),
            elapsed_us,
            rows,
            ok: res.is_ok(),
        });
        res
    }

    fn execute_dispatched(
        &self,
        session: &mut Session,
        stmt: &Statement,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        use Statement::{Begin, Commit, Delete, Get, Put, Rollback, Update};

        let _dml_guard = crate::eval::SessionDmlGuard::enter(
            session.last_changes,
            session.last_insert_rowid.unwrap_or(0),
            session.total_changes,
            session.sqlite_mode,
        );
        let _fk_guard = crate::eval::ScopedFkGuard::enter(session.foreign_keys);

        if let Some(tx) = &session.tx
            && !Arc::ptr_eq(&tx.locks.manager, &self.locks)
        {
            return Err(HpqlError::TransactionState(
                "transaction belongs to another engine",
            ));
        }
        if matches!(stmt, Rollback) {
            session.tx.take().ok_or(HpqlError::TransactionState(
                "no active transaction to rollback",
            ))?;
            return Ok(QueryResult::Message("TX ROLLBACK".into()));
        }
        if is_ddl_or_admin(stmt) {
            if session.in_transaction() && is_transactional_ddl(stmt) {
                return self.execute_in_tx(session, stmt, params, true, false);
            }
            return self.execute_ddl(session, stmt, params);
        }
        if matches!(stmt, Begin) {
            self.authorize(session, stmt)?;
            if session.in_transaction() {
                return Err(HpqlError::TransactionState("transaction already active"));
            }
            let generation = self.quiescent_generation()?;
            session.tx = Some(self.start_tx(&session.database, generation)?);
            return Ok(QueryResult::Message("TX BEGIN".into()));
        }
        if matches!(stmt, Commit) {
            self.authorize(session, stmt)?;
            let tx = session.tx.take().ok_or(HpqlError::TransactionState(
                "no active transaction to commit",
            ))?;
            self.commit(tx)?;
            return Ok(QueryResult::Message("TX COMMIT".into()));
        }
        if let Statement::Savepoint { name } = stmt {
            self.authorize(session, stmt)?;
            self.savepoint_tx_session(session, name)?;
            return Ok(QueryResult::Message(format!("SAVEPOINT {name}")));
        }
        if let Statement::ReleaseSavepoint { name } = stmt {
            self.authorize(session, stmt)?;
            self.release_savepoint_tx_session(session, name)?;
            return Ok(QueryResult::Message(format!("RELEASE SAVEPOINT {name}")));
        }
        if let Statement::RollbackToSavepoint { name } = stmt {
            self.authorize(session, stmt)?;
            self.rollback_to_savepoint_tx_session(session, name)?;
            return Ok(QueryResult::Message(format!(
                "ROLLBACK TO SAVEPOINT {name}"
            )));
        }

        let locking = statement_has_for_update(stmt);
        let write = matches!(stmt, Put(_) | Update(_) | Delete(_));
        if session.tx.is_some() {
            return Self::map_stray_raise_ignore(
                self.execute_in_tx(session, stmt, params, write, locking),
            );
        }

        // A simple read already runs inside one redb read transaction.
        let complex = matches!(
            stmt,
            Statement::Analyze(_)
                | Statement::Search { .. }
                | Statement::Changes { .. }
                | Statement::History { .. }
                | Statement::Traverse { .. }
        ) || matches!(stmt, Get(q) if q.derived.is_some()
        || q.table_func.is_some()
        || !q.ctes.is_empty()
        || !q.set_ops.is_empty()
        || !q.joins.is_empty()
        || q.near.is_some()
        || has_window_functions(&q.select)
        || q.filter.as_ref().is_some_and(expr_has_subquery)
        || q.select.iter().any(|item| {
            matches!(item, SelectItem::Nested(_))
                || matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr))
        }));
        let res = if !write && !locking {
            if complex {
                self.execute_snapshot_read(session, stmt, params)
            } else {
                self.execute_simple_read(session, stmt, params)
            }
        } else {
            self.autocommit(session, stmt, params)
        };
        Self::map_stray_raise_ignore(res)
    }

    fn map_stray_raise_ignore(
        res: Result<QueryResult, HpqlError>,
    ) -> Result<QueryResult, HpqlError> {
        match res {
            Err(HpqlError::Storage(ref msg)) if msg == crate::eval::RAISE_IGNORE_SENTINEL => {
                Err(HpqlError::Syntax {
                    offset: 0,
                    message: "RAISE() may only be used within a trigger-program".to_owned(),
                })
            }
            Err(e) => Err(crate::eval::strip_raise_prefix(e)),
            other => other,
        }
    }

    fn execute_ddl(
        &self,
        session: &mut Session,
        stmt: &Statement,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        if session.in_transaction() {
            return Err(HpqlError::TransactionState(
                "DDL and administration require autocommit",
            ));
        }
        // Perform CPU-heavy Argon2id hashing outside `ddl_mu` so user creation
        // or password rotation never stalls concurrent DDL/admin statements.
        match stmt {
            Statement::CreateUser {
                username,
                host,
                password,
                if_not_exists,
            } => {
                self.authorize(session, stmt)?;
                return self.exec_create_user(
                    session,
                    stmt,
                    username,
                    host,
                    password,
                    *if_not_exists,
                );
            }
            Statement::AlterUser {
                username,
                host,
                password,
            } => {
                self.authorize(session, stmt)?;
                return self.exec_alter_user(session, stmt, username, host, password);
            }
            _ => {}
        }
        let _ddl = self
            .ddl_mu
            .lock()
            .map_err(|_| HpqlError::Storage("ddl lock poisoned".into()))?;
        self.authorize(session, stmt)?;
        self.execute_inner(session, stmt, params)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_in_tx(
        &self,
        session: &mut Session,
        stmt: &Statement,
        params: &Params,
        write: bool,
        locking: bool,
    ) -> Result<QueryResult, HpqlError> {
        self.authorize(session, stmt)?;
        let current_gen = self.schema_generation.load(Ordering::Acquire);
        {
            let tx = session.writer()?;
            if tx.failed {
                return Err(HpqlError::TransactionState(
                    "transaction failed, rollback required",
                ));
            }
            if tx.generation != current_gen {
                // Immediately release held row locks so waiting sessions do not stall
                // until the conflicted client eventually rolls back.
                tx.failed = true;
                tx.locks = Locks::new(Arc::clone(&self.locks));
                return Err(HpqlError::TransactionConflict);
            }
        }
        let first_lock = session.writer()?.first_statement && locking;
        let stmt_sp = if write {
            let name = format!("__hpql_stmt_sp_{}", session.internal_sp_seq);
            session.internal_sp_seq = session.internal_sp_seq.wrapping_add(1);
            self.savepoint_internal_tx_session(session, &name)?;
            Some(name)
        } else {
            None
        };
        let saved_dml = (
            session.last_changes,
            session.total_changes,
            session.last_insert_rowid,
        );
        let mut result = self.execute_inner(session, stmt, params);
        // A locking read may have waited for a prior writer. Pin its post-wait
        // snapshot only if we have not returned any reads yet.
        if first_lock && matches!(result, Err(HpqlError::TransactionConflict)) {
            let db = session.database.clone();
            let (was_tracking, generation) = {
                let tx = session.writer()?;
                (tx.data.tracks_reads(), tx.generation)
            };
            let (mut fresh_data, fresh_pinned) = self.begin_watched_tx(&db)?;
            if !was_tracking {
                fresh_data.disable_read_tracking();
            }
            let mut fresh_tx = ActiveTx::new(
                fresh_data,
                Locks::new(Arc::clone(&self.locks)),
                generation,
                fresh_pinned,
                self.live_hub.clone(),
                Arc::clone(&self.any_change_tracked),
            );
            if let Some(ref sp_name) = stmt_sp {
                fresh_tx.data.savepoint_internal(sp_name)?;
                let sp = Self::capture_engine_savepoint(&fresh_tx, sp_name);
                fresh_tx.savepoints.push(sp);
            }
            session.tx = Some(fresh_tx);
            session.last_changes = saved_dml.0;
            session.total_changes = saved_dml.1;
            session.last_insert_rowid = saved_dml.2;
            crate::eval::update_session_dml_state(
                session.last_changes,
                session.last_insert_rowid.unwrap_or(0),
                session.total_changes,
                session.sqlite_mode,
            );
            result = self.execute_inner(session, stmt, params);
        }
        if let Err(ref err) = result {
            if crate::eval::is_raise_rollback(err) {
                // `RAISE(ROLLBACK, ...)` / `OR ROLLBACK` aborts the entire enclosing transaction.
                let _ = session.tx.take();
                session.last_changes = saved_dml.0;
                session.total_changes = saved_dml.1;
                session.last_insert_rowid = saved_dml.2;
                crate::eval::update_session_dml_state(
                    session.last_changes,
                    session.last_insert_rowid.unwrap_or(0),
                    session.total_changes,
                    session.sqlite_mode,
                );
                return result;
            }
            if let Some(ref sp_name) = stmt_sp {
                if !crate::eval::is_raise_fail(err) {
                    let _ = self.rollback_to_savepoint_tx_session(session, sp_name);
                    session.last_changes = saved_dml.0;
                    session.total_changes = saved_dml.1;
                    session.last_insert_rowid = saved_dml.2;
                    crate::eval::update_session_dml_state(
                        session.last_changes,
                        session.last_insert_rowid.unwrap_or(0),
                        session.total_changes,
                        session.sqlite_mode,
                    );
                }
                let _ = self.release_savepoint_tx_session(session, sp_name);
            }
        } else if let Some(ref sp_name) = stmt_sp {
            let _ = self.release_savepoint_tx_session(session, sp_name);
        }
        let sqlite_mode = session.sqlite_mode;
        let tx = session.writer()?;
        if !is_session_meta_stmt(stmt) {
            tx.first_statement = false;
        }
        tx.failed = match &result {
            Ok(_) => false,
            Err(HpqlError::TransactionConflict) => {
                // Release held row locks immediately on deadlock or stale-row conflict so
                // contending sessions do not wait until the client issues ROLLBACK.
                tx.locks = Locks::new(Arc::clone(&self.locks));
                true
            }
            Err(_) if sqlite_mode => false,
            Err(_) => write || locking,
        };
        result
    }

    fn execute_simple_read(
        &self,
        session: &mut Session,
        stmt: &Statement,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        for _ in 0..8 {
            let seq_before = self.quiescent_seq()?;
            self.authorize(session, stmt)?;
            let res = self.execute_inner(session, stmt, params);
            if self.schema_commit_seq.load(Ordering::Acquire) == seq_before {
                return res;
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    /// Runs a multi-step read-only autocommit query (JOIN, subquery, nested select,
    /// or `NEAR`) against a single pinned MVCC snapshot without read-set tracking.
    fn execute_snapshot_read(
        &self,
        session: &mut Session,
        stmt: &Statement,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        for _ in 0..8 {
            let seq_before = self.quiescent_seq()?;
            self.authorize(session, stmt)?;
            let (snap, pinned) = self.pin(&session.database)?;
            if self.schema_commit_seq.load(Ordering::Acquire) != seq_before {
                continue;
            }
            session.snapshot = Some(snap);
            session.pinned = Some(pinned);
            let res = self.execute_inner(session, stmt, params);
            session.snapshot = None;
            session.pinned = None;
            if self.schema_commit_seq.load(Ordering::Acquire) == seq_before {
                return res;
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    fn autocommit(
        &self,
        session: &mut Session,
        stmt: &Statement,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        for attempt in 0..8u64 {
            if attempt > 0 {
                // All locks from the previous attempt were released when `tx` dropped.
                // Brief deterministic jitter lets contending transactions break cycles.
                let jitter_ms = 1 + ((session.id.wrapping_mul(31) ^ attempt.wrapping_mul(17)) % 5);
                std::thread::sleep(std::time::Duration::from_millis(jitter_ms));
            }
            let locks = Locks::new(Arc::clone(&self.locks));
            let generation = self.quiescent_generation()?;
            self.authorize(session, stmt)?;
            // For a known single-row primary key, wait before pinning the snapshot so
            // contending increments don't compute stale values and retry needlessly.
            let target = match stmt {
                Statement::Update(q) => Some((&q.table, &q.filter)),
                Statement::Delete(q) => Some((&q.table, &q.filter)),
                _ => None,
            };
            if let Some((table, filter)) = target {
                let tbl = self.get_table(&session.database, table)?;
                let preds = collect_eq_predicates(filter, table, None, None, params);
                let pk_cols = Self::pk_cols(&tbl)?;
                if pk_cols.len() == 1 {
                    let pk = pk_cols[0];
                    if let Some((_, value)) = preds.into_iter().find(|(col, _)| *col == pk.name)
                        && !matches!(value, Value::Null)
                    {
                        let candidate =
                            crate::eval::apply_sqlite_numeric_affinity(&value, &pk.col_type)
                                .unwrap_or(value);
                        if let Ok(key) = coerce_value(candidate, &pk.col_type, false, &pk.name) {
                            locks.lock(&session.database, table, &encode_key_value(&key))?;
                        }
                    }
                } else {
                    let mut pk_vals = Vec::with_capacity(pk_cols.len());
                    let mut all_present = true;
                    for pk in &pk_cols {
                        if let Some((_, value)) = preds.iter().find(|(col, _)| *col == pk.name)
                            && !matches!(value, Value::Null)
                        {
                            pk_vals.push(coerce_value(
                                value.clone(),
                                &pk.col_type,
                                false,
                                &pk.name,
                            )?);
                        } else {
                            all_present = false;
                            break;
                        }
                    }
                    if all_present {
                        let pk_refs: Vec<&Value> = pk_vals.iter().collect();
                        let mut pk_bytes = Vec::new();
                        Self::encode_pk_values_into(&tbl, &pk_refs, &mut pk_bytes);
                        locks.lock(&session.database, table, &pk_bytes)?;
                    }
                }
            }
            let tx = match self.start_tx_with_locks(&session.database, locks, generation) {
                Ok(tx) => tx,
                Err(HpqlError::TransactionConflict) => continue,
                Err(e) => return Err(e),
            };
            let saved_dml = (
                session.last_changes,
                session.total_changes,
                session.last_insert_rowid,
            );
            session.tx = Some(tx);
            let result = self.execute_inner(session, stmt, params);
            let tx = session.tx.take().expect("implicit transaction");
            let result = result.and_then(|out| self.commit(tx).map(|()| out));
            if result.is_err() {
                session.last_changes = saved_dml.0;
                session.total_changes = saved_dml.1;
                session.last_insert_rowid = saved_dml.2;
                crate::eval::update_session_dml_state(
                    session.last_changes,
                    session.last_insert_rowid.unwrap_or(0),
                    session.total_changes,
                    session.sqlite_mode,
                );
            }
            if !matches!(result, Err(HpqlError::TransactionConflict)) {
                return result;
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    fn quiescent_seq(&self) -> Result<u64, HpqlError> {
        loop {
            let seq = self.schema_commit_seq.load(Ordering::Acquire);
            if seq & 1 == 0 {
                return Ok(seq);
            }
            drop(
                self.catalog
                    .read()
                    .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?,
            );
        }
    }

    fn quiescent_generation(&self) -> Result<u64, HpqlError> {
        let _ = self.quiescent_seq()?;
        Ok(self.schema_generation.load(Ordering::Acquire))
    }

    fn begin_watched_tx(
        &self,
        db: &str,
    ) -> Result<(hpql_storage::Transaction, vector::Pinned), HpqlError> {
        let (data, pinned) = self.pin(db)?;
        data.watch_key(crate::catalog::META_TABLE, crate::catalog::SCHEMA_GEN_KEY)?;
        Ok((data, pinned))
    }

    fn start_tx(&self, db: &str, expected_gen: u64) -> Result<ActiveTx, HpqlError> {
        self.start_tx_with_locks(db, Locks::new(Arc::clone(&self.locks)), expected_gen)
    }

    fn start_tx_with_locks(
        &self,
        db: &str,
        locks: Arc<Locks>,
        expected_gen: u64,
    ) -> Result<ActiveTx, HpqlError> {
        let (data, pinned) = self.begin_watched_tx(db)?;
        if self.schema_generation.load(Ordering::Acquire) != expected_gen {
            return Err(HpqlError::TransactionConflict);
        }
        Ok(ActiveTx::new(
            data,
            locks,
            expected_gen,
            pinned,
            self.live_hub.clone(),
            Arc::clone(&self.any_change_tracked),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn commit(&self, mut tx: ActiveTx) -> Result<(), HpqlError> {
        struct ScopeWriteGuard<'a>(&'a Mutex<search::Scopes>);
        impl Drop for ScopeWriteGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut scopes) = self.0.lock() {
                    scopes.end_write();
                }
            }
        }
        charge(0, 0)?;
        if tx.failed {
            return Err(HpqlError::TransactionState(
                "failed transaction rolled back",
            ));
        }
        let observe = self.observer_active.load(Ordering::Acquire);
        // Fold SQLite-mode transaction-local sequences into deferred commit advances.
        for (key, id) in std::mem::take(&mut tx.tx_sequences) {
            let entry = tx.sequence_advances.entry(key).or_insert(id);
            *entry = (*entry).max(id);
        }
        if let Some(mut next_cat) = tx.pending_catalog.take() {
            let live_events = std::mem::take(&mut tx.live_events);
            let live_overflow = std::mem::take(&mut tx.live_overflow);
            let mut commit_started = None;
            let commit_res: Result<(), HpqlError> = (|| {
                let _ddl = self
                    .ddl_mu
                    .lock()
                    .map_err(|_| HpqlError::Storage("ddl lock poisoned".into()))?;
                let mut seq_ranges = self.sequences.lock()?;
                let mut cat = self
                    .catalog
                    .write()
                    .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
                if tx.generation != self.schema_generation.load(Ordering::Acquire) {
                    return Err(HpqlError::TransactionConflict);
                }
                // Trim unused 64-ID reservation headroom from live sequence ceilings before
                // persisting `next_cat`, since in-memory sequence ranges are invalidated below.
                let mut trimmed_live = cat.clone();
                seq_ranges.trim(&mut trimmed_live);
                // Preserve live sequence watermarks for pre-existing tables not created/recreated
                // or renamed into in this transaction (overwriting any stale ceiling cloned when
                // `pending_catalog` was initialized).
                for (db_name, live_db) in &trimmed_live.databases {
                    if let Some(next_db) = next_cat.databases.get_mut(db_name) {
                        for (tbl_name, &seq) in &live_db.sequences {
                            if next_db.tables.contains_key(tbl_name)
                                && !tx
                                    .pending_created_tables
                                    .contains(&(db_name.clone(), tbl_name.clone()))
                            {
                                next_db.sequences.insert(tbl_name.clone(), seq);
                            }
                        }
                    }
                }
                // Fold deferred explicit-PK and SQLite-mode sequence advances into the staged catalog.
                for ((db, table), id) in &tx.sequence_advances {
                    if let Some(db_meta) = next_cat.databases.get_mut(db)
                        && db_meta.tables.contains_key(table)
                    {
                        let entry = db_meta.sequences.entry(table.clone()).or_insert(0);
                        if *id > *entry {
                            *entry = *id;
                        }
                    }
                }
                let next_gen = tx.generation + 1;
                next_cat.sync_required_features();
                next_cat.stage_in_tx(&mut tx.data, Some(next_gen))?;
                let req_features = next_cat.required_storage_features();
                drop(tx.pinned);
                if req_features != hpql_storage::HeaderFeatures::ZERO {
                    self.storage.ensure_header_features(req_features)?;
                }
                let scope_write = if tx.data.has_writes() {
                    self.scopes
                        .lock()
                        .map_err(vector::poisoned)?
                        .start_write(&tx.data);
                    Some(ScopeWriteGuard(&self.scopes))
                } else {
                    None
                };
                let seq_guard = CommitSeqGuard::enter(&self.schema_commit_seq);
                commit_started = observe.then(std::time::Instant::now);
                let publish_res = self.publish(tx.data, tx.vectors);
                drop(scope_write);
                publish_res?;
                if !tx.pending_vector_defs.is_empty() {
                    let mut vecs = self
                        .vectors
                        .write()
                        .map_err(|_| HpqlError::Storage("vector map lock poisoned".into()))?;
                    for (key, maybe_idx) in tx.pending_vector_defs {
                        if let Some(idx) = maybe_idx {
                            vecs.insert(key, idx);
                        } else {
                            vecs.remove(&key);
                        }
                    }
                }
                let has_fks = next_cat.databases.values().any(|db| {
                    db.tables
                        .values()
                        .any(|t| t.columns.iter().any(|c| c.foreign_key.is_some()))
                });
                self.any_foreign_keys.store(has_fks, Ordering::Release);
                let dbs: Vec<String> = next_cat.databases.keys().cloned().collect();
                *cat = next_cat;
                self.schema_generation.store(next_gen, Ordering::Release);
                for db in &dbs {
                    self.invalidate_table_cache(db, None);
                }
                drop(seq_guard);
                drop(cat);
                for db in &dbs {
                    seq_ranges.invalidate(db, None);
                }
                drop(seq_ranges);
                Ok(())
            })();
            // All Engine locks (`ddl_mu`, `sequences`, `catalog`, `publication`, `vectors`) are
            // released BEFORE invoking observer callbacks or LiveHub fan-out.
            if let Some(t0) = commit_started {
                let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                self.record_observer_event(hpql_core::observe::ObserverEvent::CommitCompleted {
                    elapsed_us,
                    ok: commit_res.is_ok(),
                });
            }
            commit_res?;
            self.publish_live_events(live_events, live_overflow);
            return Ok(());
        }
        if tx.generation != self.schema_generation.load(Ordering::Acquire) {
            return Err(HpqlError::TransactionConflict);
        }
        let live_events = tx.live_events;
        let live_overflow = tx.live_overflow;
        drop(tx.pinned);
        let scope_write = if tx.data.has_writes() {
            self.scopes
                .lock()
                .map_err(vector::poisoned)?
                .start_write(&tx.data);
            Some(ScopeWriteGuard(&self.scopes))
        } else {
            None
        };
        let started = observe.then(std::time::Instant::now);
        let result = self.commit_and_advance_sequences(tx.data, &tx.sequence_advances, tx.vectors);
        drop(scope_write);
        if let Some(t0) = started {
            let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.record_observer_event(hpql_core::observe::ObserverEvent::CommitCompleted {
                elapsed_us,
                ok: result.is_ok(),
            });
        }
        if result.is_ok() {
            self.publish_live_events(live_events, live_overflow);
        }
        result
    }

    #[inline]
    pub(crate) fn write_generation(&self) -> u64 {
        self.data_write_generation.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn bump_write_generation(&self) {
        self.data_write_generation.fetch_add(1, Ordering::Release);
    }

    /// Invalidates all sticky traversal adjacency caches attached to prepared
    /// [`PreparedTraverseI64`] plans on this engine.
    pub fn invalidate_traverse_caches(&self) {
        self.bump_write_generation();
    }

    fn publish(
        &self,
        data: hpql_storage::Transaction,
        changes: crate::transaction::VectorChanges,
    ) -> Result<(), HpqlError> {
        if changes.is_empty() {
            self.storage.commit(data)?;
            self.bump_write_generation();
            return Ok(());
        }
        // Publish immediately after row durability, even if a later sequence
        // checkpoint fails. Snapshot capture holds the matching read lock.
        let _publication = self.publication.write().map_err(vector::poisoned)?;
        let targets = self.vectors.read().map_err(vector::poisoned)?;
        self.storage.commit(data)?;
        self.bump_write_generation();
        for ((db, table, col, pk), vector) in changes {
            if let Some(index) = targets.get(&(db, table, col)) {
                let res = if let Some(v) = vector {
                    index.upsert_projected(&pk, &v.coordinates, v.projection)
                } else {
                    index.remove(&pk)
                };
                if let Err(err) = res {
                    return Err(HpqlError::CommitOutcomeUnknown(format!(
                        "row transaction committed, but vector index update failed: {err}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn commit_catalog_locked(
        &self,
        cat: &mut Catalog,
        mut next: Catalog,
    ) -> Result<u64, HpqlError> {
        next.sync_required_features();
        let next_gen = self.schema_generation.load(Ordering::Acquire) + 1;
        let _seq = CommitSeqGuard::enter(&self.schema_commit_seq);
        next.save_with_generation(self.storage.as_ref(), next_gen)?;
        *cat = next;
        self.schema_generation.store(next_gen, Ordering::Release);
        Ok(next_gen)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_inner(
        &self,
        session: &mut Session,
        stmt: &Statement,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        match stmt {
            Statement::CreateDatabase {
                name,
                if_not_exists,
            } => self.exec_create_db(name, *if_not_exists),
            Statement::DropDatabase { name, if_exists } => self.exec_drop_db(name, *if_exists),
            Statement::UseDatabase { name } => self.exec_use_db(session, name),
            Statement::ShowDatabases => self.exec_show_databases(session),
            Statement::ShowTables => self.exec_show_tables(session),
            Statement::ShowUsers => self.exec_show_users(),
            Statement::ShowGrants { target } => self.exec_show_grants(session, target.as_ref()),
            Statement::ShowIndexes { table } => self.exec_show_indexes(session, table),
            Statement::ShowColumns { table } => self.exec_show_columns(session, table),
            Statement::DropUser {
                username,
                host,
                if_exists,
            } => self.exec_drop_user(username, host, *if_exists),
            Statement::Grant {
                privileges,
                database,
                table,
                username,
                host,
            } => self.change_grants(privileges, database, table, username, host, true),
            Statement::Revoke {
                privileges,
                database,
                table,
                username,
                host,
            } => self.change_grants(privileges, database, table, username, host, false),
            Statement::CreateTable {
                table,
                if_not_exists,
            } => self.exec_create_table(session, table, *if_not_exists),
            Statement::AlterTable { table, actions } => {
                self.exec_alter_table(session, table, actions)
            }
            Statement::DropTable { name, if_exists } => {
                self.exec_drop_table(session, name, *if_exists)
            }
            Statement::CreateTrigger {
                trigger,
                if_not_exists,
            } => self.exec_create_trigger(session, trigger, *if_not_exists),
            Statement::DropTrigger { name, if_exists } => {
                self.exec_drop_trigger(session, name, *if_exists)
            }
            Statement::Get(q) => self.exec_get(session, q, params),
            Statement::Traverse { table, request } => {
                self.traverse(session, table, &search::request(params, request)?)
            }
            Statement::Track { table, request } => {
                let res = self.track(session, table, search::request(params, request)?);
                if res.is_ok() {
                    self.any_change_tracked.store(true, Ordering::Release);
                }
                res
            }
            Statement::Changes { table, request } => {
                self.changes(session, table, &search::request(params, request)?)
            }
            Statement::History { table, request } => {
                self.history(session, table, search::request(params, request)?)
            }
            Statement::Search { table, request } => {
                self.search(session, table, search::request(params, request)?)
            }
            Statement::Analyze(q) => self.analyze(session, q, params),
            Statement::Put(q) => {
                let res = self
                    .exec_put(session, q, params)
                    .and_then(QueryResult::check_returning)?;
                Self::record_session_dml(session, &res);
                Ok(res)
            }
            Statement::Update(q) => {
                let res = self
                    .exec_update(session, q, params)
                    .and_then(QueryResult::check_returning)?;
                Self::record_session_dml(session, &res);
                Ok(res)
            }
            Statement::Delete(q) => {
                let res = self
                    .exec_delete(session, q, params)
                    .and_then(QueryResult::check_returning)?;
                Self::record_session_dml(session, &res);
                Ok(res)
            }
            Statement::Explain(inner) => self.exec_explain(session, inner, params),
            Statement::SetOption { key, value } => {
                let val = eval_expr(value, None, params)?;
                if key.eq_ignore_ascii_case("strict_indexes") {
                    let Value::Bool(flag) = val else {
                        return Err(HpqlError::TypeMismatch {
                            expected: "bool".to_owned(),
                            actual: format!("{val:?}"),
                        });
                    };
                    session.strict_indexes = flag;
                    Ok(QueryResult::Message(format!("SET strict_indexes = {flag}")))
                } else {
                    Err(HpqlError::Syntax {
                        offset: 0,
                        message: format!("unknown session option `{key}`"),
                    })
                }
            }
            _ => Err(HpqlError::Syntax {
                offset: 0,
                message: "unsupported statement".to_owned(),
            }),
        }
    }

    fn record_session_dml(session: &mut Session, res: &QueryResult) {
        if let QueryResult::Rows {
            affected,
            last_insert_id,
            ..
        } = res
        {
            session.last_changes = *affected;
            session.total_changes = session.total_changes.saturating_add(*affected);
            if let Some(id) = *last_insert_id {
                session.last_insert_rowid = Some(id);
            }
            crate::eval::update_session_dml_state(
                session.last_changes,
                session.last_insert_rowid.unwrap_or(0),
                session.total_changes,
                session.sqlite_mode,
            );
        }
    }

    fn eval_fts_match_table_func(
        &self,
        session: &Session,
        tf: &hpql_lang::ast::TableFunc,
        outer_row: Option<&RowMap>,
        params: &Params,
    ) -> Result<compose::MaterializedCte, HpqlError> {
        if tf.args.len() < 2 || tf.args.len() > 3 {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: "fts_match() expects 2 or 3 arguments (table, query[, limit])".to_owned(),
            });
        }
        let table_name = match eval_expr(&tf.args[0], outer_row, params)? {
            Value::Str(s) => s,
            other => {
                return Err(HpqlError::TypeMismatch {
                    expected: "table name str".to_owned(),
                    actual: format!("{other:?}"),
                });
            }
        };
        let query_str = match eval_expr(&tf.args[1], outer_row, params)? {
            Value::Str(s) => s,
            Value::Null => String::new(),
            other => {
                return Err(HpqlError::TypeMismatch {
                    expected: "query str".to_owned(),
                    actual: format!("{other:?}"),
                });
            }
        };
        let limit = if let Some(lim_expr) = tf.args.get(2) {
            match eval_expr(lim_expr, outer_row, params)? {
                Value::I64(n) if n >= 0 => usize::try_from(n).unwrap_or(usize::MAX),
                Value::I32(n) if n >= 0 => usize::try_from(n).unwrap_or(usize::MAX),
                Value::I64(_) | Value::I32(_) | Value::Null => usize::MAX,
                other => {
                    return Err(HpqlError::TypeMismatch {
                        expected: "integer limit".to_owned(),
                        actual: format!("{other:?}"),
                    });
                }
            }
        } else {
            usize::MAX
        };
        let (mut cols, hits) = self.fts_search_rows_in_session(
            session,
            &table_name,
            &query_str,
            FtsSearchOptions::new(limit),
            params,
        )?;
        let visible_cols = cols.len();
        cols.push("rank".to_owned());
        let mut rows = Vec::with_capacity(hits.len());
        for (hit, mut row) in hits {
            row.values.push(Value::F64(-hit.score));
            rows.push(row);
        }
        Ok(compose::MaterializedCte {
            columns: cols,
            visible_cols,
            nocase_cols: Vec::new(),
            rows,
        })
    }

    /// Validates that a table definition is well-formed.
    pub fn validate_table(table: &TableDef) -> Result<(), HpqlError> {
        Self::validate_storage_name(&table.name)?;
        if table.columns.is_empty() {
            return Err(HpqlError::Storage(format!(
                "table `{}` must define at least one column",
                table.name
            )));
        }
        let mut columns: HashMap<&str, &ColumnDef> = HashMap::with_capacity(table.columns.len());
        let mut pk_count = 0usize;
        for col in &table.columns {
            Self::validate_column(table, col)?;
            if columns.insert(col.name.as_str(), col).is_some() {
                return Err(HpqlError::Storage(format!(
                    "duplicate column `{}` on `{}`",
                    col.name, table.name
                )));
            }
            if col.primary_key {
                pk_count += 1;
            }
        }
        if table.primary_key_columns.is_empty() {
            if pk_count == 0 {
                return Err(HpqlError::Storage(format!(
                    "table `{}` must define a PRIMARY KEY column",
                    table.name
                )));
            }
            if pk_count > 1 {
                return Err(HpqlError::Storage(format!(
                    "table `{}` cannot define multiple PRIMARY KEY columns (use table-level `PRIMARY KEY (a, b, ...)`)",
                    table.name
                )));
            }
        } else {
            let mut seen_pk = BTreeSet::new();
            for pk_name in &table.primary_key_columns {
                let Some(col) = columns.get(pk_name.as_str()) else {
                    return Err(HpqlError::Storage(format!(
                        "PRIMARY KEY references unknown column `{pk_name}` on `{}`",
                        table.name
                    )));
                };
                if !seen_pk.insert(pk_name.as_str()) {
                    return Err(HpqlError::Storage(format!(
                        "duplicate PRIMARY KEY column `{pk_name}` on `{}`",
                        table.name
                    )));
                }
                if col.nullable {
                    return Err(HpqlError::Storage(format!(
                        "PRIMARY KEY column `{}.{pk_name}` cannot be nullable",
                        table.name
                    )));
                }
                if table.primary_key_columns.len() > 1 && col.auto_increment {
                    return Err(HpqlError::Storage(format!(
                        "AUTO_INCREMENT column `{}.{pk_name}` is not supported on a composite PRIMARY KEY",
                        table.name
                    )));
                }
            }
            if table.primary_key_columns.len() > 1
                && table
                    .columns
                    .iter()
                    .any(|c| c.auto_increment && !Self::is_hidden_rowid_col(c))
            {
                return Err(HpqlError::Storage(format!(
                    "AUTO_INCREMENT is only supported on a single-column integer PRIMARY KEY on `{}`",
                    table.name
                )));
            }
        }
        Self::validate_table_indexes(table, &columns)?;
        if let Some(ttl_col) = &table.ttl_column {
            let Some(col) = columns.get(ttl_col.as_str()) else {
                return Err(HpqlError::Storage(format!(
                    "TTL column `{ttl_col}` does not exist on `{}`",
                    table.name
                )));
            };
            if col.col_type != ColumnType::Timestamp {
                return Err(HpqlError::Storage(format!(
                    "TTL column `{ttl_col}` on `{}` must have type timestamp",
                    table.name
                )));
            }
        }
        Self::validate_generated_and_checks(table)?;
        Ok(())
    }

    /// Validates generated column expressions (enforcing an acyclic production DAG) and
    /// `CHECK` constraints (validation-only, permitted to reference any column including
    /// generated columns and cross-column invariants).
    fn validate_generated_and_checks(table: &TableDef) -> Result<(), HpqlError> {
        let mut prod_deps: HashMap<usize, Vec<usize>> = HashMap::new();
        for (idx, col) in table.columns.iter().enumerate() {
            let Some(gen_def) = &col.generated else {
                continue;
            };
            if col.primary_key {
                return Err(HpqlError::Storage(format!(
                    "generated column `{}.{}` cannot be part of PRIMARY KEY",
                    table.name, col.name
                )));
            }
            if col.auto_increment {
                return Err(HpqlError::Storage(format!(
                    "generated column `{}.{}` cannot be AUTO_INCREMENT",
                    table.name, col.name
                )));
            }
            if col.default_value.is_some() {
                return Err(HpqlError::Storage(format!(
                    "generated column `{}.{}` cannot also specify DEFAULT",
                    table.name, col.name
                )));
            }
            let expr = hpql_lang::parse_expr(&gen_def.expr_sql).map_err(|e| {
                HpqlError::Storage(format!(
                    "invalid generated column expression on `{}.{}`: {e}",
                    table.name, col.name
                ))
            })?;
            let mut refs = Vec::new();
            validate_deterministic_row_expr(
                table,
                &expr,
                &format!("generated column `{}`", col.name),
                &mut refs,
            )?;
            if refs.contains(&idx) {
                return Err(HpqlError::Storage(format!(
                    "generated column `{}.{}` cannot reference itself",
                    table.name, col.name
                )));
            }
            prod_deps.insert(idx, refs);
        }

        // Verify the production dependency graph is a DAG (no cycles among generated columns).
        let _ = generated_topo_order_from_deps(table, &prod_deps)?;

        // Validate CHECK constraints after production columns (may cross-reference any columns).
        for (ci, chk) in table.check_constraints.iter().enumerate() {
            let label = chk.name.as_deref().map_or_else(
                || format!("CHECK constraint #{ci}"),
                |n| format!("CHECK `{n}`"),
            );
            let expr = hpql_lang::parse_expr(&chk.expr_sql).map_err(|e| {
                HpqlError::Storage(format!("invalid {label} on `{}`: {e}", table.name))
            })?;
            let mut refs = Vec::new();
            validate_deterministic_row_expr(table, &expr, &label, &mut refs)?;
        }
        Ok(())
    }

    fn validate_column(table: &TableDef, col: &ColumnDef) -> Result<(), HpqlError> {
        Self::validate_storage_name(&col.name)?;
        match &col.col_type {
            ColumnType::Char(0)
            | ColumnType::VarBinary(0)
            | ColumnType::Str { max_len: Some(0) } => {
                return Err(HpqlError::Storage("zero column width".into()));
            }
            ColumnType::Decimal { precision, scale }
                if *precision == 0 || *precision > 38 || *scale > *precision =>
            {
                return Err(HpqlError::Storage(format!(
                    "invalid decimal({precision}, {scale}) on `{}.{}` (require 1 <= precision <= 38 and scale <= precision)",
                    table.name, col.name
                )));
            }
            ColumnType::VecF32(0) => {
                return Err(HpqlError::Storage(format!(
                    "vector column `{}.{}` must have dimension > 0",
                    table.name, col.name
                )));
            }
            ColumnType::VecF16(_) => {
                return Err(HpqlError::Storage(format!(
                    "vec<f16> column `{}.{}` is not supported; use vec<f32, N>",
                    table.name, col.name
                )));
            }
            ColumnType::Enum(variants) => {
                if variants.is_empty() {
                    return Err(HpqlError::Storage(format!(
                        "enum column `{}.{}` must declare at least one variant",
                        table.name, col.name
                    )));
                }
                let unique: BTreeSet<&str> = variants.iter().map(String::as_str).collect();
                if unique.len() != variants.len() {
                    return Err(HpqlError::Storage(format!(
                        "enum column `{}.{}` has duplicate variants",
                        table.name, col.name
                    )));
                }
            }
            _ => {}
        }
        if col.primary_key && col.nullable {
            return Err(HpqlError::Storage(format!(
                "PRIMARY KEY column `{}.{}` cannot be nullable",
                table.name, col.name
            )));
        }
        if col.auto_increment {
            let is_hidden_rowid = Self::is_hidden_rowid_col(col);
            if !col.primary_key && !is_hidden_rowid {
                return Err(HpqlError::Storage(format!(
                    "AUTO_INCREMENT column `{}.{}` must be the PRIMARY KEY",
                    table.name, col.name
                )));
            }
            if !matches!(
                col.col_type,
                ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64
            ) {
                return Err(HpqlError::Storage(
                    "AUTO_INCREMENT requires an integer".into(),
                ));
            }
        }
        if let Some(fk) = &col.foreign_key {
            if fk.on_delete == FkAction::SetNull && !col.nullable {
                return Err(HpqlError::Storage(format!(
                    "ON DELETE SET NULL on `{}.{}` requires a nullable column",
                    table.name, col.name
                )));
            }
            if fk.on_update == FkAction::SetNull && !col.nullable {
                return Err(HpqlError::Storage(format!(
                    "ON UPDATE SET NULL on `{}.{}` requires a nullable column",
                    table.name, col.name
                )));
            }
        }
        if col.default_value.is_some() {
            if col.auto_increment {
                return Err(HpqlError::Storage(
                    "AUTO_INCREMENT cannot have a DEFAULT".into(),
                ));
            }
            input_value(col, None)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn validate_table_indexes(
        table: &TableDef,
        columns: &HashMap<&str, &ColumnDef>,
    ) -> Result<(), HpqlError> {
        let mut names = BTreeSet::new();
        for index in &table.indexes {
            Self::validate_storage_name(&index.name)?;
            if index.name.starts_with("__uq_") {
                return Err(HpqlError::Storage(format!(
                    "index name `{}` uses reserved `__uq_` prefix",
                    index.name
                )));
            }
            if !names.insert(index.name.as_str()) {
                return Err(HpqlError::Storage(format!(
                    "duplicate index `{}` on `{}`",
                    index.name, table.name
                )));
            }
            if index.columns.is_empty() {
                return Err(HpqlError::Storage(format!(
                    "index `{}` on `{}` must list at least one column",
                    index.name, table.name
                )));
            }
            let mut idx_cols = BTreeSet::new();
            for (slot, (name, _)) in index.columns.iter().enumerate() {
                if let Some(expr_sql) = index.key_expr_at(slot) {
                    let expr = cached_partial_where_expr(expr_sql)?;
                    let mut referenced = Vec::new();
                    validate_deterministic_row_expr(table, &expr, "index key", &mut referenced)?;
                    if !idx_cols.insert(expr_sql) {
                        return Err(HpqlError::Storage(format!(
                            "duplicate expression `{expr_sql}` in index `{}`",
                            index.name
                        )));
                    }
                } else {
                    if !columns.contains_key(name.as_str()) {
                        return Err(HpqlError::Storage(format!(
                            "unknown column `{name}` in index `{}`",
                            index.name
                        )));
                    }
                    if !idx_cols.insert(name.as_str()) {
                        return Err(HpqlError::Storage(format!(
                            "duplicate column `{name}` in index `{}`",
                            index.name
                        )));
                    }
                }
            }
            if let Some(where_sql) = &index.where_sql {
                let expr = cached_partial_where_expr(where_sql)?;
                let _ = fast_read::compile_partial_where(table, &expr)?;
            }
        }
        let mut vec_cols = BTreeSet::new();
        for vidx in &table.vector_indexes {
            Self::validate_storage_name(&vidx.name)?;
            if vidx.name.starts_with("__uq_") {
                return Err(HpqlError::Storage(format!(
                    "vector index name `{}` uses reserved `__uq_` prefix",
                    vidx.name
                )));
            }
            if !names.insert(vidx.name.as_str()) {
                return Err(HpqlError::Storage(format!(
                    "duplicate index `{}` on `{}`",
                    vidx.name, table.name
                )));
            }
            let Some(col) = columns.get(vidx.column.as_str()) else {
                return Err(HpqlError::Storage(format!(
                    "unknown column `{}` in vector index `{}`",
                    vidx.column, vidx.name
                )));
            };
            if !matches!(col.col_type, ColumnType::VecF32(d) if d > 0) {
                return Err(HpqlError::Storage(format!(
                    "vector index column `{}` must have type vec<f32, N>",
                    vidx.column
                )));
            }
            if !vec_cols.insert(vidx.column.as_str()) {
                return Err(HpqlError::Storage(format!(
                    "duplicate vector index on column `{}` of `{}`",
                    vidx.column, table.name
                )));
            }
        }
        if !table.fulltext_indexes.is_empty() {
            if table.is_composite_pk() {
                return Err(HpqlError::Storage(format!(
                    "FULLTEXT INDEX on `{}` requires a single-column primary key",
                    table.name
                )));
            }
            let pk = Self::pk_col(table)?;
            if fts::FtsPkKind::from_col_type(&pk.col_type).is_none() {
                return Err(HpqlError::Storage(format!(
                    "FULLTEXT INDEX on `{}` requires an i32, i64, uuid, uuid7, or str primary key",
                    table.name
                )));
            }
            for fidx in &table.fulltext_indexes {
                Self::validate_storage_name(&fidx.name)?;
                if fidx.name.starts_with("__uq_") {
                    return Err(HpqlError::Storage(format!(
                        "fulltext index name `{}` uses reserved `__uq_` prefix",
                        fidx.name
                    )));
                }
                if !names.insert(fidx.name.as_str()) {
                    return Err(HpqlError::Storage(format!(
                        "duplicate index `{}` on `{}`",
                        fidx.name, table.name
                    )));
                }
                if fidx.columns.is_empty() {
                    return Err(HpqlError::Storage(format!(
                        "FULLTEXT INDEX `{}` on `{}` must list at least one column",
                        fidx.name, table.name
                    )));
                }
                let mut fts_cols = BTreeSet::new();
                for (name, _) in &fidx.columns {
                    if !columns.contains_key(name.as_str()) {
                        return Err(HpqlError::Storage(format!(
                            "unknown column `{name}` in FULLTEXT INDEX `{}`",
                            fidx.name
                        )));
                    }
                    if !fts_cols.insert(name.as_str()) {
                        return Err(HpqlError::Storage(format!(
                            "duplicate column `{name}` in FULLTEXT INDEX `{}`",
                            fidx.name
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_table_fks(db: &DatabaseMeta, table: &TableDef) -> Result<(), HpqlError> {
        for col in &table.columns {
            let Some(fk) = &col.foreign_key else {
                continue;
            };
            let target_has_col = if fk.target_table == table.name {
                table.columns.iter().any(|c| c.name == fk.target_column)
            } else {
                db.tables
                    .get(&fk.target_table)
                    .is_some_and(|t| t.columns.iter().any(|c| c.name == fk.target_column))
            };
            if !target_has_col {
                return Err(HpqlError::Storage(format!(
                    "foreign key on `{}.{}` references unknown target `{}.{}`",
                    table.name, col.name, fk.target_table, fk.target_column
                )));
            }
        }
        Ok(())
    }

    // Physical names use colon/dot separators and backtick quoting; '*' is reserved for grant scopes.
    fn validate_storage_name(name: &str) -> Result<(), HpqlError> {
        if name.is_empty()
            || name.len() > 128
            || name == "*"
            || name.contains(':')
            || name.contains('.')
            || name.contains('`')
            || name.chars().any(char::is_control)
        {
            return Err(HpqlError::InvalidIdentifier(name.to_owned()));
        }
        Ok(())
    }

    fn data_table_name(db: &str, table: &str) -> String {
        format!("db:{db}:tbl:{table}")
    }

    fn idx_table_name(db: &str, table: &str, idx: &str) -> String {
        format!("db:{db}:idx:{table}:{idx}")
    }

    fn pk_col(table: &TableDef) -> Result<&ColumnDef, HpqlError> {
        if let Some(first) = table.primary_key_columns.first()
            && let Some(col) = table.columns.iter().find(|c| &c.name == first)
        {
            return Ok(col);
        }
        table
            .columns
            .iter()
            .find(|c| c.primary_key)
            .ok_or_else(|| HpqlError::Storage(format!("table `{}` has no PRIMARY KEY", table.name)))
    }

    pub(super) fn pk_cols(table: &TableDef) -> Result<Vec<&ColumnDef>, HpqlError> {
        if !table.primary_key_columns.is_empty() {
            let mut out = Vec::with_capacity(table.primary_key_columns.len());
            for name in &table.primary_key_columns {
                let col = table
                    .columns
                    .iter()
                    .find(|c| &c.name == name)
                    .ok_or_else(|| {
                        HpqlError::Storage(format!(
                            "table `{}` missing PRIMARY KEY column `{name}`",
                            table.name
                        ))
                    })?;
                out.push(col);
            }
            return Ok(out);
        }
        let cols: Vec<&ColumnDef> = table.columns.iter().filter(|c| c.primary_key).collect();
        if cols.is_empty() {
            return Err(HpqlError::Storage(format!(
                "table `{}` has no PRIMARY KEY",
                table.name
            )));
        }
        Ok(cols)
    }

    fn pk_col_indices(table: &TableDef) -> Result<Vec<usize>, HpqlError> {
        let idxs = table.pk_col_indices();
        if idxs.is_empty() {
            return Err(HpqlError::Storage(format!(
                "table `{}` has no PRIMARY KEY",
                table.name
            )));
        }
        Ok(idxs)
    }

    fn encode_pk_values_into(table: &TableDef, vals: &[&Value], out: &mut Vec<u8>) {
        if !table.is_composite_pk() && vals.len() == 1 {
            encode_key_value_into(vals[0], out);
            return;
        }
        for val in vals {
            encode_index_component(val, SortOrder::Asc, out);
        }
    }

    fn encode_pk_from_positional_into(
        table: &TableDef,
        pk_indices: &[usize],
        vals: &[Value],
        out: &mut Vec<u8>,
    ) {
        if !table.is_composite_pk() && pk_indices.len() == 1 {
            encode_key_value_into(&vals[pk_indices[0]], out);
            return;
        }
        for &idx in pk_indices {
            encode_index_component(&vals[idx], SortOrder::Asc, out);
        }
    }

    fn encode_pk_from_row(table: &TableDef, row: &RowMap) -> Result<Vec<u8>, HpqlError> {
        let pk_cols = Self::pk_cols(table)?;
        let mut out = Vec::with_capacity(pk_cols.len() * 16);
        if pk_cols.len() == 1 {
            let val = row.get(&pk_cols[0].name).ok_or_else(|| {
                HpqlError::Storage(format!(
                    "missing primary key column `{}` on table `{}`",
                    pk_cols[0].name, table.name
                ))
            })?;
            encode_key_value_into(val, &mut out);
        } else {
            for col in pk_cols {
                let val = row.get(&col.name).ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "missing primary key column `{}` on table `{}`",
                        col.name, table.name
                    ))
                })?;
                encode_index_component(val, SortOrder::Asc, &mut out);
            }
        }
        Ok(out)
    }

    /// Resolves a SQLite-compatible `INDEXED BY <name>` / `NOT INDEXED` hint on `table`,
    /// mapping `sqlite_autoindex_<table>_<n>` (1-based) to the table's non-rowid primary key
    /// and/or anonymous `UNIQUE` constraint indexes in declaration order.
    pub(super) fn resolve_index_hint(
        table: &TableDef,
        hint: Option<&hpql_lang::ast::IndexHint>,
    ) -> Result<ResolvedIndexHint, HpqlError> {
        match hint {
            None => Ok(ResolvedIndexHint::None),
            Some(hpql_lang::ast::IndexHint::NotIndexed) => Ok(ResolvedIndexHint::NotIndexed),
            Some(hpql_lang::ast::IndexHint::IndexedBy(name)) => {
                if Self::all_indexes(table).iter().any(|idx| idx.name == *name) {
                    return Ok(ResolvedIndexHint::NamedIndex(name.clone()));
                }
                if let Some(slot) = parse_sqlite_autoindex(name, &table.name) {
                    let mut auto_slots: Vec<ResolvedIndexHint> = Vec::new();
                    let has_pk_autoindex = table.is_composite_pk()
                        || table.hidden_rowid_col_index().is_some()
                        || Self::pk_col(table).is_ok_and(|pk| {
                            !matches!(
                                pk.col_type,
                                ColumnType::I16
                                    | ColumnType::U32
                                    | ColumnType::I32
                                    | ColumnType::I64
                            )
                        });
                    if has_pk_autoindex {
                        if !table.is_composite_pk()
                            && Self::pk_col(table).is_ok_and(|pk| pk.collate_nocase)
                        {
                            let pk = Self::pk_col(table)?;
                            auto_slots
                                .push(ResolvedIndexHint::NamedIndex(format!("__uq_{}", pk.name)));
                        } else {
                            auto_slots.push(ResolvedIndexHint::PrimaryKey);
                        }
                    }
                    let is_composite_pk = table.is_composite_pk();
                    for col in &table.columns {
                        if !col.hidden && col.unique && (!col.primary_key || is_composite_pk) {
                            auto_slots
                                .push(ResolvedIndexHint::NamedIndex(format!("__uq_{}", col.name)));
                        }
                    }
                    for idx in &table.indexes {
                        if idx.unique && is_auto_table_unique_name(&idx.name, &table.name) {
                            auto_slots.push(ResolvedIndexHint::NamedIndex(idx.name.clone()));
                        }
                    }
                    if let Some(resolved) = auto_slots.get(slot - 1) {
                        return Ok(resolved.clone());
                    }
                }
                Err(HpqlError::Storage(format!("no such index: {name}")))
            }
        }
    }

    fn all_indexes(table: &TableDef) -> Vec<IndexDef> {
        let mut out = table.indexes.clone();
        let is_composite_pk = table.is_composite_pk();
        for col in &table.columns {
            if (col.unique && (!col.primary_key || is_composite_pk))
                || (col.primary_key && !is_composite_pk && col.collate_nocase)
            {
                let name = format!("__uq_{}", col.name);
                if !out.iter().any(|i| i.name == name) {
                    let key_exprs = if col.collate_nocase {
                        vec![Some(format!("`{}` COLLATE NOCASE", col.name))]
                    } else {
                        Vec::new()
                    };
                    out.push(IndexDef {
                        name,
                        columns: vec![(col.name.clone(), SortOrder::Asc)],
                        unique: true,
                        include: Vec::new(),
                        where_sql: None,
                        key_exprs,
                    });
                }
            }
        }
        if table.columns.iter().any(|c| c.collate_nocase) {
            for idx in &mut out {
                let mut promoted = false;
                for (slot, (col_name, _)) in idx.columns.iter().enumerate() {
                    if idx.key_expr_at(slot).is_none()
                        && table
                            .columns
                            .iter()
                            .any(|c| c.name == *col_name && c.collate_nocase)
                    {
                        if idx.key_exprs.len() < idx.columns.len() {
                            idx.key_exprs.resize(idx.columns.len(), None);
                        }
                        idx.key_exprs[slot] = Some(format!("`{col_name}` COLLATE NOCASE"));
                        promoted = true;
                    }
                }
                let _ = promoted;
            }
        }
        out
    }

    pub(crate) fn index_matches_row_map(idx: &IndexDef, row: &RowMap) -> Result<bool, HpqlError> {
        let Some(sql) = &idx.where_sql else {
            return Ok(true);
        };
        let expr = cached_partial_where_expr(sql)?;
        let out = eval_expr(&expr, Some(row), &Params::new())?;
        Ok(is_truthy(&out))
    }

    fn encode_index_val_for_map(
        idx: &IndexDef,
        pk_bytes: &[u8],
        row: &RowMap,
    ) -> Result<Vec<u8>, HpqlError> {
        if idx.include.is_empty() {
            Ok(pk_bytes.to_vec())
        } else {
            row_codec::encode_covering_index_value_map(pk_bytes, row, &idx.include)
        }
    }

    pub(super) fn session_table(
        &self,
        session: &Session,
        db: &str,
        table: &str,
    ) -> Result<Arc<TableDef>, HpqlError> {
        if let Some(pending) = session.pending_catalog() {
            let db_meta = pending
                .databases
                .get(db)
                .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
            let tbl = db_meta.tables.get(table).cloned().ok_or_else(|| {
                let hint = hpql_core::suggest::format_did_you_mean(
                    table,
                    db_meta.tables.keys().map(String::as_str),
                );
                HpqlError::Storage(format!("table `{db}.{table}` does not exist{hint}"))
            })?;
            return Ok(Arc::new(tbl));
        }
        self.get_table(db, table)
    }

    fn get_table_in_cat(
        &self,
        cat: Option<&Catalog>,
        db: &str,
        table: &str,
    ) -> Result<Arc<TableDef>, HpqlError> {
        if let Some(pending) = cat {
            let db_meta = pending
                .databases
                .get(db)
                .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
            let tbl = db_meta.tables.get(table).cloned().ok_or_else(|| {
                let hint = hpql_core::suggest::format_did_you_mean(
                    table,
                    db_meta.tables.keys().map(String::as_str),
                );
                HpqlError::Storage(format!("table `{db}.{table}` does not exist{hint}"))
            })?;
            return Ok(Arc::new(tbl));
        }
        self.get_table(db, table)
    }

    pub fn get_table(&self, db: &str, table: &str) -> Result<Arc<TableDef>, HpqlError> {
        let seq_before = self.quiescent_seq()?;
        if let Ok(cache) = self.table_cache.read()
            && let Some((cached_seq, def)) = cache.get(db).and_then(|tables| tables.get(table))
            && *cached_seq == seq_before
        {
            return Ok(Arc::clone(def));
        }
        let (seq, def) = {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            let db_meta = cat
                .databases
                .get(db)
                .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
            let tbl = db_meta.tables.get(table).cloned().ok_or_else(|| {
                let hint = hpql_core::suggest::format_did_you_mean(
                    table,
                    db_meta.tables.keys().map(String::as_str),
                );
                HpqlError::Storage(format!("table `{db}.{table}` does not exist{hint}"))
            })?;
            let seq = self.schema_commit_seq.load(Ordering::Acquire);
            (seq, Arc::new(tbl))
        };
        if seq & 1 == 0
            && self.schema_commit_seq.load(Ordering::Acquire) == seq
            && let Ok(mut cache) = self.table_cache.write()
            && self.schema_commit_seq.load(Ordering::Acquire) == seq
        {
            cache
                .entry(db.into())
                .or_default()
                .insert(table.into(), (seq, Arc::clone(&def)));
        }
        Ok(def)
    }

    /// Lazily resolves non-hidden, non-generated column names for `table` without cloning
    /// the entire [`Catalog`] (uses `session.pending_catalog()` when active, else `table_cache`).
    #[must_use]
    pub fn session_table_columns(
        &self,
        session: Option<&Session>,
        db: &str,
        table: &str,
    ) -> Option<Vec<String>> {
        if let Some(pcat) = session.and_then(Session::pending_catalog) {
            let tbl = pcat.databases.get(db)?.tables.get(table)?;
            return Some(
                tbl.columns
                    .iter()
                    .filter(|c| !c.hidden && !c.is_generated())
                    .map(|c| c.name.clone())
                    .collect(),
            );
        }
        let tbl = self.get_table(db, table).ok()?;
        Some(
            tbl.columns
                .iter()
                .filter(|c| !c.hidden && !c.is_generated())
                .map(|c| c.name.clone())
                .collect(),
        )
    }

    fn get_table_write_meta(
        &self,
        db: &str,
        tbl: &TableDef,
        has_pending_catalog: bool,
    ) -> Result<Arc<CachedTableWriteMeta>, HpqlError> {
        if !has_pending_catalog {
            let seq_before = self.quiescent_seq()?;
            if let Ok(cache) = self.write_meta_cache.read()
                && let Some((cached_seq, meta)) =
                    cache.get(db).and_then(|tables| tables.get(&tbl.name))
                && *cached_seq == seq_before
            {
                return Ok(Arc::clone(meta));
            }
            let meta = Arc::new(CachedTableWriteMeta {
                data_table: Self::data_table_name(db, &tbl.name),
                resolved_indexes: Self::resolve_positional_indexes(db, tbl)?,
                resolved_fts: fts::resolve_fulltext_indexes(db, tbl)?,
            });
            if seq_before & 1 == 0
                && self.schema_commit_seq.load(Ordering::Acquire) == seq_before
                && let Ok(mut cache) = self.write_meta_cache.write()
                && self.schema_commit_seq.load(Ordering::Acquire) == seq_before
            {
                cache
                    .entry(db.into())
                    .or_default()
                    .insert(tbl.name.clone(), (seq_before, Arc::clone(&meta)));
            }
            return Ok(meta);
        }
        Ok(Arc::new(CachedTableWriteMeta {
            data_table: Self::data_table_name(db, &tbl.name),
            resolved_indexes: Self::resolve_positional_indexes(db, tbl)?,
            resolved_fts: fts::resolve_fulltext_indexes(db, tbl)?,
        }))
    }

    fn invalidate_table_cache(&self, db: &str, table: Option<&str>) {
        if let Ok(mut cache) = self.table_cache.write() {
            match table {
                Some(t) => {
                    if let Some(tables) = cache.get_mut(db) {
                        tables.remove(t);
                    }
                }
                None => {
                    cache.remove(db);
                }
            }
        }
        if let Ok(mut cache) = self.write_meta_cache.write() {
            match table {
                Some(t) => {
                    if let Some(tables) = cache.get_mut(db) {
                        tables.remove(t);
                    }
                }
                None => {
                    cache.remove(db);
                }
            }
        }
    }

    fn invalidate_all_table_cache(&self) {
        if let Ok(mut cache) = self.table_cache.write() {
            cache.clear();
        }
        if let Ok(mut cache) = self.write_meta_cache.write() {
            cache.clear();
        }
    }

    fn build_vector_index(
        tbl: &TableDef,
        column: &str,
        metric: VectorMetric,
        rows: &[RowMap],
    ) -> Result<Arc<FlatVectorIndex>, HpqlError> {
        let dim = tbl
            .columns
            .iter()
            .find(|col| col.name == column)
            .and_then(|col| match col.col_type {
                ColumnType::VecF32(d) | ColumnType::VecF16(d) => Some(d as usize),
                _ => None,
            })
            .ok_or_else(|| HpqlError::Storage("invalid vector column".into()))?;
        let index = Arc::new(FlatVectorIndex::new(dim, metric));
        let pk = &Self::pk_col(tbl)?.name;
        for row in rows {
            if let (Some(key), Some(Value::VecF32(v))) = (row.get(pk), row.get(column)) {
                index.upsert_projected(
                    &encode_key_value(key),
                    v,
                    vector::projection(tbl, row, None),
                )?;
            }
        }
        Ok(index)
    }

    fn rebuild_vector_indexes(&self) -> Result<(), HpqlError> {
        let cat = {
            let guard = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            let has_any = guard.databases.values().any(|db_meta| {
                db_meta
                    .tables
                    .values()
                    .any(|tbl_def| !tbl_def.vector_indexes.is_empty())
            });
            if !has_any {
                drop(guard);
                self.vectors
                    .write()
                    .map_err(|_| HpqlError::Storage("vector map lock poisoned".to_owned()))?
                    .clear();
                return Ok(());
            }
            guard.clone()
        };

        let mut rebuilt = VectorIndexMap::new();
        let now = now_micros();
        for (db_name, db_meta) in &cat.databases {
            for (tbl_name, tbl_def) in &db_meta.tables {
                if tbl_def.vector_indexes.is_empty() {
                    continue;
                }
                let mut indexes = Vec::new();
                for vidx in &tbl_def.vector_indexes {
                    let index = Self::build_vector_index(tbl_def, &vidx.column, vidx.metric, &[])?;
                    indexes.push((vidx.column.clone(), index));
                }
                let tx = self.storage.begin_db_transaction(db_name)?;
                let data = Self::data_table_name(db_name, tbl_name);
                let visit_res = tx.snapshot().visit(&data, &mut |key, value| {
                    let row = decode_row_for_table(tbl_def, value)?;
                    if !Self::is_expired(tbl_def, &row, now) {
                        for (column, index) in &indexes {
                            if let Some(Value::VecF32(v)) = row.get(column) {
                                index.upsert_projected(
                                    key,
                                    v,
                                    vector::projection(tbl_def, &row, None),
                                )?;
                            }
                        }
                    }
                    Ok(())
                });
                if let Err(err) = visit_res {
                    if self.storage.is_multi_db() {
                        continue;
                    }
                    return Err(err);
                }
                for (column, index) in indexes {
                    if let Ok(ns) =
                        hpql_storage::StorageNamespace::hnsw_graph(db_name, tbl_name, &column)
                        && let Ok(snap) = index.snapshot()
                    {
                        let _ = snap.load_persisted_graph(tx.snapshot(), &ns.encode(), b"hnsw_v1");
                    }
                    rebuilt.insert((db_name.clone(), tbl_name.clone(), column), index);
                }
            }
        }
        *self
            .vectors
            .write()
            .map_err(|_| HpqlError::Storage("vector map lock poisoned".to_owned()))? = rebuilt;
        Ok(())
    }

    /// Persists all built HNSW graphs for `db` into `db:<db>:vec:<table>:<column>`
    /// so subsequent restarts warm-load graphs without cold rebuilds.
    ///
    /// Returns the number of HNSW graphs persisted.
    pub fn persist_vector_graphs(&self, db: &str) -> Result<usize, HpqlError> {
        let snapshots: Vec<(String, String, hpql_storage::vector::VectorSnapshot)> = {
            let guard = self
                .vectors
                .read()
                .map_err(|_| HpqlError::Storage("vector map lock poisoned".to_owned()))?;
            let mut list = Vec::new();
            for ((database, table, column), index) in &*guard {
                if database == db {
                    list.push((table.clone(), column.clone(), index.snapshot()?));
                }
            }
            list
        };
        let mut persisted = 0usize;
        for (table, column, snap) in snapshots {
            let ns = hpql_storage::StorageNamespace::hnsw_graph(db, &table, &column)?.encode();
            if snap.persist_graph(self.storage.as_ref(), &ns, b"hnsw_v1")? {
                persisted += 1;
            }
        }
        Ok(persisted)
    }

    // --- Admin & DDL ---

    fn exec_create_db(&self, name: &str, if_not_exists: bool) -> Result<QueryResult, HpqlError> {
        Self::validate_storage_name(name)?;
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        if cat.databases.contains_key(name) {
            if if_not_exists {
                return Ok(QueryResult::Message(format!(
                    "DATABASE `{name}` already exists"
                )));
            }
            return Err(HpqlError::Storage(format!(
                "database `{name}` already exists"
            )));
        }
        self.storage.create_database(name)?;
        let mut next = cat.clone();
        next.databases.insert(
            name.to_owned(),
            DatabaseMeta {
                name: name.to_owned(),
                tables: BTreeMap::new(),
                sequences: BTreeMap::new(),
                user_version: 0,
                application_id: 0,
            },
        );
        self.commit_catalog_locked(&mut cat, next)?;
        Ok(QueryResult::Message(format!("CREATED DATABASE `{name}`")))
    }

    // Track prefix reads in `tx` so any concurrent DML on the purged table
    // conflicts cleanly and triggers a DDL retry rather than losing writes.
    fn stage_purge_in_tx(
        tx: &hpql_storage::Transaction,
        view: &dyn ReadView,
        db: &str,
        tbl: &TableDef,
        ops: &mut Vec<BatchOp>,
    ) -> Result<(), HpqlError> {
        let mut purge = |table: String| -> Result<(), HpqlError> {
            tx.watch_prefix(&table, &[])?;
            Self::stage_clear(view, &table, ops)
        };
        purge(Self::data_table_name(db, &tbl.name))?;
        purge(changes::name(db, &tbl.name))?;
        for idx in Self::all_indexes(tbl) {
            purge(Self::idx_table_name(db, &tbl.name, &idx.name))?;
        }
        for fidx in &tbl.fulltext_indexes {
            purge(fts::fts_table_name(db, &tbl.name, &fidx.name))?;
        }
        Ok(())
    }

    fn stage_move_table(
        tx: &hpql_storage::Transaction,
        view: &dyn ReadView,
        src: &str,
        dst: &str,
        ops: &mut Vec<BatchOp>,
    ) -> Result<(), HpqlError> {
        tx.watch_prefix(src, &[])?;
        tx.watch_prefix(dst, &[])?;
        view.visit(src, &mut |key, val| {
            charge(128 + key.len() + val.len() + src.len() + dst.len(), 1)?;
            ops.push(BatchOp::Put {
                table: dst.to_owned(),
                key: key.to_vec(),
                value: val.to_vec(),
            });
            ops.push(BatchOp::Delete {
                table: src.to_owned(),
                key: key.to_vec(),
            });
            Ok(())
        })
    }

    fn stage_rename_in_tx(
        tx: &hpql_storage::Transaction,
        view: &dyn ReadView,
        db: &str,
        tbl: &TableDef,
        new_name: &str,
        ops: &mut Vec<BatchOp>,
    ) -> Result<(), HpqlError> {
        Self::stage_move_table(
            tx,
            view,
            &Self::data_table_name(db, &tbl.name),
            &Self::data_table_name(db, new_name),
            ops,
        )?;
        Self::stage_move_table(
            tx,
            view,
            &changes::name(db, &tbl.name),
            &changes::name(db, new_name),
            ops,
        )?;
        for idx in Self::all_indexes(tbl) {
            Self::stage_move_table(
                tx,
                view,
                &Self::idx_table_name(db, &tbl.name, &idx.name),
                &Self::idx_table_name(db, new_name, &idx.name),
                ops,
            )?;
        }
        for fidx in &tbl.fulltext_indexes {
            Self::stage_move_table(
                tx,
                view,
                &fts::fts_table_name(db, &tbl.name, &fidx.name),
                &fts::fts_table_name(db, new_name, &fidx.name),
                ops,
            )?;
        }
        Ok(())
    }

    fn stage_clear(
        view: &dyn ReadView,
        table: &str,
        ops: &mut Vec<BatchOp>,
    ) -> Result<(), HpqlError> {
        view.visit(table, &mut |key, _| {
            charge(96 + key.len() + table.len(), 1)?;
            ops.push(BatchOp::Delete {
                table: table.to_owned(),
                key: key.to_vec(),
            });
            Ok(())
        })
    }

    fn exec_drop_db(&self, name: &str, if_exists: bool) -> Result<QueryResult, HpqlError> {
        let tables: Vec<TableDef> = {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let Some(db) = cat.databases.get(name) else {
                if if_exists {
                    return Ok(QueryResult::Message(format!(
                        "DATABASE `{name}` did not exist"
                    )));
                }
                return Err(HpqlError::Storage(format!(
                    "database `{name}` does not exist"
                )));
            };
            db.tables.values().cloned().collect()
        };
        if self.storage.is_multi_db() {
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let mut next = cat.clone();
            next.databases.remove(name);
            self.commit_catalog_locked(&mut cat, next)?;
            self.invalidate_table_cache(name, None);
            self.vectors
                .write()
                .map_err(|_| HpqlError::Storage("vector map lock poisoned".into()))?
                .retain(|(db, _, _), _| db != name);
            drop(cat);
            self.sequences.invalidate(name, None);
            self.storage.drop_database(name)?;
            return Ok(QueryResult::Message(format!("DROPPED DATABASE `{name}`")));
        }
        for attempt in 0..8u64 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(1 + (attempt % 5)));
            }
            let mut tx = self.storage.begin_transaction()?;
            let mut ops = Vec::new();
            for tbl in &tables {
                Self::stage_purge_in_tx(&tx, tx.snapshot(), name, tbl, &mut ops)?;
            }
            tx.stage(ops)?;
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let mut next = cat.clone();
            next.databases.remove(name);
            next.sync_required_features();
            let next_gen = self.schema_generation.load(Ordering::Acquire) + 1;
            next.stage_in_tx(&mut tx, Some(next_gen))?;
            let req_features = next.required_storage_features();
            if req_features != hpql_storage::HeaderFeatures::ZERO {
                self.storage.ensure_header_features(req_features)?;
            }
            let seq_guard = CommitSeqGuard::enter(&self.schema_commit_seq);
            match self.storage.commit(tx) {
                Ok(()) => {
                    *cat = next;
                    self.schema_generation.store(next_gen, Ordering::Release);
                    self.invalidate_table_cache(name, None);
                    self.vectors
                        .write()
                        .map_err(|_| HpqlError::Storage("vector map lock poisoned".into()))?
                        .retain(|(db, _, _), _| db != name);
                    drop(seq_guard);
                    drop(cat);
                    self.sequences.invalidate(name, None);
                    return Ok(QueryResult::Message(format!("DROPPED DATABASE `{name}`")));
                }
                Err(HpqlError::TransactionConflict) => {}
                Err(e) => return Err(e),
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    fn exec_use_db(&self, session: &mut Session, name: &str) -> Result<QueryResult, HpqlError> {
        if session.in_transaction() && session.database != name {
            return Err(HpqlError::TransactionState(
                "cannot switch databases inside an active transaction",
            ));
        }
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        if !cat.databases.contains_key(name) {
            return Err(HpqlError::Storage(format!(
                "database `{name}` does not exist"
            )));
        }
        session.database.clear();
        session.database.push_str(name);
        Ok(QueryResult::Message(format!("USING DATABASE `{name}`")))
    }

    fn exec_show_databases(&self, session: &Session) -> Result<QueryResult, HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let user = session.user(&cat)?;
        let rows = cat
            .databases
            .keys()
            .filter(|db| user.is_none_or(|u| u.sees_database(db)))
            .map(|db| Row {
                values: vec![Value::Str(db.clone())],
            })
            .collect();
        Ok(QueryResult::Rows {
            columns: vec!["database".to_owned()],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    fn exec_show_tables(&self, session: &Session) -> Result<QueryResult, HpqlError> {
        let cat = self.session_catalog_snapshot(session)?;
        let db = cat.databases.get(&session.database).ok_or_else(|| {
            HpqlError::Storage(format!("database `{}` does not exist", session.database))
        })?;
        let user = session.user(&cat)?;
        let rows = db
            .tables
            .keys()
            .filter(|table| user.is_none_or(|u| u.sees_table(&session.database, table)))
            .map(|t| Row {
                values: vec![Value::Str(t.clone())],
            })
            .collect();
        Ok(QueryResult::Rows {
            columns: vec!["table".to_owned()],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    fn exec_show_users(&self) -> Result<QueryResult, HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let rows = cat
            .users
            .values()
            .map(|u| Row {
                values: vec![
                    Value::Str(u.username.clone()),
                    Value::Str(u.host.clone()),
                    Value::I64(i64::try_from(u.grants.len()).unwrap_or(0)),
                ],
            })
            .collect();
        Ok(QueryResult::Rows {
            columns: vec![
                "username".to_owned(),
                "host".to_owned(),
                "grants".to_owned(),
            ],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    fn exec_show_indexes(&self, session: &Session, table: &str) -> Result<QueryResult, HpqlError> {
        let tbl = self.session_table(session, &session.database, table)?;
        let mut rows = Vec::new();
        for idx in Self::all_indexes(&tbl) {
            let cols = idx
                .columns
                .iter()
                .map(|(c, _)| c.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            rows.push(Row {
                values: vec![
                    Value::Str(idx.name),
                    Value::Str(if idx.unique { "UNIQUE" } else { "BTREE" }.to_owned()),
                    Value::Str(cols),
                ],
            });
        }
        for vidx in &tbl.vector_indexes {
            rows.push(Row {
                values: vec![
                    Value::Str(vidx.name.clone()),
                    Value::Str(format!("VECTOR({:?})", vidx.metric)),
                    Value::Str(vidx.column.clone()),
                ],
            });
        }
        Ok(QueryResult::Rows {
            columns: vec!["index".to_owned(), "kind".to_owned(), "columns".to_owned()],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    fn exec_show_columns(&self, session: &Session, table: &str) -> Result<QueryResult, HpqlError> {
        let tbl = self.session_table(session, &session.database, table)?;
        let rows = tbl
            .columns
            .iter()
            .filter(|c| !c.hidden)
            .map(|c| Row {
                values: vec![
                    Value::Str(c.name.clone()),
                    Value::Str(format_col_type(&c.col_type)),
                    Value::Bool(c.nullable),
                    Value::Bool(c.primary_key),
                    Value::Bool(c.auto_increment),
                    Value::Bool(c.unique),
                    c.default_value
                        .as_ref()
                        .map_or(Value::Null, ColumnDefault::value),
                    c.default_value
                        .as_ref()
                        .map_or(Value::Null, |v| Value::Str(v.literal())),
                ],
            })
            .collect();
        Ok(QueryResult::Rows {
            columns: vec![
                "column".to_owned(),
                "type".to_owned(),
                "nullable".to_owned(),
                "primary_key".to_owned(),
                "auto_increment".to_owned(),
                "unique".to_owned(),
                "default".to_owned(),
                "default_sql".to_owned(),
            ],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    fn exec_create_user(
        &self,
        session: &Session,
        stmt: &Statement,
        username: &str,
        host: &str,
        password: &str,
        if_not_exists: bool,
    ) -> Result<QueryResult, HpqlError> {
        if host.is_empty() || host.contains('@') {
            return Err(HpqlError::InvalidIdentifier(host.into()));
        }
        let key = Catalog::user_key(username, host);
        if username.is_empty() || password.is_empty() {
            return Err(HpqlError::AuthFailed);
        }
        // Fast-path existence check before burning Argon2id CPU.
        {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            if cat.users.contains_key(&key) {
                if if_not_exists {
                    return Ok(QueryResult::Message(format!("USER `{key}` already exists")));
                }
                return Err(HpqlError::Storage(format!("user `{key}` already exists")));
            }
        }
        let password_hash = hash_password(password)?;
        let native_hash = mysql_native_hash(password);
        let _ddl = self
            .ddl_mu
            .lock()
            .map_err(|_| HpqlError::Storage("ddl lock poisoned".into()))?;
        self.authorize(session, stmt)?;
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        if cat.users.contains_key(&key) {
            if if_not_exists {
                return Ok(QueryResult::Message(format!("USER `{key}` already exists")));
            }
            return Err(HpqlError::Storage(format!("user `{key}` already exists")));
        }
        let mut next = cat.clone();
        next.users.insert(
            key.clone(),
            UserRecord {
                username: username.to_owned(),
                host: host.to_owned(),
                password_hash,
                mysql_native_hash: Some(native_hash),
                grants: Vec::new(),
            },
        );
        self.commit_catalog_locked(&mut cat, next)?;
        Ok(QueryResult::Message(format!("CREATED USER `{key}`")))
    }

    fn exec_alter_user(
        &self,
        session: &Session,
        stmt: &Statement,
        username: &str,
        host: &str,
        password: &str,
    ) -> Result<QueryResult, HpqlError> {
        if username.is_empty() || host.is_empty() || host.contains('@') || password.is_empty() {
            return Err(HpqlError::AuthFailed);
        }
        let key = Catalog::user_key(username, host);
        {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            if !cat
                .users
                .get(&key)
                .is_some_and(|u| u.username == username && u.host == host)
            {
                return Err(HpqlError::Storage(format!("user `{key}` does not exist")));
            }
        }
        let password_hash = hash_password(password)?;
        let candidate_native = mysql_native_hash(password);
        let _ddl = self
            .ddl_mu
            .lock()
            .map_err(|_| HpqlError::Storage("ddl lock poisoned".into()))?;
        self.authorize(session, stmt)?;
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let mut next = cat.clone();
        let user = next
            .users
            .get_mut(&key)
            .filter(|u| u.username == username && u.host == host)
            .ok_or_else(|| HpqlError::Storage(format!("user `{key}` does not exist")))?;
        user.password_hash = password_hash;
        user.mysql_native_hash = if user.grants.iter().any(|g| {
            g.database == "*"
                && g.table == "*"
                && matches!(g.privilege, Privilege::All | Privilege::Admin)
        }) {
            None
        } else {
            Some(candidate_native)
        };
        self.commit_catalog_locked(&mut cat, next)?;
        Ok(QueryResult::Message(format!("ALTERED USER `{key}`")))
    }

    fn exec_drop_user(
        &self,
        username: &str,
        host: &str,
        if_exists: bool,
    ) -> Result<QueryResult, HpqlError> {
        let key = Catalog::user_key(username, host);
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let Some(existing) = cat.users.get(&key) else {
            if if_exists {
                return Ok(QueryResult::Message(format!("USER `{key}` does not exist")));
            }
            return Err(HpqlError::Storage(format!("user `{key}` does not exist")));
        };
        let is_global_admin = |u: &UserRecord| {
            u.grants.iter().any(|g| {
                g.database == "*"
                    && g.table == "*"
                    && matches!(g.privilege, Privilege::All | Privilege::Admin)
            })
        };
        if is_global_admin(existing) {
            let remaining_admins = cat
                .users
                .iter()
                .filter(|(k, u)| k.as_str() != key.as_str() && is_global_admin(u))
                .count();
            if remaining_admins == 0 {
                return Err(HpqlError::PermissionDenied(
                    "cannot drop the last global admin user".into(),
                ));
            }
        }
        let mut next = cat.clone();
        next.users.remove(&key);
        self.commit_catalog_locked(&mut cat, next)?;
        Ok(QueryResult::Message(format!("DROPPED USER `{key}`")))
    }

    fn exec_show_grants(
        &self,
        session: &Session,
        target: Option<&(String, String)>,
    ) -> Result<QueryResult, HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let user = if let Some((username, host)) = target {
            let key = Catalog::user_key(username, host);
            cat.users
                .get(&key)
                .filter(|u| u.username == *username && u.host == *host)
                .ok_or_else(|| HpqlError::Storage(format!("user `{key}` does not exist")))?
        } else {
            let Some(u) = session.user(&cat)? else {
                return Ok(QueryResult::Rows {
                    columns: vec!["grant".to_owned()],
                    rows: vec![Row {
                        values: vec![Value::Str(
                            "GRANT ALL ON `*`.`*` TO '<local>'@'localhost'".to_owned(),
                        )],
                    }],
                    next_cursor: None,
                    affected: 0,
                    last_insert_id: None,
                });
            };
            u
        };
        let rows: Vec<Row> = user
            .grants
            .iter()
            .map(|g| {
                let priv_name = match g.privilege {
                    Privilege::All => "ALL",
                    Privilege::Read => "READ",
                    Privilege::Write => "WRITE",
                    Privilege::Ddl => "DDL",
                    Privilege::Admin => "ADMIN",
                    Privilege::Metrics => "METRICS",
                };
                Row {
                    values: vec![Value::Str(format!(
                        "GRANT {priv_name} ON `{}`.`{}` TO '{}'@'{}'",
                        g.database, g.table, user.username, user.host
                    ))],
                }
            })
            .collect();
        Ok(QueryResult::Rows {
            columns: vec!["grant".to_owned()],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    fn change_grants(
        &self,
        privileges: &[String],
        database: &str,
        table: &str,
        username: &str,
        host: &str,
        grant: bool,
    ) -> Result<QueryResult, HpqlError> {
        let key = Catalog::user_key(username, host);
        let parsed: Vec<_> = privileges
            .iter()
            .map(|p| Privilege::parse(p))
            .collect::<Result<_, _>>()?;
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        let mut next = cat.clone();
        let user = next
            .users
            .get_mut(&key)
            .filter(|u| u.username == username && u.host == host)
            .ok_or_else(|| HpqlError::Storage(format!("user `{key}` does not exist")))?;
        if grant {
            for privilege in parsed {
                let rec = GrantRecord {
                    privilege,
                    database: database.to_owned(),
                    table: table.to_owned(),
                };
                if !user.grants.contains(&rec) {
                    user.grants.push(rec);
                }
            }
            if !user.allows_native_login() {
                // Global ALL/ADMIN accounts never use MySQL native auth; drop weak double-SHA1 hash.
                user.mysql_native_hash = None;
            }
        } else {
            user.revoke_at_scope(database, table, &parsed)?;
        }
        // Never publish an in-memory privilege change if persistence failed.
        self.commit_catalog_locked(&mut cat, next)?;
        let (action, preposition) = if grant {
            ("GRANTED", "TO")
        } else {
            ("REVOKED", "FROM")
        };
        Ok(QueryResult::Message(format!(
            "{action} ON `{database}.{table}` {preposition} `{key}`"
        )))
    }

    fn exec_create_table(
        &self,
        session: &mut Session,
        table: &TableDef,
        if_not_exists: bool,
    ) -> Result<QueryResult, HpqlError> {
        Self::validate_table(table)?;
        // Build vector index objects before touching live catalog or vector map.
        let mut new_vectors = Vec::with_capacity(table.vector_indexes.len());
        for vidx in &table.vector_indexes {
            let index = Self::build_vector_index(table, &vidx.column, vidx.metric, &[])?;
            new_vectors.push((vidx.column.clone(), index));
        }

        if session.in_transaction() {
            let db_name = session.database.clone();
            let mut next = self.session_catalog_snapshot(session)?;
            let db = next.databases.get(&db_name).ok_or_else(|| {
                HpqlError::Storage(format!("database `{db_name}` does not exist"))
            })?;
            if db.tables.contains_key(&table.name) {
                if if_not_exists {
                    return Ok(QueryResult::Message(format!(
                        "TABLE `{}` already exists",
                        table.name
                    )));
                }
                return Err(HpqlError::Storage(format!(
                    "table `{}` already exists",
                    table.name
                )));
            }
            Self::validate_table_fks(db, table)?;
            next.databases
                .get_mut(&db_name)
                .expect("database checked above")
                .tables
                .insert(table.name.clone(), table.clone());
            let tx = session.writer()?;
            tx.pending_catalog = Some(next);
            tx.pending_created_tables
                .insert((db_name.clone(), table.name.clone()));
            for (column, index) in new_vectors {
                tx.pending_vector_defs
                    .insert((db_name.clone(), table.name.clone(), column), Some(index));
            }
            return Ok(QueryResult::Message(format!(
                "CREATED TABLE `{}`",
                table.name
            )));
        }

        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let db = cat.databases.get(&session.database).ok_or_else(|| {
            HpqlError::Storage(format!("database `{}` does not exist", session.database))
        })?;
        if db.tables.contains_key(&table.name) {
            if if_not_exists {
                return Ok(QueryResult::Message(format!(
                    "TABLE `{}` already exists",
                    table.name
                )));
            }
            return Err(HpqlError::Storage(format!(
                "table `{}` already exists",
                table.name
            )));
        }
        Self::validate_table_fks(db, table)?;

        let mut next = cat.clone();
        next.databases
            .get_mut(&session.database)
            .expect("database checked above")
            .tables
            .insert(table.name.clone(), table.clone());
        self.commit_catalog_locked(&mut cat, next)?;
        if table.columns.iter().any(|c| c.foreign_key.is_some()) {
            self.any_foreign_keys.store(true, Ordering::Release);
        }
        self.invalidate_table_cache(&session.database, Some(&table.name));
        if !new_vectors.is_empty() {
            let mut vecs = self
                .vectors
                .write()
                .map_err(|_| HpqlError::Storage("vector map lock poisoned".to_owned()))?;
            for (column, index) in new_vectors {
                vecs.insert(
                    (session.database.clone(), table.name.clone(), column),
                    index,
                );
            }
        }
        Ok(QueryResult::Message(format!(
            "CREATED TABLE `{}`",
            table.name
        )))
    }

    #[allow(clippy::too_many_lines)]
    fn exec_rename_table(
        &self,
        session: &mut Session,
        old_name: &str,
        new_name: &str,
    ) -> Result<QueryResult, HpqlError> {
        Self::validate_storage_name(new_name)?;
        if old_name == new_name {
            return Ok(QueryResult::Message(format!(
                "RENAMED TABLE `{old_name}` TO `{new_name}`"
            )));
        }
        let db_name = session.database.clone();

        if session.in_transaction() {
            let old_key = (db_name.clone(), old_name.to_owned());
            let new_key = (db_name.clone(), new_name.to_owned());
            let old_was_pending_created = session
                .tx
                .as_ref()
                .is_some_and(|tx| tx.pending_created_tables.contains(&old_key));
            let (mut next, live_issued) = {
                let seq_ranges = self.sequences.lock()?;
                let mut next = self.session_catalog_snapshot(session)?;
                seq_ranges.trim(&mut next);
                let issued = seq_ranges.issued_for(&db_name, old_name);
                (next, issued)
            };
            let db_meta = next.databases.get_mut(&db_name).ok_or_else(|| {
                HpqlError::Storage(format!("database `{db_name}` does not exist"))
            })?;
            if db_meta.tables.contains_key(new_name) {
                return Err(HpqlError::Storage(format!(
                    "table `{new_name}` already exists"
                )));
            }
            let old_tbl = db_meta
                .tables
                .remove(old_name)
                .ok_or_else(|| HpqlError::Storage(format!("table `{old_name}` does not exist")))?;
            let mut renamed_tbl = old_tbl.clone();
            new_name.clone_into(&mut renamed_tbl.name);
            for tr in &mut renamed_tbl.triggers {
                new_name.clone_into(&mut tr.table);
            }
            db_meta.tables.insert(new_name.to_owned(), renamed_tbl);
            let mut seq = db_meta.sequences.remove(old_name).unwrap_or(0);
            if !old_was_pending_created && let Some(issued) = live_issued {
                seq = issued;
            }
            for other in db_meta.tables.values_mut() {
                for col in &mut other.columns {
                    if let Some(fk) = &mut col.foreign_key
                        && fk.target_table == old_name
                    {
                        new_name.clone_into(&mut fk.target_table);
                    }
                }
            }
            let mut ops = Vec::new();
            {
                let tx = session.writer()?;
                Self::stage_rename_in_tx(
                    &tx.data, &tx.data, &db_name, &old_tbl, new_name, &mut ops,
                )?;
                tx.data.stage(ops)?;
                if let Some(tx_seq) = tx.tx_sequences.remove(&old_key) {
                    seq = seq.max(tx_seq);
                }
                if let Some(adv) = tx.sequence_advances.remove(&old_key) {
                    seq = seq.max(adv);
                    tx.sequence_advances.insert(new_key.clone(), adv);
                }
                if seq > 0
                    && let Some(db_meta) = next.databases.get_mut(&db_name)
                {
                    db_meta.sequences.insert(new_name.to_owned(), seq);
                }
                let old_vec_entries: Vec<_> = tx
                    .vectors
                    .keys()
                    .filter(|(d, t, _, _)| d == &db_name && t == old_name)
                    .cloned()
                    .collect();
                for k in old_vec_entries {
                    if let Some(v) = tx.vectors.remove(&k) {
                        tx.vectors.insert((k.0, new_name.to_owned(), k.2, k.3), v);
                    }
                }
                if !old_tbl.vector_indexes.is_empty() {
                    let live_vecs = self
                        .vectors
                        .read()
                        .map_err(|_| HpqlError::Storage("vector map lock poisoned".into()))?;
                    for vidx in &old_tbl.vector_indexes {
                        let old_vk = (db_name.clone(), old_name.to_owned(), vidx.column.clone());
                        let new_vk = (db_name.clone(), new_name.to_owned(), vidx.column.clone());
                        let existing = tx
                            .pending_vector_defs
                            .remove(&old_vk)
                            .flatten()
                            .or_else(|| live_vecs.get(&old_vk).cloned());
                        tx.pending_vector_defs.insert(old_vk, None);
                        if let Some(idx) = existing {
                            tx.pending_vector_defs.insert(new_vk, Some(idx));
                        }
                    }
                }
                tx.pending_catalog = Some(next);
                tx.pending_created_tables.remove(&old_key);
                // Track the renamed table in `pending_created_tables` so subsequent inserts into
                // `new_name` within this transaction allocate from `pending_catalog.sequences`
                // and commit preserves the renamed sequence watermark without reverting or gapping.
                tx.pending_created_tables.insert(new_key);
            }
            return Ok(QueryResult::Message(format!(
                "RENAMED TABLE `{old_name}` TO `{new_name}`"
            )));
        }

        let old_tbl = (*self.get_table(&db_name, old_name)?).clone();
        for attempt in 0..8u64 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(1 + (attempt % 5)));
            }
            let mut tx = self.storage.begin_transaction()?;
            let mut ops = Vec::new();
            Self::stage_rename_in_tx(&tx, tx.snapshot(), &db_name, &old_tbl, new_name, &mut ops)?;
            tx.stage(ops)?;
            let mut seq_ranges = self.sequences.lock()?;
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let mut next = cat.clone();
            seq_ranges.trim(&mut next);
            let db_meta = next.databases.get_mut(&db_name).ok_or_else(|| {
                HpqlError::Storage(format!("database `{db_name}` does not exist"))
            })?;
            if db_meta.tables.contains_key(new_name) {
                return Err(HpqlError::Storage(format!(
                    "table `{new_name}` already exists"
                )));
            }
            let mut renamed_tbl = db_meta
                .tables
                .remove(old_name)
                .ok_or_else(|| HpqlError::Storage(format!("table `{old_name}` does not exist")))?;
            new_name.clone_into(&mut renamed_tbl.name);
            for tr in &mut renamed_tbl.triggers {
                new_name.clone_into(&mut tr.table);
            }
            db_meta.tables.insert(new_name.to_owned(), renamed_tbl);
            if let Some(seq) = db_meta.sequences.remove(old_name) {
                db_meta.sequences.insert(new_name.to_owned(), seq);
            }
            for other in db_meta.tables.values_mut() {
                for col in &mut other.columns {
                    if let Some(fk) = &mut col.foreign_key
                        && fk.target_table == old_name
                    {
                        new_name.clone_into(&mut fk.target_table);
                    }
                }
            }
            next.sync_required_features();
            let next_gen = self.schema_generation.load(Ordering::Acquire) + 1;
            next.stage_in_tx(&mut tx, Some(next_gen))?;
            let req_features = next.required_storage_features();
            if req_features != hpql_storage::HeaderFeatures::ZERO {
                self.storage.ensure_header_features(req_features)?;
            }
            let seq_guard = CommitSeqGuard::enter(&self.schema_commit_seq);
            match self.storage.commit(tx) {
                Ok(()) => {
                    *cat = next;
                    self.schema_generation.store(next_gen, Ordering::Release);
                    self.invalidate_table_cache(&db_name, None);
                    if !old_tbl.vector_indexes.is_empty() {
                        let mut vecs = self
                            .vectors
                            .write()
                            .map_err(|_| HpqlError::Storage("vector map lock poisoned".into()))?;
                        for vidx in &old_tbl.vector_indexes {
                            if let Some(idx) = vecs.remove(&(
                                db_name.clone(),
                                old_name.to_owned(),
                                vidx.column.clone(),
                            )) {
                                vecs.insert(
                                    (db_name.clone(), new_name.to_owned(), vidx.column.clone()),
                                    idx,
                                );
                            }
                        }
                    }
                    drop(seq_guard);
                    drop(cat);
                    seq_ranges.invalidate(&db_name, Some(old_name));
                    seq_ranges.invalidate(&db_name, Some(new_name));
                    return Ok(QueryResult::Message(format!(
                        "RENAMED TABLE `{old_name}` TO `{new_name}`"
                    )));
                }
                Err(HpqlError::TransactionConflict) => {}
                Err(e) => return Err(e),
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    fn exec_alter_table(
        &self,
        session: &mut Session,
        table_name: &str,
        actions: &[AlterAction],
    ) -> Result<QueryResult, HpqlError> {
        if let [AlterAction::RenameTable(new_name)] = actions {
            return self.exec_rename_table(session, table_name, new_name);
        }
        if actions
            .iter()
            .any(|a| matches!(a, AlterAction::RenameTable(_)))
        {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: "ALTER TABLE RENAME TO cannot be combined with other ALTER actions"
                    .to_owned(),
            });
        }
        let old_tbl = (*self.session_table(session, &session.database, table_name)?).clone();
        let mut tbl = old_tbl.clone();
        let mut plan = AlterPlan::default();

        for action in actions {
            Self::apply_alter_action(table_name, &mut tbl, action, &mut plan)?;
        }

        Self::validate_table(&tbl)?;
        self.verify_alter_fks(
            session,
            &session.database,
            table_name,
            &tbl,
            &plan.dropped_cols,
        )?;
        if !plan.dropped_cols.is_empty() {
            self.check_tracking(&session.database, table_name, &plan.dropped_cols)?;
        }

        let rebuild_vectors = plan.rebuild_vectors
            || (!tbl.vector_indexes.is_empty() && old_tbl.columns != tbl.columns);

        if session.in_transaction() {
            self.stage_alter_in_active_tx(
                session,
                &old_tbl,
                &tbl,
                &plan.changed_indexes,
                &plan.backfill,
                &plan.renamed_cols,
                plan.non_null_no_default.as_deref(),
                rebuild_vectors,
            )?;
        } else {
            self.publish_alter(
                &session.database,
                &old_tbl,
                &tbl,
                &plan.changed_indexes,
                &plan.backfill,
                &plan.renamed_cols,
                plan.non_null_no_default.as_deref(),
                rebuild_vectors,
            )?;
        }
        Ok(QueryResult::Message(format!(
            "ALTERED TABLE `{table_name}`"
        )))
    }

    #[allow(clippy::too_many_lines)]
    fn apply_alter_action(
        table_name: &str,
        tbl: &mut TableDef,
        action: &AlterAction,
        plan: &mut AlterPlan,
    ) -> Result<(), HpqlError> {
        match action {
            AlterAction::AddColumn(col) => {
                if tbl.columns.iter().any(|c| c.name == col.name) {
                    return Err(HpqlError::Storage(format!(
                        "column `{}` already exists on `{table_name}`",
                        col.name
                    )));
                }
                if col.unique && !col.primary_key {
                    plan.changed_indexes.insert(format!("__uq_{}", col.name));
                }
                if !col.nullable && col.default_value.is_none() && !col.is_generated() {
                    plan.non_null_no_default = Some(col.name.clone());
                }
                if col.default_value.is_some()
                    || col.is_stored_generated()
                    || plan.backfill.contains_key(&col.name)
                {
                    plan.backfill.insert(col.name.clone(), Some(col.clone()));
                }
                tbl.columns.push(col.clone());
            }
            AlterAction::AlterDefault(column, default) => {
                let col = tbl
                    .columns
                    .iter_mut()
                    .find(|c| &c.name == column)
                    .ok_or_else(|| HpqlError::Storage(format!("unknown column `{column}`")))?;
                col.default_value.clone_from(default);
            }
            AlterAction::AddIndex(idx) => {
                Self::validate_storage_name(&idx.name)?;
                if tbl.indexes.iter().any(|i| i.name == idx.name) {
                    return Err(HpqlError::Storage(format!(
                        "index `{}` already exists on `{table_name}`",
                        idx.name
                    )));
                }
                tbl.indexes.push(idx.clone());
                plan.changed_indexes.insert(idx.name.clone());
            }
            AlterAction::AddVectorIndex(vidx) => {
                tbl.vector_indexes.push(vidx.clone());
                plan.rebuild_vectors = true;
            }
            AlterAction::DropColumn(col_name) => {
                let before = tbl.columns.len();
                tbl.columns.retain(|col| {
                    if &col.name != col_name {
                        return true;
                    }
                    if col.unique && !col.primary_key {
                        plan.changed_indexes.insert(format!("__uq_{}", col.name));
                    }
                    false
                });
                if tbl.columns.len() == before {
                    let hint = hpql_core::suggest::format_did_you_mean(
                        col_name,
                        tbl.columns.iter().map(|c| c.name.as_str()),
                    );
                    return Err(HpqlError::Storage(format!(
                        "column `{col_name}` does not exist on `{table_name}`{hint}"
                    )));
                }
                if plan.non_null_no_default.as_deref() == Some(col_name.as_str()) {
                    plan.non_null_no_default = None;
                }
                plan.dropped_cols.insert(col_name.clone());
                plan.backfill.insert(col_name.clone(), None);
            }
            AlterAction::DropIndex(idx_name) => {
                plan.changed_indexes.insert(idx_name.clone());
                let before = tbl.indexes.len();
                tbl.indexes.retain(|i| &i.name != idx_name);
                if tbl.indexes.len() == before {
                    let hint = hpql_core::suggest::format_did_you_mean(
                        idx_name,
                        tbl.indexes.iter().map(|i| i.name.as_str()),
                    );
                    return Err(HpqlError::Storage(format!(
                        "index `{idx_name}` does not exist on `{table_name}`{hint}"
                    )));
                }
            }
            AlterAction::RenameColumn(old_col, new_col) => {
                Self::validate_storage_name(new_col)?;
                if tbl.columns.iter().any(|c| &c.name == new_col) {
                    return Err(HpqlError::Storage(format!(
                        "column `{new_col}` already exists on `{table_name}`"
                    )));
                }
                let col_hint = hpql_core::suggest::format_did_you_mean(
                    old_col,
                    tbl.columns.iter().map(|c| c.name.as_str()),
                );
                let is_comp = tbl.is_composite_pk();
                let col = tbl
                    .columns
                    .iter_mut()
                    .find(|c| &c.name == old_col)
                    .ok_or_else(|| {
                        HpqlError::Storage(format!(
                            "column `{old_col}` does not exist on `{table_name}`{col_hint}"
                        ))
                    })?;
                let had_auto_unique = (col.unique && (!col.primary_key || is_comp))
                    || (col.primary_key && !is_comp && col.collate_nocase);
                col.name.clone_from(new_col);
                if had_auto_unique {
                    plan.changed_indexes.insert(format!("__uq_{old_col}"));
                    plan.changed_indexes.insert(format!("__uq_{new_col}"));
                }
                plan.renamed_cols.push((old_col.clone(), new_col.clone()));
                for pk in &mut tbl.primary_key_columns {
                    if pk == old_col {
                        pk.clone_from(new_col);
                    }
                }
                for idx in &mut tbl.indexes {
                    for (c, _) in &mut idx.columns {
                        if c == old_col {
                            c.clone_from(new_col);
                        }
                    }
                    for ke in idx.key_exprs.iter_mut().flatten() {
                        *ke = rewrite_sql_column_ident(ke, old_col, new_col);
                    }
                    if let Some(where_sql) = &mut idx.where_sql {
                        *where_sql = rewrite_sql_column_ident(where_sql, old_col, new_col);
                    }
                    for inc in &mut idx.include {
                        if inc == old_col {
                            inc.clone_from(new_col);
                        }
                    }
                }
                for ck in &mut tbl.check_constraints {
                    ck.expr_sql = rewrite_sql_column_ident(&ck.expr_sql, old_col, new_col);
                }
                for c in &mut tbl.columns {
                    if let Some(gen_col) = &mut c.generated {
                        gen_col.expr_sql =
                            rewrite_sql_column_ident(&gen_col.expr_sql, old_col, new_col);
                    }
                }
                for vidx in &mut tbl.vector_indexes {
                    if &vidx.column == old_col {
                        vidx.column.clone_from(new_col);
                    }
                }
                for fidx in &mut tbl.fulltext_indexes {
                    for (c, _) in &mut fidx.columns {
                        if c == old_col {
                            c.clone_from(new_col);
                        }
                    }
                }
                if tbl.ttl_column.as_deref() == Some(old_col.as_str()) {
                    tbl.ttl_column = Some(new_col.clone());
                }
            }
            _ => {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "unsupported ALTER TABLE action".to_owned(),
                });
            }
        }
        Ok(())
    }

    fn verify_alter_fks(
        &self,
        session: &Session,
        db: &str,
        table_name: &str,
        tbl: &TableDef,
        dropped_cols: &BTreeSet<String>,
    ) -> Result<(), HpqlError> {
        let cat = self.session_catalog_snapshot(session)?;
        let db_meta = cat
            .databases
            .get(db)
            .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
        Self::validate_table_fks(db_meta, tbl)?;
        for dropped in dropped_cols {
            for (other_name, other_tbl) in &db_meta.tables {
                if other_name == table_name {
                    continue;
                }
                if let Some(ref_col) = other_tbl.columns.iter().find(|c| {
                    c.foreign_key.as_ref().is_some_and(|fk| {
                        fk.target_table == table_name && fk.target_column == *dropped
                    })
                }) {
                    return Err(HpqlError::Storage(format!(
                        "cannot drop column `{table_name}.{dropped}`: referenced by foreign key `{}.{}`",
                        other_tbl.name, ref_col.name
                    )));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_alter_rows(
        &self,
        view: &dyn ReadView,
        cat_override: Option<&Catalog>,
        db: &str,
        old: &TableDef,
        tbl: &TableDef,
        new_indexes: &[IndexDef],
        backfill: &BTreeMap<String, Option<ColumnDef>>,
        renamed_cols: &[(String, String)],
        additions: &[(String, Arc<FlatVectorIndex>)],
        ops: &mut Vec<BatchOp>,
    ) -> Result<(), HpqlError> {
        let data = Self::data_table_name(db, &tbl.name);
        let mut seen_unique = BTreeSet::new();
        let has_fk_backfill = backfill.values().flatten().any(|c| c.foreign_key.is_some());
        view.visit(&data, &mut |key, raw| {
            let mut row = decode_row_for_table(old, raw)?;
            for (old_c, new_c) in renamed_cols {
                if let Some(val) = row.remove(old_c) {
                    row.insert(new_c.clone(), val);
                }
            }
            if !backfill.is_empty() {
                for (field, col) in backfill {
                    if let Some(col) = col {
                        if !col.is_generated() {
                            row.insert(field.clone(), input_value(col, None)?);
                        }
                    } else {
                        row.remove(field);
                    }
                }
                if tbl.has_generated_columns() {
                    materialize_generated_columns(tbl, &mut row)?;
                }
                if tbl.has_check_constraints() {
                    verify_check_constraints(tbl, &row)?;
                }
                if has_fk_backfill {
                    self.verify_foreign_keys_in_cat(view, cat_override, db, tbl, &row)?;
                }
                let value = encode_row_for_table(tbl, &row)?;
                charge(96 + key.len() + value.len(), 1)?;
                ops.push(BatchOp::Put {
                    table: data.clone(),
                    key: key.to_vec(),
                    value,
                });
            }
            if !Self::is_expired(old, &row, now_micros()) {
                for idx in new_indexes {
                    if !Self::index_matches_row_map(idx, &row)? {
                        continue;
                    }
                    if idx.unique
                        && Self::eval_index_key_values(idx, &row)?
                            .iter()
                            .all(|v| !matches!(v, Value::Null))
                    {
                        let tuple = Self::encode_index_key(idx, &row, &[])?;
                        charge(96 + tuple.len(), 1)?;
                        if !seen_unique.insert((&idx.name, tuple)) {
                            return Err(HpqlError::Storage(format!(
                                "duplicate values in unique index `{}`",
                                idx.name
                            )));
                        }
                    }
                    let index_key = Self::encode_index_key(idx, &row, key)?;
                    let index_val = Self::encode_index_val_for_map(idx, key, &row)?;
                    let table = Self::idx_table_name(db, &tbl.name, &idx.name);
                    charge(96 + table.len() + index_key.len() + index_val.len(), 1)?;
                    ops.push(BatchOp::Put {
                        table,
                        key: index_key,
                        value: index_val,
                    });
                }
                for (column, index) in additions {
                    if let Some(Value::VecF32(v)) = row.get(column) {
                        charge(64 + key.len() + v.len() * 4, 1)?;
                        index.upsert_projected(key, v, vector::projection(tbl, &row, None))?;
                    }
                }
            }
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_alter_in_active_tx(
        &self,
        session: &mut Session,
        old: &TableDef,
        tbl: &TableDef,
        changed_indexes: &BTreeSet<String>,
        backfill: &BTreeMap<String, Option<ColumnDef>>,
        renamed_cols: &[(String, String)],
        non_null_no_default: Option<&str>,
        rebuild_vectors: bool,
    ) -> Result<(), HpqlError> {
        let db = session.database.clone();
        let name = tbl.name.clone();
        let data = Self::data_table_name(&db, &name);
        let mut new_indexes = Self::all_indexes(tbl);
        new_indexes.retain(|idx| changed_indexes.contains(&idx.name));
        let needs_row_scan = !backfill.is_empty() || !new_indexes.is_empty() || rebuild_vectors;

        let mut additions = Vec::new();
        if rebuild_vectors {
            for index in &tbl.vector_indexes {
                additions.push((
                    index.column.clone(),
                    Self::build_vector_index(tbl, &index.column, index.metric, &[])?,
                ));
            }
        }
        let mut next = self.session_catalog_snapshot(session)?;
        let mut ops = Vec::new();
        {
            let tx = session.writer()?;
            if non_null_no_default.is_some() || needs_row_scan {
                tx.data.watch_prefix(&data, &[])?;
            }
            if let Some(col_name) = non_null_no_default {
                let mut has_any = false;
                tx.data.visit(&data, &mut |_, _| {
                    has_any = true;
                    Ok(())
                })?;
                if has_any {
                    return Err(HpqlError::Storage(format!(
                        "cannot add non-nullable column `{col_name}` without DEFAULT to non-empty table `{name}`"
                    )));
                }
            }
            for index in changed_indexes {
                let idx_tbl = Self::idx_table_name(&db, &name, index);
                tx.data.watch_prefix(&idx_tbl, &[])?;
                Self::stage_clear(&tx.data, &idx_tbl, &mut ops)?;
            }
            if needs_row_scan {
                self.stage_alter_rows(
                    &tx.data,
                    Some(&next),
                    &db,
                    old,
                    tbl,
                    &new_indexes,
                    backfill,
                    renamed_cols,
                    &additions,
                    &mut ops,
                )?;
            }
            tx.data.stage(ops)?;
            let db_meta = next
                .databases
                .get_mut(&db)
                .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
            db_meta.tables.insert(name.clone(), tbl.clone());
            if !renamed_cols.is_empty() {
                for other in db_meta.tables.values_mut() {
                    for col in &mut other.columns {
                        if let Some(fk) = &mut col.foreign_key
                            && fk.target_table == name
                        {
                            for (old_c, new_c) in renamed_cols {
                                if fk.target_column == *old_c {
                                    new_c.clone_into(&mut fk.target_column);
                                }
                            }
                        }
                    }
                }
            }
            tx.pending_catalog = Some(next);
            if rebuild_vectors {
                for (column, index) in additions {
                    tx.pending_vector_defs
                        .insert((db.clone(), name.clone(), column), Some(index));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn publish_alter(
        &self,
        db: &str,
        old: &TableDef,
        tbl: &TableDef,
        changed_indexes: &BTreeSet<String>,
        backfill: &BTreeMap<String, Option<ColumnDef>>,
        renamed_cols: &[(String, String)],
        non_null_no_default: Option<&str>,
        rebuild_vectors: bool,
    ) -> Result<(), HpqlError> {
        let name = tbl.name.clone();
        let data = Self::data_table_name(db, &name);
        // A DROP/ADD in one ALTER only needs the final definition.
        let mut new_indexes = Self::all_indexes(tbl);
        new_indexes.retain(|idx| changed_indexes.contains(&idx.name));
        let needs_row_scan = !backfill.is_empty() || !new_indexes.is_empty() || rebuild_vectors;

        for attempt in 0..8u64 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(1 + (attempt % 5)));
            }
            let mut ops = Vec::new();
            let mut additions = Vec::new();
            if rebuild_vectors {
                for index in &tbl.vector_indexes {
                    additions.push((
                        index.column.clone(),
                        Self::build_vector_index(tbl, &index.column, index.metric, &[])?,
                    ));
                }
            }
            let mut tx = self.storage.begin_transaction()?;
            if non_null_no_default.is_some() || needs_row_scan {
                tx.watch_prefix(&data, &[])?;
            }
            if let Some(col_name) = non_null_no_default
                && tx.snapshot().row_count(&data)? > 0
            {
                return Err(HpqlError::Storage(format!(
                    "cannot add non-nullable column `{col_name}` without DEFAULT to non-empty table `{name}`"
                )));
            }
            for index in changed_indexes {
                let idx_tbl = Self::idx_table_name(db, &name, index);
                tx.watch_prefix(&idx_tbl, &[])?;
                Self::stage_clear(tx.snapshot(), &idx_tbl, &mut ops)?;
            }
            if needs_row_scan {
                self.stage_alter_rows(
                    tx.snapshot(),
                    None,
                    db,
                    old,
                    tbl,
                    &new_indexes,
                    backfill,
                    renamed_cols,
                    &additions,
                    &mut ops,
                )?;
            }
            tx.stage(ops)?;
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let mut next = cat.clone();
            let db_meta = next
                .databases
                .get_mut(db)
                .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
            db_meta.tables.insert(name.clone(), tbl.clone());
            if !renamed_cols.is_empty() {
                for other in db_meta.tables.values_mut() {
                    for col in &mut other.columns {
                        if let Some(fk) = &mut col.foreign_key
                            && fk.target_table == name
                        {
                            for (old_c, new_c) in renamed_cols {
                                if fk.target_column == *old_c {
                                    new_c.clone_into(&mut fk.target_column);
                                }
                            }
                        }
                    }
                }
            }
            next.sync_required_features();
            let next_gen = self.schema_generation.load(Ordering::Acquire) + 1;
            next.stage_in_tx(&mut tx, Some(next_gen))?;
            let req_features = next.required_storage_features();
            if req_features != hpql_storage::HeaderFeatures::ZERO {
                self.storage.ensure_header_features(req_features)?;
            }
            let _seq = CommitSeqGuard::enter(&self.schema_commit_seq);
            match self.storage.commit(tx) {
                Ok(()) => {
                    *cat = next;
                    if tbl.columns.iter().any(|c| c.foreign_key.is_some()) {
                        self.any_foreign_keys.store(true, Ordering::Release);
                    }
                    self.schema_generation.store(next_gen, Ordering::Release);
                    self.invalidate_table_cache(db, Some(&name));
                    if rebuild_vectors {
                        let mut vectors = self
                            .vectors
                            .write()
                            .map_err(|_| HpqlError::Storage("vector map lock poisoned".into()))?;
                        for (column, index) in additions {
                            vectors.insert((db.into(), name.clone(), column), index);
                        }
                    }
                    return Ok(());
                }
                Err(HpqlError::TransactionConflict) => {}
                Err(e) => return Err(e),
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    fn exec_create_trigger(
        &self,
        session: &mut Session,
        trigger: &hpql_core::TriggerDef,
        if_not_exists: bool,
    ) -> Result<QueryResult, HpqlError> {
        Self::validate_storage_name(&trigger.name)?;
        if session.in_transaction() {
            let db_name = session.database.clone();
            let mut next = self.session_catalog_snapshot(session)?;
            let db = next.databases.get_mut(&db_name).ok_or_else(|| {
                HpqlError::Storage(format!("database `{db_name}` does not exist"))
            })?;
            for existing_tbl in db.tables.values() {
                if existing_tbl.triggers.iter().any(|t| t.name == trigger.name) {
                    if if_not_exists {
                        return Ok(QueryResult::Message(format!(
                            "TRIGGER `{}` already exists",
                            trigger.name
                        )));
                    }
                    return Err(HpqlError::Storage(format!(
                        "trigger `{}` already exists in database `{db_name}`",
                        trigger.name
                    )));
                }
            }
            let tbl = db.tables.get_mut(&trigger.table).ok_or_else(|| {
                HpqlError::Storage(format!(
                    "table `{}` does not exist for trigger `{}`",
                    trigger.table, trigger.name
                ))
            })?;
            trigger::validate_trigger_def(tbl, trigger)?;
            tbl.triggers.push(trigger.clone());
            session.writer()?.pending_catalog = Some(next);
            return Ok(QueryResult::Message(format!(
                "TRIGGER `{}` CREATED",
                trigger.name
            )));
        }

        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        let mut next = cat.clone();
        let db = next.databases.get_mut(&session.database).ok_or_else(|| {
            HpqlError::Storage(format!("database `{}` does not exist", session.database))
        })?;
        for existing_tbl in db.tables.values() {
            if existing_tbl.triggers.iter().any(|t| t.name == trigger.name) {
                if if_not_exists {
                    return Ok(QueryResult::Message(format!(
                        "TRIGGER `{}` already exists",
                        trigger.name
                    )));
                }
                return Err(HpqlError::Storage(format!(
                    "trigger `{}` already exists in database `{}`",
                    trigger.name, session.database
                )));
            }
        }
        let tbl = db.tables.get_mut(&trigger.table).ok_or_else(|| {
            HpqlError::Storage(format!(
                "table `{}` does not exist for trigger `{}`",
                trigger.table, trigger.name
            ))
        })?;
        trigger::validate_trigger_def(tbl, trigger)?;
        tbl.triggers.push(trigger.clone());
        self.commit_catalog_locked(&mut cat, next)?;
        Ok(QueryResult::Message(format!(
            "TRIGGER `{}` CREATED",
            trigger.name
        )))
    }

    fn exec_drop_trigger(
        &self,
        session: &mut Session,
        name: &str,
        if_exists: bool,
    ) -> Result<QueryResult, HpqlError> {
        if session.in_transaction() {
            let db_name = session.database.clone();
            let mut next = self.session_catalog_snapshot(session)?;
            let db = next.databases.get_mut(&db_name).ok_or_else(|| {
                HpqlError::Storage(format!("database `{db_name}` does not exist"))
            })?;
            let mut found = false;
            for tbl in db.tables.values_mut() {
                let before = tbl.triggers.len();
                tbl.triggers.retain(|t| t.name != name);
                if tbl.triggers.len() != before {
                    found = true;
                    break;
                }
            }
            if !found {
                if if_exists {
                    return Ok(QueryResult::Message(format!(
                        "TRIGGER `{name}` did not exist"
                    )));
                }
                return Err(HpqlError::Storage(format!(
                    "trigger `{name}` does not exist"
                )));
            }
            session.writer()?.pending_catalog = Some(next);
            return Ok(QueryResult::Message(format!("TRIGGER `{name}` DROPPED")));
        }

        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        let mut next = cat.clone();
        let db = next.databases.get_mut(&session.database).ok_or_else(|| {
            HpqlError::Storage(format!("database `{}` does not exist", session.database))
        })?;
        let mut found = false;
        for tbl in db.tables.values_mut() {
            let before = tbl.triggers.len();
            tbl.triggers.retain(|t| t.name != name);
            if tbl.triggers.len() != before {
                found = true;
                break;
            }
        }
        if !found {
            if if_exists {
                return Ok(QueryResult::Message(format!(
                    "TRIGGER `{name}` did not exist"
                )));
            }
            return Err(HpqlError::Storage(format!(
                "trigger `{name}` does not exist"
            )));
        }
        self.commit_catalog_locked(&mut cat, next)?;
        Ok(QueryResult::Message(format!("TRIGGER `{name}` DROPPED")))
    }

    #[allow(clippy::too_many_lines)]
    fn exec_drop_table(
        &self,
        session: &mut Session,
        name: &str,
        if_exists: bool,
    ) -> Result<QueryResult, HpqlError> {
        if session.in_transaction() {
            let db_name = session.database.clone();
            let mut next = self.session_catalog_snapshot(session)?;
            let db = next.databases.get(&db_name).ok_or_else(|| {
                HpqlError::Storage(format!("database `{db_name}` does not exist"))
            })?;
            let Some(tbl) = db.tables.get(name).cloned() else {
                if if_exists {
                    return Ok(QueryResult::Message(format!(
                        "TABLE `{name}` did not exist"
                    )));
                }
                return Err(HpqlError::Storage(format!("table `{name}` does not exist")));
            };
            for (other_name, other_tbl) in &db.tables {
                if other_name == name {
                    continue;
                }
                if let Some(ref_col) = other_tbl.columns.iter().find(|c| {
                    c.foreign_key
                        .as_ref()
                        .is_some_and(|fk| fk.target_table == name)
                }) {
                    return Err(HpqlError::Storage(format!(
                        "cannot drop table `{name}`: referenced by foreign key `{}.{}`",
                        other_tbl.name, ref_col.name
                    )));
                }
            }
            let db_meta = next
                .databases
                .get_mut(&db_name)
                .expect("database checked above");
            db_meta.tables.remove(name);
            db_meta.sequences.remove(name);
            let mut ops = Vec::new();
            {
                let tx = session.writer()?;
                Self::stage_purge_in_tx(&tx.data, &tx.data, &db_name, &tbl, &mut ops)?;
                tx.data.stage(ops)?;
                tx.sequence_advances
                    .remove(&(db_name.clone(), name.to_owned()));
                tx.tx_sequences.remove(&(db_name.clone(), name.to_owned()));
                tx.pending_created_tables
                    .remove(&(db_name.clone(), name.to_owned()));
                tx.vectors
                    .retain(|(d, t, _, _), _| d != &db_name || t != name);
                for vidx in &tbl.vector_indexes {
                    tx.pending_vector_defs.insert(
                        (db_name.clone(), name.to_owned(), vidx.column.clone()),
                        None,
                    );
                }
                tx.pending_catalog = Some(next);
            }
            return Ok(QueryResult::Message(format!("DROPPED TABLE `{name}`")));
        }

        let tbl = {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let db = cat.databases.get(&session.database).ok_or_else(|| {
                HpqlError::Storage(format!("database `{}` does not exist", session.database))
            })?;
            let Some(tbl) = db.tables.get(name) else {
                if if_exists {
                    return Ok(QueryResult::Message(format!(
                        "TABLE `{name}` did not exist"
                    )));
                }
                return Err(HpqlError::Storage(format!("table `{name}` does not exist")));
            };
            for (other_name, other_tbl) in &db.tables {
                if other_name == name {
                    continue;
                }
                if let Some(ref_col) = other_tbl.columns.iter().find(|c| {
                    c.foreign_key
                        .as_ref()
                        .is_some_and(|fk| fk.target_table == name)
                }) {
                    return Err(HpqlError::Storage(format!(
                        "cannot drop table `{name}`: referenced by foreign key `{}.{}`",
                        other_tbl.name, ref_col.name
                    )));
                }
            }
            tbl.clone()
        };

        for attempt in 0..8u64 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(1 + (attempt % 5)));
            }
            let mut tx = self.storage.begin_transaction()?;
            let mut ops = Vec::new();
            Self::stage_purge_in_tx(&tx, tx.snapshot(), &session.database, &tbl, &mut ops)?;
            tx.stage(ops)?;
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let mut next = cat.clone();
            let db_meta = next.databases.get_mut(&session.database).ok_or_else(|| {
                HpqlError::Storage(format!("database `{}` does not exist", session.database))
            })?;
            db_meta.tables.remove(name);
            db_meta.sequences.remove(name);
            next.sync_required_features();
            let next_gen = self.schema_generation.load(Ordering::Acquire) + 1;
            next.stage_in_tx(&mut tx, Some(next_gen))?;
            let req_features = next.required_storage_features();
            if req_features != hpql_storage::HeaderFeatures::ZERO {
                self.storage.ensure_header_features(req_features)?;
            }
            let seq_guard = CommitSeqGuard::enter(&self.schema_commit_seq);
            match self.storage.commit(tx) {
                Ok(()) => {
                    *cat = next;
                    self.schema_generation.store(next_gen, Ordering::Release);
                    self.invalidate_table_cache(&session.database, Some(name));
                    self.vectors
                        .write()
                        .map_err(|_| HpqlError::Storage("vector map lock poisoned".into()))?
                        .retain(|(db, table, _), _| db != &session.database || table != name);
                    drop(seq_guard);
                    drop(cat);
                    self.sequences.invalidate(&session.database, Some(name));
                    return Ok(QueryResult::Message(format!("DROPPED TABLE `{name}`")));
                }
                Err(HpqlError::TransactionConflict) => {}
                Err(e) => return Err(e),
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    // --- Deterministic Planner ---

    fn plan_access(
        table: &TableDef,
        outer: Option<&RowMap>,
        filter: Option<&Expr>,
        get: Option<&GetQuery>,
        allow_scan: bool,
        strict: bool,
        params: &Params,
    ) -> Result<AccessPlan, HpqlError> {
        Self::plan_access_with_partial_params(
            table,
            outer,
            filter,
            get,
            allow_scan,
            strict,
            params,
            Some(params),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_access_with_partial_params(
        table: &TableDef,
        outer: Option<&RowMap>,
        filter: Option<&Expr>,
        get: Option<&GetQuery>,
        allow_scan: bool,
        strict: bool,
        params: &Params,
        partial_params: Option<&Params>,
    ) -> Result<AccessPlan, HpqlError> {
        if let Some(near_clause) = get.and_then(|query| query.near.as_ref()) {
            let vidx = table
                .vector_indexes
                .iter()
                .find(|v| v.column == near_clause.column)
                .ok_or_else(|| HpqlError::UnindexedQuery {
                    table: table.name.clone(),
                    hint: format!(
                        "VECTOR INDEX idx_{} ({}) USING HNSW METRIC cosine",
                        near_clause.column, near_clause.column
                    ),
                })?;
            let source = Self::relational_access_inner(
                table,
                outer,
                filter,
                get,
                None,
                true,
                strict,
                params,
                partial_params,
                true,
                true,
            )?;
            let packed = filter.is_none()
                && table.ttl_column.is_none()
                && outer.is_none()
                && get.is_some_and(|q| {
                    q.joins.is_empty()
                        && !q.distinct
                        && q.group_by.is_empty()
                        && !has_aggregates(&q.select)
                        && q.after.is_none()
                        && q.order_by.is_empty()
                });
            return Ok(AccessPlan::VectorSearch {
                source: Box::new(source),
                packed,
                index_name: vidx.name.clone(),
                column: vidx.column.clone(),
                metric: vidx.metric,
                limit: near_clause.limit,
            });
        }

        Self::relational_access_inner(
            table,
            outer,
            filter,
            get,
            None,
            allow_scan,
            strict,
            params,
            partial_params,
            true,
            true,
        )
    }

    fn plan_rhs_join_access(
        table: &TableDef,
        outer: Option<&RowMap>,
        filter: Option<&Expr>,
        get: Option<&GetQuery>,
        params: &Params,
        allow_not_null_range: bool,
    ) -> Result<AccessPlan, HpqlError> {
        Self::relational_access_inner(
            table,
            outer,
            filter,
            get,
            None,
            true,
            false,
            params,
            Some(params),
            true,
            allow_not_null_range,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn plan_composite_pk_access(
        table: &TableDef,
        pk_cols: &[&ColumnDef],
        eq_preds: &[(String, Value)],
        in_preds: &[(String, Vec<Value>)],
        range_preds: &[(String, BinOp, Value)],
        page: Option<&GetQuery>,
    ) -> Option<(usize, AccessPlan)> {
        let mut matched_eq: Vec<Value> = Vec::with_capacity(pk_cols.len());
        for col in pk_cols {
            if let Some((_, val)) = eq_preds.iter().find(|(c, _)| c == &col.name) {
                if matches!(val, Value::Null) {
                    matched_eq.clear();
                    break;
                }
                let candidate = crate::eval::apply_sqlite_numeric_affinity(val, &col.col_type)
                    .unwrap_or_else(|| val.clone());
                let Ok(coerced) = coerce_value(candidate, &col.col_type, false, &col.name) else {
                    break;
                };
                matched_eq.push(coerced);
            } else {
                break;
            }
        }
        if matched_eq.len() == pk_cols.len() {
            let mut key_bytes = Vec::with_capacity(pk_cols.len() * 16);
            let refs: Vec<&Value> = matched_eq.iter().collect();
            Self::encode_pk_values_into(table, &refs, &mut key_bytes);
            return Some((pk_cols.len(), AccessPlan::CompositePkLookup { key_bytes }));
        }
        let prefix_len = matched_eq.len();
        let mut base_prefix = Vec::with_capacity(prefix_len * 16);
        for v in &matched_eq {
            encode_index_component(v, SortOrder::Asc, &mut base_prefix);
        }
        let next_col = pk_cols[prefix_len];
        let trailing_bounds: Vec<(BinOp, Value)> = range_preds
            .iter()
            .filter(|(c, _, _)| c == &next_col.name)
            .map(|(_, op, v)| (*op, v.clone()))
            .collect();
        let suffix_cols: Vec<(String, SortOrder)> = pk_cols[prefix_len..]
            .iter()
            .map(|c| (c.name.clone(), SortOrder::Asc))
            .collect();
        let ordered = page.and_then(|q| scan::traversal(table, &suffix_cols, q));
        if let Some((start_key, end_key)) = compute_col_range_bounds(
            &base_prefix,
            next_col,
            SortOrder::Asc,
            false,
            &trailing_bounds,
        ) {
            Some((
                prefix_len + 1,
                AccessPlan::PkRangeScan {
                    start_key,
                    end_key,
                    ordered,
                },
            ))
        } else if let Some((_, vals)) = in_preds
            .iter()
            .filter(|(c, _)| c == &next_col.name)
            .min_by_key(|(_, v)| v.len())
            && vals.len() <= 256
        {
            let mut seen = std::collections::HashSet::new();
            let mut branches = Vec::with_capacity(vals.len());
            let is_full_pk = prefix_len + 1 == pk_cols.len();
            for v in vals {
                if matches!(v, Value::Null) {
                    continue;
                }
                let candidate = crate::eval::apply_sqlite_numeric_affinity(v, &next_col.col_type)
                    .unwrap_or_else(|| v.clone());
                let Ok(coerced) = coerce_value(candidate, &next_col.col_type, false, &next_col.name)
                else {
                    continue;
                };
                let mut key = base_prefix.clone();
                encode_index_component(&coerced, SortOrder::Asc, &mut key);
                if !seen.insert(key.clone()) {
                    continue;
                }
                if is_full_pk {
                    branches.push(AccessPlan::CompositePkLookup { key_bytes: key });
                } else {
                    branches.push(AccessPlan::PkPrefixScan {
                        prefix_bytes: key,
                        prefix_len: prefix_len + 1,
                        ordered: None,
                    });
                }
            }
            if branches.is_empty() {
                Some((
                    prefix_len + 1,
                    AccessPlan::PkMultiLookup {
                        key_vals: Vec::new(),
                    },
                ))
            } else if branches.len() == 1 {
                Some((prefix_len + 1, branches.pop().expect("single branch")))
            } else {
                Some((prefix_len + 1, AccessPlan::MultiIndexOr { branches }))
            }
        } else if prefix_len > 0 {
            Some((
                prefix_len,
                AccessPlan::PkPrefixScan {
                    prefix_bytes: base_prefix,
                    prefix_len,
                    ordered,
                },
            ))
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn relational_access(
        table: &TableDef,
        outer: Option<&RowMap>,
        filter: Option<&Expr>,
        get: Option<&GetQuery>,
        table_alias: Option<&str>,
        allow_scan: bool,
        strict: bool,
        params: &Params,
    ) -> Result<AccessPlan, HpqlError> {
        Self::relational_access_inner(
            table,
            outer,
            filter,
            get,
            table_alias,
            allow_scan,
            strict,
            params,
            Some(params),
            true,
            true,
        )
    }

    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools
    )]
    fn relational_access_inner(
        table: &TableDef,
        outer: Option<&RowMap>,
        filter: Option<&Expr>,
        get: Option<&GetQuery>,
        table_alias: Option<&str>,
        allow_scan: bool,
        strict: bool,
        params: &Params,
        partial_params: Option<&Params>,
        allow_multi_or: bool,
        allow_not_null_range: bool,
    ) -> Result<AccessPlan, HpqlError> {
        let alias = table_alias.or_else(|| get.and_then(|query| query.alias.as_deref()));
        let resolved_hint =
            Self::resolve_index_hint(table, get.and_then(|query| query.index_hint.as_ref()))?;
        let force_named_index = matches!(resolved_hint, ResolvedIndexHint::NamedIndex(_));
        let force_pk_index = matches!(resolved_hint, ResolvedIndexHint::PrimaryKey);
        let disable_secondary_indexes = matches!(
            resolved_hint,
            ResolvedIndexHint::NotIndexed | ResolvedIndexHint::PrimaryKey
        );
        let pk_cols = Self::pk_cols(table)?;
        let pk_col = pk_cols[0];
        let is_composite_pk = pk_cols.len() > 1;
        // Avoid building predicate vectors and cloning values for single-column PK point reads.
        if !force_named_index
            && !is_composite_pk
            && let Some(Expr::Binary {
                left,
                op: BinOp::Eq,
                right,
            }) = filter
            && let Expr::Col(col) = left.as_ref()
            && col.name == pk_col.name
            && qualifier_matches_table(col.qualifier.as_deref(), &table.name, alias)
            && matches!(right.as_ref(), Expr::Param(_) | Expr::Int(_) | Expr::Str(_))
        {
            let raw_val = eval_expr(right, None, params)?;
            let key_val = crate::eval::apply_sqlite_numeric_affinity(&raw_val, &pk_col.col_type)
                .unwrap_or(raw_val);
            if matches!(key_val, Value::Null)
                || coerce_value(key_val.clone(), &pk_col.col_type, false, &pk_col.name).is_ok()
            {
                return Ok(AccessPlan::PkLookup { key_val });
            }
        }
        let joins = get.map_or(&[][..], |q| q.joins.as_slice());
        let mut eq_preds = filter.map_or_else(Vec::new, |f| {
            collect_eq_predicates_with_joins(
                f,
                Some(table),
                &table.name,
                alias,
                joins,
                outer,
                params,
            )
        });
        let mut in_preds = filter.map_or_else(Vec::new, |f| {
            collect_in_predicates(f, Some(table), &table.name, alias, joins, outer, params)
        });
        let mut range_preds = filter.map_or_else(Vec::new, |f| {
            collect_range_predicates(f, Some(table), &table.name, alias, joins, outer, params)
        });
        let (mut is_null_cols, mut is_not_null_cols) = filter.map_or_else(
            || (Vec::new(), Vec::new()),
            |f| collect_null_predicates(f, &table.name, alias),
        );
        if let Some(f) = filter {
            let derived = crate::opt::derive_sargables(table, alias, f, joins, outer, params);
            for (c, v) in derived.eqs {
                if !eq_preds.iter().any(|(ec, _)| ec == &c) {
                    eq_preds.push((c, v));
                }
            }
            for (c, vs) in derived.ins {
                if !in_preds.iter().any(|(ic, _)| ic == &c) {
                    in_preds.push((c, vs));
                }
            }
            range_preds.extend(derived.ranges);
        }
        if let Some(rowid_col) = table.rowid_column_name() {
            let normalize_col = |c: &mut String| {
                if !table.columns.iter().any(|col| col.name == *c) && hpql_core::is_rowid_alias(c) {
                    rowid_col.clone_into(c);
                }
            };
            for (c, _) in &mut eq_preds {
                normalize_col(c);
            }
            for (c, _) in &mut in_preds {
                normalize_col(c);
            }
            for (c, _, _) in &mut range_preds {
                normalize_col(c);
            }
            for c in &mut is_null_cols {
                normalize_col(c);
            }
            for c in &mut is_not_null_cols {
                normalize_col(c);
            }
        }
        if eq_preds.iter().any(|(_, v)| matches!(v, Value::Null)) {
            return Ok(AccessPlan::PkMultiLookup {
                key_vals: Vec::new(),
            });
        }
        let has_expr_idx = table.indexes.iter().any(IndexDef::has_expr_keys)
            || table.columns.iter().any(|c| c.collate_nocase);
        let eq_expr_preds = if has_expr_idx {
            filter.map_or_else(Vec::new, |f| {
                collect_eq_expr_predicates(f, &table.name, alias, joins, outer, params)
            })
        } else {
            Vec::new()
        };
        let in_expr_preds = if has_expr_idx {
            filter.map_or_else(Vec::new, |f| {
                collect_in_expr_predicates(f, &table.name, alias, joins, outer, params)
            })
        } else {
            Vec::new()
        };
        let range_expr_preds = if has_expr_idx {
            filter.map_or_else(Vec::new, |f| {
                collect_range_expr_predicates(f, &table.name, alias, joins, outer, params)
            })
        } else {
            Vec::new()
        };

        charge(0, 0)?;
        let page = get.filter(|q| scan::can_stream_base(q));
        let minmax_target = get.and_then(|q| scan::single_minmax_target(q, table));
        let mut composite_pk_plan: Option<(usize, AccessPlan)> = None;

        if !force_named_index {
            if is_composite_pk {
                if let Some((matched, plan)) = Self::plan_composite_pk_access(
                    table,
                    &pk_cols,
                    &eq_preds,
                    &in_preds,
                    &range_preds,
                    page,
                ) {
                    if matches!(plan, AccessPlan::CompositePkLookup { .. }) {
                        return Ok(plan);
                    }
                    composite_pk_plan = Some((matched, plan));
                }
            } else {
                // 1. Single-column primary key exact or IN-list lookup
                if let Some((_, val)) = eq_preds.iter().find(|(col, _)| col == &pk_col.name) {
                    if matches!(val, Value::Null) {
                        return Ok(AccessPlan::PkLookup {
                            key_val: Value::Null,
                        });
                    }
                    match crate::eval::coerce_exact_eq_probe(
                        val,
                        &pk_col.col_type,
                        false,
                        &pk_col.name,
                    ) {
                        crate::eval::EqProbe::Match(coerced) => {
                            return Ok(AccessPlan::PkLookup { key_val: coerced });
                        }
                        crate::eval::EqProbe::Impossible => {
                            return Ok(AccessPlan::PkLookup {
                                key_val: Value::Null,
                            });
                        }
                        crate::eval::EqProbe::Passthrough(probed) => {
                            let numeric_cross_probe = matches!(
                                (&pk_col.col_type, &probed),
                                (
                                    ColumnType::I16
                                        | ColumnType::U32
                                        | ColumnType::I32
                                        | ColumnType::I64
                                        | ColumnType::F64
                                        | ColumnType::Decimal { .. },
                                    Value::I32(_)
                                        | Value::I64(_)
                                        | Value::F64(_)
                                        | Value::Decimal { .. }
                                )
                            );
                            if !numeric_cross_probe {
                                return Ok(AccessPlan::PkLookup {
                                    key_val: Value::Null,
                                });
                            }
                        }
                    }
                }
                if let Some((_, vals)) = in_preds.iter().find(|(col, _)| col == &pk_col.name) {
                    return Ok(AccessPlan::PkMultiLookup {
                        key_vals: vals.clone(),
                    });
                }
            }
        }

        // 2. Best secondary or unique index (multi-column composite prefix + trailing IN/range + partial/expression index)
        let forced_index_name = match &resolved_hint {
            ResolvedIndexHint::NamedIndex(name) => Some(name.as_str()),
            _ => None,
        };
        let idx_best = if disable_secondary_indexes {
            None
        } else {
            select_best_index_plan(
                table,
                filter,
                alias,
                partial_params,
                &eq_preds,
                &in_preds,
                &range_preds,
                &is_null_cols,
                if allow_not_null_range {
                    &is_not_null_cols
                } else {
                    &[]
                },
                &eq_expr_preds,
                &in_expr_preds,
                &range_expr_preds,
                page,
                forced_index_name,
                minmax_target.as_ref().map(|t| t.col_name.as_str()),
            )?
        };
        let pk_range = if is_composite_pk || force_named_index {
            None
        } else {
            compute_pk_range_bounds(pk_col, &range_preds).map(|(start_key, end_key)| {
                let ordered = page.and_then(|q| scan::traversal(table, &[], q));
                AccessPlan::PkRangeScan {
                    start_key,
                    end_key,
                    ordered,
                }
            })
        };
        if let Some((pk_matched, pk_plan)) = composite_pk_plan {
            if let Some((best, is_not_null_only)) = idx_best {
                let idx_matched = if is_not_null_only {
                    0
                } else {
                    match &best {
                        AccessPlan::IndexScan { prefix_vals, .. } => prefix_vals.len(),
                        AccessPlan::IndexRangeScan { prefix_len, .. } => prefix_len + 1,
                        AccessPlan::IndexMultiScan { .. } => 1,
                        _ => 0,
                    }
                };
                if idx_matched > pk_matched {
                    return Ok(best);
                }
            }
            return Ok(pk_plan);
        }
        if let Some((best, is_not_null_only)) = idx_best {
            if force_named_index {
                return Ok(best);
            }
            // Prefer clustered PK range over a 0-equality partial/minmax/IS-NOT-NULL scan or a
            // redundant unordered secondary range scan on the PK column itself.
            let is_zero_eq_scan = is_not_null_only
                || matches!(
                    &best,
                    AccessPlan::IndexScan { prefix_vals, .. } if prefix_vals.is_empty()
                );
            let is_redundant_pk_range = matches!(
                &best,
                AccessPlan::IndexRangeScan {
                    index_name,
                    prefix_len: 0,
                    ordered: None,
                    ..
                } if Self::all_indexes(table)
                    .iter()
                    .find(|i| &i.name == index_name)
                    .is_some_and(|i| {
                        i.where_sql.is_none()
                            && i.include.is_empty()
                            && i.columns.first().is_some_and(|(c, _)| c == &pk_col.name)
                    })
            );
            if (is_zero_eq_scan || is_redundant_pk_range) && let Some(pkr) = pk_range {
                return Ok(pkr);
            }
            return Ok(best);
        }
        if let Some(pkr) = pk_range {
            return Ok(pkr);
        }

        // 2b. Multi-index OR union across disjoint indexed branches (e.g. partial index OR PK IN subquery).
        if allow_multi_or
            && !force_named_index
            && !matches!(resolved_hint, ResolvedIndexHint::NotIndexed)
            && let Some(f) = filter
            && let Some(multi_or) = Self::plan_multi_index_or(
                table,
                outer,
                f,
                alias,
                params,
                partial_params,
                disable_secondary_indexes,
            )?
        {
            return Ok(multi_or);
        }

        // 3. Explicit full scan, PK autoindex scan, or non-strict mode
        if allow_scan || force_pk_index || !strict {
            return Ok(AccessPlan::FullScan);
        }

        let hint_col = eq_preds
            .first()
            .map(|(c, _)| c.clone())
            .or_else(|| range_preds.first().map(|(c, _, _)| c.clone()))
            .unwrap_or_else(|| "<column>".to_owned());
        Err(HpqlError::UnindexedQuery {
            table: table.name.clone(),
            hint: format!("add `INDEX idx_{hint_col} ({hint_col})` or use explicit `SCAN`"),
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn plan_multi_index_or(
        table: &TableDef,
        outer: Option<&RowMap>,
        filter: &Expr,
        alias: Option<&str>,
        params: &Params,
        partial_params: Option<&Params>,
        disable_secondary_indexes: bool,
    ) -> Result<Option<AccessPlan>, HpqlError> {
        const MAX_OR_BRANCHES: usize = 16;

        fn flatten_or<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
            if let Expr::Binary {
                left,
                op: BinOp::Or,
                right,
            } = expr
            {
                flatten_or(left, out);
                flatten_or(right, out);
            } else {
                out.push(expr);
            }
        }

        let mut conjuncts = Vec::new();
        collect_and_conjuncts(filter, &mut conjuncts);
        let Some(or_idx) = conjuncts
            .iter()
            .position(|c| matches!(c, Expr::Binary { op: BinOp::Or, .. }))
        else {
            return Ok(None);
        };
        let mut disjuncts = Vec::new();
        flatten_or(conjuncts[or_idx], &mut disjuncts);
        if disjuncts.len() < 2 || disjuncts.len() > MAX_OR_BRANCHES {
            return Ok(None);
        }

        let mut branch_plans: Vec<AccessPlan> = Vec::with_capacity(disjuncts.len());
        let mut synthetic_q = GetQuery {
            with_recursive: false,
            ctes: Vec::new(),
            derived: None,
            table_func: None,
            distinct: false,
            table: table.name.clone(),
            alias: alias.map(str::to_owned),
            index_hint: disable_secondary_indexes.then_some(hpql_lang::ast::IndexHint::NotIndexed),
            allow_scan: false,
            joins: Vec::new(),
            filter: None,
            near: None,
            group_by: Vec::new(),
            grouping: hpql_lang::ast::Grouping::Ordinary,
            having: None,
            order_by: Vec::new(),
            after: None,
            limit: None,
            limit_expr: None,
            offset: None,
            offset_expr: None,
            for_update: false,
            select: Vec::new(),
            set_ops: Vec::new(),
            set_order_by: Vec::new(),
            set_limit: None,
            set_limit_expr: None,
            set_offset: None,
            set_offset_expr: None,
        };
        if disable_secondary_indexes {
            synthetic_q.index_hint = Some(hpql_lang::ast::IndexHint::IndexedBy(format!(
                "sqlite_autoindex_{}_1",
                table.name
            )));
        }

        for disj in disjuncts {
            if matches!(disj, Expr::Bool(false)) {
                continue;
            }
            let mut branch_terms = Vec::with_capacity(conjuncts.len());
            for (ci, &conj) in conjuncts.iter().enumerate() {
                if ci != or_idx {
                    branch_terms.push(conj.clone());
                }
            }
            branch_terms.push(disj.clone());
            let branch_expr = build_balanced_and(branch_terms).unwrap_or_else(|| disj.clone());
            let branch_get = disable_secondary_indexes.then_some(&synthetic_q);
            match Self::relational_access_inner(
                table,
                outer,
                Some(&branch_expr),
                branch_get,
                alias,
                false,
                true,
                params,
                partial_params,
                false,
                true,
            ) {
                Ok(plan) => {
                    let is_narrowing = match &plan {
                        AccessPlan::PkLookup { .. }
                        | AccessPlan::CompositePkLookup { .. }
                        | AccessPlan::PkMultiLookup { .. }
                        | AccessPlan::PkPrefixScan { .. }
                        | AccessPlan::PkRangeScan { .. }
                        | AccessPlan::IndexRangeScan { .. }
                        | AccessPlan::IndexMultiScan { .. } => true,
                        AccessPlan::IndexScan {
                            index_name,
                            prefix_vals,
                            ..
                        } => {
                            !prefix_vals.is_empty()
                                || Self::all_indexes(table)
                                    .into_iter()
                                    .any(|idx| idx.name == *index_name && idx.where_sql.is_some())
                        }
                        AccessPlan::MultiIndexOr { .. }
                        | AccessPlan::VectorSearch { .. }
                        | AccessPlan::FullScan => false,
                    };
                    if !is_narrowing {
                        return Ok(None);
                    }
                    branch_plans.push(plan);
                }
                Err(HpqlError::UnindexedQuery { .. }) => return Ok(None),
                Err(e) => return Err(e),
            }
        }

        match branch_plans.len() {
            0 => Ok(Some(AccessPlan::PkMultiLookup {
                key_vals: Vec::new(),
            })),
            1 => Ok(Some(branch_plans.pop().expect("len == 1"))),
            _ => Ok(Some(AccessPlan::MultiIndexOr {
                branches: branch_plans,
            })),
        }
    }

    fn dummy_value_for_col_type(ct: &ColumnType) -> Value {
        match ct {
            ColumnType::Bool => Value::Bool(false),
            ColumnType::I16 | ColumnType::U32 | ColumnType::I32 => Value::I32(0),
            ColumnType::I64 => Value::I64(0),
            ColumnType::F64 => Value::F64(0.0),
            ColumnType::Decimal { scale, .. } => Value::Decimal {
                mantissa: 0,
                scale: *scale,
            },
            ColumnType::Date => Value::Date(0),
            ColumnType::Timestamp => Value::Timestamp(0),
            ColumnType::Bytes | ColumnType::Blob | ColumnType::VarBinary(_) => {
                Value::Bytes(Vec::new())
            }
            ColumnType::Uuid | ColumnType::Uuid7 => Value::Uuid(uuid::Uuid::nil()),
            _ => Value::Str(String::new()),
        }
    }

    fn dummy_const_expr_for_lhs(lhs: &Expr, tbl: &TableDef) -> Expr {
        if let Expr::Col(col) = unwrap_collate(lhs) {
            let ct = tbl
                .columns
                .iter()
                .find(|c| c.name == col.name)
                .map(|c| &c.col_type)
                .or_else(|| {
                    hpql_core::is_rowid_alias(&col.name)
                        .then(|| {
                            tbl.rowid_column_name()
                                .and_then(|rid| tbl.columns.iter().find(|c| c.name == rid))
                                .map(|c| &c.col_type)
                        })
                        .flatten()
                });
            if let Some(ct) = ct {
                return match ct {
                    ColumnType::Bool => Expr::Bool(false),
                    ColumnType::I16
                    | ColumnType::U32
                    | ColumnType::I32
                    | ColumnType::I64
                    | ColumnType::Date
                    | ColumnType::Timestamp => Expr::Int(0),
                    ColumnType::F64 | ColumnType::Decimal { .. } => Expr::Float(0.0),
                    _ => Expr::Str(String::new()),
                };
            }
        }
        Expr::Str(String::new())
    }

    /// Synthesizes probe-only dummy values for any unbound `$param` referenced in `filter`
    /// during `EXPLAIN` planning so index selection succeeds without mutating `partial_params`.
    #[allow(clippy::too_many_lines)]
    fn synthesize_explain_probe_params(
        tbl: &TableDef,
        alias: Option<&str>,
        filter: &Expr,
        params: &Params,
    ) -> Option<Params> {
        #[allow(clippy::too_many_lines)]
        fn collect(
            expr: &Expr,
            tbl: &TableDef,
            alias: Option<&str>,
            base: &Params,
            extra: &mut Option<Params>,
        ) {
            let bind = |pname: &str, col_hint: Option<&Expr>, extra: &mut Option<Params>| {
                if base.contains_key(pname) || extra.as_ref().is_some_and(|m| m.contains_key(pname))
                {
                    return;
                }
                let val = col_hint
                    .and_then(|e| match unwrap_collate(e) {
                        Expr::Col(c)
                            if qualifier_matches_table(
                                c.qualifier.as_deref(),
                                &tbl.name,
                                alias,
                            ) =>
                        {
                            tbl.columns
                                .iter()
                                .find(|cd| cd.name == c.name)
                                .or_else(|| {
                                    hpql_core::is_rowid_alias(&c.name)
                                        .then(|| {
                                            tbl.rowid_column_name().and_then(|rid| {
                                                tbl.columns.iter().find(|cd| cd.name == rid)
                                            })
                                        })
                                        .flatten()
                                })
                                .map(|cd| Engine::dummy_value_for_col_type(&cd.col_type))
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| Value::Str(String::new()));
                extra
                    .get_or_insert_with(|| base.clone())
                    .insert(pname.to_owned(), val);
            };

            match expr {
                Expr::Binary { left, op, right } => {
                    if matches!(
                        op,
                        BinOp::Eq
                            | BinOp::NotEq
                            | BinOp::Lt
                            | BinOp::LtEq
                            | BinOp::Gt
                            | BinOp::GtEq
                            | BinOp::Like
                            | BinOp::ILike
                            | BinOp::Glob
                            | BinOp::Contains
                            | BinOp::StartsWith
                    ) {
                        if let Expr::Param(p) = unwrap_collate(right) {
                            bind(p, Some(left), extra);
                        }
                        if let Expr::Param(p) = unwrap_collate(left) {
                            bind(p, Some(right), extra);
                        }
                    }
                    collect(left, tbl, alias, base, extra);
                    collect(right, tbl, alias, base, extra);
                }
                Expr::InList { expr, list, .. } => {
                    for item in list {
                        if let Expr::Param(p) = unwrap_collate(item) {
                            bind(p, Some(expr), extra);
                        } else {
                            collect(item, tbl, alias, base, extra);
                        }
                    }
                    collect(expr, tbl, alias, base, extra);
                }
                Expr::FuncCall { name, args, .. }
                    if name.eq_ignore_ascii_case("between") && args.len() == 3 =>
                {
                    for bound in &args[1..] {
                        if let Expr::Param(p) = unwrap_collate(bound) {
                            bind(p, Some(&args[0]), extra);
                        } else {
                            collect(bound, tbl, alias, base, extra);
                        }
                    }
                    collect(&args[0], tbl, alias, base, extra);
                }
                Expr::FuncCall { args, .. } => {
                    for a in args {
                        collect(a, tbl, alias, base, extra);
                    }
                }
                Expr::Not(inner)
                | Expr::IsNull { expr: inner, .. }
                | Expr::Collate { expr: inner, .. } => {
                    collect(inner, tbl, alias, base, extra);
                }
                Expr::Case {
                    branches,
                    else_expr,
                } => {
                    for (c, v) in branches {
                        collect(c, tbl, alias, base, extra);
                        collect(v, tbl, alias, base, extra);
                    }
                    if let Some(e) = else_expr {
                        collect(e, tbl, alias, base, extra);
                    }
                }
                Expr::Param(p) => bind(p, None, extra),
                _ => {}
            }
        }

        let mut extra = None;
        collect(filter, tbl, alias, params, &mut extra);
        extra
    }

    fn format_access_plan(plan: &AccessPlan) -> String {
        match plan {
            AccessPlan::PkLookup { .. } | AccessPlan::CompositePkLookup { .. } => {
                "PK_LOOKUP".to_owned()
            }
            AccessPlan::PkMultiLookup { key_vals } => {
                format!("PK_MULTI_LOOKUP (keys={})", key_vals.len())
            }
            AccessPlan::PkPrefixScan { prefix_len, .. } => {
                format!("PK_PREFIX_SCAN (cols={prefix_len})")
            }
            AccessPlan::PkRangeScan { .. } => "PK_RANGE_SCAN".to_owned(),
            AccessPlan::IndexScan {
                index_name,
                prefix_vals,
                ..
            } => {
                format!("INDEX_SCAN USING {index_name} (cols={})", prefix_vals.len())
            }
            AccessPlan::IndexRangeScan {
                index_name,
                prefix_len,
                ..
            } => {
                format!("INDEX_RANGE_SCAN USING {index_name} (prefix={prefix_len})")
            }
            AccessPlan::IndexMultiScan {
                index_name,
                prefixes,
            } => {
                format!(
                    "INDEX_MULTI_SCAN USING {index_name} (prefixes={})",
                    prefixes.len()
                )
            }
            AccessPlan::MultiIndexOr { branches } => {
                let parts: Vec<String> = branches.iter().map(Self::format_access_plan).collect();
                format!("MULTI_INDEX_OR [{}]", parts.join(" | "))
            }
            AccessPlan::VectorSearch {
                index_name,
                column,
                metric,
                limit,
                source,
                packed,
            } => {
                let method = if *packed {
                    "PACKED_FLAT".to_string()
                } else {
                    vector::describe(source)
                };
                format!(
                    "VECTOR_SEARCH {index_name}({column}, {metric:?}, limit={limit}) EXACT {method}"
                )
            }
            AccessPlan::FullScan => "FULL_SCAN (explicit SCAN)".to_owned(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn exec_explain(
        &self,
        session: &Session,
        stmt: &Statement,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        charge(256, 1)?;
        match stmt {
            Statement::Get(q) | Statement::Analyze(q) => {
                let mut explain_owned;
                let mut q = if q.ctes.is_empty() {
                    q.as_ref()
                } else {
                    explain_owned = self.flatten_ctes_for_query(session, q, None);
                    &explain_owned
                };
                if q.ctes.is_empty()
                    && q.set_ops.is_empty()
                    && q.derived.is_some()
                    && let Some(flat_d) =
                        self.try_flatten_derived_query(session, q, None, &CteEnv::new())
                {
                    explain_owned = flat_d;
                    q = &explain_owned;
                }
                if !q.ctes.is_empty()
                    || !q.set_ops.is_empty()
                    || q.derived.is_some()
                    || q.table_func.is_some()
                {
                    let mut lines = Vec::new();
                    for cte in &q.ctes {
                        let rec = if q.with_recursive
                            && compose::query_references_table(&cte.query, &cte.name)
                        {
                            "RECURSIVE "
                        } else {
                            ""
                        };
                        lines.push(format!("CTE {rec}{}", cte.name));
                    }
                    if !q.set_ops.is_empty() {
                        let mut first = q.clone();
                        first.ctes.clear();
                        first.set_ops.clear();
                        if q.ctes.iter().any(|c| c.name == first.table)
                            || first.derived.is_some()
                            || first.table_func.is_some()
                        {
                            lines.push(format!("BRANCH 0: MATERIALIZED {}", first.table));
                        } else if let Ok(QueryResult::Explain(sub)) =
                            self.exec_explain(session, &Statement::Get(Box::new(first)), params)
                        {
                            lines.push(format!("BRANCH 0: {sub}"));
                        }
                        for (i, b) in q.set_ops.iter().enumerate() {
                            let op = match b.op {
                                hpql_lang::ast::SetOpKind::Union => "UNION",
                                hpql_lang::ast::SetOpKind::UnionAll => "UNION ALL",
                                hpql_lang::ast::SetOpKind::Except => "EXCEPT",
                                hpql_lang::ast::SetOpKind::Intersect => "INTERSECT",
                            };
                            if q.ctes.iter().any(|c| c.name == b.query.table)
                                || b.query.derived.is_some()
                                || b.query.table_func.is_some()
                            {
                                lines.push(format!(
                                    "{op} BRANCH {}: MATERIALIZED {}",
                                    i + 1,
                                    b.query.table
                                ));
                            } else if let Ok(QueryResult::Explain(sub)) = self.exec_explain(
                                session,
                                &Statement::Get(Box::new(b.query.clone())),
                                params,
                            ) {
                                lines.push(format!("{op} BRANCH {}: {sub}", i + 1));
                            }
                        }
                    } else if q.derived.is_some() {
                        lines.push(format!("DERIVED_SCAN ({})", q.table));
                    } else if q.table_func.is_some() {
                        lines.push(format!("TABLE_FUNC ({})", q.table));
                    } else if q.ctes.iter().any(|c| c.name == q.table) {
                        lines.push(format!("CTE_SCAN {}", q.table));
                    } else {
                        let mut base = q.clone();
                        base.ctes.clear();
                        base.with_recursive = false;
                        let local_ctes = if base.filter.as_ref().is_some_and(expr_has_subquery) {
                            self.eval_ctes_for_query(
                                session,
                                q.with_recursive,
                                &q.ctes,
                                &base,
                                None,
                                params,
                                base.allow_scan,
                                &CteEnv::new(),
                            )
                            .unwrap_or_default()
                        } else {
                            CteEnv::new()
                        };
                        if let Ok(QueryResult::Explain(sub)) =
                            self.exec_explain_get(session, &base, params, &local_ctes)
                        {
                            lines.push(sub);
                        }
                    }
                    return Ok(QueryResult::Explain(lines.join(" | ")));
                }
                self.exec_explain_get(session, q, params, &CteEnv::new())
            }
            Statement::CreateUser { .. } | Statement::Explain(_) => {
                Ok(QueryResult::Explain("DIRECT_EXEC".into()))
            }
            _ => Ok(QueryResult::Explain(format!("DIRECT_EXEC {stmt:?}"))),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn exec_explain_get(
        &self,
        session: &Session,
        q: &GetQuery,
        params: &Params,
        ctes: &CteEnv,
    ) -> Result<QueryResult, HpqlError> {
        if sys_tables::is_virtual_system_table(&q.table) {
            return Ok(QueryResult::Explain(format!(
                "VIRTUAL_SYSTEM_TABLE ({})",
                q.table
            )));
        }
        let tbl = self.session_table(session, &session.database, &q.table)?;
        let mut explain_q = std::borrow::Cow::Borrowed(q);
        if let Some(rewritten) = self.apply_column_collations_to_get(session, &tbl, &explain_q) {
            explain_q = std::borrow::Cow::Owned(rewritten);
        }
        if let Some(rewritten) = resolve_order_ordinals(&tbl, &explain_q)? {
            explain_q = std::borrow::Cow::Owned(rewritten);
        }
        if !q.joins.is_empty() {
            let mut pruned = explain_q.as_ref().clone();
            if self.eliminate_dead_left_joins(session, &mut pruned, ctes) {
                explain_q = std::borrow::Cow::Owned(pruned);
            }
        }
        if let Some(filter) = &explain_q.filter {
            let known_cols =
                self.collect_query_known_cols(session, &tbl, &explain_q.joins, None, ctes);
            if let Some(alias_plan) = plan_where_select_aliases(
                &explain_q.select,
                filter,
                &known_cols,
                explain_q.joins.is_empty(),
            ) && let Some(rewritten_filter) = alias_plan.rewritten_filter
            {
                let mut rewritten = explain_q.into_owned();
                rewritten.filter = Some(rewritten_filter);
                explain_q = std::borrow::Cow::Owned(rewritten);
            }
        }
        let mut explain_params = std::borrow::Cow::Borrowed(params);
        let mut always_false = false;
        if let Some(filter) = &explain_q.filter
            && expr_has_subquery(filter)
            && let Some(pushed) = self.push_uncorrelated_in_subqueries(
                session,
                &tbl,
                explain_q.alias.as_deref(),
                filter,
                params,
                explain_q.allow_scan,
                ctes,
                true,
            )?
        {
            always_false = pushed.always_false;
            let mut rewritten = explain_q.into_owned();
            rewritten.filter = Some(pushed.filter);
            explain_q = std::borrow::Cow::Owned(rewritten);
            if let Some(lp) = pushed.params {
                explain_params = std::borrow::Cow::Owned(lp);
            }
        }
        let q_ref = explain_q.as_ref();
        let partial_params_ref = explain_params.as_ref();
        let probe_params_owned = q_ref.filter.as_ref().and_then(|f| {
            Self::synthesize_explain_probe_params(
                &tbl,
                q_ref.alias.as_deref(),
                f,
                partial_params_ref,
            )
        });
        let params_ref = probe_params_owned.as_ref().unwrap_or(partial_params_ref);
        let mut plan = Self::plan_access_with_partial_params(
            &tbl,
            None,
            q_ref.filter.as_ref(),
            Some(q_ref),
            q_ref.allow_scan || always_false,
            session.strict_indexes,
            params_ref,
            Some(partial_params_ref),
        )?;
        if always_false {
            plan = AccessPlan::PkMultiLookup {
                key_vals: Vec::new(),
            };
        }
        self.refine_near(session, &tbl, &mut plan, q_ref, params_ref)?;
        let plan_desc = Self::format_access_plan(&plan);
        let mut lines = vec![format!("ACCESS {}: {plan_desc}", tbl.name)];
        if scan::count_column(q_ref, &tbl, &plan).is_some() {
            if q_ref.filter.is_some() {
                lines.push("STREAM COUNT".into());
            } else {
                lines[0] = format!("ACCESS {}: TABLE_COUNT", tbl.name);
            }
        } else if scan::minmax_spec(q_ref, &tbl).is_some() {
            lines[0] = format!("ACCESS {}: TABLE_MIN_MAX", tbl.name);
        } else if let Some(fspec) = scan::filtered_minmax_spec(q_ref, &tbl, &plan) {
            lines.push(format!(
                "STREAM MIN_MAX {}",
                if fspec.reverse { "Desc" } else { "Asc" }
            ));
        } else if let Some(order) = scan::page_order(q_ref, &tbl, &plan) {
            lines.push(format!("STREAM PAGE {order:?}"));
        } else if let Ok(Some(lspec)) =
            self.left_pk_join_stream_spec(session, &tbl, q_ref, &plan, ctes)
        {
            lines.push(format!("STREAM PAGE LEFT_PK_JOIN {:?}", lspec.order));
        } else if !q_ref.order_by.is_empty() {
            lines.push("SORT".into());
        }
        if !q_ref.group_by.is_empty() {
            lines.push("HASH GROUP".into());
        }
        if q_ref.distinct {
            lines.push("HASH DISTINCT".into());
        }
        for j in &q_ref.joins {
            charge(64, 1)?;
            lines.push(self.explain_join(session, q_ref, &tbl, j, params_ref)?);
        }
        if let Ok(Some(driver)) =
            self.try_find_unique_rhs_inner_join(session, &tbl, q_ref, &plan, None, params_ref, ctes)
        {
            lines.push(format!(
                "REORDER INNER JOIN {} PK_LOOKUP -> {}",
                driver.rhs_tbl.name, tbl.name
            ));
        }
        for item in &q_ref.select {
            if let SelectItem::Nested(n) = item {
                charge(64, 1)?;
                lines.push(format!("NESTED_FK {}", n.relation));
            }
        }
        if q_ref.for_update {
            lines.push("LOCK FOR_UPDATE".to_owned());
        }
        Ok(QueryResult::Explain(lines.join("\n")))
    }

    // --- Row I/O & Index Helpers ---

    /// Returns a consistent clone of the persisted [`Catalog`].
    pub fn catalog_snapshot(&self) -> Result<Catalog, HpqlError> {
        self.catalog
            .read()
            .map(|c| c.clone())
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))
    }

    /// Exports all live (non-expired) rows of `db.table`.
    pub fn export_table_rows(&self, db: &str, table: &str) -> Result<Vec<RowMap>, HpqlError> {
        for _ in 0..8 {
            let seq_before = self.quiescent_seq()?;
            let tbl = self.get_table(db, table)?;
            let rows = Self::scan_table_rows(self.storage.as_ref(), db, &tbl)?;
            if self.schema_commit_seq.load(Ordering::Acquire) == seq_before {
                return Ok(rows);
            }
        }
        Err(HpqlError::TransactionConflict)
    }

    /// High-speed bulk insert committing a chunk of rows + secondary indexes in one atomic batch.
    pub fn bulk_insert_rows(
        &self,
        db: &str,
        table_name: &str,
        raw_rows: Vec<RowMap>,
    ) -> Result<usize, HpqlError> {
        let generation = self.quiescent_generation()?;
        self.insert_chunk(db, table_name, raw_rows, generation, true)
    }

    /// High-speed sorted bulk load across one or more tables in a single atomic commit.
    ///
    /// Designed for cold builds and batch imports (e.g. local code indexers): sorts every
    /// data and secondary-index table by key before writing to storage in a single
    /// transaction, eliminating per-row read-set tracking, row-lock contention, and random
    /// copy-on-write B-tree page splits.
    ///
    /// Tables with foreign keys, TTL, vector indexes, or change tracking automatically
    /// fall back to [`Self::bulk_insert_positional`].
    pub fn bulk_load_sorted(
        &self,
        db: &str,
        batches: Vec<(String, Vec<Vec<Value>>)>,
    ) -> Result<usize, HpqlError> {
        self.bulk_load_sorted_tracked(db, batches, None)
    }

    /// Flushes a [`StreamingBulkBatch`] into sorted compressed segments with zero per-row
    /// `Vec<Value>` retention and exact cross-chunk PK/UNIQUE enforcement.
    #[allow(clippy::too_many_lines)]
    pub fn flush_streaming_bulk(
        &self,
        db: &str,
        batch: &mut StreamingBulkBatch,
        tracker: &mut BulkUniqueTracker,
    ) -> Result<usize, HpqlError> {
        if let Some(err) = batch.first_err.take() {
            return Err(err);
        }
        if batch.buffered_rows == 0 {
            return Ok(0);
        }
        batch.buffered_rows = 0;

        let mut total_rows = 0usize;
        let mut sequence_advances: BTreeMap<(String, String), i64> = BTreeMap::new();
        let mut fallback: Vec<(String, Vec<Vec<Value>>)> = Vec::new();
        let mut active_indices: Vec<usize> = Vec::new();
        let mut live_resnapshots: BTreeMap<(String, String), u64> = BTreeMap::new();
        let track_live = self.live_hub.active_subscriptions() > 0;

        {
            let _ddl = self
                .ddl_mu
                .lock()
                .map_err(|_| HpqlError::Storage("ddl lock poisoned".into()))?;
            let view = self.storage.begin_db_transaction(db)?;
            let existing = view.snapshot();
            let cur_gen = self.schema_generation.load(Ordering::Acquire);

            // Validate schemas and parallelize in-place sorting across all unsorted flat arenas
            // (data, secondary indexes, nullable unique prefixes, and FTS postings) before checking
            // uniqueness, saturating multiple CPU cores on wide-index monorepo bulk loads (FR-21).
            hpql_core::budget::check_interrupt_now()?;
            let mut sortable_table_flags: Vec<(usize, bool)> = Vec::new();
            for (tb_idx, tb) in batch.tables.iter().enumerate() {
                if tb.row_count == 0 {
                    continue;
                }
                if tb.schema_gen != cur_gen {
                    return Err(HpqlError::Storage(format!(
                        "schema changed during bulk load of table `{}`",
                        tb.table_name
                    )));
                }
                if !tb.use_fallback {
                    sortable_table_flags.push((tb_idx, !tb.data_pairs.is_strictly_sorted()));
                }
            }
            {
                #[derive(Clone, Copy)]
                enum ArenaSlot {
                    Data(usize),
                    Idx(usize, usize),
                    Unique(usize, usize),
                    Fts(usize, usize),
                }
                let mut unsorted: Vec<(ArenaSlot, FlatKvTable)> = Vec::new();
                let mut total_unsorted_entries = 0usize;
                for (tb_idx, tb) in batch.tables.iter_mut().enumerate() {
                    if tb.row_count == 0 || tb.use_fallback {
                        continue;
                    }
                    if !tb.data_pairs.is_strictly_sorted() {
                        total_unsorted_entries += tb.data_pairs.len();
                        unsorted
                            .push((ArenaSlot::Data(tb_idx), std::mem::take(&mut tb.data_pairs)));
                    }
                    for (idx_pos, ((idx, pairs), uq)) in tb
                        .resolved_indexes
                        .iter()
                        .zip(tb.idx_pairs.iter_mut())
                        .zip(tb.unique_prefixes.iter_mut())
                        .enumerate()
                    {
                        if !pairs.is_sorted() {
                            total_unsorted_entries += pairs.len();
                            unsorted.push((ArenaSlot::Idx(tb_idx, idx_pos), std::mem::take(pairs)));
                        }
                        if idx.unique && !idx.all_cols_non_null && !uq.is_strictly_sorted() {
                            total_unsorted_entries += uq.len();
                            unsorted.push((ArenaSlot::Unique(tb_idx, idx_pos), std::mem::take(uq)));
                        }
                    }
                    for (f_pos, pairs) in tb.fts_pairs.iter_mut().enumerate() {
                        if !pairs.is_sorted() {
                            total_unsorted_entries += pairs.len();
                            unsorted.push((ArenaSlot::Fts(tb_idx, f_pos), std::mem::take(pairs)));
                        }
                    }
                }
                let sorted_arenas = if unsorted.len() >= 2
                    && total_unsorted_entries >= 4_096
                    && hpql_storage::work_pool::max_parallelism() > 1
                {
                    // Descending by len so the persistent pool sorts largest arenas first (LPT).
                    unsorted.sort_by_key(|(_, a)| std::cmp::Reverse(a.len()));
                    hpql_storage::work_pool::map_parallel(unsorted, |(slot, mut arena)| {
                        arena.sort_by_key();
                        (slot, arena)
                    })
                } else {
                    for (_, arena) in &mut unsorted {
                        arena.sort_by_key();
                    }
                    unsorted
                };
                for (slot, arena) in sorted_arenas {
                    match slot {
                        ArenaSlot::Data(tb_idx) => batch.tables[tb_idx].data_pairs = arena,
                        ArenaSlot::Idx(tb_idx, i) => batch.tables[tb_idx].idx_pairs[i] = arena,
                        ArenaSlot::Unique(tb_idx, i) => {
                            batch.tables[tb_idx].unique_prefixes[i] = arena;
                        }
                        ArenaSlot::Fts(tb_idx, i) => batch.tables[tb_idx].fts_pairs[i] = arena,
                    }
                }
            }

            let mut sorted_data_idx = 0usize;
            for (tb_idx, tb) in batch.tables.iter_mut().enumerate() {
                if tb.row_count == 0 {
                    continue;
                }
                let row_count = tb.row_count;
                tb.row_count = 0;
                if tb.use_fallback {
                    let rows = std::mem::take(&mut tb.fallback_rows);
                    fallback.push((tb.table_name.clone(), rows));
                    continue;
                }
                let data_needed_sort = sortable_table_flags
                    .get(sorted_data_idx)
                    .is_some_and(|&(idx, flag)| idx == tb_idx && flag);
                sorted_data_idx += 1;

                let max_auto_pk = tb.max_auto_pk.take();
                let tracked_empty_start = tracker.empty_at_start.contains(&tb.data_table);
                let table_has_existing = if tracked_empty_start {
                    false
                } else {
                    let has = existing.prefix_exists(&tb.data_table, &[])?;
                    if !has {
                        tracker.empty_at_start.insert(tb.data_table.clone());
                    }
                    has
                };

                if data_needed_sort && tb.data_pairs.has_duplicate_keys() {
                    return Err(HpqlError::Storage(format!(
                        "unique or primary key conflict on table `{}`",
                        tb.tbl.name
                    )));
                }
                for ((idx, pairs), uq) in tb
                    .resolved_indexes
                    .iter()
                    .zip(tb.idx_pairs.iter_mut())
                    .zip(tb.unique_prefixes.iter_mut())
                {
                    if idx.unique {
                        if idx.all_cols_non_null {
                            for i in 1..pairs.len() {
                                let (k0, v0) = pairs.pair(i - 1);
                                let (k1, v1) = pairs.pair(i);
                                let l0 = k0
                                    .len()
                                    .saturating_sub(hpql_storage::index_value_pk(v0).len());
                                let l1 = k1
                                    .len()
                                    .saturating_sub(hpql_storage::index_value_pk(v1).len());
                                if k0[..l0] == k1[..l1] {
                                    return Err(HpqlError::Storage(format!(
                                        "unique or primary key conflict on table `{}`",
                                        tb.tbl.name
                                    )));
                                }
                            }
                        } else if uq.has_duplicate_keys() {
                            return Err(HpqlError::Storage(format!(
                                "unique or primary key conflict on table `{}`",
                                tb.tbl.name
                            )));
                        }
                    }
                    uq.clear();
                }

                // Exact cross-chunk / pre-existing PK & UNIQUE enforcement.
                if table_has_existing {
                    let mut existing_max_pk: Option<Vec<u8>> = None;
                    existing.walk_prefix_raw(&tb.data_table, &[], true, &mut |k, _| {
                        existing_max_pk = Some(k.to_vec());
                        Ok(false)
                    })?;
                    let strictly_above_existing =
                        existing_max_pk.as_deref().is_some_and(|max_pk| {
                            !tb.data_pairs.is_empty() && tb.data_pairs.key(0) > max_pk
                        });
                    if !strictly_above_existing {
                        for i in 0..tb.data_pairs.len() {
                            hpql_core::budget::check_interrupt()?;
                            if existing.get_with(
                                &tb.data_table,
                                tb.data_pairs.key(i),
                                &mut |_| Ok(()),
                            )? {
                                return Err(HpqlError::Storage(format!(
                                    "unique or primary key conflict on table `{}`",
                                    tb.tbl.name
                                )));
                            }
                        }
                    }
                    for (idx, pairs) in tb.resolved_indexes.iter().zip(&tb.idx_pairs) {
                        if !idx.unique || pairs.is_empty() {
                            continue;
                        }
                        let mut first_non_null: Option<&[u8]> = None;
                        for i in 0..pairs.len() {
                            let (k, v) = pairs.pair(i);
                            let pk_len = hpql_storage::index_value_pk(v).len();
                            let prefix = &k[..k.len().saturating_sub(pk_len)];
                            if !idx.all_cols_non_null
                                && (prefix == [0x00, 0xFF, 0x00, 0x00]
                                    || prefix == [0xFF, 0x00, 0xFF, 0xFF])
                            {
                                continue;
                            }
                            first_non_null = Some(prefix);
                            break;
                        }
                        let Some(first_prefix) = first_non_null else {
                            continue;
                        };
                        let mut existing_max_prefix: Option<Vec<u8>> = None;
                        existing.walk_prefix_raw(&idx.table, &[], true, &mut |k, v| {
                            let pk_len = hpql_storage::index_value_pk(v).len();
                            let prefix = &k[..k.len().saturating_sub(pk_len)];
                            existing_max_prefix = Some(prefix.to_vec());
                            Ok(false)
                        })?;
                        let strictly_above_existing = existing_max_prefix
                            .as_deref()
                            .is_some_and(|max_p| first_prefix > max_p);
                        if strictly_above_existing {
                            continue;
                        }
                        for i in 0..pairs.len() {
                            hpql_core::budget::check_interrupt()?;
                            let (k, v) = pairs.pair(i);
                            let pk_len = hpql_storage::index_value_pk(v).len();
                            let prefix = &k[..k.len().saturating_sub(pk_len)];
                            if !idx.all_cols_non_null
                                && (prefix == [0x00, 0xFF, 0x00, 0x00]
                                    || prefix == [0xFF, 0x00, 0xFF, 0xFF])
                            {
                                continue;
                            }
                            if existing.prefix_exists(&idx.table, prefix)? {
                                return Err(HpqlError::Storage(format!(
                                    "unique or primary key conflict on table `{}`",
                                    tb.tbl.name
                                )));
                            }
                        }
                    }
                } else if tracker.empty_at_start.contains(&tb.data_table) {
                    if !tb.data_pairs.is_empty() {
                        let first_pk = tb.data_pairs.key(0);
                        let last_pk = tb.data_pairs.key(tb.data_pairs.len() - 1);
                        let prev_max = tracker.monotonic_max.get(&tb.data_table).cloned();
                        let is_strictly_monotonic =
                            prev_max.as_deref().is_none_or(|prev| first_pk > prev);
                        let filter = tracker
                            .filters
                            .entry(tb.data_table.clone())
                            .or_insert_with(CompactBloom::new);
                        if is_strictly_monotonic {
                            tracker
                                .monotonic_max
                                .insert(tb.data_table.clone(), last_pk.to_vec());
                            if filter.had_prior_chunks {
                                if filter
                                    .untracked_up_to
                                    .as_deref()
                                    .is_none_or(|u| last_pk > u)
                                {
                                    filter.untracked_up_to = Some(last_pk.to_vec());
                                }
                            } else {
                                // Populate Bloom on chunk 1 so chunk 2 non-monotonic streams
                                // have zero untracked keys; skip Bloom growth on monotonic chunk 2+.
                                for i in 0..tb.data_pairs.len() {
                                    filter.set(tb.data_pairs.key(i));
                                }
                                filter.had_prior_chunks = true;
                            }
                        } else {
                            let prev_bound = prev_max.as_deref().unwrap_or(&[]);
                            if filter.had_prior_chunks {
                                for i in 0..tb.data_pairs.len() {
                                    hpql_core::budget::check_interrupt()?;
                                    let pk = tb.data_pairs.key(i);
                                    if pk > prev_bound {
                                        // Guaranteed above all previously committed keys: zero probes!
                                        filter.set(pk);
                                        continue;
                                    }
                                    let in_untracked =
                                        filter.untracked_up_to.as_deref().is_some_and(|u| pk <= u);
                                    let needs_check = if in_untracked {
                                        filter.set(pk);
                                        true
                                    } else {
                                        filter.test_and_set(pk)
                                    };
                                    if needs_check
                                        && existing.get_with(&tb.data_table, pk, &mut |_| Ok(()))?
                                    {
                                        return Err(HpqlError::Storage(format!(
                                            "unique or primary key conflict on table `{}`",
                                            tb.tbl.name
                                        )));
                                    }
                                }
                            } else {
                                for i in 0..tb.data_pairs.len() {
                                    filter.set(tb.data_pairs.key(i));
                                }
                                filter.had_prior_chunks = true;
                            }
                            if last_pk > prev_bound {
                                tracker
                                    .monotonic_max
                                    .insert(tb.data_table.clone(), last_pk.to_vec());
                            }
                        }
                    }
                    for (idx, pairs) in tb.resolved_indexes.iter().zip(&tb.idx_pairs) {
                        if !idx.unique || pairs.is_empty() {
                            continue;
                        }
                        let mut first_non_null: Option<&[u8]> = None;
                        for i in 0..pairs.len() {
                            let (k, v) = pairs.pair(i);
                            let pk_len = hpql_storage::index_value_pk(v).len();
                            let prefix = &k[..k.len().saturating_sub(pk_len)];
                            if !idx.all_cols_non_null
                                && (prefix == [0x00, 0xFF, 0x00, 0x00]
                                    || prefix == [0xFF, 0x00, 0xFF, 0xFF])
                            {
                                continue;
                            }
                            first_non_null = Some(prefix);
                            break;
                        }
                        let Some(first_prefix) = first_non_null else {
                            continue;
                        };
                        let mut last_prefix = first_prefix;
                        for i in (0..pairs.len()).rev() {
                            let (k, v) = pairs.pair(i);
                            let pk_len = hpql_storage::index_value_pk(v).len();
                            let prefix = &k[..k.len().saturating_sub(pk_len)];
                            if !idx.all_cols_non_null
                                && (prefix == [0x00, 0xFF, 0x00, 0x00]
                                    || prefix == [0xFF, 0x00, 0xFF, 0xFF])
                            {
                                continue;
                            }
                            last_prefix = prefix;
                            break;
                        }
                        let prev_max = tracker.monotonic_max.get(&idx.table).cloned();
                        let is_strictly_monotonic =
                            prev_max.as_deref().is_none_or(|prev| first_prefix > prev);
                        let filter = tracker
                            .filters
                            .entry(idx.table.clone())
                            .or_insert_with(CompactBloom::new);
                        if is_strictly_monotonic {
                            tracker
                                .monotonic_max
                                .insert(idx.table.clone(), last_prefix.to_vec());
                            if filter.had_prior_chunks {
                                if filter
                                    .untracked_up_to
                                    .as_deref()
                                    .is_none_or(|u| last_prefix > u)
                                {
                                    filter.untracked_up_to = Some(last_prefix.to_vec());
                                }
                            } else {
                                for i in 0..pairs.len() {
                                    let (k, v) = pairs.pair(i);
                                    let pk_len = hpql_storage::index_value_pk(v).len();
                                    let prefix = &k[..k.len().saturating_sub(pk_len)];
                                    if !idx.all_cols_non_null
                                        && (prefix == [0x00, 0xFF, 0x00, 0x00]
                                            || prefix == [0xFF, 0x00, 0xFF, 0xFF])
                                    {
                                        continue;
                                    }
                                    filter.set(prefix);
                                }
                                filter.had_prior_chunks = true;
                            }
                        } else {
                            let prev_bound = prev_max.as_deref().unwrap_or(&[]);
                            let check_existing = filter.had_prior_chunks;
                            for i in 0..pairs.len() {
                                hpql_core::budget::check_interrupt()?;
                                let (k, v) = pairs.pair(i);
                                let pk_len = hpql_storage::index_value_pk(v).len();
                                let prefix = &k[..k.len().saturating_sub(pk_len)];
                                if !idx.all_cols_non_null
                                    && (prefix == [0x00, 0xFF, 0x00, 0x00]
                                        || prefix == [0xFF, 0x00, 0xFF, 0xFF])
                                {
                                    continue;
                                }
                                if check_existing {
                                    if prefix > prev_bound {
                                        // Guaranteed above all previously committed keys: zero probes!
                                        filter.set(prefix);
                                        continue;
                                    }
                                    let in_untracked = filter
                                        .untracked_up_to
                                        .as_deref()
                                        .is_some_and(|u| prefix <= u);
                                    let needs_check = if in_untracked {
                                        filter.set(prefix);
                                        true
                                    } else {
                                        filter.test_and_set(prefix)
                                    };
                                    if needs_check && existing.prefix_exists(&idx.table, prefix)? {
                                        return Err(HpqlError::Storage(format!(
                                            "unique or primary key conflict on table `{}`",
                                            tb.tbl.name
                                        )));
                                    }
                                } else {
                                    filter.set(prefix);
                                }
                            }
                            filter.had_prior_chunks = true;
                            if last_prefix > prev_bound {
                                tracker
                                    .monotonic_max
                                    .insert(idx.table.clone(), last_prefix.to_vec());
                            }
                        }
                    }
                }

                active_indices.push(tb_idx);
                if track_live && self.live_hub.has_subscribers_for(db, &tb.tbl.name) {
                    let entry = live_resnapshots
                        .entry((db.to_owned(), tb.tbl.name.clone()))
                        .or_insert(0);
                    *entry = entry.saturating_add(u64::try_from(row_count).unwrap_or(u64::MAX));
                }
                if let Some(max_id) = max_auto_pk {
                    sequence_advances
                        .entry((db.to_owned(), tb.tbl.name.clone()))
                        .and_modify(|cur| *cur = (*cur).max(max_id))
                        .or_insert(max_id);
                }
                total_rows = total_rows.saturating_add(row_count);
            }
            drop(view);

            if !active_indices.is_empty() {
                // Move sorted arenas into `bulk_put_flat_sorted` so `build_segment_streaming`
                // uses the bounded persistent worker pool AND drops each table's arena right
                // after streaming its blocks to disk.
                let mut owned_tables: Vec<(String, FlatKvTable)> = Vec::new();
                for &tb_idx in &active_indices {
                    let tb = &mut batch.tables[tb_idx];
                    let dp = std::mem::take(&mut tb.data_pairs);
                    if !dp.is_empty() {
                        owned_tables.push((tb.data_table.clone(), dp));
                    }
                    for (idx, pairs) in tb.resolved_indexes.iter().zip(tb.idx_pairs.iter_mut()) {
                        let p = std::mem::take(pairs);
                        if !p.is_empty() {
                            owned_tables.push((idx.table.clone(), p));
                        }
                    }
                    for (fidx, pairs) in tb.resolved_fts.iter().zip(tb.fts_pairs.iter_mut()) {
                        let p = std::mem::take(pairs);
                        if !p.is_empty() {
                            owned_tables.push((fidx.table.clone(), p));
                        }
                    }
                }
                {
                    let _pub = self.publication.write().map_err(vector::poisoned)?;
                    self.storage.bulk_put_flat_sorted(owned_tables)?;
                    self.bump_write_generation();
                    if let Ok(mut scopes) = self.scopes.lock() {
                        scopes.invalidate_all();
                    }
                }
                // Release `publication.write()` before acquiring `sequences` so lock order stays
                // strictly `ddl_mu -> sequences -> catalog -> publication` (preventing AB-BA deadlock).
                if batch.defer_sequence_advances {
                    for (k, id) in sequence_advances {
                        batch
                            .deferred_sequences
                            .entry(k)
                            .and_modify(|cur| *cur = (*cur).max(id))
                            .or_insert(id);
                    }
                } else {
                    self.advance_sequences_after_bulk(&sequence_advances)?;
                }
                // Drop buffers & release Bloom tracker state for finished or idle tables so
                // multi-table imports never retain O(tables * chunk_bytes) dead capacity.
                let mut was_active = vec![false; batch.tables.len()];
                for &tb_idx in &active_indices {
                    was_active[tb_idx] = true;
                }
                let mut idx = 0usize;
                batch.tables.retain(|tb| {
                    let keep = was_active[idx] && !tb.finished;
                    if !keep && tb.finished {
                        tracker.release_table(db, &tb.table_name);
                    }
                    idx += 1;
                    keep
                });
            }
        }
        if !live_resnapshots.is_empty() {
            self.publish_live_events(Vec::new(), live_resnapshots);
        }

        for (table_name, rows) in fallback {
            total_rows =
                total_rows.saturating_add(self.bulk_insert_positional(db, &table_name, rows)?);
        }
        Ok(total_rows)
    }

    /// Persists accumulated deferred `AUTO_INCREMENT` high-water marks once at the end of a
    /// multi-chunk [`StreamingBulkBatch`] bulk load.
    pub fn flush_deferred_sequences(
        &self,
        advances: &BTreeMap<(String, String), i64>,
    ) -> Result<(), HpqlError> {
        if advances.is_empty() {
            return Ok(());
        }
        let _ddl = self
            .ddl_mu
            .lock()
            .map_err(|_| HpqlError::Storage("ddl lock poisoned".into()))?;
        self.advance_sequences_after_bulk(advances)
    }

    /// Streaming multi-chunk sorted bulk load sharing a [`BulkUniqueTracker`] across chunks
    /// so every chunk runs fully parallel with constant bounded RAM and exact PK/UNIQUE checks.
    pub fn bulk_load_sorted_tracked(
        &self,
        db: &str,
        batches: Vec<(String, Vec<Vec<Value>>)>,
        mut tracker: Option<&mut BulkUniqueTracker>,
    ) -> Result<usize, HpqlError> {
        if batches.is_empty() {
            return Ok(0);
        }
        let mut total_rows = 0usize;
        let mut sorted_tables: SortedTablePairs = Vec::new();
        let mut sequence_advances: BTreeMap<(String, String), i64> = BTreeMap::new();
        let mut fallback: Vec<(String, Vec<Vec<Value>>)> = Vec::new();
        let mut live_resnapshots: BTreeMap<(String, String), u64> = BTreeMap::new();
        let track_live = self.live_hub.active_subscriptions() > 0;

        {
            let _ddl = self
                .ddl_mu
                .lock()
                .map_err(|_| HpqlError::Storage("ddl lock poisoned".into()))?;
            let view = self.storage.begin_db_transaction(db)?;

            for (table_name, rows) in batches {
                if rows.is_empty() {
                    continue;
                }
                let tbl = self.get_table(db, &table_name)?;
                let has_fk = tbl.columns.iter().any(|c| c.foreign_key.is_some());
                let is_change_tracked = changes::is_tracked(view.snapshot(), db, &tbl.name)?;
                if has_fk
                    || tbl.ttl_column.is_some()
                    || !tbl.vector_indexes.is_empty()
                    || is_change_tracked
                {
                    fallback.push((table_name, rows));
                    continue;
                }

                let row_count = rows.len();
                let (mut table_pairs, max_auto_pk) = self.prepare_sorted_table_load(
                    db,
                    &tbl,
                    view.snapshot(),
                    rows,
                    tracker.as_deref_mut(),
                )?;
                sorted_tables.append(&mut table_pairs);
                if track_live && self.live_hub.has_subscribers_for(db, &tbl.name) {
                    let entry = live_resnapshots
                        .entry((db.to_owned(), tbl.name.clone()))
                        .or_insert(0);
                    *entry = entry.saturating_add(u64::try_from(row_count).unwrap_or(u64::MAX));
                }
                if let Some(max_id) = max_auto_pk {
                    sequence_advances
                        .entry((db.to_owned(), tbl.name.clone()))
                        .and_modify(|cur| *cur = (*cur).max(max_id))
                        .or_insert(max_id);
                }
                total_rows = total_rows.saturating_add(row_count);
            }
            drop(view);

            if !sorted_tables.is_empty() {
                {
                    let _pub = self.publication.write().map_err(vector::poisoned)?;
                    self.storage.bulk_put_flat_sorted(sorted_tables)?;
                    self.bump_write_generation();
                    if let Ok(mut scopes) = self.scopes.lock() {
                        scopes.invalidate_all();
                    }
                }
                // Release `publication.write()` before acquiring `sequences` -> `catalog.write()`.
                self.advance_sequences_after_bulk(&sequence_advances)?;
            }
        }
        if !live_resnapshots.is_empty() {
            self.publish_live_events(Vec::new(), live_resnapshots);
        }

        for (table_name, rows) in fallback {
            total_rows =
                total_rows.saturating_add(self.bulk_insert_positional(db, &table_name, rows)?);
        }
        Ok(total_rows)
    }

    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    fn encode_sorted_chunk_static(
        tbl: &TableDef,
        pk_indices: &[usize],
        resolved_indexes: &[ResolvedPositionalIndex],
        resolved_fts: &[fts::ResolvedFulltextIndex],
        rows: Vec<Vec<Value>>,
        prevalidated_non_auto: bool,
    ) -> Result<
        (
            FlatKvTable,
            Vec<FlatKvTable>,
            Vec<FlatKvTable>,
            Vec<FlatKvTable>,
            Option<i64>,
        ),
        HpqlError,
    > {
        let count = rows.len();
        let mut data_pairs = FlatKvTable::with_capacity(count, count.saturating_mul(160));
        let mut idx_pairs: Vec<FlatKvTable> = resolved_indexes
            .iter()
            .map(|idx| {
                let b_per_row = if idx.include_cols.is_empty() { 40 } else { 96 };
                FlatKvTable::with_capacity(count, count.saturating_mul(b_per_row))
            })
            .collect();
        let mut fts_pairs: Vec<FlatKvTable> = resolved_fts
            .iter()
            .map(|_| FlatKvTable::with_capacity(count.saturating_mul(8), count.saturating_mul(140)))
            .collect();
        let mut unique_prefixes: Vec<FlatKvTable> = resolved_indexes
            .iter()
            .map(|idx| {
                if idx.unique && !idx.all_cols_non_null {
                    FlatKvTable::with_capacity(count, count.saturating_mul(32))
                } else {
                    FlatKvTable::new()
                }
            })
            .collect();
        let mut max_auto_pk: Option<i64> = None;

        // Reusable per-worker scratch buffers: ZERO per-entry heap allocations!
        let mut pk_buf = Vec::with_capacity(32);
        let mut key_buf = Vec::with_capacity(128);
        let mut val_buf = Vec::with_capacity(512);
        let mut fts_scratch = fts::FtsDocScratch::default();
        let mut row_json = crate::eval::RowJsonCache::default();
        let has_expr_eval = resolved_indexes.iter().any(|idx| {
            idx.where_preds.is_some()
                || idx
                    .keys
                    .iter()
                    .any(|(k, _)| matches!(k, ResolvedIndexKey::Expr { .. }))
        });

        for mut vals in rows {
            hpql_core::budget::check_interrupt()?;
            if !prevalidated_non_auto {
                Self::normalize_positional_row(tbl, &mut vals)?;
            }
            Self::coerce_positional_row_no_seq(
                tbl,
                pk_indices,
                &mut vals,
                &mut max_auto_pk,
                prevalidated_non_auto,
            )?;
            pk_buf.clear();
            Self::encode_pk_from_positional_into(tbl, pk_indices, &vals, &mut pk_buf);
            row_json.clear();
            let _json_guard = has_expr_eval.then(crate::eval::ScopedJsonCacheGuard::enter);

            for (idx_pos, idx) in resolved_indexes.iter().enumerate() {
                if let Some(preds) = &idx.where_preds
                    && !fast_read::eval_delete_preds_slice(preds, &vals)?
                {
                    continue;
                }
                key_buf.clear();
                let has_null =
                    idx.encode_prefix_from_slice_cached(&vals, &mut row_json, &mut key_buf)?;
                if idx.unique && !idx.all_cols_non_null && !has_null {
                    unique_prefixes[idx_pos].push(&key_buf, &[])?;
                }
                key_buf.extend_from_slice(&pk_buf);
                if idx.include_cols.is_empty() {
                    idx_pairs[idx_pos].push(&key_buf, &pk_buf)?;
                } else {
                    row_codec::encode_covering_index_value_into(
                        &pk_buf,
                        &vals,
                        &idx.include_cols,
                        &mut val_buf,
                    )?;
                    idx_pairs[idx_pos].push(&key_buf, &val_buf)?;
                }
            }

            if !resolved_fts.is_empty() && pk_indices.len() == 1 {
                let pk_val = &vals[pk_indices[0]];
                for (f_pos, fidx) in resolved_fts.iter().enumerate() {
                    fts_scratch.extract_into_flat(fidx, &vals, pk_val, &mut fts_pairs[f_pos])?;
                }
            }

            row_codec::encode_indexed_values_into(&vals, &mut val_buf)?;
            data_pairs.push(&pk_buf, &val_buf)?;
        }
        Ok((
            data_pairs,
            idx_pairs,
            fts_pairs,
            unique_prefixes,
            max_auto_pk,
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_sorted_table_load(
        &self,
        db: &str,
        tbl: &TableDef,
        existing: &dyn ReadView,
        mut rows: Vec<Vec<Value>>,
        mut tracker: Option<&mut BulkUniqueTracker>,
    ) -> Result<(SortedTablePairs, Option<i64>), HpqlError> {
        let expected_cols = tbl.columns.len();
        let pk_indices = Self::pk_col_indices(tbl)?;
        let count = rows.len();
        let data_table = Self::data_table_name(db, &tbl.name);
        let resolved_indexes = Self::resolve_positional_indexes(db, tbl)?;
        let resolved_fts = fts::resolve_fulltext_indexes(db, tbl)?;
        // O(1) non-empty check (never calls row_count / merged_prefix over whole table!).
        let tracked_empty_start = tracker
            .as_deref()
            .is_some_and(|t| t.empty_at_start.contains(&data_table));
        let table_has_existing = if tracked_empty_start {
            false
        } else {
            let has = existing.prefix_exists(&data_table, &[])?;
            if !has && let Some(t) = tracker.as_deref_mut() {
                t.empty_at_start.insert(data_table.clone());
            }
            has
        };
        let workers = hpql_storage::work_pool::max_parallelism();

        let (mut data_pairs, idx_pairs, fts_pairs, unique_prefixes, max_auto_pk) =
            if !table_has_existing && count >= 1_024 && workers > 1 {
                let prevalidated =
                    StreamingBulkBatch::preassign_auto_sequences(self, db, tbl, &mut rows)?;
                let chunk_size = count.div_ceil(workers);
                let mut chunks: Vec<Vec<Vec<Value>>> = Vec::with_capacity(workers);
                while !rows.is_empty() {
                    let split_at = rows.len().saturating_sub(chunk_size);
                    chunks.push(rows.split_off(split_at));
                }
                chunks.reverse();
                drop(rows);

                let tbl_arc = Arc::new(tbl.clone());
                let pk_arc: Arc<[usize]> = pk_indices.clone().into();
                let idx_arc: Arc<[ResolvedPositionalIndex]> = resolved_indexes.clone().into();
                let fts_arc: Arc<[fts::ResolvedFulltextIndex]> = resolved_fts.clone().into();
                let part_results_raw =
                    hpql_storage::work_pool::map_parallel(chunks, move |chunk| {
                        Self::encode_sorted_chunk_static(
                            &tbl_arc,
                            &pk_arc,
                            &idx_arc,
                            &fts_arc,
                            chunk,
                            prevalidated,
                        )
                    });
                let mut part_results = Vec::with_capacity(part_results_raw.len());
                for r in part_results_raw {
                    part_results.push(r?);
                }

                let mut iter = part_results.into_iter();
                let (
                    mut data_pairs,
                    mut idx_pairs,
                    mut fts_pairs,
                    mut unique_prefixes,
                    mut max_auto_pk,
                ) = iter.next().expect("non-empty chunks");
                let rest: Vec<_> = iter.collect();
                if !rest.is_empty() {
                    data_pairs.reserve(
                        rest.iter().map(|p| p.0.len()).sum(),
                        rest.iter().map(|p| p.0.raw_bytes_len()).sum(),
                    );
                    for (i, dst) in idx_pairs.iter_mut().enumerate() {
                        dst.reserve(
                            rest.iter().map(|p| p.1[i].len()).sum(),
                            rest.iter().map(|p| p.1[i].raw_bytes_len()).sum(),
                        );
                    }
                    for (i, dst) in fts_pairs.iter_mut().enumerate() {
                        dst.reserve(
                            rest.iter().map(|p| p.2[i].len()).sum(),
                            rest.iter().map(|p| p.2[i].raw_bytes_len()).sum(),
                        );
                    }
                    for (i, dst) in unique_prefixes.iter_mut().enumerate() {
                        dst.reserve(
                            rest.iter().map(|p| p.3[i].len()).sum(),
                            rest.iter().map(|p| p.3[i].raw_bytes_len()).sum(),
                        );
                    }
                }
                for (dp, ip, fp, uq, mpk) in rest {
                    data_pairs.append_from(&dp)?;
                    for (dst, src) in idx_pairs.iter_mut().zip(&ip) {
                        dst.append_from(src)?;
                    }
                    for (dst, src) in fts_pairs.iter_mut().zip(&fp) {
                        dst.append_from(src)?;
                    }
                    for (dst, src) in unique_prefixes.iter_mut().zip(&uq) {
                        dst.append_from(src)?;
                    }
                    if let Some(id) = mpk {
                        max_auto_pk = Some(max_auto_pk.map_or(id, |cur| cur.max(id)));
                    }
                }
                (
                    data_pairs,
                    idx_pairs,
                    fts_pairs,
                    unique_prefixes,
                    max_auto_pk,
                )
            } else if !table_has_existing {
                let prevalidated =
                    StreamingBulkBatch::preassign_auto_sequences(self, db, tbl, &mut rows)?;
                Self::encode_sorted_chunk_static(
                    tbl,
                    &pk_indices,
                    &resolved_indexes,
                    &resolved_fts,
                    rows,
                    prevalidated,
                )?
            } else {
                let mut data_pairs = FlatKvTable::with_capacity(count, count.saturating_mul(160));
                let mut idx_pairs: Vec<FlatKvTable> = resolved_indexes
                    .iter()
                    .map(|idx| {
                        let b = if idx.include_cols.is_empty() { 40 } else { 96 };
                        FlatKvTable::with_capacity(count, count.saturating_mul(b))
                    })
                    .collect();
                let mut fts_pairs: Vec<FlatKvTable> =
                    resolved_fts.iter().map(|_| FlatKvTable::new()).collect();
                let mut unique_prefixes: Vec<FlatKvTable> = resolved_indexes
                    .iter()
                    .map(|idx| {
                        if idx.unique && !idx.all_cols_non_null {
                            FlatKvTable::with_capacity(count, count.saturating_mul(32))
                        } else {
                            FlatKvTable::new()
                        }
                    })
                    .collect();
                let mut max_auto_pk: Option<i64> = None;
                let mut pk_buf = Vec::with_capacity(32);
                let mut key_buf = Vec::with_capacity(128);
                let mut val_buf = Vec::with_capacity(512);
                let mut fts_scratch = fts::FtsDocScratch::default();

                for mut vals in rows {
                    if vals.len() != expected_cols {
                        return Err(HpqlError::Storage(format!(
                            "positional row for `{}` has {} values, expected {expected_cols}",
                            tbl.name,
                            vals.len()
                        )));
                    }
                    self.coerce_positional_row(
                        db,
                        tbl,
                        &pk_indices,
                        &mut vals,
                        &mut max_auto_pk,
                        None,
                        false,
                    )?;
                    pk_buf.clear();
                    Self::encode_pk_from_positional_into(tbl, &pk_indices, &vals, &mut pk_buf);
                    if existing.get_with(&data_table, &pk_buf, &mut |_| Ok(()))? {
                        return Err(HpqlError::Storage(format!(
                            "unique or primary key conflict on table `{}`",
                            tbl.name
                        )));
                    }

                    for (idx_pos, idx) in resolved_indexes.iter().enumerate() {
                        if let Some(preds) = &idx.where_preds
                            && !fast_read::eval_delete_preds_slice(preds, &vals)?
                        {
                            continue;
                        }
                        key_buf.clear();
                        let has_null = idx.encode_prefix_from_slice(&vals, &mut key_buf)?;
                        if idx.unique && !has_null {
                            if existing.prefix_exists(&idx.table, &key_buf)? {
                                return Err(HpqlError::Storage(format!(
                                    "unique or primary key conflict on table `{}`",
                                    tbl.name
                                )));
                            }
                            if !idx.all_cols_non_null {
                                unique_prefixes[idx_pos].push(&key_buf, &[])?;
                            }
                        }
                        key_buf.extend_from_slice(&pk_buf);
                        if idx.include_cols.is_empty() {
                            idx_pairs[idx_pos].push(&key_buf, &pk_buf)?;
                        } else {
                            row_codec::encode_covering_index_value_into(
                                &pk_buf,
                                &vals,
                                &idx.include_cols,
                                &mut val_buf,
                            )?;
                            idx_pairs[idx_pos].push(&key_buf, &val_buf)?;
                        }
                    }

                    if !resolved_fts.is_empty() && pk_indices.len() == 1 {
                        let pk_val = &vals[pk_indices[0]];
                        for (f_pos, fidx) in resolved_fts.iter().enumerate() {
                            fts_scratch.extract_into_flat(
                                fidx,
                                &vals,
                                pk_val,
                                &mut fts_pairs[f_pos],
                            )?;
                        }
                    }

                    row_codec::encode_indexed_values_into(&vals, &mut val_buf)?;
                    data_pairs.push(&pk_buf, &val_buf)?;
                }
                (
                    data_pairs,
                    idx_pairs,
                    fts_pairs,
                    unique_prefixes,
                    max_auto_pk,
                )
            };

        let sort_unique_index = |idx: ResolvedPositionalIndex,
                                 mut pairs: FlatKvTable,
                                 mut uq: FlatKvTable|
         -> Result<(String, FlatKvTable), HpqlError> {
            if !pairs.is_sorted() {
                pairs.sort_by_key();
            }
            if idx.unique {
                if idx.all_cols_non_null {
                    for i in 1..pairs.len() {
                        let (k0, v0) = pairs.pair(i - 1);
                        let (k1, v1) = pairs.pair(i);
                        let l0 = k0
                            .len()
                            .saturating_sub(hpql_storage::index_value_pk(v0).len());
                        let l1 = k1
                            .len()
                            .saturating_sub(hpql_storage::index_value_pk(v1).len());
                        if k0[..l0] == k1[..l1] {
                            return Err(HpqlError::Storage(
                                "unique or primary key conflict on bulk load".into(),
                            ));
                        }
                    }
                } else if !uq.is_strictly_sorted() {
                    uq.sort_by_key();
                    if uq.has_duplicate_keys() {
                        return Err(HpqlError::Storage(
                            "unique or primary key conflict on bulk load".into(),
                        ));
                    }
                }
            }
            Ok((idx.table, pairs))
        };

        // Sort data, secondary indexes, and fulltext posting tables in parallel on the
        // bounded persistent worker pool!
        let mut out = Vec::with_capacity(1 + resolved_indexes.len() + resolved_fts.len());
        if count >= 4_096 && hpql_storage::work_pool::max_parallelism() > 1 {
            enum SortJob {
                Data(String, FlatKvTable),
                Index(ResolvedPositionalIndex, FlatKvTable, FlatKvTable),
                Fts(String, FlatKvTable),
            }
            let mut jobs = Vec::with_capacity(1 + resolved_indexes.len() + resolved_fts.len());
            jobs.push(SortJob::Data(data_table, data_pairs));
            for ((idx, pairs), uq) in resolved_indexes
                .into_iter()
                .zip(idx_pairs)
                .zip(unique_prefixes)
            {
                jobs.push(SortJob::Index(idx, pairs, uq));
            }
            for (fidx, pairs) in resolved_fts.into_iter().zip(fts_pairs) {
                jobs.push(SortJob::Fts(fidx.table, pairs));
            }
            let results = hpql_storage::work_pool::map_parallel(jobs, move |job| match job {
                SortJob::Data(dt, mut dp) => {
                    if !dp.is_strictly_sorted() {
                        dp.sort_by_key();
                        if dp.has_duplicate_keys() {
                            return Err(HpqlError::Storage(
                                "unique or primary key conflict on bulk load".into(),
                            ));
                        }
                    }
                    Ok((dt, dp))
                }
                SortJob::Index(idx, pairs, uq) => sort_unique_index(idx, pairs, uq),
                SortJob::Fts(ft, mut pairs) => {
                    pairs.sort_by_key();
                    Ok((ft, pairs))
                }
            });
            for r in results {
                out.push(r?);
            }
        } else {
            if !data_pairs.is_strictly_sorted() {
                data_pairs.sort_by_key();
                if data_pairs.has_duplicate_keys() {
                    return Err(HpqlError::Storage(format!(
                        "unique or primary key conflict on table `{}`",
                        tbl.name
                    )));
                }
            }
            out.push((data_table, data_pairs));
            for ((idx, pairs), uq) in resolved_indexes
                .into_iter()
                .zip(idx_pairs)
                .zip(unique_prefixes)
            {
                out.push(sort_unique_index(idx, pairs, uq)?);
            }
            for (fidx, mut pairs) in resolved_fts.into_iter().zip(fts_pairs) {
                pairs.sort_by_key();
                out.push((fidx.table, pairs));
            }
        }
        // When streaming multiple chunks into an initially-empty table via BulkUniqueTracker,
        // verify cross-chunk PK and UNIQUE uniqueness via a compact 256 KiB Bloom filter
        // (falling back to exact storage lookup on bit-hit; chunk 1 only populates the filter).
        if let Some(t) = tracker
            && let Some((dt_name, dp)) = out.first()
            && t.empty_at_start.contains(dt_name)
        {
            {
                let filter = t
                    .filters
                    .entry(dt_name.clone())
                    .or_insert_with(CompactBloom::new);
                if filter.had_prior_chunks {
                    for i in 0..dp.len() {
                        let pk = dp.key(i);
                        if filter.test_and_set(pk)
                            && existing.get_with(dt_name, pk, &mut |_| Ok(()))?
                        {
                            return Err(HpqlError::Storage(format!(
                                "unique or primary key conflict on table `{}`",
                                tbl.name
                            )));
                        }
                    }
                } else {
                    for i in 0..dp.len() {
                        filter.set(dp.key(i));
                    }
                    filter.had_prior_chunks = true;
                }
            }
            for idx_def in Self::all_indexes(tbl).into_iter().filter(|i| i.unique) {
                let idx_tbl = Self::idx_table_name(db, &tbl.name, &idx_def.name);
                if let Some((_, pairs)) = out.iter().find(|(n, _)| n == &idx_tbl) {
                    let filter = t
                        .filters
                        .entry(idx_tbl.clone())
                        .or_insert_with(CompactBloom::new);
                    let all_non_null = idx_def
                        .columns
                        .iter()
                        .all(|(c, _)| tbl.columns.iter().any(|cd| &cd.name == c && !cd.nullable));
                    let check_existing = filter.had_prior_chunks;
                    for i in 0..pairs.len() {
                        let (k, v) = pairs.pair(i);
                        let pk_len = hpql_storage::index_value_pk(v).len();
                        let prefix = &k[..k.len().saturating_sub(pk_len)];
                        if !all_non_null
                            && (prefix == [0x00, 0xFF, 0x00, 0x00]
                                || prefix == [0xFF, 0x00, 0xFF, 0xFF])
                        {
                            continue;
                        }
                        if check_existing {
                            if filter.test_and_set(prefix)
                                && existing.prefix_exists(&idx_tbl, prefix)?
                            {
                                return Err(HpqlError::Storage(format!(
                                    "unique or primary key conflict on table `{}`",
                                    tbl.name
                                )));
                            }
                        } else {
                            filter.set(prefix);
                        }
                    }
                    filter.had_prior_chunks = true;
                }
            }
        }
        Ok((out, max_auto_pk))
    }

    /// High-speed positional bulk insert in table schema column order.
    ///
    /// Avoids per-row `RowMap` allocations and column-name lookups on tables without
    /// foreign keys, TTL, vector indexes, or change tracking. Pass [`Value::Null`] in
    /// the primary-key position to trigger `AUTO_INCREMENT` or `uuid7` generation.
    pub fn bulk_insert_positional(
        &self,
        db: &str,
        table_name: &str,
        rows: Vec<Vec<Value>>,
    ) -> Result<usize, HpqlError> {
        if rows.is_empty() {
            return Ok(0);
        }
        let generation = self.quiescent_generation()?;
        let tbl = self.get_table(db, table_name)?;
        let mut tx = self.start_tx(db, generation)?;
        let (count, _) = self.insert_positional_into_tx(db, &tbl, rows, &mut tx, false)?;
        self.commit(tx)?;
        Ok(count)
    }

    /// Positional bulk insert scoped to `session`.
    ///
    /// When `session` has an active transaction, writes are staged into that transaction
    /// and committed or rolled back with it. Otherwise commits atomically in autocommit mode.
    pub fn bulk_insert_positional_in_session(
        &self,
        session: &mut Session,
        table_name: &str,
        rows: Vec<Vec<Value>>,
    ) -> Result<usize, HpqlError> {
        if rows.is_empty() {
            return Ok(0);
        }
        if session.tx.is_none() {
            return self.bulk_insert_positional(&session.database, table_name, rows);
        }
        if session.writer()?.failed {
            return Err(HpqlError::TransactionState(
                "transaction failed, rollback required",
            ));
        }
        let db = session.database.clone();
        let sqlite_mode = session.sqlite_mode;
        let tbl = self.session_table(session, &db, table_name)?;
        let sp_name = format!("__hpql_bulk_ins_sp_{}", session.internal_sp_seq);
        session.internal_sp_seq = session.internal_sp_seq.wrapping_add(1);
        self.savepoint_internal_tx_session(session, &sp_name)?;
        let res = if tbl.triggers.is_empty() {
            let tx = session.writer()?;
            self.insert_positional_into_tx(&db, &tbl, rows, tx, sqlite_mode)
                .map(|(count, _)| count)
        } else {
            let incoming_fks = self.incoming_fks_map_for_session(session, &db)?;
            let caller = self.session_user_snapshot(session)?;
            let empty_params = Params::new();
            let empty_ctes = CteEnv::new();
            let synth_put = PutQuery {
                with_recursive: false,
                ctes: Vec::new(),
                conflict_policy: None,
                table: tbl.name.clone(),
                rows: Vec::new(),
                source: None,
                on_conflict: None,
                returning: Vec::new(),
            };
            let mut inserted = 0usize;
            let mut loop_res = Ok(());
            for mut vals in rows {
                if let Err(e) = Self::normalize_positional_row(&tbl, &mut vals) {
                    loop_res = Err(e);
                    break;
                }
                let mut map = RowMap::new();
                for (col, val) in tbl.columns.iter().zip(vals) {
                    if col.is_generated() {
                        continue;
                    }
                    if matches!(val, Value::Null)
                        && (col.auto_increment || col.col_type == ColumnType::Uuid7)
                    {
                        continue;
                    }
                    map.insert(col.name.clone(), val);
                }
                match self.put_row(
                    session,
                    &tbl,
                    &synth_put,
                    map,
                    &empty_params,
                    &empty_ctes,
                    caller.as_ref(),
                    &incoming_fks,
                    false,
                ) {
                    Ok(Some(_)) => inserted += 1,
                    Ok(None) => {}
                    Err(e) => {
                        loop_res = Err(e);
                        break;
                    }
                }
            }
            loop_res.map(|()| inserted)
        };
        match res {
            Ok(count) => {
                let _ = self.release_savepoint_tx_session(session, &sp_name);
                Ok(count)
            }
            Err(e) => {
                let _ = self.rollback_to_savepoint_tx_session(session, &sp_name);
                let _ = self.release_savepoint_tx_session(session, &sp_name);
                if let Ok(tx) = session.writer() {
                    tx.failed = !sqlite_mode || matches!(e, HpqlError::TransactionConflict);
                }
                Err(crate::eval::strip_raise_prefix(e))
            }
        }
    }

    fn insert_positional_into_tx(
        &self,
        db: &str,
        tbl: &TableDef,
        rows: Vec<Vec<Value>>,
        tx: &mut ActiveTx,
        sqlite_mode: bool,
    ) -> Result<(usize, Option<i64>), HpqlError> {
        let pk_indices = Self::pk_col_indices(tbl)?;
        let has_fk = tbl.columns.iter().any(|c| c.foreign_key.is_some());
        let tracked = self.any_change_tracked.load(Ordering::Acquire)
            && changes::is_tracked(&tx.data, db, &tbl.name)?;
        if has_fk
            || tbl.ttl_column.is_some()
            || !tbl.vector_indexes.is_empty()
            || tracked
            || tbl.has_generated_columns()
            || tbl.has_check_constraints()
        {
            return self
                .insert_positional_full_tx(db, tbl, &pk_indices, has_fk, rows, tx, sqlite_mode)
                .map(|c| (c, None));
        }
        self.insert_positional_fast_tx(db, tbl, &pk_indices, rows, tx, sqlite_mode)
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_positional_full_tx(
        &self,
        db: &str,
        tbl: &TableDef,
        pk_indices: &[usize],
        has_fk: bool,
        rows: Vec<Vec<Value>>,
        tx: &mut ActiveTx,
        sqlite_mode: bool,
    ) -> Result<usize, HpqlError> {
        let expected_cols = tbl.columns.len();
        let count = rows.len();
        let mut max_auto_pk: Option<i64> = None;

        for mut vals in rows {
            Self::normalize_positional_row(tbl, &mut vals)?;
            charge(0, expected_cols)?;
            let mut row = RowMap::new();
            let mut pk_inputs: Vec<(&ColumnDef, Option<Value>)> =
                Vec::with_capacity(pk_indices.len());
            let mut hidden_rowid_in: Option<(&ColumnDef, Option<Value>)> = None;
            for (i, (col, val)) in tbl.columns.iter().zip(vals).enumerate() {
                if pk_indices.contains(&i) {
                    let pk_in = if matches!(val, Value::Null)
                        && (col.auto_increment || col.col_type == ColumnType::Uuid7)
                    {
                        None
                    } else {
                        Some(val)
                    };
                    pk_inputs.push((col, pk_in));
                    continue;
                }
                if Self::is_hidden_rowid_col(col) {
                    let hr_in = if matches!(val, Value::Null) {
                        None
                    } else {
                        Some(val)
                    };
                    hidden_rowid_in = Some((col, hr_in));
                    continue;
                }
                if col.is_generated() {
                    continue;
                }
                let coerced = coerce_value(val, &col.col_type, col.nullable, &col.name)?;
                row.insert(col.name.clone(), coerced);
            }
            for (pk_col, pk_input) in pk_inputs {
                if let Some(n) =
                    self.populate_pk(db, tbl, pk_col, pk_input, &mut row, Some(tx), sqlite_mode)?
                {
                    max_auto_pk = Some(max_auto_pk.map_or(n, |cur| cur.max(n)));
                }
            }
            if let Some((hcol, h_in)) = hidden_rowid_in
                && let Some(n) =
                    self.populate_pk(db, tbl, hcol, h_in, &mut row, Some(tx), sqlite_mode)?
            {
                max_auto_pk = Some(max_auto_pk.map_or(n, |cur| cur.max(n)));
            }
            if tbl.has_generated_columns() {
                materialize_generated_columns(tbl, &mut row)?;
            }
            if tbl.has_check_constraints() {
                verify_check_constraints(tbl, &row)?;
            }
            let pk_bytes = Self::encode_pk_from_row(tbl, &row)?;
            if has_fk {
                self.verify_foreign_keys_in_cat(
                    &tx.data,
                    tx.pending_catalog.as_ref(),
                    db,
                    tbl,
                    &row,
                )?;
            }
            if Self::find_conflict_pk(&tx.data, db, tbl, &row, &pk_bytes, None)?.is_some() {
                return Err(HpqlError::Storage(format!(
                    "unique or primary key conflict on table `{}`",
                    tbl.name
                )));
            }
            let expired_old = if tbl.ttl_column.is_some() {
                Self::fetch_raw_row_by_pk_bytes(&tx.data, db, tbl, &pk_bytes)?
            } else {
                None
            };
            Self::write_row_with_indexes(db, tbl, &pk_bytes, &row, expired_old.as_ref(), tx)?;
        }
        if let Some(max_id) = max_auto_pk {
            self.advance_tx_sequence_floor(tx, db, &tbl.name, max_id, sqlite_mode)?;
        }
        Ok(count)
    }

    fn advance_tx_sequence_floor(
        &self,
        tx: &mut ActiveTx,
        db: &str,
        tbl_name: &str,
        id: i64,
        sqlite_mode: bool,
    ) -> Result<(), HpqlError> {
        if !tx.pending_created_tables.is_empty()
            && tx
                .pending_created_tables
                .iter()
                .any(|(d, t)| d == db && t == tbl_name)
            && let Some(pcat) = tx.pending_catalog.as_mut()
            && let Some(database) = pcat.databases.get_mut(db)
        {
            let entry = database.sequences.entry(tbl_name.to_owned()).or_insert(0);
            *entry = (*entry).max(id);
            return Ok(());
        }
        if sqlite_mode {
            let floor = self.committed_sequence_floor(db, tbl_name)?;
            let entry = tx
                .tx_sequences
                .entry((db.to_owned(), tbl_name.to_owned()))
                .or_insert(floor);
            *entry = (*entry).max(id);
        }
        tx.sequence_advances
            .entry((db.to_owned(), tbl_name.to_owned()))
            .and_modify(|cur| *cur = (*cur).max(id))
            .or_insert(id);
        Ok(())
    }

    fn is_hidden_rowid_col(col: &ColumnDef) -> bool {
        col.hidden && col.auto_increment && col.name == hpql_core::HIDDEN_ROWID_COLUMN
    }

    fn normalize_positional_row(tbl: &TableDef, vals: &mut Vec<Value>) -> Result<(), HpqlError> {
        let expected_cols = tbl.columns.len();
        if vals.len() == expected_cols {
            return Ok(());
        }
        if let Some(hidden_idx) = tbl.hidden_rowid_col_index()
            && vals.len() + 1 == expected_cols
        {
            vals.insert(hidden_idx, Value::Null);
            return Ok(());
        }
        Err(HpqlError::Storage(format!(
            "positional row for `{}` has {} values, expected {expected_cols}",
            tbl.name,
            vals.len()
        )))
    }

    #[allow(clippy::too_many_arguments)]
    fn coerce_positional_row(
        &self,
        db: &str,
        tbl: &TableDef,
        pk_indices: &[usize],
        vals: &mut [Value],
        max_auto_pk: &mut Option<i64>,
        tx: Option<&mut ActiveTx>,
        sqlite_mode: bool,
    ) -> Result<(), HpqlError> {
        self.coerce_positional_row_with_skip(
            db,
            tbl,
            pk_indices,
            vals,
            max_auto_pk,
            tx,
            sqlite_mode,
            false,
        )
    }

    /// Variant of [`Self::coerce_positional_row_with_skip`] for worker threads after
    /// `preassign_auto_sequences` has already allocated all `AUTO_INCREMENT` IDs.
    fn coerce_positional_row_no_seq(
        tbl: &TableDef,
        pk_indices: &[usize],
        vals: &mut [Value],
        max_auto_pk: &mut Option<i64>,
        skip_non_auto_coercion: bool,
    ) -> Result<(), HpqlError> {
        if !skip_non_auto_coercion {
            for (i, col) in tbl.columns.iter().enumerate() {
                if pk_indices.contains(&i) || Self::is_hidden_rowid_col(col) {
                    continue;
                }
                let v = &vals[i];
                if (col.nullable && matches!(v, Value::Null))
                    || (fast_read::value_matches_col_type(v, &col.col_type)
                        && !matches!(
                            col.col_type,
                            ColumnType::Str { max_len: Some(_) } | ColumnType::Decimal { .. }
                        ))
                {
                    continue;
                }
                let raw = std::mem::replace(&mut vals[i], Value::Null);
                vals[i] = coerce_value(raw, &col.col_type, col.nullable, &col.name)?;
            }
        }
        for (i, col) in tbl.columns.iter().enumerate() {
            if !pk_indices.contains(&i) && !Self::is_hidden_rowid_col(col) {
                continue;
            }
            let raw = std::mem::replace(&mut vals[i], Value::Null);
            vals[i] = if matches!(raw, Value::Null) && col.col_type == ColumnType::Uuid7 {
                Value::Uuid(Uuid::now_v7())
            } else {
                let coerced = if fast_read::value_matches_col_type(&raw, &col.col_type)
                    && !matches!(
                        col.col_type,
                        ColumnType::Str { max_len: Some(_) } | ColumnType::Decimal { .. }
                    ) {
                    raw
                } else {
                    coerce_value(raw, &col.col_type, col.nullable, &col.name)?
                };
                if col.auto_increment {
                    let n = match &coerced {
                        Value::I64(n) => *n,
                        Value::I32(n) => i64::from(*n),
                        _ => {
                            return Err(HpqlError::Storage(
                                "AUTO_INCREMENT requires an integer".into(),
                            ));
                        }
                    };
                    *max_auto_pk = Some(max_auto_pk.map_or(n, |cur| cur.max(n)));
                }
                coerced
            };
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn coerce_positional_row_with_skip(
        &self,
        db: &str,
        tbl: &TableDef,
        pk_indices: &[usize],
        vals: &mut [Value],
        max_auto_pk: &mut Option<i64>,
        mut tx: Option<&mut ActiveTx>,
        sqlite_mode: bool,
        skip_non_auto_coercion: bool,
    ) -> Result<(), HpqlError> {
        // Coerce all non-PK columns first so malformed rows never consume sequence IDs.
        if !skip_non_auto_coercion {
            for (i, col) in tbl.columns.iter().enumerate() {
                if pk_indices.contains(&i) || Self::is_hidden_rowid_col(col) {
                    continue;
                }
                let v = &vals[i];
                if (col.nullable && matches!(v, Value::Null))
                    || (fast_read::value_matches_col_type(v, &col.col_type)
                        && !matches!(
                            col.col_type,
                            ColumnType::Str { max_len: Some(_) } | ColumnType::Decimal { .. }
                        ))
                {
                    continue;
                }
                let raw = std::mem::replace(&mut vals[i], Value::Null);
                vals[i] = coerce_value(raw, &col.col_type, col.nullable, &col.name)?;
            }
        }
        for (i, col) in tbl.columns.iter().enumerate() {
            if !pk_indices.contains(&i) && !Self::is_hidden_rowid_col(col) {
                continue;
            }
            let raw = std::mem::replace(&mut vals[i], Value::Null);
            vals[i] = if matches!(raw, Value::Null)
                && (col.auto_increment || col.col_type == ColumnType::Uuid7)
            {
                if col.col_type == ColumnType::Uuid7 {
                    Value::Uuid(Uuid::now_v7())
                } else {
                    Value::I64(self.next_sequence_val(
                        db,
                        tbl,
                        None,
                        tx.as_deref_mut(),
                        sqlite_mode,
                    )?)
                }
            } else {
                let coerced = if fast_read::value_matches_col_type(&raw, &col.col_type)
                    && !matches!(
                        col.col_type,
                        ColumnType::Str { max_len: Some(_) } | ColumnType::Decimal { .. }
                    ) {
                    raw
                } else {
                    coerce_value(raw, &col.col_type, col.nullable, &col.name)?
                };
                if col.auto_increment {
                    let n = match &coerced {
                        Value::I64(n) => *n,
                        Value::I32(n) => i64::from(*n),
                        _ => {
                            return Err(HpqlError::Storage(
                                "AUTO_INCREMENT requires an integer".into(),
                            ));
                        }
                    };
                    *max_auto_pk = Some(max_auto_pk.map_or(n, |cur| cur.max(n)));
                }
                coerced
            };
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        clippy::type_complexity,
        clippy::too_many_arguments
    )]
    fn insert_positional_fast_tx(
        &self,
        db: &str,
        tbl: &TableDef,
        pk_indices: &[usize],
        rows: Vec<Vec<Value>>,
        tx: &mut ActiveTx,
        sqlite_mode: bool,
    ) -> Result<(usize, Option<i64>), HpqlError> {
        let expected_cols = tbl.columns.len();
        let count = rows.len();
        let meta = self.get_table_write_meta(db, tbl, tx.pending_catalog.is_some())?;
        let data_table = &meta.data_table;
        let resolved_indexes = &meta.resolved_indexes;
        let resolved_fts = &meta.resolved_fts;
        let id_col_idx = if tbl.without_rowid {
            None
        } else if let Some(h) = tbl.hidden_rowid_col_index() {
            Some(h)
        } else if tbl.is_composite_pk() {
            None
        } else {
            tbl.columns.iter().position(|c| c.primary_key)
        };
        let mut reported_id: Option<i64> = None;

        // Compact arena-backed hash sets for in-batch PK / UNIQUE dedup (zero per-row Vec<u8>!).
        let mut pk_arena = compact::StringArena::new();
        let mut pk_entries: Vec<(compact::CompactStr, u64)> = Vec::with_capacity(count);
        let mut pk_table = compact::SaltedHashTable::with_capacity(count);
        let mut seen_unique: Vec<(
            compact::StringArena,
            Vec<(compact::CompactStr, u64)>,
            compact::SaltedHashTable,
        )> = resolved_indexes
            .iter()
            .map(|idx| {
                if idx.unique {
                    (
                        compact::StringArena::new(),
                        Vec::with_capacity(count),
                        compact::SaltedHashTable::with_capacity(count),
                    )
                } else {
                    (
                        compact::StringArena::new(),
                        Vec::new(),
                        compact::SaltedHashTable::with_capacity(0),
                    )
                }
            })
            .collect();

        let mut data_flat =
            hpql_storage::FlatChangeBatch::with_capacity(count, count.saturating_mul(128));
        let mut idx_flats: Vec<hpql_storage::FlatChangeBatch> = resolved_indexes
            .iter()
            .map(|_| hpql_storage::FlatChangeBatch::with_capacity(count, count.saturating_mul(40)))
            .collect();
        let mut fts_flats: Vec<hpql_storage::FlatChangeBatch> = resolved_fts
            .iter()
            .map(|_| {
                hpql_storage::FlatChangeBatch::with_capacity(
                    count.saturating_mul(6),
                    count.saturating_mul(120),
                )
            })
            .collect();
        let mut max_auto_pk: Option<i64> = None;
        let mut fts_scratch = fts::FtsDocScratch::default();
        let mut pk_bytes = Vec::with_capacity(pk_indices.len() * 16);
        let mut prefix = Vec::with_capacity(64);
        let mut val_buf = Vec::with_capacity(256);

        for mut vals in rows {
            Self::normalize_positional_row(tbl, &mut vals)?;
            charge(0, expected_cols)?;
            self.coerce_positional_row(
                db,
                tbl,
                pk_indices,
                &mut vals,
                &mut max_auto_pk,
                Some(tx),
                sqlite_mode,
            )?;
            if let Some(idx) = id_col_idx {
                let row_id = match vals.get(idx) {
                    Some(Value::I64(n)) => Some(*n),
                    Some(Value::I32(n)) => Some(i64::from(*n)),
                    _ => None,
                };
                if sqlite_mode || reported_id.is_none() {
                    reported_id = row_id.or(reported_id);
                }
            }

            pk_bytes.clear();
            Self::encode_pk_from_positional_into(tbl, pk_indices, &vals, &mut pk_bytes);
            let pk_hash = compact::hash_bytes_salted(&pk_bytes);
            let dup_pk = pk_table
                .find(pk_hash, |i| pk_entries[i].0.eq_bytes(&pk_bytes, &pk_arena))
                .is_some();
            if dup_pk || tx.data.get_with(data_table, &pk_bytes, &mut |_| Ok(()))? {
                return Err(HpqlError::Storage(format!(
                    "unique or primary key conflict on table `{}`",
                    tbl.name
                )));
            }
            let pk_cs = pk_arena.intern(&pk_bytes);
            let pk_ei = pk_entries.len();
            pk_entries.push((pk_cs, pk_hash));
            pk_table.insert_unique(pk_hash, pk_ei, |i| pk_entries[i].1);

            for (idx_pos, idx) in resolved_indexes.iter().enumerate() {
                if let Some(preds) = &idx.where_preds
                    && !fast_read::eval_delete_preds_slice(preds, &vals)?
                {
                    continue;
                }
                prefix.clear();
                let has_null = idx.encode_prefix_from_slice(&vals, &mut prefix)?;
                if idx.unique && !has_null {
                    let (u_arena, u_entries, u_table) = &mut seen_unique[idx_pos];
                    let uh = compact::hash_bytes_salted(&prefix);
                    let dup_u = u_table
                        .find(uh, |i| u_entries[i].0.eq_bytes(&prefix, u_arena))
                        .is_some();
                    if dup_u || tx.data.unique_prefix_exists(&idx.table, &prefix)? {
                        return Err(HpqlError::Storage(format!(
                            "unique or primary key conflict on table `{}`",
                            tbl.name
                        )));
                    }
                    let ucs = u_arena.intern(&prefix);
                    let uei = u_entries.len();
                    u_entries.push((ucs, uh));
                    u_table.insert_unique(uh, uei, |i| u_entries[i].1);
                }
                prefix.extend_from_slice(&pk_bytes);
                if idx.include_cols.is_empty() {
                    idx_flats[idx_pos].push_put(&prefix, &pk_bytes)?;
                } else {
                    row_codec::encode_covering_index_value_into(
                        &pk_bytes,
                        &vals,
                        &idx.include_cols,
                        &mut val_buf,
                    )?;
                    idx_flats[idx_pos].push_put(&prefix, &val_buf)?;
                }
            }

            if !resolved_fts.is_empty() && pk_indices.len() == 1 {
                let pk_val = &vals[pk_indices[0]];
                for (f_pos, fidx) in resolved_fts.iter().enumerate() {
                    fts_scratch.extract_into_flat_changes(
                        fidx,
                        &vals,
                        pk_val,
                        &mut fts_flats[f_pos],
                    )?;
                }
            }

            row_codec::encode_indexed_values_into(&vals, &mut val_buf)?;
            data_flat.push_put(&pk_bytes, &val_buf)?;
        }

        tx.lock_flat(db, &tbl.name, &data_flat)?;
        tx.data.stage_table_flat(data_table.clone(), data_flat)?;
        for (idx, flat) in resolved_indexes.iter().zip(idx_flats) {
            if !flat.is_empty() {
                tx.data.stage_table_flat(idx.table.clone(), flat)?;
            }
        }
        for (fidx, flat) in resolved_fts.iter().zip(fts_flats) {
            if !flat.is_empty() {
                tx.data.stage_table_flat(fidx.table.clone(), flat)?;
            }
        }
        if let Some(max_id) = max_auto_pk {
            self.advance_tx_sequence_floor(tx, db, &tbl.name, max_id, sqlite_mode)?;
        }
        Ok((count, reported_id))
    }

    fn compile_fast_index_key(
        expr: &Expr,
        col_index: &HashMap<&str, usize>,
    ) -> Option<ResolvedIndexKey> {
        match expr {
            Expr::FuncCall {
                name,
                distinct: false,
                args,
            } => match name.to_ascii_lowercase().as_str() {
                "json_extract" => {
                    let [Expr::Col(col), Expr::Str(path)] = args.as_slice() else {
                        return None;
                    };
                    let &ci = col_index.get(col.name.as_str())?;
                    let compiled = crate::eval::compile_json_path(path).ok()?;
                    Some(ResolvedIndexKey::JsonExtract {
                        col: ci,
                        path: compiled,
                    })
                }
                "lower" => {
                    let [Expr::Col(col)] = args.as_slice() else {
                        return None;
                    };
                    let &ci = col_index.get(col.name.as_str())?;
                    Some(ResolvedIndexKey::LowerCol(ci))
                }
                "upper" => {
                    let [Expr::Col(col)] = args.as_slice() else {
                        return None;
                    };
                    let &ci = col_index.get(col.name.as_str())?;
                    Some(ResolvedIndexKey::UpperCol(ci))
                }
                _ => None,
            },
            Expr::IsNull {
                expr: inner,
                negated,
            } => {
                let Expr::Col(col) = inner.as_ref() else {
                    return None;
                };
                let &ci = col_index.get(col.name.as_str())?;
                Some(ResolvedIndexKey::IsNull {
                    col: ci,
                    negated: *negated,
                })
            }
            _ => None,
        }
    }

    fn resolve_positional_indexes(
        db: &str,
        tbl: &TableDef,
    ) -> Result<Vec<ResolvedPositionalIndex>, HpqlError> {
        let col_index: HashMap<&str, usize> = tbl
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| (c.name.as_str(), i))
            .collect();
        let all_indexes = Self::all_indexes(tbl);
        let mut resolved = Vec::with_capacity(all_indexes.len());
        for idx in &all_indexes {
            let mut keys = Vec::with_capacity(idx.columns.len());
            let mut all_cols_non_null = true;
            for (slot, (name, order)) in idx.columns.iter().enumerate() {
                if let Some(expr_sql) = idx.key_expr_at(slot) {
                    let expr = cached_partial_where_expr(expr_sql)?;
                    let mut col_indices = Vec::new();
                    validate_deterministic_row_expr(tbl, &expr, "index key", &mut col_indices)?;
                    let cols = col_indices
                        .into_iter()
                        .map(|ci| (ci, tbl.columns[ci].name.clone()))
                        .collect();
                    all_cols_non_null = false;
                    let resolved_key = Self::compile_fast_index_key(&expr, &col_index)
                        .unwrap_or(ResolvedIndexKey::Expr { expr, cols });
                    keys.push((resolved_key, *order));
                } else {
                    let &idx_pos = col_index.get(name.as_str()).ok_or_else(|| {
                        HpqlError::Storage(format!(
                            "index `{}` references unknown column `{name}` on `{}`",
                            idx.name, tbl.name
                        ))
                    })?;
                    if tbl.columns[idx_pos].nullable {
                        all_cols_non_null = false;
                    }
                    keys.push((ResolvedIndexKey::Col(idx_pos), *order));
                }
            }
            let mut include_cols = Vec::with_capacity(idx.include.len());
            for name in &idx.include {
                let &inc_pos = col_index.get(name.as_str()).ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "index `{}` INCLUDE references unknown column `{name}` on `{}`",
                        idx.name, tbl.name
                    ))
                })?;
                include_cols.push(inc_pos);
            }
            let where_preds = if let Some(sql) = &idx.where_sql {
                // Fast-path common `<col> IS NOT NULL` / `<col> IS NULL` partial index predicates
                // without invoking the full lexer/parser on every incremental write.
                let trimmed = sql.trim();
                let fast_pred = if let Some(col_raw) = trimmed
                    .strip_suffix("IS NOT NULL")
                    .or_else(|| trimmed.strip_suffix("is not null"))
                {
                    col_index.get(col_raw.trim().trim_matches('`')).map(|&c| {
                        vec![fast_read::PosPred::IsNull {
                            col: c,
                            negated: true,
                        }]
                    })
                } else if let Some(col_raw) = trimmed
                    .strip_suffix("IS NULL")
                    .or_else(|| trimmed.strip_suffix("is null"))
                {
                    col_index.get(col_raw.trim().trim_matches('`')).map(|&c| {
                        vec![fast_read::PosPred::IsNull {
                            col: c,
                            negated: false,
                        }]
                    })
                } else {
                    None
                };
                if let Some(preds) = fast_pred {
                    Some(preds)
                } else {
                    let expr = cached_partial_where_expr(sql)?;
                    let pred = fast_read::compile_partial_where(tbl, &expr)?;
                    Some(vec![pred])
                }
            } else {
                None
            };
            resolved.push(ResolvedPositionalIndex {
                table: Self::idx_table_name(db, &tbl.name, &idx.name),
                keys,
                include_cols,
                where_preds,
                unique: idx.unique,
                all_cols_non_null,
            });
        }
        Ok(resolved)
    }

    /// Authenticated bulk path. The permission check and write share one schema generation.
    pub fn bulk_insert_for_session(
        &self,
        session: &Session,
        table: &str,
        rows: Vec<RowMap>,
    ) -> Result<usize, HpqlError> {
        if session.in_transaction() {
            return Err(HpqlError::TransactionState(
                "bulk insert requires autocommit",
            ));
        }
        let generation = self.quiescent_generation()?;
        {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let user = session.user(&cat)?.ok_or(HpqlError::AuthFailed)?;
            Self::authorize_table_privilege(user, &session.database, table, Privilege::Write)?;
        }
        self.insert_chunk(&session.database, table, rows, generation, true)
    }

    fn insert_chunk(
        &self,
        db: &str,
        table_name: &str,
        raw_rows: Vec<RowMap>,
        generation: u64,
        check_foreign_keys: bool,
    ) -> Result<usize, HpqlError> {
        if raw_rows.is_empty() {
            return Ok(0);
        }
        let tbl = self.get_table(db, table_name)?;
        let pk_cols = Self::pk_cols(&tbl)?;
        let mut tx = self.start_tx(db, generation)?;
        let count = raw_rows.len();
        let mut max_auto_pk: Option<i64> = None;

        for mut incoming in raw_rows {
            charge(0, tbl.columns.len())?;
            let mut row = RowMap::new();
            let mut hidden_rowid_col: Option<&ColumnDef> = None;
            for col in &tbl.columns {
                if col.primary_key {
                    continue;
                }
                if Self::is_hidden_rowid_col(col) {
                    hidden_rowid_col = Some(col);
                    continue;
                }
                if col.is_generated() {
                    if incoming.remove(&col.name).is_some() {
                        return Err(HpqlError::Storage(format!(
                            "cannot write directly to generated column `{}.{}`",
                            tbl.name, col.name
                        )));
                    }
                    continue;
                }
                let coerced = input_value(col, incoming.remove(&col.name))?;
                row.insert(col.name.clone(), coerced);
            }
            let mut pk_inputs = Vec::with_capacity(pk_cols.len());
            for &pk_col in &pk_cols {
                pk_inputs.push((pk_col, incoming.remove(&pk_col.name)));
            }
            let hidden_rowid_in = hidden_rowid_col.and_then(|hcol| {
                incoming.remove(&hcol.name).or_else(|| {
                    let alias = incoming
                        .keys()
                        .find(|k| hpql_core::is_rowid_alias(k))
                        .cloned();
                    alias.and_then(|k| incoming.remove(&k))
                })
            });
            if let Some((unknown, _)) = incoming.into_iter().next() {
                let hint = hpql_core::suggest::format_did_you_mean(
                    &unknown,
                    tbl.columns.iter().map(|c| c.name.as_str()),
                );
                return Err(HpqlError::Storage(format!(
                    "unknown column `{unknown}` on table `{table_name}`{hint}"
                )));
            }
            for (pk_col, pk_input) in pk_inputs {
                if let Some(n) =
                    self.populate_pk(db, &tbl, pk_col, pk_input, &mut row, Some(&mut tx), false)?
                {
                    max_auto_pk = Some(max_auto_pk.map_or(n, |cur| cur.max(n)));
                }
            }
            if let Some(hcol) = hidden_rowid_col {
                let h_in = match hidden_rowid_in {
                    Some(Value::Null) | None => None,
                    Some(v) => Some(v),
                };
                if let Some(n) =
                    self.populate_pk(db, &tbl, hcol, h_in, &mut row, Some(&mut tx), false)?
                {
                    max_auto_pk = Some(max_auto_pk.map_or(n, |cur| cur.max(n)));
                }
            }
            if tbl.has_generated_columns() {
                materialize_generated_columns(&tbl, &mut row)?;
            }
            if tbl.has_check_constraints() {
                verify_check_constraints(&tbl, &row)?;
            }
            let pk_bytes = Self::encode_pk_from_row(&tbl, &row)?;
            if check_foreign_keys {
                self.verify_foreign_keys(&tx.data, db, &tbl, &row)?;
            }
            if Self::find_conflict_pk(&tx.data, db, &tbl, &row, &pk_bytes, None)?.is_some() {
                return Err(HpqlError::Storage(format!(
                    "unique or primary key conflict on table `{table_name}`"
                )));
            }
            let expired_old = if tbl.ttl_column.is_some() {
                Self::fetch_raw_row_by_pk_bytes(&tx.data, db, &tbl, &pk_bytes)?
            } else {
                None
            };
            Self::write_row_with_indexes(db, &tbl, &pk_bytes, &row, expired_old.as_ref(), &mut tx)?;
        }

        if let Some(max_id) = max_auto_pk {
            tx.sequence_advances
                .insert((db.to_owned(), tbl.name.clone()), max_id);
        }
        self.commit(tx)?;
        Ok(count)
    }

    fn scan_table_rows_window(
        view: &dyn ReadView,
        db: &str,
        table: &TableDef,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let pairs = view.scan_window(&Self::data_table_name(db, &table.name), offset, limit)?;
        let now = now_micros();
        let mut rows = Vec::with_capacity(pairs.len());
        for (_, raw) in pairs {
            let mut map = decode_row_for_table(table, &raw)?;
            if !Self::is_expired(table, &map, now) {
                attach_rowid_alias(table, &mut map);
                rows.push(map);
            }
        }
        Ok(rows)
    }

    fn scan_table_rows(
        view: &dyn ReadView,
        db: &str,
        table: &TableDef,
    ) -> Result<Vec<RowMap>, HpqlError> {
        Self::scan_live_rows(view, db, table, None)
    }

    fn scan_live_rows(
        view: &dyn ReadView,
        db: &str,
        table: &TableDef,
        index: Option<(&str, &[u8])>,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let scan = RowScan {
            data: &Self::data_table_name(db, &table.name),
            index,
            reverse: false,
        };
        let now = now_micros();
        let mut rows = Vec::new();
        view.walk_rows(scan, &mut |_, raw| {
            let map = decode_row_for_table(table, raw)?;
            if !Self::is_expired(table, &map, now) {
                charge(size_of::<RowMap>(), 0)?;
                rows.push(map);
            }
            Ok(true)
        })?;
        Ok(rows)
    }

    fn fetch_raw_row_by_pk_bytes(
        view: &dyn ReadView,
        db: &str,
        table: &TableDef,
        pk_bytes: &[u8],
    ) -> Result<Option<RowMap>, HpqlError> {
        let mut decoded = None;
        let _ = view.get_with(
            &Self::data_table_name(db, &table.name),
            pk_bytes,
            &mut |raw| {
                decoded = Some(decode_row_for_table(table, raw)?);
                Ok(())
            },
        )?;
        Ok(decoded)
    }

    fn fetch_row_by_pk_bytes(
        view: &dyn ReadView,
        db: &str,
        table: &TableDef,
        pk_bytes: &[u8],
    ) -> Result<Option<RowMap>, HpqlError> {
        let Some(map) = Self::fetch_raw_row_by_pk_bytes(view, db, table, pk_bytes)? else {
            return Ok(None);
        };
        if Self::is_expired(table, &map, now_micros()) {
            return Ok(None);
        }
        Ok(Some(map))
    }

    fn is_expired(table: &TableDef, row: &RowMap, now: i64) -> bool {
        let Some(ttl_col) = &table.ttl_column else {
            return false;
        };
        matches!(row.get(ttl_col), Some(Value::Timestamp(ts)) if *ts < now)
    }

    #[inline]
    fn ttl_col_idx(table: &TableDef) -> Option<usize> {
        table
            .ttl_column
            .as_deref()
            .and_then(|c| table.resolve_column_index(c))
    }

    #[inline]
    fn is_expired_indexed(
        iv: &row_codec::IndexedRowView<'_>,
        ttl_col_idx: Option<usize>,
        now: i64,
    ) -> bool {
        let Some(idx) = ttl_col_idx else {
            return false;
        };
        matches!(iv.col_ref(idx), Ok(row_codec::ValueRef::Timestamp(ts)) if ts < now)
    }

    fn index_column_orders(tbl: &TableDef, index_name: &str) -> Vec<SortOrder> {
        Self::all_indexes(tbl)
            .into_iter()
            .find(|i| i.name == index_name)
            .map(|i| i.columns.into_iter().map(|(_, ord)| ord).collect())
            .unwrap_or_default()
    }

    fn eval_index_key_values(idx: &IndexDef, row: &RowMap) -> Result<Vec<Value>, HpqlError> {
        let mut vals = Vec::with_capacity(idx.columns.len());
        let empty_params = Params::new();
        for (slot, (col, _)) in idx.columns.iter().enumerate() {
            let val = if let Some(expr_sql) = idx.key_expr_at(slot) {
                let expr = cached_partial_where_expr(expr_sql)?;
                normalize_expr_index_val(&expr, eval_expr(&expr, Some(row), &empty_params)?)
            } else {
                row.get(col).cloned().unwrap_or(Value::Null)
            };
            vals.push(val);
        }
        Ok(vals)
    }

    fn encode_index_key(
        idx: &IndexDef,
        row: &RowMap,
        pk_bytes: &[u8],
    ) -> Result<Vec<u8>, HpqlError> {
        charge(96 + pk_bytes.len(), idx.columns.len())?;
        let mut key = Vec::new();
        let empty_params = Params::new();
        for (slot, (col, order)) in idx.columns.iter().enumerate() {
            if let Some(expr_sql) = idx.key_expr_at(slot) {
                let expr = cached_partial_where_expr(expr_sql)?;
                let val =
                    normalize_expr_index_val(&expr, eval_expr(&expr, Some(row), &empty_params)?);
                charge(16 + heap_bytes(&val), 0)?;
                encode_index_component(&val, *order, &mut key);
            } else {
                let val = row.get(col).unwrap_or(&Value::Null);
                charge(16 + heap_bytes(val), 0)?;
                encode_index_component(val, *order, &mut key);
            }
        }
        key.extend_from_slice(pk_bytes);
        Ok(key)
    }

    fn encode_index_prefix_vals(vals: &[Value], orders: &[SortOrder]) -> Vec<u8> {
        let mut key = Vec::new();
        for (i, val) in vals.iter().enumerate() {
            let order = orders.get(i).copied().unwrap_or(SortOrder::Asc);
            encode_index_component(val, order, &mut key);
        }
        key
    }

    // --- PUT (Insert / Upsert) ---

    fn is_constraint_error(err: &HpqlError) -> bool {
        match err {
            HpqlError::Storage(msg) => {
                if msg == crate::eval::RAISE_IGNORE_SENTINEL
                    || msg.starts_with(crate::eval::RAISE_ROLLBACK_PREFIX)
                    || msg.starts_with(crate::eval::RAISE_FAIL_PREFIX)
                {
                    return false;
                }
                msg.contains("conflict")
                    || msg.contains("constraint")
                    || msg.contains("cannot be null")
                    || msg.contains("NOT NULL")
                    || msg.contains("upsert cannot")
                    || msg.contains("changing a primary key")
            }
            HpqlError::TypeMismatch { actual, .. } => actual.eq_ignore_ascii_case("null"),
            _ => false,
        }
    }

    fn apply_conflict_policy_err(policy: Option<ConflictPolicy>, err: HpqlError) -> HpqlError {
        if !Self::is_constraint_error(&err) {
            return err;
        }
        match policy {
            Some(ConflictPolicy::Rollback) => crate::eval::wrap_raise_rollback(err),
            Some(ConflictPolicy::Fail) => crate::eval::wrap_raise_fail(err),
            _ => err,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn project_single_returning_row(
        &self,
        session: &Session,
        tbl: &TableDef,
        alias: Option<&str>,
        row: &RowMap,
        returning: &[SelectItem],
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<(Vec<String>, Row), HpqlError> {
        let mut one = vec![row.clone()];
        if tbl.hidden_rowid_col().is_none() && tbl.rowid_column_name().is_some() {
            attach_rowid_alias(tbl, &mut one[0]);
        }
        if alias.is_some()
            || returning.iter().any(
                |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
            )
        {
            qualify_base_rows(&mut one, &tbl.name, alias, None)?;
        }
        let (cols, mut rows) = self.project_rows(
            session,
            tbl,
            alias,
            &[],
            &one,
            returning,
            false,
            params,
            allow_scan,
            ctes,
        )?;
        let projected = rows.pop().unwrap_or(Row { values: Vec::new() });
        Ok((cols, projected))
    }

    #[allow(clippy::too_many_lines)]
    fn exec_put(
        &self,
        session: &mut Session,
        q: &PutQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let tbl = self.session_table(session, &session.database, &q.table)?;
        let pk_col = Self::pk_col(&tbl)?;

        let ctes = if q.ctes.is_empty() {
            CteEnv::new()
        } else {
            self.eval_ctes(
                session,
                q.with_recursive,
                &q.ctes,
                None,
                params,
                true,
                &CteEnv::new(),
            )?
        };

        let mut returned = Vec::new();
        let mut immediate_cols: Option<Vec<String>> = None;
        let mut immediate_rows: Vec<Row> = Vec::new();
        let mut affected = 0;
        let mut last_insert_id = None;
        // Materialize the source before writing, including for self-inserts.
        // Conflicts and row validation use the ordinary transactional PUT path.
        let selected = if let Some((targets, source)) = &q.source {
            let QueryResult::Rows { columns, rows, .. } = self.exec_get_with_context(
                session,
                source,
                None,
                params,
                source.allow_scan,
                &ctes,
                None,
            )?
            else {
                return Err(HpqlError::Storage("expected rows for PUT source".into()));
            };
            let mut seen = std::collections::HashSet::new();
            if targets.len() != columns.len()
                || targets
                    .iter()
                    .any(|name| !seen.insert(name) || tbl.resolve_column_index(name).is_none())
            {
                return Err(HpqlError::Storage("invalid PUT source column list".into()));
            }
            Some((targets, rows))
        } else {
            None
        };
        // Fast path for bulk `INSERT INTO t (...) SELECT ...` (especially FTS5 rebuilds like
        // `INSERT INTO docs_fts (rowid, body) SELECT rowid, body FROM docs`): route directly
        // through the parallel sorted/FTS posting builder instead of row-by-row RowMap inserts.
        if let Some((targets, rows)) = &selected
            && q.rows.is_empty()
            && q.returning.is_empty()
            && q.on_conflict.is_none()
            && q.conflict_policy.is_none()
            && tbl.triggers.is_empty()
            && !tbl.has_generated_columns()
            && !tbl.has_check_constraints()
            && !session.has_pending_catalog()
            && !hpql_core::budget::is_active()
            && rows.len() >= 64
            && (!tbl.fulltext_indexes.is_empty() || rows.len() >= 256)
            && !tbl.columns.iter().any(|c| c.foreign_key.is_some())
            && tbl.ttl_column.is_none()
            && tbl.vector_indexes.is_empty()
            && !self
                .live_hub
                .has_subscribers_for(&session.database, &tbl.name)
            && !(self.any_change_tracked.load(Ordering::Acquire)
                && changes::is_tracked(session.view(self), &session.database, &tbl.name)?)
            && let Some(target_indices) = targets
                .iter()
                .map(|name| tbl.resolve_column_index(name))
                .collect::<Option<Vec<usize>>>()
        {
            let mut defaults_only_const = true;
            let mut default_slots: Vec<Option<Value>> = Vec::with_capacity(tbl.columns.len());
            for (ci, col) in tbl.columns.iter().enumerate() {
                if target_indices.contains(&ci) {
                    default_slots.push(None);
                } else if let Some(def) = &col.default_value {
                    if matches!(
                        def,
                        hpql_core::ColumnDefault::CurrentTimestamp
                            | hpql_core::ColumnDefault::CurrentDate
                            | hpql_core::ColumnDefault::CurrentTime
                            | hpql_core::ColumnDefault::Expr(_)
                    ) {
                        defaults_only_const = false;
                        break;
                    }
                    default_slots.push(Some(eval_column_default(col, def)?));
                } else {
                    default_slots.push(Some(Value::Null));
                }
            }
            if defaults_only_const {
                let (_, sel_rows) = selected.expect("checked Some");
                let row_count = sel_rows.len();
                let col_count = tbl.columns.len();
                let mut positional = Vec::with_capacity(row_count);
                for row in sel_rows {
                    let mut vals: Vec<Value> = default_slots
                        .iter()
                        .map(|d| d.clone().unwrap_or(Value::Null))
                        .collect();
                    debug_assert_eq!(vals.len(), col_count);
                    for (&ci, v) in target_indices.iter().zip(row.values) {
                        vals[ci] = v;
                    }
                    positional.push(vals);
                }
                let (count, reported_id) = if session.tx.is_none() {
                    let c = self.bulk_load_sorted(
                        &session.database,
                        vec![(tbl.name.clone(), positional)],
                    )?;
                    (c, None)
                } else {
                    let db = session.database.clone();
                    let sqlite_mode = session.sqlite_mode;
                    let pk_indices = Self::pk_col_indices(&tbl)?;
                    let tx = session.writer()?;
                    self.insert_positional_fast_tx(
                        &db,
                        &tbl,
                        &pk_indices,
                        positional,
                        tx,
                        sqlite_mode,
                    )?
                };
                return Ok(QueryResult::Rows {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    next_cursor: None,
                    affected: u64::try_from(count).unwrap_or(u64::MAX),
                    last_insert_id: reported_id,
                });
            }
        }

        let empty_row = RowMap::new();
        let mut literals = Vec::with_capacity(q.rows.len());
        for fields in &q.rows {
            let mut incoming = RowMap::new();
            for (name, expr) in fields {
                let val = if expr_has_subquery(expr) {
                    self.eval_expr_with_subquery_and_ctes(
                        session, expr, &empty_row, params, true, None, &ctes,
                    )?
                } else {
                    eval_expr(expr, None, params)?
                };
                if incoming.insert(name.clone(), val).is_some() {
                    return Err(HpqlError::Storage(format!(
                        "duplicate column `{name}` in PUT on table `{}`",
                        tbl.name
                    )));
                }
            }
            literals.push(incoming);
        }
        let caller = self.session_user_snapshot(session)?;
        let need_incoming_fks =
            q.on_conflict.is_some() || q.conflict_policy == Some(ConflictPolicy::Replace);
        let incoming_fks = if need_incoming_fks {
            self.incoming_fks_map_for_session(session, &session.database)?
        } else {
            HashMap::new()
        };
        let returning_immediate = !q.returning.is_empty()
            && (!tbl.triggers.is_empty()
                || q.returning.iter().any(
                    |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
                ));
        let projected = selected.into_iter().flat_map(|(targets, rows)| {
            rows.into_iter().map(move |row| {
                charge(targets.len() * 96, targets.len())?;
                Ok(targets.iter().cloned().zip(row.values).collect::<RowMap>())
            })
        });
        for incoming in literals.into_iter().map(Ok).chain(projected) {
            if let Some((mut row, was_inserted, maybe_proj)) = self.put_row(
                session,
                &tbl,
                q,
                incoming?,
                params,
                &ctes,
                caller.as_ref(),
                &incoming_fks,
                returning_immediate,
            )? {
                if was_inserted
                    && !tbl.without_rowid
                    && (session.sqlite_mode || last_insert_id.is_none())
                {
                    let pk_id = if tbl.is_composite_pk() {
                        None
                    } else {
                        match row.get(&pk_col.name) {
                            Some(Value::I64(n)) => Some(*n),
                            Some(Value::I32(n)) => Some(i64::from(*n)),
                            _ => None,
                        }
                    };
                    let row_id = pk_id.or_else(|| {
                        tbl.hidden_rowid_col().and_then(|h| match row.get(&h.name) {
                            Some(Value::I64(n)) => Some(*n),
                            Some(Value::I32(n)) => Some(i64::from(*n)),
                            _ => None,
                        })
                    });
                    if row_id.is_some() {
                        last_insert_id = row_id;
                    }
                }
                affected += 1;
                if let Some((cols, prow)) = maybe_proj {
                    if immediate_cols.is_none() {
                        immediate_cols = Some(cols);
                    }
                    immediate_rows.push(prow);
                } else if !q.returning.is_empty() {
                    attach_rowid_alias(&tbl, &mut row);
                    charge(row_bytes(&row), 1)?;
                    returned.push(row);
                }
            }
        }
        let (columns, rows) = if returning_immediate {
            (immediate_cols.unwrap_or_default(), immediate_rows)
        } else if returned.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            if q.returning.iter().any(
                |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
            ) {
                qualify_base_rows(&mut returned, &tbl.name, None, None)?;
            }
            self.project_rows(
                session,
                &tbl,
                None,
                &[],
                &returned,
                &q.returning,
                false,
                params,
                !session.strict_indexes,
                &ctes,
            )?
        };
        Ok(QueryResult::Rows {
            columns,
            rows,
            next_cursor: None,
            affected,
            last_insert_id,
        })
    }

    /// Prepares a `PUT` row without allocating any `AUTO_INCREMENT` / hidden `rowid` sequence
    /// and without evaluating `CHECK` constraints yet (so `BEFORE INSERT`, `ON CONFLICT`,
    /// `RAISE(IGNORE)`, and `FK`/`CHECK` errors never burn sequence IDs).
    #[allow(clippy::too_many_lines)]
    fn prepare_put_row(
        tbl: &TableDef,
        q: &PutQuery,
        mut incoming: RowMap,
    ) -> Result<(RowMap, Vec<usize>, Option<i64>), HpqlError> {
        let pk_cols = Self::pk_cols(tbl)?;
        if let Some(oc) = &q.on_conflict {
            for col in &oc.columns {
                if !tbl.columns.iter().any(|c| &c.name == col) {
                    return Err(HpqlError::Storage(format!(
                        "unknown ON CONFLICT column `{col}` on table `{}`",
                        tbl.name
                    )));
                }
            }
        }
        let mut row = RowMap::new();
        let mut hidden_rowid_col: Option<(usize, &ColumnDef)> = None;
        for (idx, col) in tbl.columns.iter().enumerate() {
            if col.primary_key {
                continue;
            }
            if Self::is_hidden_rowid_col(col) {
                hidden_rowid_col = Some((idx, col));
                continue;
            }
            if col.is_generated() {
                if incoming.remove(&col.name).is_some() {
                    return Err(HpqlError::Storage(format!(
                        "cannot write directly to generated column `{}.{}`",
                        tbl.name, col.name
                    )));
                }
                continue;
            }
            let coerced = input_value(col, incoming.remove(&col.name))?;
            row.insert(col.name.clone(), coerced);
        }
        let mut pk_inputs = Vec::with_capacity(pk_cols.len());
        let is_single_rowid_pk = !tbl.without_rowid
            && hidden_rowid_col.is_none()
            && pk_cols.len() == 1
            && matches!(
                pk_cols[0].col_type,
                ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64
            );
        for &pk_col in &pk_cols {
            let col_idx = tbl
                .columns
                .iter()
                .position(|c| c.name == pk_col.name)
                .ok_or_else(|| HpqlError::Storage("missing pk column".into()))?;
            let val = incoming.remove(&pk_col.name).or_else(|| {
                if is_single_rowid_pk {
                    let alias = incoming
                        .keys()
                        .find(|k| hpql_core::is_rowid_alias(k))
                        .cloned();
                    alias.and_then(|k| incoming.remove(&k))
                } else {
                    None
                }
            });
            pk_inputs.push((col_idx, pk_col, val));
        }
        let hidden_rowid_in = hidden_rowid_col.and_then(|(_, hcol)| {
            incoming.remove(&hcol.name).or_else(|| {
                let alias = incoming
                    .keys()
                    .find(|k| hpql_core::is_rowid_alias(k))
                    .cloned();
                alias.and_then(|k| incoming.remove(&k))
            })
        });
        if let Some((unknown, _)) = incoming.into_iter().next() {
            let hint = hpql_core::suggest::format_did_you_mean(
                &unknown,
                tbl.columns.iter().map(|c| c.name.as_str()),
            );
            return Err(HpqlError::Storage(format!(
                "unknown column `{unknown}` on table `{}`{hint}",
                tbl.name
            )));
        }

        let mut pending_auto_cols = Vec::new();
        let mut explicit_auto_id = None;
        for (col_idx, pk_col, pk_input) in pk_inputs {
            match pk_input {
                None => {
                    if pk_col.col_type == ColumnType::Uuid7 {
                        row.insert(pk_col.name.clone(), Value::Uuid(Uuid::now_v7()));
                    } else if pk_col.auto_increment {
                        pending_auto_cols.push(col_idx);
                    } else {
                        let coerced = input_value(pk_col, None)?;
                        row.insert(pk_col.name.clone(), coerced);
                    }
                }
                Some(Value::Null) if pk_col.auto_increment && crate::eval::is_sqlite_mode() => {
                    pending_auto_cols.push(col_idx);
                }
                Some(value) => {
                    let coerced = input_value(pk_col, Some(value))?;
                    if pk_col.auto_increment {
                        let id = match &coerced {
                            Value::I64(n) => *n,
                            Value::I32(n) => i64::from(*n),
                            _ => {
                                return Err(HpqlError::Storage(
                                    "AUTO_INCREMENT requires an integer".into(),
                                ));
                            }
                        };
                        explicit_auto_id = Some(id);
                    }
                    row.insert(pk_col.name.clone(), coerced);
                }
            }
        }
        if let Some((col_idx, hcol)) = hidden_rowid_col {
            match hidden_rowid_in {
                Some(Value::Null) | None => {
                    pending_auto_cols.push(col_idx);
                }
                Some(value) => {
                    let coerced = input_value(hcol, Some(value))?;
                    let id = match &coerced {
                        Value::I64(n) => *n,
                        Value::I32(n) => i64::from(*n),
                        _ => {
                            return Err(HpqlError::Storage(
                                "AUTO_INCREMENT requires an integer".into(),
                            ));
                        }
                    };
                    explicit_auto_id = Some(id);
                    row.insert(hcol.name.clone(), coerced);
                }
            }
        }
        if pending_auto_cols.is_empty() && tbl.has_generated_columns() {
            materialize_generated_columns(tbl, &mut row)?;
        }
        Ok((row, pending_auto_cols, explicit_auto_id))
    }

    /// Evaluates `CHECK` constraints whose referenced columns are already present in `row`.
    fn verify_ready_check_constraints(tbl: &TableDef, row: &RowMap) -> Result<(), HpqlError> {
        if tbl.check_constraints.is_empty() {
            return Ok(());
        }
        let empty_params = Params::new();
        for chk in &tbl.check_constraints {
            let expr = cached_partial_where_expr(&chk.expr_sql)?;
            let mut cols = Vec::new();
            if validate_deterministic_row_expr(tbl, &expr, "CHECK", &mut cols).is_ok()
                && cols
                    .iter()
                    .all(|&ci| row.contains_key(&tbl.columns[ci].name))
            {
                let val = eval_expr(&expr, Some(row), &empty_params)?;
                if !matches!(val, Value::Null) && !is_truthy(&val) {
                    let label = chk
                        .name
                        .as_deref()
                        .map_or_else(|| chk.expr_sql.clone(), ToOwned::to_owned);
                    return Err(HpqlError::Storage(format!(
                        "CHECK constraint failed on `{}`: {label}",
                        tbl.name
                    )));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn put_row(
        &self,
        session: &mut Session,
        tbl: &TableDef,
        q: &PutQuery,
        incoming: RowMap,
        params: &Params,
        ctes: &CteEnv,
        caller: Option<&UserRecord>,
        incoming_fks: &HashMap<String, Vec<IncomingFk>>,
        returning_immediate: bool,
    ) -> Result<Option<(RowMap, bool, Option<(Vec<String>, Row)>)>, HpqlError> {
        if q.conflict_policy == Some(ConflictPolicy::Ignore) {
            let sp_name = format!("__hpql_put_ign_{}", session.internal_sp_seq);
            session.internal_sp_seq = session.internal_sp_seq.wrapping_add(1);
            self.savepoint_internal_tx_session(session, &sp_name)?;
            match self.put_row_inner(
                session,
                tbl,
                q,
                incoming,
                params,
                ctes,
                caller,
                incoming_fks,
                returning_immediate,
            ) {
                Ok(val) => {
                    let _ = self.release_savepoint_tx_session(session, &sp_name);
                    return Ok(val);
                }
                Err(e) if Self::is_constraint_error(&e) => {
                    let _ = self.rollback_to_savepoint_tx_session(session, &sp_name);
                    let _ = self.release_savepoint_tx_session(session, &sp_name);
                    return Ok(None);
                }
                Err(e) => {
                    let _ = self.release_savepoint_tx_session(session, &sp_name);
                    return Err(e);
                }
            }
        }
        self.put_row_inner(
            session,
            tbl,
            q,
            incoming,
            params,
            ctes,
            caller,
            incoming_fks,
            returning_immediate,
        )
        .map_err(|e| Self::apply_conflict_policy_err(q.conflict_policy, e))
    }

    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        clippy::type_complexity
    )]
    fn put_row_inner(
        &self,
        session: &mut Session,
        tbl: &TableDef,
        q: &PutQuery,
        incoming: RowMap,
        params: &Params,
        ctes: &CteEnv,
        caller: Option<&UserRecord>,
        incoming_fks: &HashMap<String, Vec<IncomingFk>>,
        returning_immediate: bool,
    ) -> Result<Option<(RowMap, bool, Option<(Vec<String>, Row)>)>, HpqlError> {
        let db = session.database.clone();
        let sqlite_mode = session.sqlite_mode;
        let (mut row, pending_auto_cols, explicit_auto_id) =
            Self::prepare_put_row(tbl, q, incoming)?;
        let pk_all_present = tbl
            .pk_column_names()
            .into_iter()
            .all(|name| row.contains_key(name));
        let explicit_pk_bytes = if pk_all_present {
            Self::encode_pk_from_row(tbl, &row)?
        } else {
            Vec::new()
        };

        // A single-row upsert with an explicit PK and no prior CTE/VALUES subquery reads can be
        // the first locking operation of a transaction (e.g. allocating an issue number). Wait
        // before reading the counter; never replace a snapshot containing reads or writes.
        if q.rows.len() == 1
            && q.on_conflict.is_some()
            && q.ctes.is_empty()
            && !q.rows[0].iter().any(|(_, e)| expr_has_subquery(e))
            && pk_all_present
            && pending_auto_cols.is_empty()
        {
            let tx = session.writer()?;
            if tx.first_statement {
                tx.lock(&db, &tbl.name, &explicit_pk_bytes)?;
                let table = Self::data_table_name(&db, &tbl.name);
                if !tx
                    .data
                    .is_current(self.storage.as_ref(), &table, &explicit_pk_bytes)?
                {
                    let was_tracking = tx.data.tracks_reads();
                    let sp_names: Vec<String> =
                        tx.savepoints.iter().map(|s| s.name.clone()).collect();
                    let (mut fresh_data, fresh_pinned) = self.begin_watched_tx(&db)?;
                    if !was_tracking {
                        fresh_data.disable_read_tracking();
                    }
                    for name in &sp_names {
                        fresh_data.savepoint_internal(name)?;
                    }
                    tx.data = fresh_data;
                    tx.pinned = fresh_pinned;
                }
            }
        }

        if !tbl.triggers.is_empty()
            && self.fire_triggers(
                session,
                tbl,
                hpql_core::TriggerTiming::Before,
                &trigger::FiredEvent::Insert,
                None,
                Some(&row),
                None,
            )? == trigger::TriggerOutcome::Ignore
        {
            return Ok(None);
        }

        let is_replace = q.conflict_policy == Some(ConflictPolicy::Replace)
            || matches!(
                q.on_conflict,
                Some(hpql_lang::ast::OnConflict {
                    action: ConflictAction::Replace,
                    ..
                })
            );

        if is_replace {
            let conflicts = Self::find_all_conflicts(
                session.view(self),
                &db,
                tbl,
                &row,
                pk_all_present.then_some(explicit_pk_bytes.as_slice()),
                None,
            )?;
            for conflict in conflicts {
                if let Some(oc) = &q.on_conflict
                    && !self
                        .conflict_matches_on_conflict(session, tbl, &conflict, oc, params, ctes)?
                {
                    return Err(HpqlError::Storage(format!(
                        "unique or primary key conflict on table `{}`",
                        tbl.name
                    )));
                }
                let Some(live_c) =
                    Self::fetch_row_by_pk_bytes(session.view(self), &db, tbl, &conflict.pk_bytes)?
                else {
                    continue;
                };
                if session.recursive_triggers
                    && !tbl.triggers.is_empty()
                    && self.fire_triggers(
                        session,
                        tbl,
                        hpql_core::TriggerTiming::Before,
                        &trigger::FiredEvent::Delete,
                        Some(&live_c),
                        None,
                        Some(&conflict.pk_bytes),
                    )? == trigger::TriggerOutcome::Ignore
                {
                    continue;
                }
                let Some(live_after) =
                    Self::fetch_row_by_pk_bytes(session.view(self), &db, tbl, &conflict.pk_bytes)?
                else {
                    continue;
                };
                let fk_changes = self.delete_row_with_fk(
                    &db,
                    tbl,
                    &live_after,
                    session.writer()?,
                    caller,
                    incoming_fks,
                    0,
                )?;
                session.total_changes = session.total_changes.saturating_add(fk_changes);
                if session.recursive_triggers && !tbl.triggers.is_empty() {
                    let _ = self.fire_triggers(
                        session,
                        tbl,
                        hpql_core::TriggerTiming::After,
                        &trigger::FiredEvent::Delete,
                        Some(&live_after),
                        None,
                        Some(&conflict.pk_bytes),
                    )?;
                }
            }
        } else if let Some(conflict) =
            Self::find_conflict_pk(session.view(self), &db, tbl, &row, &explicit_pk_bytes, None)?
        {
            let Some(oc) = &q.on_conflict else {
                if q.conflict_policy == Some(ConflictPolicy::Ignore) {
                    return Ok(None);
                }
                return Err(HpqlError::Storage(format!(
                    "unique or primary key conflict on table `{}`",
                    tbl.name
                )));
            };
            if !self.conflict_matches_on_conflict(session, tbl, &conflict, oc, params, ctes)? {
                if q.conflict_policy == Some(ConflictPolicy::Ignore) {
                    return Ok(None);
                }
                return Err(HpqlError::Storage(format!(
                    "unique or primary key conflict on table `{}`",
                    tbl.name
                )));
            }
            match &oc.action {
                ConflictAction::Nothing => return Ok(None),
                ConflictAction::Replace => unreachable!("handled above"),
                ConflictAction::Update(updates) => {
                    if let Some(filter) = &oc.filter {
                        let mut eval_row = conflict.row.clone();
                        attach_rowid_alias(tbl, &mut eval_row);
                        qualify_base_rows(
                            std::slice::from_mut(&mut eval_row),
                            &tbl.name,
                            None,
                            None,
                        )?;
                        let (bound_filter, local_params) = if expr_has_values_call(filter) {
                            let mut lp = params.clone();
                            let mut next_id = 0usize;
                            let b = bind_conflict_values(filter, &row, &mut lp, &mut next_id)?;
                            (b, Some(lp))
                        } else {
                            (filter.clone(), None)
                        };
                        let eval_params = local_params.as_ref().unwrap_or(params);
                        let matched = if expr_has_subquery(&bound_filter) {
                            self.eval_filter_with_ctes(
                                session,
                                tbl,
                                &bound_filter,
                                &eval_row,
                                eval_params,
                                !session.strict_indexes,
                                None,
                                ctes,
                            )?
                        } else {
                            is_truthy(&eval_expr(&bound_filter, Some(&eval_row), eval_params)?)
                        };
                        if !matched {
                            return Ok(None);
                        }
                    }
                    let mut merged = self.apply_conflict_updates(
                        session,
                        tbl,
                        (&conflict.row, &row),
                        updates,
                        params,
                        ctes,
                    )?;
                    let updated_cols: Vec<String> =
                        updates.iter().map(|(c, _)| c.clone()).collect();
                    if !tbl.triggers.is_empty()
                        && self.fire_triggers(
                            session,
                            tbl,
                            hpql_core::TriggerTiming::Before,
                            &trigger::FiredEvent::Update {
                                updated_cols: &updated_cols,
                            },
                            Some(&conflict.row),
                            Some(&merged),
                            Some(&conflict.pk_bytes),
                        )? == trigger::TriggerOutcome::Ignore
                    {
                        return Ok(None);
                    }
                    // Re-fetch live conflicting row after BEFORE UPDATE triggers so trigger
                    // deletions are never resurrected and trigger edits never corrupt indexes.
                    let Some(live_old) = Self::fetch_row_by_pk_bytes(
                        session.view(self),
                        &db,
                        tbl,
                        &conflict.pk_bytes,
                    )?
                    else {
                        return Ok(None);
                    };
                    if live_old != conflict.row {
                        let mut rebased = live_old.clone();
                        for col in &updated_cols {
                            if let Some(v) = merged.get(col) {
                                rebased.insert(col.clone(), v.clone());
                            }
                        }
                        if tbl.has_generated_columns() {
                            materialize_generated_columns(tbl, &mut rebased)?;
                        }
                        merged = rebased;
                    }
                    if tbl.has_check_constraints() {
                        verify_check_constraints(tbl, &merged)?;
                    }
                    self.verify_foreign_keys_in_cat(
                        session.view(self),
                        session.pending_catalog(),
                        &db,
                        tbl,
                        &merged,
                    )?;
                    Self::write_row_with_indexes(
                        &db,
                        tbl,
                        &conflict.pk_bytes,
                        &merged,
                        Some(&live_old),
                        session.writer()?,
                    )?;
                    let fk_changes = self.propagate_fk_updates(
                        &db,
                        tbl,
                        &live_old,
                        &merged,
                        session.writer()?,
                        caller,
                        incoming_fks,
                        0,
                    )?;
                    session.total_changes = session.total_changes.saturating_add(fk_changes);
                    let proj = if returning_immediate {
                        Some(self.project_single_returning_row(
                            session,
                            tbl,
                            None,
                            &merged,
                            &q.returning,
                            params,
                            !session.strict_indexes,
                            ctes,
                        )?)
                    } else {
                        None
                    };
                    if !tbl.triggers.is_empty() {
                        let _ = self.fire_triggers(
                            session,
                            tbl,
                            hpql_core::TriggerTiming::After,
                            &trigger::FiredEvent::Update {
                                updated_cols: &updated_cols,
                            },
                            Some(&live_old),
                            Some(&merged),
                            Some(&conflict.pk_bytes),
                        )?;
                    }
                    return Ok(Some((merged, false, proj)));
                }
            }
        }

        // Fresh INSERT path: validate already-populated FK & CHECK constraints BEFORE allocating
        // AUTO_INCREMENT / hidden rowid sequences so failed rows never burn IDs.
        self.verify_foreign_keys_in_cat(
            session.view(self),
            session.pending_catalog(),
            &db,
            tbl,
            &row,
        )?;
        if tbl.has_check_constraints() {
            Self::verify_ready_check_constraints(tbl, &row)?;
        }

        // Allocate pending AUTO_INCREMENT / hidden rowid columns now that we know the row inserts.
        let had_pending_auto = !pending_auto_cols.is_empty();
        for col_idx in pending_auto_cols {
            let col = &tbl.columns[col_idx];
            let next_id =
                self.next_sequence_val(&db, tbl, None, session.tx.as_mut(), sqlite_mode)?;
            let coerced = input_value(col, Some(Value::I64(next_id)))?;
            row.insert(col.name.clone(), coerced);
        }
        if had_pending_auto {
            if tbl.has_generated_columns() {
                materialize_generated_columns(tbl, &mut row)?;
            }
            if tbl.has_check_constraints() {
                verify_check_constraints(tbl, &row)?;
            }
            self.verify_foreign_keys_in_cat(
                session.view(self),
                session.pending_catalog(),
                &db,
                tbl,
                &row,
            )?;
        } else if tbl.has_check_constraints() {
            verify_check_constraints(tbl, &row)?;
        }

        let final_pk_bytes = Self::encode_pk_from_row(tbl, &row)?;
        if had_pending_auto
            && let Some(conflict) =
                Self::find_conflict_pk(session.view(self), &db, tbl, &row, &final_pk_bytes, None)?
        {
            if is_replace {
                let fk_changes = self.delete_row_with_fk(
                    &db,
                    tbl,
                    &conflict.row,
                    session.writer()?,
                    caller,
                    incoming_fks,
                    0,
                )?;
                session.total_changes = session.total_changes.saturating_add(fk_changes);
            } else {
                return Err(HpqlError::Storage(format!(
                    "unique or primary key conflict on table `{}`",
                    tbl.name
                )));
            }
        }

        // If an expired TTL row physically exists at `final_pk_bytes`, pass it as `old_row`
        // so `write_row_with_indexes` atomically purges its stale secondary indexes.
        let expired_old = if tbl.ttl_column.is_some() {
            Self::fetch_raw_row_by_pk_bytes(session.view(self), &db, tbl, &final_pk_bytes)?
        } else {
            None
        };

        Self::write_row_with_indexes(
            &db,
            tbl,
            &final_pk_bytes,
            &row,
            expired_old.as_ref(),
            session.writer()?,
        )?;
        if let Some(id) = explicit_auto_id {
            let tx = session.writer()?;
            self.advance_tx_sequence_floor(tx, &db, &tbl.name, id, sqlite_mode)?;
        }

        let proj = if returning_immediate {
            Some(self.project_single_returning_row(
                session,
                tbl,
                None,
                &row,
                &q.returning,
                params,
                !session.strict_indexes,
                ctes,
            )?)
        } else {
            None
        };
        if !tbl.triggers.is_empty() {
            let _ = self.fire_triggers(
                session,
                tbl,
                hpql_core::TriggerTiming::After,
                &trigger::FiredEvent::Insert,
                None,
                Some(&row),
                Some(&final_pk_bytes),
            )?;
        }

        Ok(Some((row, true, proj)))
    }

    #[allow(clippy::too_many_arguments)]
    fn conflict_matches_on_conflict(
        &self,
        session: &Session,
        tbl: &TableDef,
        conflict: &ConflictMatch,
        oc: &hpql_lang::ast::OnConflict,
        params: &Params,
        ctes: &CteEnv,
    ) -> Result<bool, HpqlError> {
        if !conflict.matches_target(&oc.columns) {
            return Ok(false);
        }
        let Some(tw) = &oc.target_where else {
            return Ok(true);
        };
        let mut eval_row = conflict.row.clone();
        attach_rowid_alias(tbl, &mut eval_row);
        qualify_base_rows(std::slice::from_mut(&mut eval_row), &tbl.name, None, None)?;
        if expr_has_subquery(tw) {
            self.eval_filter_with_ctes(
                session,
                tbl,
                tw,
                &eval_row,
                params,
                !session.strict_indexes,
                None,
                ctes,
            )
        } else {
            Ok(is_truthy(&eval_expr(tw, Some(&eval_row), params)?))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_conflict_updates(
        &self,
        session: &Session,
        tbl: &TableDef,
        (old, incoming): (&RowMap, &RowMap),
        updates: &[(String, Expr)],
        params: &Params,
        ctes: &CteEnv,
    ) -> Result<RowMap, HpqlError> {
        let mut eval_old = old.clone();
        if tbl.hidden_rowid_col().is_none() && tbl.rowid_column_name().is_some() {
            attach_rowid_alias(tbl, &mut eval_old);
        }
        qualify_base_rows(std::slice::from_mut(&mut eval_old), &tbl.name, None, None)?;
        let allow_scan = !session.strict_indexes;
        let mut merged = old.clone();
        for (col_name, expr) in updates {
            // Standard SQL / SQLite evaluate all DO UPDATE SET RHS expressions against the
            // pre-update existing row (`eval_old`), while `VALUES(col)` (`excluded.col`) refers
            // to this tuple's incoming coerced value.
            let val = if let Expr::FuncCall {
                name,
                args,
                distinct: false,
            } = expr
                && name.eq_ignore_ascii_case("values")
                && let [Expr::Col(col)] = args.as_slice()
                && col.qualifier.is_none()
            {
                match incoming.get(&col.name) {
                    Some(v) => v.clone(),
                    None if tbl.columns.iter().any(|c| c.name == col.name) => Value::Null,
                    None => {
                        return Err(HpqlError::Storage(format!(
                            "unknown incoming column `{}`",
                            col.name
                        )));
                    }
                }
            } else if expr_has_values_call(expr) {
                let mut local_params = params.clone();
                let mut next_id = 0usize;
                let bound = bind_conflict_values(expr, incoming, &mut local_params, &mut next_id)?;
                if expr_has_subquery(&bound) {
                    self.eval_expr_with_subquery_and_ctes(
                        session,
                        &bound,
                        &eval_old,
                        &local_params,
                        allow_scan,
                        None,
                        ctes,
                    )?
                } else {
                    eval_expr(&bound, Some(&eval_old), &local_params)?
                }
            } else if expr_has_subquery(expr) {
                self.eval_expr_with_subquery_and_ctes(
                    session, expr, &eval_old, params, allow_scan, None, ctes,
                )?
            } else {
                eval_expr(expr, Some(&eval_old), params)?
            };
            let col_def = tbl
                .columns
                .iter()
                .find(|c| &c.name == col_name)
                .ok_or_else(|| HpqlError::Storage(format!("unknown column `{col_name}`")))?;
            if col_def.is_generated() {
                return Err(HpqlError::Storage(format!(
                    "cannot update generated column `{}.{col_name}`",
                    tbl.name
                )));
            }
            let coerced = coerce_value(val, &col_def.col_type, col_def.nullable, &col_def.name)?;
            if col_def.primary_key && old.get(col_name) != Some(&coerced) {
                return Err(HpqlError::Storage(
                    "upsert cannot change a primary key".into(),
                ));
            }
            merged.insert(col_name.clone(), coerced);
        }
        if tbl.has_generated_columns() {
            materialize_generated_columns(tbl, &mut merged)?;
        }
        Ok(merged)
    }

    #[allow(clippy::too_many_arguments)]
    fn populate_pk(
        &self,
        db: &str,
        tbl: &TableDef,
        pk_col: &ColumnDef,
        pk_input: Option<Value>,
        row: &mut RowMap,
        tx: Option<&mut ActiveTx>,
        sqlite_mode: bool,
    ) -> Result<Option<i64>, HpqlError> {
        let (coerced, explicit_auto_id) = match pk_input {
            None => {
                let generated = if pk_col.col_type == ColumnType::Uuid7 {
                    Some(Value::Uuid(Uuid::now_v7()))
                } else if pk_col.auto_increment {
                    let next_id = self.next_sequence_val(db, tbl, None, tx, sqlite_mode)?;
                    Some(Value::I64(next_id))
                } else {
                    None
                };
                (input_value(pk_col, generated)?, None)
            }
            Some(value) => {
                let coerced = input_value(pk_col, Some(value))?;
                let explicit_id = if pk_col.auto_increment {
                    match &coerced {
                        Value::I64(n) => Some(*n),
                        Value::I32(n) => Some(i64::from(*n)),
                        _ => {
                            return Err(HpqlError::Storage(
                                "AUTO_INCREMENT requires an integer".into(),
                            ));
                        }
                    }
                } else {
                    None
                };
                (coerced, explicit_id)
            }
        };
        row.insert(pk_col.name.clone(), coerced);
        Ok(explicit_auto_id)
    }

    fn verify_foreign_keys(
        &self,
        view: &dyn ReadView,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
    ) -> Result<(), HpqlError> {
        self.verify_foreign_keys_in_cat(view, None, db, tbl, row)
    }

    fn verify_foreign_keys_in_cat(
        &self,
        view: &dyn ReadView,
        cat_override: Option<&Catalog>,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
    ) -> Result<(), HpqlError> {
        self.verify_foreign_keys_in_cat_filtered(view, cat_override, db, tbl, row, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_foreign_keys_in_cat_filtered(
        &self,
        view: &dyn ReadView,
        cat_override: Option<&Catalog>,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
        old_and_updated: Option<(&RowMap, &[String])>,
    ) -> Result<(), HpqlError> {
        if !crate::eval::foreign_keys_enabled() {
            return Ok(());
        }
        for col in &tbl.columns {
            if let Some(fk) = &col.foreign_key
                && let Some(val) = row.get(&col.name)
                && !matches!(val, Value::Null)
            {
                if let Some((old_row, updated_cols)) = old_and_updated
                    && !updated_cols.iter().any(|u| u == &col.name)
                    && old_row.get(&col.name) == Some(val)
                {
                    continue;
                }
                if fk.target_table == tbl.name
                    && row
                        .get(&fk.target_column)
                        .is_some_and(|self_val| values_equal(self_val, val))
                {
                    continue;
                }
                let parent_tbl = self.get_table_in_cat(cat_override, db, &fk.target_table)?;
                let parent_pk = Self::pk_col(&parent_tbl)?;
                let exists = if !parent_tbl.is_composite_pk() && parent_pk.name == fk.target_column
                {
                    let pk_bytes = encode_key_value(val);
                    let ttl_idx = Self::ttl_col_idx(&parent_tbl);
                    let data_tbl = Self::data_table_name(db, &parent_tbl.name);
                    if ttl_idx.is_none() {
                        view.get_with(&data_tbl, &pk_bytes, &mut |_| Ok(()))?
                    } else {
                        let now = now_micros();
                        let mut live = false;
                        let _ = view.get_with(&data_tbl, &pk_bytes, &mut |raw| {
                            if !parent_tbl.has_virtual_generated_columns()
                                && let Some(iv) = row_codec::IndexedRowView::parse(raw)
                            {
                                live = !Self::is_expired_indexed(&iv, ttl_idx, now);
                            } else {
                                let row = decode_row_for_table(&parent_tbl, raw)?;
                                live = !Self::is_expired(&parent_tbl, &row, now);
                            }
                            Ok(())
                        })?;
                        live
                    }
                } else {
                    Self::scan_table_rows(view, db, &parent_tbl)?
                        .iter()
                        .any(|r| {
                            r.get(&fk.target_column)
                                .is_some_and(|pv| values_equal(pv, val))
                        })
                };
                if !exists {
                    return Err(HpqlError::Storage(format!(
                        "foreign key violation: `{}.{}` references missing `{}.{}`",
                        tbl.name, col.name, fk.target_table, fk.target_column
                    )));
                }
            }
        }
        Ok(())
    }

    fn find_all_conflicts(
        view: &dyn ReadView,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
        pk_bytes: Option<&[u8]>,
        exclude_pk: Option<&[u8]>,
    ) -> Result<Vec<ConflictMatch>, HpqlError> {
        let mut out = Vec::new();
        let mut seen_pks: HashSet<Vec<u8>> = HashSet::new();
        if let Some(pk) = pk_bytes
            && exclude_pk != Some(pk)
            && let Some(existing) = Self::fetch_row_by_pk_bytes(view, db, tbl, pk)?
        {
            seen_pks.insert(pk.to_vec());
            out.push(ConflictMatch {
                pk_bytes: pk.to_vec(),
                row: existing,
                columns: tbl
                    .pk_column_names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            });
        }
        for idx in Self::all_indexes(tbl).into_iter().filter(|i| i.unique) {
            if !Self::index_matches_row_map(&idx, row)? {
                continue;
            }
            let new_key_vals = Self::eval_index_key_values(&idx, row)?;
            if new_key_vals.iter().any(|v| matches!(v, Value::Null)) {
                continue;
            }
            let prefix = Self::encode_index_key(&idx, row, &[])?;
            let name = Self::idx_table_name(db, &tbl.name, &idx.name);
            for (_, existing_raw_val) in view.scan_prefix(&name, &prefix)? {
                let existing_pk = hpql_storage::index_value_pk(&existing_raw_val);
                if exclude_pk == Some(existing_pk) || seen_pks.contains(existing_pk) {
                    continue;
                }
                if let Some(existing) = Self::fetch_row_by_pk_bytes(view, db, tbl, existing_pk)? {
                    let existing_key_vals = Self::eval_index_key_values(&idx, &existing)?;
                    if new_key_vals
                        .iter()
                        .zip(&existing_key_vals)
                        .all(|(a, b)| values_equal(a, b))
                    {
                        seen_pks.insert(existing_pk.to_vec());
                        out.push(ConflictMatch {
                            pk_bytes: existing_pk.to_vec(),
                            row: existing,
                            columns: idx.columns.iter().map(|(c, _)| c.clone()).collect(),
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    fn find_conflict_pk(
        view: &dyn ReadView,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
        pk_bytes: &[u8],
        old: Option<&RowMap>,
    ) -> Result<Option<ConflictMatch>, HpqlError> {
        Self::find_conflict_pk_with_changed(view, db, tbl, row, pk_bytes, old, None)
    }

    fn find_conflict_pk_with_changed(
        view: &dyn ReadView,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
        pk_bytes: &[u8],
        old: Option<&RowMap>,
        changed_cols: Option<&HashSet<&str>>,
    ) -> Result<Option<ConflictMatch>, HpqlError> {
        if old.is_none()
            && !pk_bytes.is_empty()
            && let Some(existing) = Self::fetch_row_by_pk_bytes(view, db, tbl, pk_bytes)?
        {
            return Ok(Some(ConflictMatch {
                pk_bytes: pk_bytes.to_vec(),
                row: existing,
                columns: tbl
                    .pk_column_names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            }));
        }
        for idx in Self::all_indexes(tbl).into_iter().filter(|i| i.unique) {
            if let Some(changed) = changed_cols
                && !Self::index_affected_by_changed_cols(&idx, changed)
            {
                continue;
            }
            if !Self::index_matches_row_map(&idx, row)? {
                continue;
            }
            let old_matched = match old {
                Some(prev) => Self::index_matches_row_map(&idx, prev)?,
                None => false,
            };
            let new_key_vals = Self::eval_index_key_values(&idx, row)?;
            let old_key_vals = if old_matched {
                old.map(|prev| Self::eval_index_key_values(&idx, prev))
                    .transpose()?
            } else {
                None
            };
            if new_key_vals.iter().any(|v| matches!(v, Value::Null))
                || old_key_vals
                    .as_ref()
                    .is_some_and(|prev| prev == &new_key_vals)
            {
                continue;
            }
            // The complete unique tuple, excluding the trailing primary key,
            // is also the range to validate if another writer inserts a row.
            let prefix = Self::encode_index_key(&idx, row, &[])?;
            let name = Self::idx_table_name(db, &tbl.name, &idx.name);
            for (_, existing_raw_val) in view.scan_prefix(&name, &prefix)? {
                let existing_pk = hpql_storage::index_value_pk(&existing_raw_val);
                if existing_pk != pk_bytes
                    && let Some(existing) = Self::fetch_row_by_pk_bytes(view, db, tbl, existing_pk)?
                {
                    let existing_key_vals = Self::eval_index_key_values(&idx, &existing)?;
                    if new_key_vals
                        .iter()
                        .zip(&existing_key_vals)
                        .all(|(a, b)| values_equal(a, b))
                    {
                        return Ok(Some(ConflictMatch {
                            pk_bytes: existing_pk.to_vec(),
                            row: existing,
                            columns: idx.columns.iter().map(|(c, _)| c.clone()).collect(),
                        }));
                    }
                }
            }
        }
        Ok(None)
    }

    fn expr_affected_by_changed_cols(expr: &Expr, changed: &HashSet<&str>) -> bool {
        match expr {
            Expr::Col(c) => changed.contains(c.name.as_str()),
            Expr::Binary { left, right, .. } => {
                Self::expr_affected_by_changed_cols(left, changed)
                    || Self::expr_affected_by_changed_cols(right, changed)
            }
            Expr::Not(inner)
            | Expr::IsNull { expr: inner, .. }
            | Expr::Collate { expr: inner, .. } => {
                Self::expr_affected_by_changed_cols(inner, changed)
            }
            Expr::InList { expr, list, .. } => {
                Self::expr_affected_by_changed_cols(expr, changed)
                    || list
                        .iter()
                        .any(|item| Self::expr_affected_by_changed_cols(item, changed))
            }
            Expr::FuncCall { name, args, .. } => {
                if name.eq_ignore_ascii_case("uuid")
                    || name.eq_ignore_ascii_case("uuid7")
                    || name.eq_ignore_ascii_case("now")
                    || name.eq_ignore_ascii_case("random")
                    || name.eq_ignore_ascii_case("changes")
                    || name.eq_ignore_ascii_case("total_changes")
                    || name.eq_ignore_ascii_case("last_insert_rowid")
                {
                    return true;
                }
                args.iter()
                    .any(|a| Self::expr_affected_by_changed_cols(a, changed))
            }
            Expr::Case {
                branches,
                else_expr,
            } => {
                branches.iter().any(|(c, v)| {
                    Self::expr_affected_by_changed_cols(c, changed)
                        || Self::expr_affected_by_changed_cols(v, changed)
                }) || else_expr
                    .as_deref()
                    .is_some_and(|e| Self::expr_affected_by_changed_cols(e, changed))
            }
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Str(_)
            | Expr::VecLit(_)
            | Expr::Param(_) => false,
            _ => true,
        }
    }

    fn index_affected_by_changed_cols(idx: &IndexDef, changed: &HashSet<&str>) -> bool {
        if changed.is_empty() {
            return false;
        }
        for (slot, (col, _)) in idx.columns.iter().enumerate() {
            if let Some(expr_sql) = idx.key_expr_at(slot) {
                let Ok(parsed) = cached_partial_where_expr(expr_sql) else {
                    return true;
                };
                if Self::expr_affected_by_changed_cols(&parsed, changed) {
                    return true;
                }
            } else if changed.contains(col.as_str()) {
                return true;
            }
        }
        if idx.include.iter().any(|c| changed.contains(c.as_str())) {
            return true;
        }
        if let Some(where_sql) = &idx.where_sql {
            let Ok(parsed) = cached_partial_where_expr(where_sql) else {
                return true;
            };
            if Self::expr_affected_by_changed_cols(&parsed, changed) {
                return true;
            }
        }
        false
    }

    fn write_row_with_indexes(
        db: &str,
        tbl: &TableDef,
        pk_bytes: &[u8],
        new_row: &RowMap,
        old_row: Option<&RowMap>,
        tx: &mut ActiveTx,
    ) -> Result<(), HpqlError> {
        Self::write_row_with_indexes_opts(db, tbl, pk_bytes, new_row, old_row, tx, true)
    }

    #[allow(clippy::too_many_lines)]
    fn write_row_with_indexes_opts(
        db: &str,
        tbl: &TableDef,
        pk_bytes: &[u8],
        new_row: &RowMap,
        old_row: Option<&RowMap>,
        tx: &mut ActiveTx,
        check_unique: bool,
    ) -> Result<(), HpqlError> {
        let changed_cols: Option<HashSet<&str>> = old_row.map(|old| {
            tbl.columns
                .iter()
                .filter(|c| old.get(&c.name) != new_row.get(&c.name))
                .map(|c| c.name.as_str())
                .collect()
        });
        if old_row.is_some() {
            if Self::encode_pk_from_row(tbl, new_row)? != pk_bytes {
                return Err(HpqlError::Storage(
                    "changing a primary key is unsupported".into(),
                ));
            }
            if check_unique
                && Self::find_conflict_pk_with_changed(
                    &tx.data,
                    db,
                    tbl,
                    new_row,
                    pk_bytes,
                    old_row,
                    changed_cols.as_ref(),
                )?
                .is_some()
            {
                return Err(HpqlError::Storage(format!(
                    "unique key conflict on table `{}`",
                    tbl.name
                )));
            }
        }
        tx.lock(db, &tbl.name, pk_bytes)?;
        let mut ops = Vec::new();
        let indexes = Self::all_indexes(tbl);

        charge(row_bytes(new_row), tbl.columns.len())?;
        let payload = encode_row_for_table(tbl, new_row)?;
        ops.push(BatchOp::Put {
            table: Self::data_table_name(db, &tbl.name),
            key: pk_bytes.to_vec(),
            value: payload,
        });

        // Only mutate secondary indexes whose referenced columns actually changed.
        for idx in &indexes {
            if let Some(ref changed) = changed_cols
                && !Self::index_affected_by_changed_cols(idx, changed)
            {
                continue;
            }
            let new_matches = Self::index_matches_row_map(idx, new_row)?;
            let old_matches = old_row
                .map(|old| Self::index_matches_row_map(idx, old))
                .transpose()?
                .unwrap_or(false);
            let new_key = if new_matches {
                Some(Self::encode_index_key(idx, new_row, pk_bytes)?)
            } else {
                None
            };
            let old_key = if old_matches {
                old_row
                    .map(|old| Self::encode_index_key(idx, old, pk_bytes))
                    .transpose()?
            } else {
                None
            };
            let new_val = if new_matches {
                Some(Self::encode_index_val_for_map(idx, pk_bytes, new_row)?)
            } else {
                None
            };
            let old_val = if old_matches {
                old_row
                    .map(|old| Self::encode_index_val_for_map(idx, pk_bytes, old))
                    .transpose()?
            } else {
                None
            };
            if old_key == new_key && old_val == new_val {
                continue;
            }
            let idx_tbl = Self::idx_table_name(db, &tbl.name, &idx.name);
            if let Some(ok) = old_key
                && new_key.as_ref() != Some(&ok)
            {
                ops.push(BatchOp::Delete {
                    table: idx_tbl.clone(),
                    key: ok,
                });
            }
            if let (Some(nk), Some(nv)) = (new_key, new_val) {
                ops.push(BatchOp::Put {
                    table: idx_tbl,
                    key: nk,
                    value: nv,
                });
            }
        }
        let fts_affected = changed_cols.as_ref().is_none_or(|changed| {
            tbl.fulltext_indexes.iter().any(|fidx| {
                fidx.columns
                    .iter()
                    .any(|(col_name, _)| changed.contains(col_name.as_str()))
            })
        });
        if fts_affected
            && !tbl.fulltext_indexes.is_empty()
            && let Ok(pk_col) = Self::pk_col(tbl)
            && let Some(pk_val) = new_row.get(&pk_col.name)
        {
            fts::emit_fts_put_ops_map(db, tbl, pk_val, new_row, old_row, &mut ops);
        }
        changes::record(tx, db, tbl, pk_bytes, old_row, Some(new_row))?;
        tx.record_live_change(db, tbl, old_row, Some(new_row));
        tx.data.stage(ops)?;
        for vidx in &tbl.vector_indexes {
            let key = (
                db.to_owned(),
                tbl.name.clone(),
                vidx.column.clone(),
                pk_bytes.to_vec(),
            );
            let value = match new_row.get(&vidx.column) {
                Some(Value::VecF32(v)) => {
                    // Only the first change compares against the published row.
                    // Never carry a private intermediate revision across commit.
                    let previous = old_row.filter(|_| !tx.vectors.contains_key(&key));
                    let projection = vector::projection(tbl, new_row, previous);
                    let bytes = projection
                        .fields
                        .iter()
                        .flatten()
                        .map(heap_bytes)
                        .sum::<usize>()
                        + projection.fields.len() * size_of::<Option<Value>>()
                        + projection.text.capacity() * size_of::<hpql_storage::vector::TextField>();
                    hpql_core::budget::retain(96 + pk_bytes.len() + v.len() * 4 + bytes)?;
                    Some(crate::transaction::ProjectedVector {
                        coordinates: v.clone(),
                        projection,
                    })
                }
                _ => None,
            };
            tx.vectors.insert(key, value);
        }
        Ok(())
    }

    fn exec_get(
        &self,
        session: &Session,
        q: &GetQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let empty = CteEnv::new();
        self.exec_get_inner(
            session,
            q,
            None,
            params,
            false,
            &empty,
            None,
            !session.sqlite_mode,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_get_with_context(
        &self,
        session: &Session,
        q: &GetQuery,
        outer_row: Option<&RowMap>,
        params: &Params,
        outer_allow_scan: bool,
        ctes: &CteEnv,
        top_n_hint: Option<(&str, usize)>,
    ) -> Result<QueryResult, HpqlError> {
        self.exec_get_inner(
            session,
            q,
            outer_row,
            params,
            outer_allow_scan,
            ctes,
            top_n_hint,
            false,
        )
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn exec_get_inner(
        &self,
        session: &Session,
        q: &GetQuery,
        outer_row: Option<&RowMap>,
        params: &Params,
        outer_allow_scan: bool,
        ctes: &CteEnv,
        top_n_hint: Option<(&str, usize)>,
        need_cursor: bool,
    ) -> Result<QueryResult, HpqlError> {
        let effective_scan = q.allow_scan || outer_allow_scan;
        if !q.ctes.is_empty() {
            let flattened = self.flatten_ctes_for_query(session, q, outer_row);
            if flattened.ctes.is_empty() {
                return self.exec_get_inner(
                    session,
                    &flattened,
                    outer_row,
                    params,
                    effective_scan,
                    ctes,
                    top_n_hint,
                    need_cursor,
                );
            }
            let mut body = flattened.clone();
            body.ctes.clear();
            body.with_recursive = false;
            let local_ctes = self.eval_ctes_for_query(
                session,
                flattened.with_recursive,
                &flattened.ctes,
                &body,
                outer_row,
                params,
                effective_scan,
                ctes,
            )?;
            return self.exec_get_inner(
                session,
                &body,
                outer_row,
                params,
                effective_scan,
                &local_ctes,
                top_n_hint,
                need_cursor,
            );
        }
        let resolved_q =
            self.resolve_query_limits(session, q, outer_row, params, effective_scan, ctes)?;
        let q = resolved_q.as_ref();
        if !q.set_ops.is_empty() {
            return self.exec_set_ops(session, q, outer_row, params, effective_scan, ctes);
        }
        if let Some(source) = &q.derived {
            if let Some(flattened) = self.try_flatten_derived_query(session, q, outer_row, ctes) {
                return self.exec_get_inner(
                    session,
                    &flattened,
                    outer_row,
                    params,
                    effective_scan,
                    ctes,
                    top_n_hint,
                    need_cursor,
                );
            }
            let top_n = extract_top_n_window_hint(q.filter.as_ref(), &source.query.select, params);
            let hint_ref = top_n.as_ref().map(|(a, k)| (a.as_str(), *k));
            let derived_outer = if source.counters.is_empty() {
                outer_row
            } else {
                None
            };
            let input = self.exec_get_with_context(
                session,
                &source.query,
                derived_outer,
                params,
                effective_scan,
                ctes,
                hint_ref,
            )?;
            let needs_general_cte = source.counters.is_empty()
                && (outer_row.is_some()
                    || !q.joins.is_empty()
                    || q.filter.as_ref().is_some_and(expr_has_subquery)
                    || q.filter
                        .as_ref()
                        .is_some_and(|f| filter_may_reference_select_alias(&q.select, f))
                    || q.order_by.iter().any(|o| expr_has_subquery(&o.expr))
                    || q.select.iter().any(|item| {
                        matches!(item, SelectItem::TableStar(_))
                            || matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr))
                    }));
            if needs_general_cte {
                let QueryResult::Rows { columns, rows, .. } = input else {
                    return Err(HpqlError::Syntax {
                        offset: 0,
                        message: "expected derived rows".to_owned(),
                    });
                };
                let cte = compose::MaterializedCte::new(columns, rows);
                return self.exec_cte_query(
                    session,
                    q,
                    &cte,
                    outer_row,
                    params,
                    effective_scan,
                    ctes,
                    top_n_hint,
                );
            }
            return derived::execute(
                self,
                session,
                input,
                q,
                &source.counters,
                params,
                effective_scan,
                ctes,
            );
        }
        if let Some(tf) = &q.table_func {
            let cte = if tf.name.eq_ignore_ascii_case("fts_match") {
                self.eval_fts_match_table_func(session, tf, outer_row, params)?
            } else {
                let (columns, rows) = eval_table_func(tf, outer_row, params)?;
                compose::MaterializedCte::new(columns, rows)
            };
            return self.exec_cte_query(
                session,
                q,
                &cte,
                outer_row,
                params,
                effective_scan,
                ctes,
                top_n_hint,
            );
        }
        if let Some(cte) = ctes.get(&q.table) {
            return self.exec_cte_query(
                session,
                q,
                cte,
                outer_row,
                params,
                effective_scan,
                ctes,
                top_n_hint,
            );
        }
        if let Some(sys_cte) = self.eval_virtual_system_table(session, &q.table)? {
            return self.exec_cte_query(
                session,
                q,
                &sys_cte,
                outer_row,
                params,
                effective_scan,
                ctes,
                top_n_hint,
            );
        }
        let tbl = self.session_table(session, &session.database, &q.table)?;
        if session.sqlite_mode {
            self.validate_sqlite_get_columns(session, &tbl, q, outer_row, ctes)?;
        }
        let mut effective_q = std::borrow::Cow::Borrowed(q);
        if let Some(rewritten) = self.apply_column_collations_to_get(session, &tbl, &effective_q) {
            effective_q = std::borrow::Cow::Owned(rewritten);
        }
        if let Some(rewritten) = resolve_order_ordinals(&tbl, &effective_q)? {
            effective_q = std::borrow::Cow::Owned(rewritten);
        }
        if q.joins.iter().any(|j| j.kind == JoinKind::Left) {
            let mut pruned = effective_q.as_ref().clone();
            if self.eliminate_dead_left_joins(session, &mut pruned, ctes) {
                effective_q = std::borrow::Cow::Owned(pruned);
            }
        }
        let mut where_aliases: Vec<WhereSelectAlias> = Vec::new();
        if let Some(filter) = &effective_q.filter
            && filter_may_reference_select_alias(&effective_q.select, filter)
        {
            let known_cols =
                self.collect_query_known_cols(session, &tbl, &effective_q.joins, outer_row, ctes);
            if let Some(alias_plan) = plan_where_select_aliases(
                &effective_q.select,
                filter,
                &known_cols,
                effective_q.joins.is_empty(),
            ) {
                if let Some(rewritten_filter) = alias_plan.rewritten_filter {
                    let mut rewritten = effective_q.into_owned();
                    rewritten.filter = Some(rewritten_filter);
                    effective_q = std::borrow::Cow::Owned(rewritten);
                }
                where_aliases = alias_plan.computed;
            }
        }
        let has_where_aliases = !where_aliases.is_empty();
        let mut effective_params = std::borrow::Cow::Borrowed(params);
        let mut always_false = false;
        if outer_row.is_none()
            && let Some(filter) = &effective_q.filter
            && expr_has_subquery(filter)
            && let Some(pushed) = self.push_uncorrelated_in_subqueries(
                session,
                &tbl,
                effective_q.alias.as_deref(),
                filter,
                params,
                effective_scan,
                ctes,
                false,
            )?
        {
            always_false = pushed.always_false;
            let mut rewritten = effective_q.into_owned();
            rewritten.filter = Some(pushed.filter);
            effective_q = std::borrow::Cow::Owned(rewritten);
            if let Some(lp) = pushed.params {
                effective_params = std::borrow::Cow::Owned(lp);
            }
        }
        let q = effective_q.as_ref();
        let params = effective_params.as_ref();
        let plan_result = Self::plan_access(
            &tbl,
            outer_row,
            q.filter.as_ref(),
            Some(q),
            effective_scan || always_false,
            session.strict_indexes,
            params,
        );
        let unique_rhs_driver = if always_false {
            None
        } else {
            let probe_plan = match &plan_result {
                Ok(p) => p,
                Err(HpqlError::UnindexedQuery { .. }) => &AccessPlan::FullScan,
                Err(_) => {
                    return Err(plan_result.unwrap_err());
                }
            };
            self.try_find_unique_rhs_inner_join(
                session, &tbl, q, probe_plan, outer_row, params, ctes,
            )?
        };
        if let Some(driver) = unique_rhs_driver {
            let (mut rows, joined_schemas) = self.exec_unique_rhs_reordered_joins(
                session,
                &tbl,
                q,
                &driver,
                outer_row,
                params,
                effective_scan,
                ctes,
            )?;
            if let Some(filter) = &q.filter {
                let mut sub_cache = subquery::SubqueryCache::default();
                let mut kept = 0;
                for i in 0..rows.len() {
                    let passed = if has_where_aliases {
                        self.eval_filter_with_aliases(
                            session,
                            Some(&tbl),
                            filter,
                            &mut rows[i],
                            &where_aliases,
                            params,
                            effective_scan,
                            Some(&mut sub_cache),
                            ctes,
                        )?
                    } else {
                        self.eval_filter_with_ctes(
                            session,
                            &tbl,
                            filter,
                            &rows[i],
                            params,
                            effective_scan,
                            Some(&mut sub_cache),
                            ctes,
                        )?
                    };
                    if passed {
                        if i != kept {
                            rows.swap(kept, i);
                        }
                        kept += 1;
                    }
                }
                rows.truncate(kept);
            }
            if has_where_aliases && !q.order_by.is_empty() {
                self.populate_order_by_aliases(
                    session,
                    &mut rows,
                    &q.order_by,
                    &where_aliases,
                    params,
                    effective_scan,
                    ctes,
                )?;
            }
            let pk_name = &Self::pk_col(&tbl)?.name;
            if !q.group_by.is_empty() || has_aggregates(&q.select) {
                if q.for_update {
                    self.acquire_for_update_locks(session, &tbl, pk_name, &rows)?;
                }
                let schema_cols = collect_table_schema_cols(&tbl, &joined_schemas);
                return self.exec_grouped(
                    session,
                    &rows,
                    q,
                    &schema_cols,
                    params,
                    effective_scan,
                    ctes,
                );
            }
            if q.having.is_some() {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "HAVING clause on a non-aggregate query".to_owned(),
                });
            }
            let win_select = if has_window_functions(&q.select) {
                Some(evaluate_windows(&mut rows, &q.select, params, top_n_hint)?)
            } else {
                None
            };
            self.sort_rows_with_subquery(
                session,
                &mut rows,
                &q.order_by,
                params,
                effective_scan,
                ctes,
            )?;
            return self.finalize_get_rows(
                session,
                &tbl,
                pk_name,
                q,
                win_select.as_deref(),
                &joined_schemas,
                rows,
                false,
                has_where_aliases,
                params,
                effective_scan,
                ctes,
            );
        }
        let mut plan = plan_result?;
        if always_false {
            plan = AccessPlan::PkMultiLookup {
                key_vals: Vec::new(),
            };
        }

        if outer_row.is_none()
            && ctes.is_empty()
            && !has_where_aliases
            && let Some(result) =
                self.try_exec_fast_get(session, &tbl, q, &plan, need_cursor, params)?
        {
            return Ok(result);
        }
        if outer_row.is_none() {
            self.refine_near(session, &tbl, &mut plan, q, params)?;
        }
        if outer_row.is_none()
            && ctes.is_empty()
            && !has_where_aliases
            && let Some(column) = scan::count_column(q, &tbl, &plan)
        {
            return self.table_count(session, &tbl, q, column, &plan, params);
        }
        if outer_row.is_none()
            && !has_where_aliases
            && let Some(spec) = scan::minmax_spec(q, &tbl)
        {
            return self.table_minmax(session, &tbl, q, params, &spec);
        }
        if !has_where_aliases && let Some(fspec) = scan::filtered_minmax_spec(q, &tbl, &plan) {
            return self.table_filtered_minmax(session, &tbl, q, &plan, outer_row, params, &fspec);
        }
        if outer_row.is_none()
            && ctes.is_empty()
            && !has_where_aliases
            && (!q.group_by.is_empty() || has_aggregates(&q.select))
            && let Some(result) = self.try_exec_fast_group_by(session, &tbl, q, &plan, params)?
        {
            return Ok(result);
        }
        if !has_where_aliases
            && let Some(lspec) = self.left_pk_join_stream_spec(session, &tbl, q, &plan, ctes)?
        {
            let (rows, joined_schemas) = self.read_page_with_left_pk_joins(
                session,
                &tbl,
                q,
                &plan,
                &lspec,
                outer_row,
                effective_scan,
                ctes,
                need_cursor,
                params,
            )?;
            let pk_name = &Self::pk_col(&tbl)?.name;
            return self.finalize_get_rows(
                session,
                &tbl,
                pk_name,
                q,
                None,
                &joined_schemas,
                rows,
                true,
                false,
                params,
                effective_scan,
                ctes,
            );
        }
        if outer_row.is_none()
            && ctes.is_empty()
            && !has_where_aliases
            && q.joins.len() == 1
            && q.group_by.is_empty()
            && !has_aggregates(&q.select)
            && let Some(result) = self.try_exec_fast_join(
                session,
                &tbl,
                q,
                &plan,
                effective_scan,
                need_cursor,
                params,
            )?
        {
            return Ok(result);
        }
        let page = (!has_where_aliases)
            .then(|| scan::page_order(q, &tbl, &plan))
            .flatten();
        if page.is_none()
            && outer_row.is_none()
            && ctes.is_empty()
            && !has_where_aliases
            && let Some(top_rows) = self.try_exec_top_n_scan(
                session,
                &tbl,
                q,
                &plan,
                effective_scan,
                ctes,
                need_cursor,
                params,
            )?
        {
            let pk_name = &Self::pk_col(&tbl)?.name;
            return self.finalize_get_rows(
                session,
                &tbl,
                pk_name,
                q,
                None,
                &[],
                top_rows,
                true,
                false,
                params,
                effective_scan,
                ctes,
            );
        }
        let mut rows = if let Some(order) = page {
            self.read_page(
                session,
                &tbl,
                q,
                &plan,
                order,
                outer_row,
                effective_scan,
                ctes,
                need_cursor,
                params,
            )?
        } else if outer_row.is_none()
            && !has_where_aliases
            && let Some(base) = self.prefilter(session, &tbl, q, &plan, params)?
        {
            base
        } else {
            self.fetch_candidates(session, &tbl, &plan, Some(q), outer_row.is_none(), params)?
        };
        if page.is_none() && tbl.hidden_rowid_col().is_none() && tbl.rowid_column_name().is_some() {
            for r in &mut rows {
                attach_rowid_alias(&tbl, r);
            }
        }

        if let Some(outer) = outer_row {
            join::restrict_links(q, outer, &mut rows)?;
        }
        // Qualify base table columns when an alias, JOIN, or subquery is present.
        let filter_has_subq = q.filter.as_ref().is_some_and(expr_has_subquery);
        let page_qualified =
            page.is_some() && (q.alias.is_some() || outer_row.is_some() || filter_has_subq);
        let aliases_need_qual = where_aliases
            .iter()
            .any(|a| a.has_subquery || a.has_qualifier);
        let need_table_qual = !q.joins.is_empty()
            || filter_has_subq
            || aliases_need_qual
            || q.having.as_ref().is_some_and(expr_has_subquery)
            || q.order_by.iter().any(|o| expr_has_subquery(&o.expr))
            || q.select.iter().any(
                |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
            )
            || outer_row.is_some();
        if !page_qualified && (q.alias.is_some() || need_table_qual) {
            if outer_row.is_some() {
                let mut reserved: HashSet<String> =
                    tbl.columns.iter().map(|c| c.name.clone()).collect();
                for j in &q.joins {
                    if let Some(mat) = ctes.get(&j.table) {
                        for c in mat.columns.iter().take(mat.visible_cols) {
                            reserved.insert(c.clone());
                        }
                    } else if let Ok(jtbl) =
                        self.session_table(session, &session.database, &j.table)
                    {
                        for c in &jtbl.columns {
                            reserved.insert(c.name.clone());
                        }
                    }
                }
                qualify_base_rows_with_reserved(
                    &mut rows,
                    &tbl.name,
                    q.alias.as_deref(),
                    outer_row,
                    Some(&reserved),
                )?;
            } else {
                qualify_base_rows(&mut rows, &tbl.name, q.alias.as_deref(), outer_row)?;
            }
        }

        // Execute indexed INNER / LEFT JOINs (physical tables, CTEs, or derived subqueries).
        let mut joined_schemas = Vec::with_capacity(q.joins.len());
        for join in &q.joins {
            let equality = if join.subquery.is_none() && ctes.contains_key(&join.table) {
                let prefix = join.alias.as_deref().unwrap_or(&join.table);
                let right_table_match = if join.alias.is_some() {
                    ""
                } else {
                    &join.table
                };
                extract_equijoin_cols(&join.on, prefix, right_table_match)
            } else {
                Self::join_equality(q, &tbl, join)
            };
            let (next_rows, schema) = self.apply_join(
                session,
                &rows,
                join,
                q.filter.as_ref(),
                outer_row,
                params,
                equality,
                effective_scan,
                ctes,
            )?;
            rows = next_rows;
            joined_schemas.push(schema);
        }

        // Apply WHERE predicate (including EXISTS, IN (GET ...), and SQLite SELECT-list aliases).
        if page.is_none()
            && let Some(filter) = &q.filter
        {
            let mut sub_cache = subquery::SubqueryCache::default();
            let mut kept = 0;
            let mut conjuncts = Vec::new();
            let use_adaptive = if !has_where_aliases
                && crate::opt::plan_opt_enabled()
                && rows.len() >= 128
                && !expr_has_subquery(filter)
            {
                runtime_filter::flatten_and_conjuncts(filter, &mut conjuncts);
                conjuncts.len() >= 2
                    && conjuncts
                        .iter()
                        .all(|c| runtime_filter::is_pure_reorderable_conjunct(c))
            } else {
                false
            };
            if use_adaptive {
                let mut af = runtime_filter::AdaptiveFilter::new(&conjuncts);
                for i in 0..rows.len() {
                    let passed = af.eval_row(|cid| {
                        self.eval_filter_with_ctes(
                            session,
                            &tbl,
                            conjuncts[cid],
                            &rows[i],
                            params,
                            effective_scan,
                            None,
                            ctes,
                        )
                    })?;
                    if passed {
                        if i != kept {
                            rows.swap(kept, i);
                        }
                        kept += 1;
                    }
                }
            } else if has_where_aliases {
                for i in 0..rows.len() {
                    if self.eval_filter_with_aliases(
                        session,
                        Some(&tbl),
                        filter,
                        &mut rows[i],
                        &where_aliases,
                        params,
                        effective_scan,
                        Some(&mut sub_cache),
                        ctes,
                    )? {
                        if i != kept {
                            rows.swap(kept, i);
                        }
                        kept += 1;
                    }
                }
            } else {
                for i in 0..rows.len() {
                    if self.eval_filter_with_ctes(
                        session,
                        &tbl,
                        filter,
                        &rows[i],
                        params,
                        effective_scan,
                        Some(&mut sub_cache),
                        ctes,
                    )? {
                        if i != kept {
                            rows.swap(kept, i);
                        }
                        kept += 1;
                    }
                }
            }
            rows.truncate(kept);
        }

        if has_where_aliases && !q.order_by.is_empty() {
            self.populate_order_by_aliases(
                session,
                &mut rows,
                &q.order_by,
                &where_aliases,
                params,
                effective_scan,
                ctes,
            )?;
        }

        // Handle GROUP BY / aggregate-only SELECT.
        let pk_name = &Self::pk_col(&tbl)?.name;
        if !q.group_by.is_empty() || has_aggregates(&q.select) {
            // Lock matching base rows before grouping discards their keys.
            if q.for_update {
                self.acquire_for_update_locks(session, &tbl, pk_name, &rows)?;
            }
            let schema_cols = collect_table_schema_cols(&tbl, &joined_schemas);
            return self.exec_grouped(
                session,
                &rows,
                q,
                &schema_cols,
                params,
                effective_scan,
                ctes,
            );
        }
        if q.having.is_some() {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: "HAVING clause on a non-aggregate query".to_owned(),
            });
        }

        let win_select = if has_window_functions(&q.select) {
            Some(evaluate_windows(&mut rows, &q.select, params, top_n_hint)?)
        } else {
            None
        };

        if page.is_none() {
            self.sort_rows_with_subquery(
                session,
                &mut rows,
                &q.order_by,
                params,
                effective_scan,
                ctes,
            )?;
        }
        self.finalize_get_rows(
            session,
            &tbl,
            pk_name,
            q,
            win_select.as_deref(),
            &joined_schemas,
            rows,
            page.is_some(),
            has_where_aliases,
            params,
            effective_scan,
            ctes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_get_rows(
        &self,
        session: &Session,
        tbl: &TableDef,
        pk_name: &str,
        q: &GetQuery,
        select_override: Option<&[SelectItem]>,
        joined_schemas: &[JoinedSchema],
        mut rows: Vec<RowMap>,
        offset_applied: bool,
        use_cached_select_aliases: bool,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<QueryResult, HpqlError> {
        let select_items = select_override.unwrap_or(&q.select);
        let project = |input: &[RowMap]| {
            self.project_rows(
                session,
                tbl,
                q.alias.as_deref(),
                joined_schemas,
                input,
                select_items,
                use_cached_select_aliases,
                params,
                allow_scan,
                ctes,
            )
        };
        let (columns, projected, next_cursor) = if q.distinct {
            // DISTINCT is evaluated on the projected values, before OFFSET/LIMIT.
            // Retain matching source rows so a cursor still uses the original PK.
            let (columns, mut projected) = project(&rows)?;
            let nocase_cols: Vec<bool> = select_items
                .iter()
                .flat_map(|item| match item {
                    SelectItem::Star => tbl
                        .columns
                        .iter()
                        .filter(|c| !c.hidden)
                        .map(|c| c.collate_nocase)
                        .chain(
                            joined_schemas
                                .iter()
                                .flat_map(|j| vec![false; j.columns.len()]),
                        )
                        .collect::<Vec<_>>(),
                    SelectItem::TableStar(qual) => {
                        if let Some(j) = joined_schemas.iter().find(|j| {
                            j.qualifier == *qual || j.unaliased_table.as_deref() == Some(qual)
                        }) {
                            vec![false; j.columns.len()]
                        } else {
                            tbl.columns
                                .iter()
                                .filter(|c| !c.hidden)
                                .map(|c| c.collate_nocase)
                                .collect()
                        }
                    }
                    SelectItem::Expr { expr, .. } => {
                        vec![matches!(expr, Expr::Collate { nocase: true, .. })]
                    }
                    SelectItem::Nested(_) => vec![false],
                })
                .collect();
            if nocase_cols.iter().any(|&b| b) {
                group::deduplicate_with_nocase(&mut projected, Some(&mut rows), &nocase_cols)?;
            } else {
                group::deduplicate(&mut projected, Some(&mut rows))?;
            }
            let (range, cursor) = page_range(&rows, pk_name, q, params, false)?;
            if q.for_update {
                self.acquire_for_update_locks(session, tbl, pk_name, &rows[range.clone()])?;
            }
            projected.truncate(range.end);
            projected.drain(..range.start);
            (columns, projected, cursor)
        } else {
            let (range, cursor) = page_range(&rows, pk_name, q, params, offset_applied)?;
            if q.for_update {
                self.acquire_for_update_locks(session, tbl, pk_name, &rows[range.clone()])?;
            }
            let (columns, projected) = project(&rows[range])?;
            (columns, projected, cursor)
        };
        Ok(QueryResult::Rows {
            columns,
            rows: projected,
            next_cursor,
            affected: 0,
            last_insert_id: None,
        })
    }

    fn acquire_for_update_locks(
        &self,
        session: &Session,
        tbl: &TableDef,
        pk_name: &str,
        rows: &[RowMap],
    ) -> Result<(), HpqlError> {
        let tx = session
            .tx
            .as_ref()
            .ok_or_else(|| HpqlError::Storage("locking read needs a transaction".into()))?;
        for r in rows {
            if let Some(pk_val) = r.get(pk_name) {
                let key = encode_key_value(pk_val);
                tx.lock(&session.database, &tbl.name, &key)?;
                let table = Self::data_table_name(&session.database, &tbl.name);
                if !tx.data.is_current(self.storage.as_ref(), &table, &key)? {
                    return Err(HpqlError::TransactionConflict);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn fetch_candidates(
        &self,
        session: &Session,
        tbl: &TableDef,
        plan: &AccessPlan,
        query: Option<&GetQuery>,
        top_level: bool,
        params: &Params,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let db = &session.database;
        let view = session.view(self);
        match plan {
            AccessPlan::PkLookup { key_val } => {
                if matches!(key_val, Value::Null) {
                    return Ok(Vec::new());
                }
                let pk_col = Self::pk_col(tbl)?;
                let coerced = coerce_value(key_val.clone(), &pk_col.col_type, false, &pk_col.name)?;
                let pk_bytes = encode_key_value(&coerced);
                Ok(Self::fetch_row_by_pk_bytes(view, db, tbl, &pk_bytes)?
                    .into_iter()
                    .collect())
            }
            AccessPlan::CompositePkLookup { key_bytes } => {
                Ok(Self::fetch_row_by_pk_bytes(view, db, tbl, key_bytes)?
                    .into_iter()
                    .collect())
            }
            AccessPlan::PkPrefixScan { prefix_bytes, .. } => {
                let data_tbl = Self::data_table_name(db, &tbl.name);
                let end_key = next_key_prefix(prefix_bytes);
                let now = now_micros();
                let mut rows = Vec::new();
                view.walk_rows_range(
                    hpql_storage::RowRangeScan {
                        data: &data_tbl,
                        index: None,
                        start_key: prefix_bytes,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let row = decode_row_for_table(tbl, raw)?;
                        if !Self::is_expired(tbl, &row, now) {
                            charge(row_bytes(&row), 0)?;
                            rows.push(row);
                        }
                        Ok(true)
                    },
                )?;
                Ok(rows)
            }
            AccessPlan::PkMultiLookup { key_vals } => {
                if key_vals.is_empty() {
                    return Ok(Vec::new());
                }
                let pk_col = Self::pk_col(tbl)?;
                charge(key_vals.len().saturating_mul(64), key_vals.len())?;
                let mut keys = Vec::with_capacity(key_vals.len());
                for kv in key_vals {
                    if let crate::eval::EqProbe::Match(coerced) = crate::eval::coerce_exact_eq_probe(
                        kv,
                        &pk_col.col_type,
                        false,
                        &pk_col.name,
                    ) {
                        keys.push(encode_key_value(&coerced));
                    }
                }
                let mut seen = std::collections::HashSet::with_capacity(keys.len());
                keys.retain(|key| seen.insert(key.clone()));
                let raw_rows = view.get_many(&Self::data_table_name(db, &tbl.name), &keys)?;
                decode_live_rows(tbl, &raw_rows)
            }
            AccessPlan::PkRangeScan {
                start_key, end_key, ..
            } => {
                let data_tbl = Self::data_table_name(db, &tbl.name);
                let now = now_micros();
                let mut rows = Vec::new();
                view.walk_rows_range(
                    hpql_storage::RowRangeScan {
                        data: &data_tbl,
                        index: None,
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let row = decode_row_for_table(tbl, raw)?;
                        if !Self::is_expired(tbl, &row, now) {
                            charge(row_bytes(&row), 0)?;
                            rows.push(row);
                        }
                        Ok(true)
                    },
                )?;
                Ok(rows)
            }
            AccessPlan::IndexScan {
                index_name,
                prefix_vals,
                ..
            } => {
                let orders = Self::index_column_orders(tbl, index_name);
                let prefix = Self::encode_index_prefix_vals(prefix_vals, &orders);
                let name = Self::idx_table_name(db, &tbl.name, index_name);
                Self::scan_live_rows(view, db, tbl, Some((&name, &prefix)))
            }
            AccessPlan::IndexRangeScan {
                index_name,
                start_key,
                end_key,
                ..
            } => {
                let data_tbl = Self::data_table_name(db, &tbl.name);
                let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                let now = now_micros();
                let mut rows = Vec::new();
                view.walk_rows_range(
                    hpql_storage::RowRangeScan {
                        data: &data_tbl,
                        index: Some(&idx_tbl),
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let row = decode_row_for_table(tbl, raw)?;
                        if !Self::is_expired(tbl, &row, now) {
                            charge(row_bytes(&row), 0)?;
                            rows.push(row);
                        }
                        Ok(true)
                    },
                )?;
                Ok(rows)
            }
            AccessPlan::IndexMultiScan {
                index_name,
                prefixes,
            } => {
                let raw_rows = view.scan_index_multi_lookup(
                    &Self::idx_table_name(db, &tbl.name, index_name),
                    &Self::data_table_name(db, &tbl.name),
                    prefixes,
                )?;
                decode_live_rows(tbl, &raw_rows)
            }
            AccessPlan::MultiIndexOr { branches } => {
                let data_tbl = Self::data_table_name(db, &tbl.name);
                let now = now_micros();
                let mut seen_pks: std::collections::HashSet<Vec<u8>> =
                    std::collections::HashSet::new();
                let mut rows: Vec<RowMap> = Vec::new();
                for branch in branches {
                    match branch {
                        AccessPlan::PkLookup { key_val } => {
                            if matches!(key_val, Value::Null) {
                                continue;
                            }
                            let pk_col = Self::pk_col(tbl)?;
                            let coerced = coerce_value(
                                key_val.clone(),
                                &pk_col.col_type,
                                false,
                                &pk_col.name,
                            )?;
                            let pk_bytes = encode_key_value(&coerced);
                            if seen_pks.insert(pk_bytes.clone())
                                && let Some(row) =
                                    Self::fetch_row_by_pk_bytes(view, db, tbl, &pk_bytes)?
                            {
                                charge(row_bytes(&row), 0)?;
                                rows.push(row);
                            }
                        }
                        AccessPlan::CompositePkLookup { key_bytes } => {
                            if seen_pks.insert(key_bytes.clone())
                                && let Some(row) =
                                    Self::fetch_row_by_pk_bytes(view, db, tbl, key_bytes)?
                            {
                                charge(row_bytes(&row), 0)?;
                                rows.push(row);
                            }
                        }
                        AccessPlan::PkMultiLookup { key_vals } => {
                            if key_vals.is_empty() {
                                continue;
                            }
                            let pk_col = Self::pk_col(tbl)?;
                            charge(key_vals.len().saturating_mul(64), key_vals.len())?;
                            let mut keys = Vec::with_capacity(key_vals.len());
                            for kv in key_vals {
                                let candidate = crate::eval::apply_sqlite_numeric_affinity(
                                    kv,
                                    &pk_col.col_type,
                                )
                                .unwrap_or_else(|| kv.clone());
                                if let Ok(coerced) =
                                    coerce_value(candidate, &pk_col.col_type, false, &pk_col.name)
                                {
                                    let pk_bytes = encode_key_value(&coerced);
                                    if seen_pks.insert(pk_bytes.clone()) {
                                        keys.push(pk_bytes);
                                    }
                                }
                            }
                            if !keys.is_empty() {
                                let raw_rows = view.get_many(&data_tbl, &keys)?;
                                for raw in &raw_rows {
                                    let row = decode_row_for_table(tbl, raw)?;
                                    if !Self::is_expired(tbl, &row, now) {
                                        charge(row_bytes(&row), 0)?;
                                        rows.push(row);
                                    }
                                }
                            }
                        }
                        AccessPlan::PkPrefixScan { prefix_bytes, .. } => {
                            let end_key = next_key_prefix(prefix_bytes);
                            view.walk_rows_range(
                                hpql_storage::RowRangeScan {
                                    data: &data_tbl,
                                    index: None,
                                    start_key: prefix_bytes,
                                    end_key: end_key.as_deref(),
                                    reverse: false,
                                },
                                &mut |pk, raw| {
                                    if !seen_pks.insert(pk.to_vec()) {
                                        return Ok(true);
                                    }
                                    let row = decode_row_for_table(tbl, raw)?;
                                    if !Self::is_expired(tbl, &row, now) {
                                        charge(row_bytes(&row), 0)?;
                                        rows.push(row);
                                    }
                                    Ok(true)
                                },
                            )?;
                        }
                        AccessPlan::PkRangeScan {
                            start_key, end_key, ..
                        } => {
                            view.walk_rows_range(
                                hpql_storage::RowRangeScan {
                                    data: &data_tbl,
                                    index: None,
                                    start_key,
                                    end_key: end_key.as_deref(),
                                    reverse: false,
                                },
                                &mut |pk, raw| {
                                    if !seen_pks.insert(pk.to_vec()) {
                                        return Ok(true);
                                    }
                                    let row = decode_row_for_table(tbl, raw)?;
                                    if !Self::is_expired(tbl, &row, now) {
                                        charge(row_bytes(&row), 0)?;
                                        rows.push(row);
                                    }
                                    Ok(true)
                                },
                            )?;
                        }
                        AccessPlan::IndexScan {
                            index_name,
                            prefix_vals,
                            ..
                        } => {
                            let orders = Self::index_column_orders(tbl, index_name);
                            let prefix = Self::encode_index_prefix_vals(prefix_vals, &orders);
                            let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                            view.walk_rows(
                                RowScan {
                                    data: &data_tbl,
                                    index: Some((&idx_tbl, &prefix)),
                                    reverse: false,
                                },
                                &mut |pk, raw| {
                                    if !seen_pks.insert(pk.to_vec()) {
                                        return Ok(true);
                                    }
                                    let row = decode_row_for_table(tbl, raw)?;
                                    if !Self::is_expired(tbl, &row, now) {
                                        charge(row_bytes(&row), 0)?;
                                        rows.push(row);
                                    }
                                    Ok(true)
                                },
                            )?;
                        }
                        AccessPlan::IndexRangeScan {
                            index_name,
                            start_key,
                            end_key,
                            ..
                        } => {
                            let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                            view.walk_rows_range(
                                hpql_storage::RowRangeScan {
                                    data: &data_tbl,
                                    index: Some(&idx_tbl),
                                    start_key,
                                    end_key: end_key.as_deref(),
                                    reverse: false,
                                },
                                &mut |pk, raw| {
                                    if !seen_pks.insert(pk.to_vec()) {
                                        return Ok(true);
                                    }
                                    let row = decode_row_for_table(tbl, raw)?;
                                    if !Self::is_expired(tbl, &row, now) {
                                        charge(row_bytes(&row), 0)?;
                                        rows.push(row);
                                    }
                                    Ok(true)
                                },
                            )?;
                        }
                        AccessPlan::IndexMultiScan {
                            index_name,
                            prefixes,
                        } => {
                            let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                            for prefix in prefixes {
                                view.walk_rows(
                                    RowScan {
                                        data: &data_tbl,
                                        index: Some((&idx_tbl, prefix)),
                                        reverse: false,
                                    },
                                    &mut |pk, raw| {
                                        if !seen_pks.insert(pk.to_vec()) {
                                            return Ok(true);
                                        }
                                        let row = decode_row_for_table(tbl, raw)?;
                                        if !Self::is_expired(tbl, &row, now) {
                                            charge(row_bytes(&row), 0)?;
                                            rows.push(row);
                                        }
                                        Ok(true)
                                    },
                                )?;
                            }
                        }
                        AccessPlan::MultiIndexOr { .. }
                        | AccessPlan::VectorSearch { .. }
                        | AccessPlan::FullScan => {}
                    }
                }
                Ok(rows)
            }
            AccessPlan::VectorSearch { source, packed, .. } => self.fetch_vector_candidates(
                session,
                tbl,
                source,
                *packed,
                query.ok_or_else(|| HpqlError::Storage("missing NEAR".into()))?,
                top_level,
                params,
            ),
            AccessPlan::FullScan => {
                let zone_pred = query.and_then(|q| {
                    q.filter.as_ref().and_then(|f| {
                        Self::extract_zone_predicate(
                            tbl,
                            q.alias.as_deref(),
                            f,
                            params,
                            q.joins.is_empty(),
                        )
                    })
                });
                if let Some(pred) = zone_pred {
                    let data_tbl = Self::data_table_name(db, &tbl.name);
                    let now = now_micros();
                    let mut rows = Vec::new();
                    let stats = view.walk_rows_pruned(
                        RowScan {
                            data: &data_tbl,
                            index: None,
                            reverse: false,
                        },
                        &pred,
                        &mut |_, raw| {
                            let row = decode_row_for_table(tbl, raw)?;
                            if !Self::is_expired(tbl, &row, now) {
                                charge(row_bytes(&row), 0)?;
                                rows.push(row);
                            }
                            Ok(true)
                        },
                    )?;
                    crate::opt::record_zonemap_stats(stats);
                    Ok(rows)
                } else {
                    Self::scan_table_rows(view, db, tbl)
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn load_join_right_rows(
        &self,
        session: &Session,
        join: &hpql_lang::ast::JoinClause,
        where_filter: Option<&Expr>,
        outer_row: Option<&RowMap>,
        params: &Params,
        left_rows: &[RowMap],
        equality: Option<&(ColRef, ColRef)>,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<(Vec<String>, Vec<RowMap>), HpqlError> {
        if let Some(sub) = &join.subquery {
            let QueryResult::Rows { columns, rows, .. } =
                self.exec_get_with_context(session, sub, None, params, allow_scan, ctes, None)?
            else {
                return Ok((Vec::new(), Vec::new()));
            };
            let mut maps = Vec::with_capacity(rows.len());
            for r in rows {
                charge(64 + columns.len().saturating_mul(96), columns.len().max(1))?;
                let mut m = RowMap::new();
                for (c, v) in columns.iter().zip(r.values) {
                    charge(heap_bytes(&v), 0)?;
                    m.insert(c.clone(), v);
                }
                maps.push(m);
            }
            Ok((columns, maps))
        } else if let Some(cte) = ctes.get(&join.table) {
            let mut maps = Vec::with_capacity(cte.rows.len());
            for r in &cte.rows {
                charge(
                    64 + cte.columns.len().saturating_mul(96),
                    cte.columns.len().max(1),
                )?;
                let mut m = RowMap::new();
                for (c, v) in cte.columns.iter().zip(&r.values) {
                    charge(heap_bytes(v), 0)?;
                    m.insert(c.clone(), v.clone());
                }
                maps.push(m);
            }
            Ok((cte.columns.clone(), maps))
        } else if let Some(sys_cte) = self.eval_virtual_system_table(session, &join.table)? {
            let mut maps = Vec::with_capacity(sys_cte.rows.len());
            for r in &sys_cte.rows {
                charge(
                    64 + sys_cte.columns.len().saturating_mul(96),
                    sys_cte.columns.len().max(1),
                )?;
                let mut m = RowMap::new();
                for (c, v) in sys_cte.columns.iter().zip(&r.values) {
                    charge(heap_bytes(v), 0)?;
                    m.insert(c.clone(), v.clone());
                }
                maps.push(m);
            }
            Ok((sys_cte.columns, maps))
        } else {
            let right_tbl = self.session_table(session, &session.database, &join.table)?;
            let resolved_hint = Self::resolve_index_hint(&right_tbl, join.index_hint.as_ref())?;
            let cols = right_tbl
                .columns
                .iter()
                .filter(|c| !c.hidden)
                .map(|c| c.name.clone())
                .collect();
            let view = session.view(self);

            // Push single-table RHS WHERE/ON conjuncts, join.index_hint (including partial
            // indexes and sqlite_autoindex_*), and small-LHS equijoin key sets through the
            // full relational planner.
            let (rhs_filter, rhs_params, always_empty) = Self::build_rhs_join_filter(
                join,
                &right_tbl,
                where_filter,
                outer_row,
                left_rows,
                params,
            )?;
            if always_empty {
                return Ok((cols, Vec::new()));
            }
            if rhs_filter.is_some() || !matches!(resolved_hint, ResolvedIndexHint::None) {
                let effective_params = rhs_params.as_ref().unwrap_or(params);
                let mut rhs_q = synthetic_rhs_get_query(join, rhs_filter.clone());
                rhs_q.allow_scan = true;
                let allow_not_null_range =
                    equality.is_none() || !matches!(resolved_hint, ResolvedIndexHint::None);
                let rhs_plan = Self::plan_rhs_join_access(
                    &right_tbl,
                    outer_row,
                    rhs_filter.as_ref(),
                    Some(&rhs_q),
                    effective_params,
                    allow_not_null_range,
                )?;
                if !matches!(rhs_plan, AccessPlan::FullScan) {
                    let mut rows = self.fetch_candidates(
                        session,
                        &right_tbl,
                        &rhs_plan,
                        None,
                        outer_row.is_none(),
                        effective_params,
                    )?;
                    if !right_tbl.is_composite_pk()
                        && rows.len() > 1
                        && rows.len() <= 512
                        && matches!(
                            rhs_plan,
                            AccessPlan::IndexScan { .. }
                                | AccessPlan::IndexMultiScan { .. }
                                | AccessPlan::IndexRangeScan { .. }
                        )
                    {
                        let pk = &Self::pk_col(&right_tbl)?.name;
                        rows.sort_by_cached_key(|row| encode_key_value(&row[pk]));
                    }
                    if right_tbl.hidden_rowid_col().is_none()
                        && right_tbl.rowid_column_name().is_some()
                    {
                        for r in &mut rows {
                            attach_rowid_alias(&right_tbl, r);
                        }
                    }
                    return Ok((cols, rows));
                }
            }

            if !matches!(
                resolved_hint,
                ResolvedIndexHint::NotIndexed | ResolvedIndexHint::NamedIndex(_)
            ) && let Some((left, right)) = equality
            {
                if let Some(mut rows) =
                    join::candidates(view, &session.database, &right_tbl, left_rows, left, right)?
                {
                    if right_tbl.hidden_rowid_col().is_none()
                        && right_tbl.rowid_column_name().is_some()
                    {
                        for r in &mut rows {
                            attach_rowid_alias(&right_tbl, r);
                        }
                    }
                    return Ok((cols, rows));
                }
                if !allow_scan
                    && session.strict_indexes
                    && !matches!(resolved_hint, ResolvedIndexHint::PrimaryKey)
                    && !join::has_index(&right_tbl, &right.name)
                {
                    return Err(HpqlError::UnindexedQuery {
                        table: right_tbl.name.clone(),
                        hint: format!(
                            "add `INDEX idx_{0} ({0})` or use explicit `SCAN`",
                            right.name
                        ),
                    });
                }
            } else if !allow_scan
                && session.strict_indexes
                && !matches!(resolved_hint, ResolvedIndexHint::PrimaryKey)
            {
                return Err(HpqlError::UnindexedQuery {
                    table: right_tbl.name.clone(),
                    hint: "add an indexed equijoin predicate or use explicit `SCAN`".to_owned(),
                });
            }
            let mut r = Self::scan_table_rows(view, &session.database, &right_tbl)?;
            if right_tbl.hidden_rowid_col().is_none() && right_tbl.rowid_column_name().is_some() {
                for row in &mut r {
                    attach_rowid_alias(&right_tbl, row);
                }
            }
            Ok((cols, r))
        }
    }

    fn join_schema_without_scan(
        &self,
        session: &Session,
        join: &hpql_lang::ast::JoinClause,
        ctes: &CteEnv,
    ) -> Result<Option<JoinedSchema>, HpqlError> {
        let right_prefix = join.alias.as_deref().unwrap_or(&join.table);
        if let Some(tf) = &join.table_func {
            if tf.name.eq_ignore_ascii_case("fts_match") {
                return Ok(None);
            }
            let right_cols = table_func_columns(&tf.name)?;
            return Ok(Some(JoinedSchema {
                qualifier: right_prefix.to_owned(),
                unaliased_table: join.alias.is_none().then(|| join.table.clone()),
                columns: right_cols,
            }));
        }
        if let Some(sub) = &join.subquery {
            let mut cols = Vec::with_capacity(sub.select.len());
            for (i, item) in sub.select.iter().enumerate() {
                match item {
                    SelectItem::Expr { expr, alias } => {
                        let name = alias.clone().unwrap_or_else(|| match expr {
                            Expr::Col(c) => c.name.clone(),
                            _ => format!("col_{i}"),
                        });
                        cols.push(name);
                    }
                    SelectItem::Star | SelectItem::TableStar(_) | SelectItem::Nested(_) => {
                        return Ok(None);
                    }
                }
            }
            if !join.using_cols.is_empty() {
                cols.retain(|c| !join.using_cols.contains(c));
            }
            return Ok(Some(JoinedSchema {
                qualifier: right_prefix.to_owned(),
                unaliased_table: None,
                columns: cols,
            }));
        }
        if let Some(cte) = ctes.get(&join.table) {
            let cols: Vec<String> = cte
                .columns
                .iter()
                .take(cte.visible_cols.min(cte.columns.len()))
                .filter(|c| !join.using_cols.contains(c))
                .cloned()
                .collect();
            return Ok(Some(JoinedSchema {
                qualifier: right_prefix.to_owned(),
                unaliased_table: join.alias.is_none().then(|| join.table.clone()),
                columns: cols,
            }));
        }
        if let Some(sys_cols) = sys_tables::virtual_system_columns(&join.table) {
            let cols: Vec<String> = sys_cols
                .into_iter()
                .filter(|c| !join.using_cols.contains(c))
                .collect();
            return Ok(Some(JoinedSchema {
                qualifier: right_prefix.to_owned(),
                unaliased_table: join.alias.is_none().then(|| join.table.clone()),
                columns: cols,
            }));
        }
        let right_tbl = self.session_table(session, &session.database, &join.table)?;
        let _ = Self::resolve_index_hint(&right_tbl, join.index_hint.as_ref())?;
        let cols: Vec<String> = right_tbl
            .columns
            .iter()
            .filter(|c| !c.hidden && !join.using_cols.contains(&c.name))
            .map(|c| c.name.clone())
            .collect();
        Ok(Some(JoinedSchema {
            qualifier: right_prefix.to_owned(),
            unaliased_table: join.alias.is_none().then(|| join.table.clone()),
            columns: cols,
        }))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn build_rhs_join_filter(
        join: &hpql_lang::ast::JoinClause,
        right_tbl: &TableDef,
        where_filter: Option<&Expr>,
        outer_row: Option<&RowMap>,
        left_rows: &[RowMap],
        params: &Params,
    ) -> Result<(Option<Expr>, Option<Params>, bool), HpqlError> {
        let mut filter_terms: Vec<Expr> =
            extract_rhs_single_table_filter(join, where_filter, outer_row)
                .into_iter()
                .collect();
        let mut extra_params: Option<Params> = None;
        let mut param_seq = 0usize;

        if !left_rows.is_empty() && left_rows.len() <= 128 {
            let right_prefix = join.alias.as_deref().unwrap_or(&join.table);
            let right_table = if join.alias.is_some() {
                ""
            } else {
                join.table.as_str()
            };
            let mut eqs: Vec<(ColRef, Expr)> = Vec::new();
            collect_equijoin_expr_pairs(
                &join.on,
                right_prefix,
                right_table,
                &left_rows[0],
                outer_row,
                &mut eqs,
            );
            if join.kind == JoinKind::Inner
                && let Some(wf) = where_filter
            {
                collect_equijoin_expr_pairs(
                    wf,
                    right_prefix,
                    right_table,
                    &left_rows[0],
                    outer_row,
                    &mut eqs,
                );
            }
            for (lc, rhs_key_expr) in eqs {
                let mut distinct_vals: Vec<Value> = Vec::new();
                let mut seen = std::collections::HashSet::new();
                let mut overflow = false;
                for lrow in left_rows {
                    let v = resolve_col(&lc, Some(lrow));
                    if matches!(v, Value::Null) {
                        continue;
                    }
                    let Some(dv) = group::DistinctValue::new(v.clone()) else {
                        overflow = true;
                        break;
                    };
                    if seen.insert(dv) {
                        if distinct_vals.len() >= 128 {
                            overflow = true;
                            break;
                        }
                        charge(64 + heap_bytes(&v), 1)?;
                        distinct_vals.push(v);
                    }
                }
                if overflow {
                    continue;
                }
                if distinct_vals.is_empty() {
                    return Ok((None, None, true));
                }
                if crate::eval::is_sqlite_mode()
                    && distinct_vals.iter().any(crate::eval::is_numeric_value)
                {
                    let inner_rhs = match &rhs_key_expr {
                        Expr::Collate { expr, .. } => expr.as_ref(),
                        other => other,
                    };
                    if let Expr::Col(rc) = inner_rhs
                        && right_tbl
                            .resolve_column_name(&rc.name)
                            .and_then(|n| right_tbl.columns.iter().find(|c| c.name == n))
                            .is_some_and(|c| {
                                matches!(
                                    c.col_type,
                                    ColumnType::Str { .. }
                                        | ColumnType::Char(_)
                                        | ColumnType::MediumText
                                        | ColumnType::LongText
                                )
                            })
                    {
                        continue;
                    }
                }
                let pred = if distinct_vals.len() == 1 {
                    let val = distinct_vals.pop().unwrap_or(Value::Null);
                    let rhs_expr =
                        Self::value_to_const_expr(val, params, &mut extra_params, &mut param_seq);
                    Expr::Binary {
                        left: Box::new(rhs_key_expr),
                        op: BinOp::Eq,
                        right: Box::new(rhs_expr),
                    }
                } else {
                    let list = distinct_vals
                        .into_iter()
                        .map(|val| {
                            Self::value_to_const_expr(
                                val,
                                params,
                                &mut extra_params,
                                &mut param_seq,
                            )
                        })
                        .collect();
                    Expr::InList {
                        expr: Box::new(rhs_key_expr),
                        list,
                        negated: false,
                    }
                };
                filter_terms.push(pred);
            }
        }
        Ok((build_balanced_and(filter_terms), extra_params, false))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn try_find_unique_rhs_inner_join(
        &self,
        session: &Session,
        base_tbl: &TableDef,
        q: &GetQuery,
        base_plan: &AccessPlan,
        outer_row: Option<&RowMap>,
        params: &Params,
        ctes: &CteEnv,
    ) -> Result<Option<UniqueRhsJoinDriver>, HpqlError> {
        if q.joins.is_empty()
            || q.near.is_some()
            || q.after.is_some()
            || q.index_hint.is_some()
            || q.filter.is_none()
            || matches!(
                base_plan,
                AccessPlan::PkLookup { .. } | AccessPlan::CompositePkLookup { .. }
            )
        {
            return Ok(None);
        }
        let base_qual = q.alias.as_deref().unwrap_or(&base_tbl.name);
        for (j_idx, j) in q.joins.iter().enumerate() {
            if j.kind != JoinKind::Inner {
                break;
            }
            if j.subquery.is_some() || j.table_func.is_some() || ctes.contains_key(&j.table) {
                continue;
            }
            let rhs_qual = j.alias.as_deref().unwrap_or(&j.table);
            if rhs_qual == base_qual || (q.alias.is_none() && rhs_qual == base_tbl.name) {
                continue;
            }
            let collides_other = q.joins.iter().enumerate().any(|(k, other)| {
                k != j_idx && {
                    let oq = other.alias.as_deref().unwrap_or(&other.table);
                    oq == rhs_qual || (other.alias.is_none() && other.table == rhs_qual)
                }
            });
            if collides_other {
                continue;
            }
            if outer_row.is_some_and(|o| {
                let prefix = format!("{rhs_qual}.");
                o.keys().any(|k| k.starts_with(&prefix))
            }) {
                continue;
            }
            // If j_idx > 0, ensure j.on doesn't reference other joins' qualifiers before they run.
            if j_idx > 0 {
                let refs_other_join = q.joins.iter().enumerate().any(|(k, other)| {
                    k != j_idx && {
                        let oq = other.alias.as_deref().unwrap_or(&other.table);
                        expr_uses_qualifier(&j.on, oq)
                            || (other.alias.is_none() && expr_uses_qualifier(&j.on, &other.table))
                    }
                });
                if refs_other_join {
                    continue;
                }
            }
            let rhs_tbl = self.session_table(session, &session.database, &j.table)?;
            let Some(rhs_filter) = extract_rhs_single_table_filter(j, q.filter.as_ref(), outer_row)
            else {
                continue;
            };
            let mut rhs_q = synthetic_rhs_get_query(j, Some(rhs_filter.clone()));
            rhs_q.allow_scan = true;
            let rhs_plan = Self::plan_access(
                &rhs_tbl,
                outer_row,
                Some(&rhs_filter),
                Some(&rhs_q),
                true,
                false,
                params,
            )?;
            if matches!(
                rhs_plan,
                AccessPlan::PkLookup { .. } | AccessPlan::CompositePkLookup { .. }
            ) {
                return Ok(Some(UniqueRhsJoinDriver {
                    join_idx: j_idx,
                    rhs_tbl,
                    rhs_plan,
                    rhs_filter,
                }));
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn exec_unique_rhs_reordered_joins(
        &self,
        session: &Session,
        base_tbl: &TableDef,
        q: &GetQuery,
        driver: &UniqueRhsJoinDriver,
        outer_row: Option<&RowMap>,
        params: &Params,
        effective_scan: bool,
        ctes: &CteEnv,
    ) -> Result<(Vec<RowMap>, Vec<JoinedSchema>), HpqlError> {
        let j = &q.joins[driver.join_idx];
        let rhs_qual = j.alias.as_deref().unwrap_or(&j.table);
        let rhs_schema = JoinedSchema {
            qualifier: rhs_qual.to_owned(),
            unaliased_table: j.alias.is_none().then(|| j.table.clone()),
            columns: driver
                .rhs_tbl
                .columns
                .iter()
                .filter(|c| !c.hidden && !j.using_cols.contains(&c.name))
                .map(|c| c.name.clone())
                .collect(),
        };

        let mut rhs_rows = self.fetch_candidates(
            session,
            &driver.rhs_tbl,
            &driver.rhs_plan,
            None,
            outer_row.is_none(),
            params,
        )?;
        if driver.rhs_tbl.hidden_rowid_col().is_none()
            && driver.rhs_tbl.rowid_column_name().is_some()
        {
            for r in &mut rhs_rows {
                attach_rowid_alias(&driver.rhs_tbl, r);
            }
        }
        // Verify all pushed single-table RHS predicates (e.g. run.thread_id = ?).
        let mut matched_rhs: Option<RowMap> = None;
        for rrow in rhs_rows {
            let mut eval_row = rrow.clone();
            qualify_base_rows(
                std::slice::from_mut(&mut eval_row),
                &driver.rhs_tbl.name,
                j.alias.as_deref(),
                outer_row,
            )?;
            if is_truthy(&eval_expr(&driver.rhs_filter, Some(&eval_row), params)?) {
                matched_rhs = Some(rrow);
                break;
            }
        }

        let Some(rhs_row) = matched_rhs else {
            // 0 rows from unique PK lookup -> INNER JOIN produces 0 rows without touching base!
            let mut schemas = Vec::with_capacity(q.joins.len());
            for (k, other) in q.joins.iter().enumerate() {
                if k == driver.join_idx {
                    schemas.push(rhs_schema.clone());
                } else if let Some(s) = self.join_schema_without_scan(session, other, ctes)? {
                    schemas.push(s);
                } else {
                    let (_, s) = self.apply_join(
                        session,
                        &[],
                        other,
                        q.filter.as_ref(),
                        outer_row,
                        params,
                        None,
                        effective_scan,
                        ctes,
                    )?;
                    schemas.push(s);
                }
            }
            return Ok((Vec::new(), schemas));
        };

        // Bind the single RHS row as an outer scope so `plan_access` on the base table can fold
        // expressions like `message.message_id = json_extract(run.payload_json, '$.userMessageId')`
        // straight into `PK_LOOKUP`!
        let mut augmented_outer = outer_row.cloned().unwrap_or_default();
        for (k, v) in &rhs_row {
            augmented_outer.insert(format!("{rhs_qual}.{k}"), v.clone());
        }
        let mut reordered_q = q.clone();
        reordered_q.joins.remove(driver.join_idx);
        reordered_q.filter = Some(match reordered_q.filter {
            Some(prev) => Expr::Binary {
                left: Box::new(prev),
                op: BinOp::And,
                right: Box::new(j.on.clone()),
            },
            None => j.on.clone(),
        });

        let base_plan = Self::plan_access(
            base_tbl,
            Some(&augmented_outer),
            reordered_q.filter.as_ref(),
            Some(&reordered_q),
            effective_scan,
            session.strict_indexes,
            params,
        )?;
        let mut rows = self.fetch_candidates(
            session,
            base_tbl,
            &base_plan,
            Some(&reordered_q),
            outer_row.is_none(),
            params,
        )?;
        if base_tbl.hidden_rowid_col().is_none() && base_tbl.rowid_column_name().is_some() {
            for r in &mut rows {
                attach_rowid_alias(base_tbl, r);
            }
        }
        qualify_base_rows(&mut rows, &base_tbl.name, q.alias.as_deref(), outer_row)?;

        // Merge the single matched RHS row onto each base row and verify `j.on`.
        let mut joined_rows = Vec::with_capacity(rows.len());
        let mut sub_cache = subquery::SubqueryCache::default();
        for mut lrow in rows {
            charge_join(&lrow, &rhs_row, rhs_qual)?;
            for (k, v) in &rhs_row {
                lrow.insert(format!("{rhs_qual}.{k}"), v.clone());
                lrow.entry(k.clone()).or_insert_with(|| v.clone());
            }
            if self.eval_join_on(
                session,
                &j.on,
                &lrow,
                params,
                effective_scan,
                &mut sub_cache,
                ctes,
            )? {
                joined_rows.push(lrow);
            }
        }

        // Execute any remaining joins while keeping `joined_schemas` in original JOIN order.
        let mut schemas: Vec<Option<JoinedSchema>> = vec![None; q.joins.len()];
        schemas[driver.join_idx] = Some(rhs_schema);
        for (k, other) in q.joins.iter().enumerate() {
            if k == driver.join_idx {
                continue;
            }
            let equality = if other.subquery.is_none() && ctes.contains_key(&other.table) {
                let prefix = other.alias.as_deref().unwrap_or(&other.table);
                let right_table_match = if other.alias.is_some() {
                    ""
                } else {
                    &other.table
                };
                extract_equijoin_cols(&other.on, prefix, right_table_match)
            } else {
                Self::join_equality(q, base_tbl, other)
            };
            let (next_rows, schema) = self.apply_join(
                session,
                &joined_rows,
                other,
                q.filter.as_ref(),
                outer_row,
                params,
                equality,
                effective_scan,
                ctes,
            )?;
            joined_rows = next_rows;
            schemas[k] = Some(schema);
        }
        let final_schemas = schemas.into_iter().flatten().collect();
        Ok((joined_rows, final_schemas))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn apply_join(
        &self,
        session: &Session,
        left_rows: &[RowMap],
        join: &hpql_lang::ast::JoinClause,
        where_filter: Option<&Expr>,
        outer_row: Option<&RowMap>,
        params: &Params,
        equality: Option<(ColRef, ColRef)>,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<(Vec<RowMap>, JoinedSchema), HpqlError> {
        let right_prefix = join.alias.as_deref().unwrap_or(&join.table);
        // Neither INNER nor LEFT JOIN can ever emit rows when `left_rows` is empty.
        // Validate schema/hints in O(1) and skip scanning the RHS table entirely.
        if left_rows.is_empty()
            && let Some(schema) = self.join_schema_without_scan(session, join, ctes)?
        {
            return Ok((Vec::new(), schema));
        }
        if let Some(tf) = &join.table_func {
            let (right_cols, tf_rows_fixed): (Vec<String>, Option<Vec<Row>>) =
                if tf.name.eq_ignore_ascii_case("fts_match") {
                    let cte = self.eval_fts_match_table_func(session, tf, None, params)?;
                    (cte.columns, Some(cte.rows))
                } else {
                    (table_func_columns(&tf.name)?, None)
                };
            let schema = JoinedSchema {
                qualifier: right_prefix.to_owned(),
                unaliased_table: join.alias.is_none().then(|| join.table.clone()),
                columns: right_cols.clone(),
            };
            let mut out = Vec::new();
            let mut sub_cache = subquery::SubqueryCache::default();
            for lrow in left_rows {
                let tf_rows = if let Some(ref fixed) = tf_rows_fixed {
                    fixed.clone()
                } else {
                    eval_table_func(tf, Some(lrow), params)?.1
                };
                let mut matched = false;
                for tf_row in tf_rows {
                    let mut rrow = RowMap::new();
                    for (col_name, val) in right_cols.iter().zip(tf_row.values) {
                        rrow.insert(col_name.clone(), val);
                    }
                    charge_join(lrow, &rrow, right_prefix)?;
                    let mut combined = lrow.clone();
                    for (k, v) in rrow {
                        combined.insert(format!("{right_prefix}.{k}"), v.clone());
                        combined.entry(k).or_insert(v);
                    }
                    if self.eval_join_on(
                        session,
                        &join.on,
                        &combined,
                        params,
                        allow_scan,
                        &mut sub_cache,
                        ctes,
                    )? {
                        matched = true;
                        out.push(combined);
                    }
                }
                if !matched && join.kind == JoinKind::Left {
                    charge(
                        row_bytes(lrow) + right_cols.len() * (128 + right_prefix.len()),
                        1,
                    )?;
                    let mut combined = lrow.clone();
                    for col_name in &right_cols {
                        combined.insert(format!("{right_prefix}.{col_name}"), Value::Null);
                    }
                    out.push(combined);
                }
            }
            return Ok((out, schema));
        }
        // Nested-loop index probe join when `ON` has `rhs.col = <left-dependent expr>` (including
        // correlated scalar subqueries like `ON e.seq = (SELECT MAX(e2.seq) FROM ev e2 WHERE e2.seq < h.seq)`
        // or constant PK predicates like `ON r.run_id = 'r1' AND r.thread_id = p.thread_id`).
        if join.subquery.is_none()
            && join.index_hint.is_none()
            && !ctes.contains_key(&join.table)
            && let Ok(right_tbl) = self.session_table(session, &session.database, &join.table)
        {
            let right_table_match = if join.alias.is_some() {
                ""
            } else {
                &join.table
            };
            if let Some((rhs_col, probe_expr, residual_on, probe_idx)) =
                extract_right_index_probe(&join.on, right_prefix, right_table_match, &right_tbl)
            {
                let eq_has_idx = equality
                    .as_ref()
                    .is_some_and(|(_, r)| join::has_index(&right_tbl, &r.name));
                let prefer_probe = equality.is_none()
                    || expr_has_subquery(&probe_expr)
                    || (!eq_has_idx)
                    || matches!(probe_idx.access, join::Lookup::Primary);
                if prefer_probe {
                    let out = self.exec_probe_join(
                        session,
                        left_rows,
                        &right_tbl,
                        right_prefix,
                        join,
                        &rhs_col,
                        &probe_expr,
                        residual_on.as_ref(),
                        &probe_idx,
                        params,
                        allow_scan,
                        ctes,
                    )?;
                    let right_cols = right_tbl
                        .columns
                        .iter()
                        .filter(|c| !c.hidden && !join.using_cols.contains(&c.name))
                        .map(|c| c.name.clone())
                        .collect();
                    let schema = JoinedSchema {
                        qualifier: right_prefix.to_owned(),
                        unaliased_table: join.alias.is_none().then(|| join.table.clone()),
                        columns: right_cols,
                    };
                    return Ok((out, schema));
                }
            }
        }
        let (right_cols, right_rows) = self.load_join_right_rows(
            session,
            join,
            where_filter,
            outer_row,
            params,
            left_rows,
            equality.as_ref(),
            allow_scan,
            ctes,
        )?;
        let schema_cols = if join.using_cols.is_empty() {
            right_cols.clone()
        } else {
            right_cols
                .iter()
                .filter(|c| !join.using_cols.contains(c))
                .cloned()
                .collect()
        };
        let schema = JoinedSchema {
            qualifier: right_prefix.to_owned(),
            unaliased_table: (join.subquery.is_none() && join.alias.is_none())
                .then(|| join.table.clone()),
            columns: schema_cols,
        };

        // Fast O(N + M) hash join when `ON` contains an equijoin between a left and right
        // column and all non-null key values share a single compatible hash family.
        if let Some((left_col, right_col)) = equality
            && can_hash_join(left_rows, &right_rows, &left_col, &right_col)
        {
            let out = self.exec_hash_join(
                session,
                left_rows,
                &right_rows,
                &right_cols,
                right_prefix,
                join,
                &left_col,
                &right_col,
                params,
                allow_scan,
                ctes,
            )?;
            return Ok((out, schema));
        }

        // Fast O(L + R) hash-probe join for CTE, derived-table, or unindexed right-hand inputs
        // when `ON` contains `rhs.col = <left-only expr>` (such as a left-correlated scalar
        // subquery): hashes `right_rows` once on `rhs.col`, evaluates `<probe_expr>` once per
        // left row instead of once per `(left, right)` pair, and probes the hash table in O(1).
        let right_table_match = if join.alias.is_some() {
            ""
        } else {
            &join.table
        };
        if let Some((rhs_col, probe_expr, residual_on)) =
            extract_right_expr_probe(&join.on, right_prefix, right_table_match, &right_cols)
        {
            let out = self.exec_hash_probe_join(
                session,
                left_rows,
                &right_rows,
                &right_cols,
                right_prefix,
                join,
                &rhs_col,
                &probe_expr,
                residual_on.as_ref(),
                params,
                allow_scan,
                ctes,
            )?;
            return Ok((out, schema));
        }

        let mut out = Vec::new();
        let mut sub_cache = subquery::SubqueryCache::default();
        for lrow in left_rows {
            let mut matched = false;
            for rrow in &right_rows {
                charge_join(lrow, rrow, right_prefix)?;
                let mut combined = lrow.clone();
                for (k, v) in rrow {
                    combined.insert(format!("{right_prefix}.{k}"), v.clone());
                    combined.entry(k.clone()).or_insert_with(|| v.clone());
                }
                if self.eval_join_on(
                    session,
                    &join.on,
                    &combined,
                    params,
                    allow_scan,
                    &mut sub_cache,
                    ctes,
                )? {
                    matched = true;
                    out.push(combined);
                }
            }
            if !matched && join.kind == JoinKind::Left {
                charge(
                    row_bytes(lrow) + right_cols.len() * (128 + right_prefix.len()),
                    1,
                )?;
                let mut combined = lrow.clone();
                for col_name in &right_cols {
                    combined.insert(format!("{right_prefix}.{col_name}"), Value::Null);
                }
                out.push(combined);
            }
        }
        Ok((out, schema))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn exec_hash_probe_join(
        &self,
        session: &Session,
        left_rows: &[RowMap],
        right_rows: &[RowMap],
        right_cols: &[String],
        right_prefix: &str,
        join: &hpql_lang::ast::JoinClause,
        rhs_col: &ColRef,
        probe_expr: &Expr,
        residual_on: Option<&Expr>,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<Vec<RowMap>, HpqlError> {
        charge(right_rows.len().saturating_mul(96), right_rows.len())?;
        let right_unqual = ColRef {
            qualifier: None,
            name: rhs_col.name.clone(),
        };
        let mut right_family: Option<u8> = None;
        let mut uniform_family = true;
        let mut hash_map: HashMap<Vec<u8>, Vec<&RowMap>> = HashMap::with_capacity(right_rows.len());
        for rrow in right_rows {
            let rv = resolve_col(&right_unqual, Some(rrow));
            if !matches!(rv, Value::Null) {
                let f = join::hash_family(&rv);
                if let Some(prev) = right_family {
                    if prev != f {
                        uniform_family = false;
                    }
                } else {
                    right_family = Some(f);
                }
                if uniform_family {
                    let hkey = join::hash_key(&rv);
                    charge(48 + hkey.len(), 1)?;
                    hash_map.entry(hkey).or_default().push(rrow);
                }
            }
        }

        let probe_has_subq = expr_has_subquery(probe_expr);
        let probe_is_col = crate::eval::expr_has_col_affinity(probe_expr);
        let mut out = Vec::with_capacity(left_rows.len());
        let mut sub_cache = subquery::SubqueryCache::default();
        for lrow in left_rows {
            let probe_val = if probe_has_subq {
                self.eval_expr_with_subquery_and_ctes(
                    session,
                    probe_expr,
                    lrow,
                    params,
                    allow_scan,
                    Some(&mut sub_cache),
                    ctes,
                )?
            } else {
                eval_expr(probe_expr, Some(lrow), params)?
            };
            let mut matched = false;
            if !matches!(probe_val, Value::Null) {
                let use_hash = uniform_family
                    && right_family.is_some_and(|rf| rf == join::hash_family(&probe_val));
                if use_hash {
                    if let Some(bucket) = hash_map.get(&join::hash_key(&probe_val)) {
                        for rrow in bucket {
                            let rhs_val = resolve_col(&right_unqual, Some(rrow));
                            if matches!(rhs_val, Value::Null)
                                || !crate::eval::sqlite_affinity_values_equal(
                                    &rhs_val,
                                    true,
                                    &probe_val,
                                    probe_is_col,
                                )
                            {
                                continue;
                            }
                            charge_join(lrow, rrow, right_prefix)?;
                            let mut combined = lrow.clone();
                            for (k, v) in *rrow {
                                combined.insert(format!("{right_prefix}.{k}"), v.clone());
                                combined.entry(k.clone()).or_insert_with(|| v.clone());
                            }
                            let ok = match residual_on {
                                Some(res) => self.eval_join_on(
                                    session,
                                    res,
                                    &combined,
                                    params,
                                    allow_scan,
                                    &mut sub_cache,
                                    ctes,
                                )?,
                                None => true,
                            };
                            if ok {
                                matched = true;
                                out.push(combined);
                            }
                        }
                    }
                } else if right_family.is_some() {
                    for rrow in right_rows {
                        charge(0, 1)?;
                        let rhs_val = resolve_col(&right_unqual, Some(rrow));
                        if matches!(rhs_val, Value::Null)
                            || !crate::eval::sqlite_affinity_values_equal(
                                &rhs_val,
                                true,
                                &probe_val,
                                probe_is_col,
                            )
                        {
                            continue;
                        }
                        charge_join(lrow, rrow, right_prefix)?;
                        let mut combined = lrow.clone();
                        for (k, v) in rrow {
                            combined.insert(format!("{right_prefix}.{k}"), v.clone());
                            combined.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                        let ok = match residual_on {
                            Some(res) => self.eval_join_on(
                                session,
                                res,
                                &combined,
                                params,
                                allow_scan,
                                &mut sub_cache,
                                ctes,
                            )?,
                            None => true,
                        };
                        if ok {
                            matched = true;
                            out.push(combined);
                        }
                    }
                }
            }
            if !matched && join.kind == JoinKind::Left {
                charge(
                    row_bytes(lrow) + right_cols.len() * (128 + right_prefix.len()),
                    1,
                )?;
                let mut combined = lrow.clone();
                for col_name in right_cols {
                    combined.insert(format!("{right_prefix}.{col_name}"), Value::Null);
                }
                out.push(combined);
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn exec_probe_join(
        &self,
        session: &Session,
        left_rows: &[RowMap],
        right_tbl: &TableDef,
        right_prefix: &str,
        join: &hpql_lang::ast::JoinClause,
        rhs_col: &ColRef,
        probe_expr: &Expr,
        residual_on: Option<&Expr>,
        probe_idx: &join::ProbeIndex<'_>,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let right_cols: Vec<String> = right_tbl
            .columns
            .iter()
            .filter(|c| !c.hidden)
            .map(|c| c.name.clone())
            .collect();
        let right_unqual = ColRef {
            qualifier: None,
            name: rhs_col.name.clone(),
        };
        let need_int_pk_rowid =
            right_tbl.hidden_rowid_col().is_none() && right_tbl.rowid_column_name().is_some();
        let probe_has_subq = expr_has_subquery(probe_expr);
        let probe_is_col = crate::eval::expr_has_col_affinity(probe_expr);
        let mut out = Vec::with_capacity(left_rows.len());
        let mut sub_cache = subquery::SubqueryCache::default();
        let mut fallback_scan: Option<Vec<RowMap>> = None;

        for lrow in left_rows {
            let probe_val = if probe_has_subq {
                self.eval_expr_with_subquery_and_ctes(
                    session,
                    probe_expr,
                    lrow,
                    params,
                    allow_scan,
                    Some(&mut sub_cache),
                    ctes,
                )?
            } else {
                eval_expr(probe_expr, Some(lrow), params)?
            };
            let mut matched = false;
            if !matches!(probe_val, Value::Null) {
                let probed = join::probe_one(
                    session.view(self),
                    &session.database,
                    right_tbl,
                    probe_idx,
                    &probe_val,
                )?;
                if let Some(mut rrows) = probed {
                    if need_int_pk_rowid {
                        for rrow in &mut rrows {
                            attach_rowid_alias(right_tbl, rrow);
                        }
                    }
                    for rrow in &rrows {
                        charge(0, 1)?;
                        let rhs_val = resolve_col(&right_unqual, Some(rrow));
                        if matches!(rhs_val, Value::Null)
                            || !crate::eval::sqlite_affinity_values_equal(
                                &rhs_val,
                                true,
                                &probe_val,
                                probe_is_col,
                            )
                        {
                            continue;
                        }
                        charge_join(lrow, rrow, right_prefix)?;
                        let mut combined = lrow.clone();
                        for (k, v) in rrow {
                            combined.insert(format!("{right_prefix}.{k}"), v.clone());
                            combined.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                        let ok = match residual_on {
                            Some(res) => self.eval_join_on(
                                session,
                                res,
                                &combined,
                                params,
                                allow_scan,
                                &mut sub_cache,
                                ctes,
                            )?,
                            None => true,
                        };
                        if ok {
                            matched = true;
                            out.push(combined);
                        }
                    }
                } else {
                    if fallback_scan.is_none() {
                        let mut rows = Self::scan_table_rows(
                            session.view(self),
                            &session.database,
                            right_tbl,
                        )?;
                        if need_int_pk_rowid {
                            for rrow in &mut rows {
                                attach_rowid_alias(right_tbl, rrow);
                            }
                        }
                        fallback_scan = Some(rows);
                    }
                    if let Some(rows) = &fallback_scan {
                        for rrow in rows {
                            charge(0, 1)?;
                            let rhs_val = resolve_col(&right_unqual, Some(rrow));
                            if matches!(rhs_val, Value::Null)
                                || !crate::eval::sqlite_affinity_values_equal(
                                    &rhs_val,
                                    true,
                                    &probe_val,
                                    probe_is_col,
                                )
                            {
                                continue;
                            }
                            charge_join(lrow, rrow, right_prefix)?;
                            let mut combined = lrow.clone();
                            for (k, v) in rrow {
                                combined.insert(format!("{right_prefix}.{k}"), v.clone());
                                combined.entry(k.clone()).or_insert_with(|| v.clone());
                            }
                            let ok = match residual_on {
                                Some(res) => self.eval_join_on(
                                    session,
                                    res,
                                    &combined,
                                    params,
                                    allow_scan,
                                    &mut sub_cache,
                                    ctes,
                                )?,
                                None => true,
                            };
                            if ok {
                                matched = true;
                                out.push(combined);
                            }
                        }
                    }
                }
            }
            if !matched && join.kind == JoinKind::Left {
                charge(
                    row_bytes(lrow) + right_cols.len() * (128 + right_prefix.len()),
                    1,
                )?;
                let mut combined = lrow.clone();
                for col_name in &right_cols {
                    combined.insert(format!("{right_prefix}.{col_name}"), Value::Null);
                }
                out.push(combined);
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_join_on(
        &self,
        session: &Session,
        expr: &Expr,
        combined: &RowMap,
        params: &Params,
        allow_scan: bool,
        sub_cache: &mut subquery::SubqueryCache,
        ctes: &CteEnv,
    ) -> Result<bool, HpqlError> {
        if expr_has_subquery(expr) {
            self.eval_filter_no_table(
                session,
                expr,
                combined,
                params,
                allow_scan,
                Some(sub_cache),
                ctes,
            )
        } else {
            Ok(is_truthy(&eval_expr(expr, Some(combined), params)?))
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn exec_hash_join(
        &self,
        session: &Session,
        left_rows: &[RowMap],
        right_rows: &[RowMap],
        right_cols: &[String],
        right_prefix: &str,
        join: &hpql_lang::ast::JoinClause,
        left_col: &ColRef,
        right_col: &ColRef,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<Vec<RowMap>, HpqlError> {
        #[derive(PartialEq, Eq)]
        struct JoinHashKey(Vec<u8>);
        impl std::hash::Hash for JoinHashKey {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                if crate::opt::force_hash_zero() {
                    0_u64.hash(state);
                } else {
                    self.0.hash(state);
                }
            }
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum BuildKeyKind {
            Int,
            Date,
            Timestamp,
            Str,
            Generic,
        }
        enum BuildIndex<'a> {
            PerfectInt {
                kind: BuildKeyKind,
                index: compact::PerfectHashIndex,
            },
            SaltedStr {
                arena: compact::StringArena,
                keys: Vec<(compact::CompactStr, u64)>,
                table: compact::SaltedHashTable,
                buckets: Vec<Vec<&'a RowMap>>,
                runtime_filter: Option<runtime_filter::SelectivityOptionalFilter>,
            },
            Generic {
                map: HashMap<JoinHashKey, Vec<&'a RowMap>>,
                int_kind: Option<BuildKeyKind>,
                runtime_filter: Option<runtime_filter::SelectivityOptionalFilter>,
            },
        }

        charge(right_rows.len().saturating_mul(96), right_rows.len())?;
        let right_unqual = ColRef {
            qualifier: None,
            name: right_col.name.clone(),
        };
        let want_runtime_filter =
            crate::opt::plan_opt_enabled() && right_rows.len() >= 16 && left_rows.len() >= 64;

        let mut build_index = if crate::opt::plan_opt_enabled() && !right_rows.is_empty() {
            let mut detected: Option<BuildKeyKind> = None;
            let mut min_k = i64::MAX;
            let mut max_k = i64::MIN;
            let mut non_null_ints = 0usize;
            for rrow in right_rows {
                let rv = resolve_col(&right_unqual, Some(rrow));
                let cur = match &rv {
                    Value::Null => continue,
                    Value::I32(n) => {
                        let k = i64::from(*n);
                        min_k = min_k.min(k);
                        max_k = max_k.max(k);
                        non_null_ints += 1;
                        BuildKeyKind::Int
                    }
                    Value::I64(n) => {
                        min_k = min_k.min(*n);
                        max_k = max_k.max(*n);
                        non_null_ints += 1;
                        BuildKeyKind::Int
                    }
                    Value::Date(n) => {
                        let k = i64::from(*n);
                        min_k = min_k.min(k);
                        max_k = max_k.max(k);
                        non_null_ints += 1;
                        BuildKeyKind::Date
                    }
                    Value::Timestamp(n) => {
                        min_k = min_k.min(*n);
                        max_k = max_k.max(*n);
                        non_null_ints += 1;
                        BuildKeyKind::Timestamp
                    }
                    Value::Str(_) => BuildKeyKind::Str,
                    _ => BuildKeyKind::Generic,
                };
                if let Some(prev) = detected {
                    if prev != cur {
                        detected = Some(BuildKeyKind::Generic);
                        break;
                    }
                } else {
                    detected = Some(cur);
                }
            }

            match detected {
                Some(kind @ (BuildKeyKind::Int | BuildKeyKind::Date | BuildKeyKind::Timestamp))
                    if non_null_ints > 0
                        && compact::PerfectHashIndex::span_if_eligible(
                            min_k,
                            max_k,
                            right_rows.len(),
                        )
                        .is_some() =>
                {
                    let mut keys = Vec::with_capacity(right_rows.len());
                    for rrow in right_rows {
                        let rv = resolve_col(&right_unqual, Some(rrow));
                        let opt = match rv {
                            Value::I32(n) | Value::Date(n) => Some(i64::from(n)),
                            Value::I64(n) | Value::Timestamp(n) => Some(n),
                            _ => None,
                        };
                        charge(8, 1)?;
                        keys.push(opt);
                    }
                    if let Some(index) = compact::PerfectHashIndex::build(min_k, max_k, &keys) {
                        BuildIndex::PerfectInt { kind, index }
                    } else {
                        BuildIndex::Generic {
                            map: HashMap::new(),
                            int_kind: None,
                            runtime_filter: None,
                        }
                    }
                }
                Some(BuildKeyKind::Str) => {
                    let mut arena = compact::StringArena::new();
                    let mut keys: Vec<(compact::CompactStr, u64)> = Vec::new();
                    let mut table = compact::SaltedHashTable::with_capacity(right_rows.len());
                    let mut buckets: Vec<Vec<&RowMap>> = Vec::new();
                    let mut prefix_ords: Vec<u64> = if want_runtime_filter {
                        Vec::with_capacity(right_rows.len())
                    } else {
                        Vec::new()
                    };
                    for rrow in right_rows {
                        if let Value::Str(s) = resolve_col(&right_unqual, Some(rrow)) {
                            let bytes = s.as_bytes();
                            let h = compact::hash_bytes_salted(bytes);
                            let bidx = if let Some(existing) =
                                table.find(h, |ei| keys[ei].0.eq_bytes(bytes, &arena))
                            {
                                charge(8, 1)?;
                                existing
                            } else {
                                let cs = arena.intern(bytes);
                                let id = buckets.len();
                                keys.push((cs, h));
                                table.insert_unique(h, id, |ei| keys[ei].1);
                                if want_runtime_filter {
                                    prefix_ords.push(runtime_filter::str_prefix_to_ord(bytes));
                                }
                                charge(48 + bytes.len(), 1)?;
                                buckets.push(Vec::new());
                                id
                            };
                            buckets[bidx].push(rrow);
                        }
                    }
                    let rf = if want_runtime_filter {
                        runtime_filter::PrefixRangeFilter::from_ord_slice(&prefix_ords)
                            .map(runtime_filter::SelectivityOptionalFilter::new)
                    } else {
                        None
                    };
                    BuildIndex::SaltedStr {
                        arena,
                        keys,
                        table,
                        buckets,
                        runtime_filter: rf,
                    }
                }
                other_kind => {
                    let int_kind = match other_kind {
                        Some(
                            k @ (BuildKeyKind::Int | BuildKeyKind::Date | BuildKeyKind::Timestamp),
                        ) if non_null_ints > 0 => Some(k),
                        _ => None,
                    };
                    let mut hash_map: HashMap<JoinHashKey, Vec<&RowMap>> =
                        HashMap::with_capacity(right_rows.len());
                    let mut int_ords: Vec<u64> = if want_runtime_filter && int_kind.is_some() {
                        Vec::with_capacity(right_rows.len())
                    } else {
                        Vec::new()
                    };
                    for rrow in right_rows {
                        let rv = resolve_col(&right_unqual, Some(rrow));
                        if !matches!(rv, Value::Null) {
                            if want_runtime_filter && int_kind.is_some() {
                                let ord = match &rv {
                                    Value::I32(n) | Value::Date(n) => {
                                        Some(runtime_filter::i64_to_ord(i64::from(*n)))
                                    }
                                    Value::I64(n) | Value::Timestamp(n) => {
                                        Some(runtime_filter::i64_to_ord(*n))
                                    }
                                    _ => None,
                                };
                                if let Some(o) = ord {
                                    int_ords.push(o);
                                }
                            }
                            let hkey = join::hash_key(&rv);
                            charge(48 + hkey.len(), 1)?;
                            hash_map.entry(JoinHashKey(hkey)).or_default().push(rrow);
                        }
                    }
                    let rf = if want_runtime_filter && !int_ords.is_empty() {
                        runtime_filter::PrefixRangeFilter::from_ord_slice(&int_ords)
                            .map(runtime_filter::SelectivityOptionalFilter::new)
                    } else {
                        None
                    };
                    BuildIndex::Generic {
                        map: hash_map,
                        int_kind,
                        runtime_filter: rf,
                    }
                }
            }
        } else {
            let mut hash_map: HashMap<JoinHashKey, Vec<&RowMap>> =
                HashMap::with_capacity(right_rows.len());
            for rrow in right_rows {
                let rv = resolve_col(&right_unqual, Some(rrow));
                if !matches!(rv, Value::Null) {
                    let hkey = join::hash_key(&rv);
                    charge(48 + hkey.len(), 1)?;
                    hash_map.entry(JoinHashKey(hkey)).or_default().push(rrow);
                }
            }
            BuildIndex::Generic {
                map: hash_map,
                int_kind: None,
                runtime_filter: None,
            }
        };

        let mut out = Vec::with_capacity(left_rows.len());
        let mut sub_cache = subquery::SubqueryCache::default();
        let right_qual_null_keys: Vec<String> = right_cols
            .iter()
            .map(|col_name| format!("{right_prefix}.{col_name}"))
            .collect();
        let mut qual_key_buf = String::with_capacity(right_prefix.len() + 32);
        let merge_right_row = |lrow: &RowMap, rrow: &RowMap, buf: &mut String| -> RowMap {
            let mut combined = lrow.clone();
            for (col, val) in rrow {
                buf.clear();
                buf.push_str(right_prefix);
                buf.push('.');
                buf.push_str(col);
                combined.insert(buf.clone(), val.clone());
                combined.entry(col.clone()).or_insert_with(|| val.clone());
            }
            combined
        };
        for lrow in left_rows {
            charge(0, 1)?;
            let lv = crate::eval::resolve_col_ref(left_col, Some(lrow));
            let mut matched = false;
            if !matches!(lv, Value::Null) {
                match &mut build_index {
                    BuildIndex::PerfectInt { kind, index } => {
                        let probe_k = match (*kind, lv) {
                            (BuildKeyKind::Int, Value::I32(n))
                            | (BuildKeyKind::Date, Value::Date(n)) => Some(i64::from(*n)),
                            (BuildKeyKind::Int, Value::I64(n))
                            | (BuildKeyKind::Timestamp, Value::Timestamp(n)) => Some(*n),
                            _ => None,
                        };
                        if let Some(k) = probe_k {
                            for ridx in index.matches(k) {
                                let rrow = &right_rows[ridx];
                                charge_join(lrow, rrow, right_prefix)?;
                                let combined = merge_right_row(lrow, rrow, &mut qual_key_buf);
                                if self.eval_join_on(
                                    session,
                                    &join.on,
                                    &combined,
                                    params,
                                    allow_scan,
                                    &mut sub_cache,
                                    ctes,
                                )? {
                                    matched = true;
                                    out.push(combined);
                                }
                            }
                        }
                    }
                    BuildIndex::SaltedStr {
                        arena,
                        keys,
                        table,
                        buckets,
                        runtime_filter,
                    } => {
                        if let Value::Str(s) = lv {
                            let bytes = s.as_bytes();
                            let pass_rf =
                                runtime_filter.as_mut().is_none_or(|rf| rf.check_str(bytes));
                            if pass_rf {
                                let h = compact::hash_bytes_salted(bytes);
                                if let Some(bidx) =
                                    table.find(h, |ei| keys[ei].0.eq_bytes(bytes, arena))
                                {
                                    for rrow in &buckets[bidx] {
                                        charge_join(lrow, rrow, right_prefix)?;
                                        let combined =
                                            merge_right_row(lrow, rrow, &mut qual_key_buf);
                                        if self.eval_join_on(
                                            session,
                                            &join.on,
                                            &combined,
                                            params,
                                            allow_scan,
                                            &mut sub_cache,
                                            ctes,
                                        )? {
                                            matched = true;
                                            out.push(combined);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    BuildIndex::Generic {
                        map: hash_map,
                        int_kind,
                        runtime_filter,
                    } => {
                        let pass_rf =
                            if let (Some(kind), Some(rf)) = (*int_kind, runtime_filter.as_mut()) {
                                let probe_k = match (kind, lv) {
                                    (BuildKeyKind::Int, Value::I32(n))
                                    | (BuildKeyKind::Date, Value::Date(n)) => Some(i64::from(*n)),
                                    (BuildKeyKind::Int, Value::I64(n))
                                    | (BuildKeyKind::Timestamp, Value::Timestamp(n)) => Some(*n),
                                    _ => None,
                                };
                                probe_k.is_some_and(|k| rf.check_i64(k))
                            } else {
                                true
                            };
                        if pass_rf
                            && let Some(bucket) = hash_map.get(&JoinHashKey(join::hash_key(lv)))
                        {
                            for rrow in bucket {
                                charge_join(lrow, rrow, right_prefix)?;
                                let combined = merge_right_row(lrow, rrow, &mut qual_key_buf);
                                if self.eval_join_on(
                                    session,
                                    &join.on,
                                    &combined,
                                    params,
                                    allow_scan,
                                    &mut sub_cache,
                                    ctes,
                                )? {
                                    matched = true;
                                    out.push(combined);
                                }
                            }
                        }
                    }
                }
            }
            if !matched && join.kind == JoinKind::Left {
                charge(
                    row_bytes(lrow) + right_cols.len() * (128 + right_prefix.len()),
                    1,
                )?;
                let mut combined = lrow.clone();
                for qk in &right_qual_null_keys {
                    combined.insert(qk.clone(), Value::Null);
                }
                out.push(combined);
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_filter(
        &self,
        session: &Session,
        tbl: &TableDef,
        expr: &Expr,
        row: &RowMap,
        params: &Params,
        allow_scan: bool,
        cache: Option<&mut subquery::SubqueryCache>,
    ) -> Result<bool, HpqlError> {
        let empty = CteEnv::new();
        self.eval_filter_with_ctes(session, tbl, expr, row, params, allow_scan, cache, &empty)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_filter_with_ctes(
        &self,
        session: &Session,
        tbl: &TableDef,
        expr: &Expr,
        row: &RowMap,
        params: &Params,
        allow_scan: bool,
        cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<bool, HpqlError> {
        Ok(self
            .eval_filter_3vl(
                session,
                Some(tbl),
                expr,
                row,
                params,
                allow_scan,
                cache,
                ctes,
            )?
            .unwrap_or(false))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_filter_no_table(
        &self,
        session: &Session,
        expr: &Expr,
        row: &RowMap,
        params: &Params,
        allow_scan: bool,
        cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<bool, HpqlError> {
        Ok(self
            .eval_filter_3vl(session, None, expr, row, params, allow_scan, cache, ctes)?
            .unwrap_or(false))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn eval_filter_3vl(
        &self,
        session: &Session,
        tbl: Option<&TableDef>,
        expr: &Expr,
        row: &RowMap,
        params: &Params,
        allow_scan: bool,
        mut cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<Option<bool>, HpqlError> {
        match expr {
            Expr::Binary {
                left,
                op: BinOp::And,
                right,
            } => {
                // Evaluate local (subquery-free) conjuncts before subqueries so rows
                // rejected by cheap column checks skip correlated subquery execution.
                let (first, second) = if expr_has_subquery(left) && !expr_has_subquery(right) {
                    (right.as_ref(), left.as_ref())
                } else {
                    (left.as_ref(), right.as_ref())
                };
                let l = self.eval_filter_3vl(
                    session,
                    tbl,
                    first,
                    row,
                    params,
                    allow_scan,
                    cache.as_deref_mut(),
                    ctes,
                )?;
                if l == Some(false) {
                    return Ok(Some(false));
                }
                let r = self
                    .eval_filter_3vl(session, tbl, second, row, params, allow_scan, cache, ctes)?;
                Ok(match (l, r) {
                    (Some(true), Some(true)) => Some(true),
                    (_, Some(false)) => Some(false),
                    _ => None,
                })
            }
            Expr::Binary {
                left,
                op: BinOp::Or,
                right,
            } => {
                let l = self.eval_filter_3vl(
                    session,
                    tbl,
                    left,
                    row,
                    params,
                    allow_scan,
                    cache.as_deref_mut(),
                    ctes,
                )?;
                if l == Some(true) {
                    return Ok(Some(true));
                }
                let r = self
                    .eval_filter_3vl(session, tbl, right, row, params, allow_scan, cache, ctes)?;
                Ok(match (l, r) {
                    (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                })
            }
            Expr::Not(inner) => Ok(self
                .eval_filter_3vl(session, tbl, inner, row, params, allow_scan, cache, ctes)?
                .map(|b| !b)),
            Expr::IsNull {
                expr: inner,
                negated,
            } if expr_has_subquery(inner) => {
                let v = self.eval_expr_with_subquery_and_ctes(
                    session, inner, row, params, allow_scan, cache, ctes,
                )?;
                let is_null = matches!(v, Value::Null);
                Ok(Some(if *negated { !is_null } else { is_null }))
            }
            Expr::Exists { relation, filter } => {
                let Some(tbl) = tbl else {
                    return Err(HpqlError::Syntax {
                        offset: 0,
                        message: "relation EXISTS requires a physical table".to_owned(),
                    });
                };
                self.eval_exists_relation(session, tbl, row, relation, filter.as_deref(), params)
            }
            Expr::InSubquery {
                expr: lhs_expr,
                subquery,
                negated,
            } => self.eval_in_subquery_3vl(
                session, lhs_expr, subquery, *negated, row, params, allow_scan, cache, ctes,
            ),
            Expr::ExistsSubquery { subquery, negated } => self.eval_exists_subquery(
                session, subquery, *negated, row, params, allow_scan, cache, ctes,
            ),
            Expr::Binary { left, op, right }
                if expr_has_subquery(left) || expr_has_subquery(right) =>
            {
                let val = eval_binary_with(left, *op, right, &mut |e| {
                    self.eval_expr_with_subquery_and_ctes(
                        session,
                        e,
                        row,
                        params,
                        allow_scan,
                        cache.as_deref_mut(),
                        ctes,
                    )
                })?;
                Ok(as_tribool(&val))
            }
            _ if expr_has_subquery(expr) => {
                Ok(as_tribool(&self.eval_expr_with_subquery_and_ctes(
                    session, expr, row, params, allow_scan, cache, ctes,
                )?))
            }
            _ => Ok(as_tribool(&eval_expr(expr, Some(row), params)?)),
        }
    }

    fn eval_exists_relation(
        &self,
        session: &Session,
        tbl: &TableDef,
        row: &RowMap,
        relation: &str,
        filter: Option<&Expr>,
        params: &Params,
    ) -> Result<Option<bool>, HpqlError> {
        let (_, child_rows) = self.resolve_fk_children(session, tbl, row, relation)?;
        for child in &child_rows {
            let ok = match filter {
                Some(f) => is_truthy(&eval_expr(f, Some(child), params)?),
                None => true,
            };
            if ok {
                return Ok(Some(true));
            }
        }
        Ok(Some(false))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_exists_subquery(
        &self,
        session: &Session,
        subquery: &GetQuery,
        negated: bool,
        row: &RowMap,
        params: &Params,
        allow_scan: bool,
        mut cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<Option<bool>, HpqlError> {
        let key = std::ptr::from_ref(subquery) as usize;
        if let Some(c) = cache.as_deref()
            && let Some(&exists) = c.exists.get(&key)
        {
            return Ok(Some(if negated { !exists } else { exists }));
        }
        let plan_arc: Option<Arc<GetQuery>> = if let Some(c) = cache.as_deref_mut() {
            c.exists_plans
                .entry(key)
                .or_insert_with(|| match subquery::exists_plan(subquery) {
                    std::borrow::Cow::Borrowed(_) => None,
                    std::borrow::Cow::Owned(q) => Some(Arc::new(q)),
                })
                .clone()
        } else {
            match subquery::exists_plan(subquery) {
                std::borrow::Cow::Borrowed(_) => None,
                std::borrow::Cow::Owned(q) => Some(Arc::new(q)),
            }
        };
        let plan: &GetQuery = plan_arc.as_deref().unwrap_or(subquery);
        let known_correlated = cache
            .as_deref()
            .is_some_and(|c| c.correlated.contains(&key));
        let cacheable = !known_correlated
            && cache.is_some()
            && subquery::is_uncorrelated(self, session, plan, ctes);
        if !cacheable
            && !known_correlated
            && let Some(c) = cache.as_deref_mut()
        {
            c.correlated.insert(key);
        }
        if !cacheable
            && let Some(c) = cache.as_deref_mut()
            && let Some(exists) = subquery::try_eval_decorrelated_exists(
                self, session, subquery, key, row, params, allow_scan, c, ctes,
            )?
        {
            return Ok(Some(if negated { !exists } else { exists }));
        }
        let outer = (!cacheable).then_some(row);
        let QueryResult::Rows { rows: sub_rows, .. } =
            self.exec_get_inner(session, plan, outer, params, allow_scan, ctes, None, false)?
        else {
            return Ok(Some(negated));
        };
        let exists = !sub_rows.is_empty();
        if cacheable && let Some(c) = cache {
            c.exists.insert(key, exists);
        }
        Ok(Some(if negated { !exists } else { exists }))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_in_subquery_3vl(
        &self,
        session: &Session,
        lhs_expr: &Expr,
        subquery: &GetQuery,
        negated: bool,
        row: &RowMap,
        params: &Params,
        allow_scan: bool,
        mut cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<Option<bool>, HpqlError> {
        let lhs = self.eval_expr_with_subquery_and_ctes(
            session,
            lhs_expr,
            row,
            params,
            allow_scan,
            cache.as_deref_mut(),
            ctes,
        )?;
        let lhs_is_col = crate::eval::expr_has_col_affinity(lhs_expr);
        let nocase = crate::eval::expr_collation(lhs_expr).unwrap_or(false);
        self.eval_in_subquery_3vl_with_lhs(
            session,
            lhs,
            InSubqueryOpts {
                lhs_is_col,
                nocase,
                negated,
            },
            subquery,
            Some(row),
            params,
            allow_scan,
            cache,
            ctes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_in_subquery_3vl_with_lhs(
        &self,
        session: &Session,
        lhs: Value,
        opts: InSubqueryOpts,
        subquery: &GetQuery,
        outer_row: Option<&RowMap>,
        params: &Params,
        allow_scan: bool,
        mut cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<Option<bool>, HpqlError> {
        let InSubqueryOpts {
            lhs_is_col,
            nocase,
            negated,
        } = opts;
        let key = std::ptr::from_ref(subquery) as usize;
        if let Some(c) = cache.as_deref()
            && let Some(cached) = c.in_sets.get(&key)
        {
            return cached.eval(lhs, lhs_is_col, nocase, negated);
        }
        let known_correlated = cache
            .as_deref()
            .is_some_and(|c| c.correlated.contains(&key));
        let cacheable = !known_correlated
            && cache.is_some()
            && subquery::is_uncorrelated(self, session, subquery, ctes);
        if !cacheable
            && !known_correlated
            && let Some(c) = cache.as_deref_mut()
        {
            c.correlated.insert(key);
        }
        if cacheable {
            let QueryResult::Rows { rows: sub_rows, .. } = self
                .exec_get_with_context(session, subquery, None, params, allow_scan, ctes, None)?
            else {
                return Ok(Some(negated));
            };
            let cached = subquery::CachedInSubquery::from_rows(sub_rows)?;
            let out = cached.eval(lhs, lhs_is_col, nocase, negated)?;
            if let Some(c) = cache {
                c.in_sets.insert(key, cached);
            }
            return Ok(out);
        }
        let QueryResult::Rows { rows: sub_rows, .. } = self
            .exec_get_with_context(session, subquery, outer_row, params, allow_scan, ctes, None)?
        else {
            return Ok(Some(negated));
        };
        if sub_rows.is_empty() {
            return Ok(Some(negated));
        }
        if matches!(lhs, Value::Null) {
            return Ok(None);
        }
        let mut saw_null = false;
        for r in &sub_rows {
            match r.values.first() {
                Some(Value::Null) | None => saw_null = true,
                Some(v) => {
                    let eq = if nocase && matches!((&lhs, v), (Value::Str(_), Value::Str(_))) {
                        crate::eval::values_equal_nocase(&lhs, v)?
                    } else {
                        crate::eval::sqlite_affinity_values_equal(&lhs, lhs_is_col, v, false)
                    };
                    if eq {
                        return Ok(Some(!negated));
                    }
                }
            }
        }
        if saw_null {
            Ok(None)
        } else {
            Ok(Some(negated))
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn eval_expr_with_subquery_and_ctes(
        &self,
        session: &Session,
        expr: &Expr,
        row: &RowMap,
        params: &Params,
        allow_scan: bool,
        cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<Value, HpqlError> {
        let mut cache = cache;
        match expr {
            Expr::FuncCall {
                name,
                distinct,
                args,
            } if name.eq_ignore_ascii_case("coalesce") || name.eq_ignore_ascii_case("ifnull") => {
                let _ = distinct;
                first_non_null(args, |e| {
                    self.eval_expr_with_subquery_and_ctes(
                        session,
                        e,
                        row,
                        params,
                        allow_scan,
                        cache.as_deref_mut(),
                        ctes,
                    )
                })
            }
            Expr::FuncCall {
                name,
                distinct: false,
                args,
            } if (name.eq_ignore_ascii_case("iif") || name.eq_ignore_ascii_case("if"))
                && args.len() == 3 =>
            {
                let cond = self
                    .eval_filter_3vl(
                        session,
                        None,
                        &args[0],
                        row,
                        params,
                        allow_scan,
                        cache.as_deref_mut(),
                        ctes,
                    )?
                    .unwrap_or(false);
                let branch = if cond { &args[1] } else { &args[2] };
                self.eval_expr_with_subquery_and_ctes(
                    session, branch, row, params, allow_scan, cache, ctes,
                )
            }
            Expr::FuncCall {
                name,
                distinct,
                args,
            } if args.iter().any(expr_has_subquery) => {
                let mut local_params = params.clone();
                let mut rewritten_args = Vec::with_capacity(args.len());
                for (i, arg) in args.iter().enumerate() {
                    if expr_has_subquery(arg) {
                        let v = self.eval_expr_with_subquery_and_ctes(
                            session,
                            arg,
                            row,
                            params,
                            allow_scan,
                            cache.as_deref_mut(),
                            ctes,
                        )?;
                        let pname = format!("__hpql_subq_arg_{i}");
                        local_params.insert(pname.clone(), v);
                        rewritten_args.push(Expr::Param(pname));
                    } else {
                        rewritten_args.push(arg.clone());
                    }
                }
                let rewritten = Expr::FuncCall {
                    name: name.clone(),
                    distinct: *distinct,
                    args: rewritten_args,
                };
                eval_expr(&rewritten, Some(row), &local_params)
            }
            Expr::Case {
                branches,
                else_expr,
            } if expr_has_subquery(expr) => {
                for (cond, result) in branches {
                    if self
                        .eval_filter_3vl(
                            session,
                            None,
                            cond,
                            row,
                            params,
                            allow_scan,
                            cache.as_deref_mut(),
                            ctes,
                        )?
                        .unwrap_or(false)
                    {
                        return self.eval_expr_with_subquery_and_ctes(
                            session, result, row, params, allow_scan, cache, ctes,
                        );
                    }
                }
                match else_expr {
                    Some(fallback) => self.eval_expr_with_subquery_and_ctes(
                        session, fallback, row, params, allow_scan, cache, ctes,
                    ),
                    None => Ok(Value::Null),
                }
            }
            Expr::Not(inner) if expr_has_subquery(inner) => Ok(
                match self
                    .eval_filter_3vl(session, None, inner, row, params, allow_scan, cache, ctes)?
                {
                    Some(b) => Value::Bool(!b),
                    None => Value::Null,
                },
            ),
            Expr::Collate { expr: inner, .. } if expr_has_subquery(inner) => self
                .eval_expr_with_subquery_and_ctes(
                    session, inner, row, params, allow_scan, cache, ctes,
                ),
            Expr::InList {
                expr: lhs_expr,
                list,
                negated,
            } if expr_has_subquery(expr) => {
                let nocase = matches!(lhs_expr.as_ref(), Expr::Collate { nocase: true, .. });
                let lhs_is_col = crate::eval::expr_has_col_affinity(lhs_expr);
                let lhs = self.eval_expr_with_subquery_and_ctes(
                    session,
                    lhs_expr,
                    row,
                    params,
                    allow_scan,
                    cache.as_deref_mut(),
                    ctes,
                )?;
                crate::eval::eval_in_list_collated(
                    &lhs,
                    lhs_is_col,
                    list,
                    *negated,
                    nocase,
                    &mut |item| {
                        self.eval_expr_with_subquery_and_ctes(
                            session,
                            item,
                            row,
                            params,
                            allow_scan,
                            cache.as_deref_mut(),
                            ctes,
                        )
                    },
                )
            }
            Expr::IsNull {
                expr: inner,
                negated,
            } if expr_has_subquery(inner) => {
                let v = self.eval_expr_with_subquery_and_ctes(
                    session, inner, row, params, allow_scan, cache, ctes,
                )?;
                let is_null = matches!(v, Value::Null);
                Ok(Value::Bool(if *negated { !is_null } else { is_null }))
            }
            Expr::ExistsSubquery { subquery, negated } => Ok(
                match self.eval_exists_subquery(
                    session, subquery, *negated, row, params, allow_scan, cache, ctes,
                )? {
                    Some(b) => Value::Bool(b),
                    None => Value::Null,
                },
            ),
            Expr::InSubquery {
                expr: lhs_expr,
                subquery,
                negated,
            } => Ok(
                match self.eval_in_subquery_3vl(
                    session, lhs_expr, subquery, *negated, row, params, allow_scan, cache, ctes,
                )? {
                    Some(b) => Value::Bool(b),
                    None => Value::Null,
                },
            ),
            Expr::Binary { left, op, right } => eval_binary_with(left, *op, right, &mut |e| {
                self.eval_expr_with_subquery_and_ctes(
                    session,
                    e,
                    row,
                    params,
                    allow_scan,
                    cache.as_deref_mut(),
                    ctes,
                )
            }),
            Expr::ScalarSubquery(sub) => {
                let key = std::ptr::from_ref(sub.as_ref()) as usize;
                if let Some(c) = cache.as_deref()
                    && let Some(val) = c.scalars.get(&key)
                {
                    charge(heap_bytes(val), 1)?;
                    return Ok(val.clone());
                }
                let known_correlated = cache
                    .as_deref()
                    .is_some_and(|c| c.correlated.contains(&key));
                let cacheable = !known_correlated
                    && cache.is_some()
                    && subquery::is_uncorrelated(self, session, sub, ctes);
                if !cacheable
                    && !known_correlated
                    && let Some(c) = cache.as_deref_mut()
                {
                    c.correlated.insert(key);
                }
                if !cacheable
                    && let Some(c) = cache.as_deref_mut()
                    && let Some(val) = subquery::try_eval_decorrelated_scalar_agg(
                        self, session, sub, key, row, params, allow_scan, c, ctes,
                    )?
                {
                    return Ok(val);
                }
                let outer = (!cacheable).then_some(row);
                let QueryResult::Rows {
                    columns, mut rows, ..
                } = self
                    .exec_get_with_context(session, sub, outer, params, allow_scan, ctes, None)?
                else {
                    return Ok(Value::Null);
                };
                if columns.len() != 1 || rows.len() > 1 {
                    return Err(HpqlError::Syntax {
                        offset: 0,
                        message: "scalar subquery requires one column and at most one row".into(),
                    });
                }
                let val = rows
                    .pop()
                    .and_then(|mut r| r.values.pop())
                    .unwrap_or(Value::Null);
                if cacheable && let Some(c) = cache {
                    c.scalars.insert(key, val.clone());
                }
                Ok(val)
            }
            _ => eval_expr(expr, Some(row), params),
        }
    }

    fn resolve_fk_children(
        &self,
        session: &Session,
        parent_tbl: &TableDef,
        parent_row: &RowMap,
        relation: &str,
    ) -> Result<(Arc<TableDef>, Vec<RowMap>), HpqlError> {
        let db = &session.database;
        let (target, column, value) = if let Some(pcat) = session.pending_catalog() {
            let link = pcat
                .relation(db, &parent_tbl.name, relation)
                .ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "unknown relation `{relation}` on `{}`",
                        parent_tbl.name
                    ))
                })?;
            (
                link.target.to_owned(),
                link.target_column.to_owned(),
                parent_row.get(link.source_column),
            )
        } else {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let link = cat
                .relation(db, &parent_tbl.name, relation)
                .ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "unknown relation `{relation}` on `{}`",
                        parent_tbl.name
                    ))
                })?;
            (
                link.target.to_owned(),
                link.target_column.to_owned(),
                parent_row.get(link.source_column),
            )
        };
        let table = self.session_table(session, db, &target)?;
        let rows = match value {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => join::children(session.view(self), db, &table, &column, v)?
                .into_iter()
                .filter(|r| r.get(&column).is_some_and(|other| values_equal(other, v)))
                .collect(),
        };
        Ok((table, rows))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn project_rows(
        &self,
        session: &Session,
        tbl: &TableDef,
        alias: Option<&str>,
        joined_schemas: &[JoinedSchema],
        rows: &[RowMap],
        select: &[SelectItem],
        use_cached_select_aliases: bool,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<(Vec<String>, Vec<Row>), HpqlError> {
        let base_qual = alias.unwrap_or(&tbl.name);
        let columns = select_column_names(tbl, alias, joined_schemas, select)?;
        charge(
            rows.len()
                .saturating_mul(24 + columns.len() * size_of::<Value>()),
            rows.len().saturating_mul(columns.len()),
        )?;
        let cached_keys: Vec<Option<String>> = if use_cached_select_aliases {
            select
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    matches!(item, SelectItem::Expr { alias: Some(_), .. })
                        .then(|| format!("\0sel:{i}"))
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut prefetched_nested: Vec<Option<PrefetchedNested>> = if rows.len() > 1 {
            select
                .iter()
                .map(|item| match item {
                    SelectItem::Nested(nested) => self
                        .prefetch_nested_select(session, tbl, rows, nested, params)
                        .map(Some),
                    _ => Ok(None),
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        let mut sub_cache = subquery::SubqueryCache::default();
        let mut out_rows = Vec::with_capacity(rows.len());

        for r in rows {
            let mut vals = Vec::with_capacity(columns.len());
            for (idx, item) in select.iter().enumerate() {
                match item {
                    SelectItem::Star => {
                        for col in tbl.columns.iter().filter(|c| !c.hidden) {
                            let v = r
                                .get(&format!("{base_qual}.{}", col.name))
                                .or_else(|| r.get(&col.name))
                                .cloned()
                                .unwrap_or(Value::Null);
                            charge(heap_bytes(&v), 0)?;
                            vals.push(v);
                        }
                        for joined in joined_schemas {
                            for col in &joined.columns {
                                let v = r
                                    .get(&format!("{}.{col}", joined.qualifier))
                                    .cloned()
                                    .unwrap_or(Value::Null);
                                charge(heap_bytes(&v), 0)?;
                                vals.push(v);
                            }
                        }
                    }
                    SelectItem::TableStar(qual) => {
                        if let Some(joined) = joined_schemas.iter().find(|j| {
                            j.qualifier == *qual || j.unaliased_table.as_deref() == Some(qual)
                        }) {
                            for col in &joined.columns {
                                let v = r
                                    .get(&format!("{}.{col}", joined.qualifier))
                                    .cloned()
                                    .unwrap_or(Value::Null);
                                charge(heap_bytes(&v), 0)?;
                                vals.push(v);
                            }
                        } else if qual == base_qual || (alias.is_none() && qual == &tbl.name) {
                            for col in tbl.columns.iter().filter(|c| !c.hidden) {
                                let v = r
                                    .get(&format!("{base_qual}.{}", col.name))
                                    .or_else(|| r.get(&col.name))
                                    .cloned()
                                    .unwrap_or(Value::Null);
                                charge(heap_bytes(&v), 0)?;
                                vals.push(v);
                            }
                        } else {
                            return Err(HpqlError::Storage(format!(
                                "unknown table or alias `{qual}` in `{qual}.*`"
                            )));
                        }
                    }
                    SelectItem::Expr { expr, .. } => {
                        let val = if let Some(Some(ckey)) = cached_keys.get(idx)
                            && let Some(cached) = r.get(ckey)
                        {
                            cached.clone()
                        } else if expr_has_subquery(expr) {
                            self.eval_expr_with_subquery_and_ctes(
                                session,
                                expr,
                                r,
                                params,
                                allow_scan,
                                Some(&mut sub_cache),
                                ctes,
                            )?
                        } else {
                            eval_expr(expr, Some(r), params)?
                        };
                        vals.push(val);
                    }
                    SelectItem::Nested(nested) => {
                        let nested_rows = if let Some(Some(pref)) = prefetched_nested.get_mut(idx) {
                            let children = take_nested_children(pref, r)?;
                            self.finish_nested(
                                session,
                                &pref.child_tbl,
                                children,
                                nested,
                                params,
                                true,
                            )?
                        } else {
                            self.exec_nested(session, tbl, r, nested, params)?
                        };
                        vals.push(Value::NestedRows(nested_rows));
                    }
                }
            }
            out_rows.push(Row { values: vals });
        }

        Ok((columns, out_rows))
    }

    fn prefetch_nested_select(
        &self,
        session: &Session,
        parent_tbl: &TableDef,
        parent_rows: &[RowMap],
        nested: &NestedSelect,
        params: &Params,
    ) -> Result<PrefetchedNested, HpqlError> {
        let db = &session.database;
        let (target, target_col, source_col) = if let Some(pcat) = session.pending_catalog() {
            let link = pcat
                .relation(db, &parent_tbl.name, &nested.relation)
                .ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "unknown relation `{}` on `{}`",
                        nested.relation, parent_tbl.name
                    ))
                })?;
            (
                link.target.to_owned(),
                link.target_column.to_owned(),
                link.source_column.to_owned(),
            )
        } else {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
            let link = cat
                .relation(db, &parent_tbl.name, &nested.relation)
                .ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "unknown relation `{}` on `{}`",
                        nested.relation, parent_tbl.name
                    ))
                })?;
            (
                link.target.to_owned(),
                link.target_column.to_owned(),
                link.source_column.to_owned(),
            )
        };
        let child_tbl = self.session_table(session, db, &target)?;
        let parent_vals: Vec<&Value> = parent_rows
            .iter()
            .filter_map(|r| r.get(&source_col))
            .filter(|v| !matches!(v, Value::Null))
            .collect();
        let mut all_children = join::children_batch(
            session.view(self),
            db,
            &child_tbl,
            &target_col,
            &parent_vals,
        )?;
        if let Some(filter) = &nested.filter {
            let mut kept = 0;
            for i in 0..all_children.len() {
                if is_truthy(&eval_expr(filter, Some(&all_children[i]), params)?) {
                    if i != kept {
                        all_children.swap(kept, i);
                    }
                    kept += 1;
                }
            }
            all_children.truncate(kept);
        }
        let buckets = build_nested_buckets(&parent_vals, all_children, &target_col)?;
        Ok(PrefetchedNested {
            child_tbl,
            source_col,
            target_col,
            buckets,
        })
    }

    fn exec_nested(
        &self,
        session: &Session,
        parent_tbl: &TableDef,
        parent_row: &RowMap,
        nested: &NestedSelect,
        params: &Params,
    ) -> Result<Vec<Row>, HpqlError> {
        let (child_tbl, children) =
            self.resolve_fk_children(session, parent_tbl, parent_row, &nested.relation)?;
        self.finish_nested(session, &child_tbl, children, nested, params, false)
    }

    fn finish_nested(
        &self,
        session: &Session,
        child_tbl: &TableDef,
        mut children: Vec<RowMap>,
        nested: &NestedSelect,
        params: &Params,
        filtered: bool,
    ) -> Result<Vec<Row>, HpqlError> {
        if !filtered && let Some(filter) = &nested.filter {
            let mut kept = 0;
            for i in 0..children.len() {
                if is_truthy(&eval_expr(filter, Some(&children[i]), params)?) {
                    if i != kept {
                        children.swap(kept, i);
                    }
                    kept += 1;
                }
            }
            children.truncate(kept);
        }
        sort_rows(&mut children, &nested.order_by, params)?;
        if let Some(limit) = nested.limit {
            children.truncate(limit);
        }

        let (_, projected) = self.project_rows(
            session,
            child_tbl,
            None,
            &[],
            &children,
            &nested.items,
            false,
            params,
            !session.strict_indexes,
            &CteEnv::new(),
        )?;
        Ok(projected)
    }

    // --- UPDATE ---

    fn verify_unique_indexes_for_row(
        view: &dyn ReadView,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
        pk_bytes: &[u8],
    ) -> Result<(), HpqlError> {
        for idx in Self::all_indexes(tbl).into_iter().filter(|i| i.unique) {
            if !Self::index_matches_row_map(&idx, row)? {
                continue;
            }
            let new_key_vals = Self::eval_index_key_values(&idx, row)?;
            if new_key_vals.iter().any(|v| matches!(v, Value::Null)) {
                continue;
            }
            let prefix = Self::encode_index_key(&idx, row, &[])?;
            let name = Self::idx_table_name(db, &tbl.name, &idx.name);
            for (_, existing_raw_val) in view.scan_prefix(&name, &prefix)? {
                let existing_pk = hpql_storage::index_value_pk(&existing_raw_val);
                if existing_pk != pk_bytes
                    && let Some(existing) = Self::fetch_row_by_pk_bytes(view, db, tbl, existing_pk)?
                {
                    let existing_key_vals = Self::eval_index_key_values(&idx, &existing)?;
                    if new_key_vals
                        .iter()
                        .zip(&existing_key_vals)
                        .all(|(a, b)| values_equal(a, b))
                    {
                        return Err(HpqlError::Storage(format!(
                            "unique key conflict on table `{}`",
                            tbl.name
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn exec_update(
        &self,
        session: &mut Session,
        q: &UpdateQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        type PlannedUpdate = (RowMap, Option<(Vec<(String, Value)>, Option<i64>)>);
        let tbl = self.session_table(session, &session.database, &q.table)?;
        let _ = Self::pk_cols(&tbl)?;
        if session.sqlite_mode {
            validate_sqlite_dml_columns(
                &tbl,
                q.alias.as_deref(),
                &q.filter,
                &q.assignments,
                &q.returning,
            )?;
        }
        let ctes = if q.ctes.is_empty() {
            CteEnv::new()
        } else {
            self.eval_ctes(
                session,
                q.with_recursive,
                &q.ctes,
                None,
                params,
                q.allow_scan,
                &CteEnv::new(),
            )?
        };
        let mut effective_q = std::borrow::Cow::Borrowed(q);
        if tbl.columns.iter().any(|c| c.collate_nocase) {
            let specs = collect_single_table_nocase_specs(&tbl, q.alias.as_deref());
            let mut rewritten = q.clone();
            rewritten.filter = tag_nocase_expr(&q.filter, &specs);
            effective_q = std::borrow::Cow::Owned(rewritten);
        }
        let mut effective_params = std::borrow::Cow::Borrowed(params);
        let mut always_false = false;
        if expr_has_subquery(&effective_q.filter)
            && let Some(pushed) = self.push_uncorrelated_in_subqueries(
                session,
                &tbl,
                effective_q.alias.as_deref(),
                &effective_q.filter,
                params,
                effective_q.allow_scan,
                &ctes,
                false,
            )?
        {
            always_false = pushed.always_false;
            let mut rewritten = effective_q.into_owned();
            rewritten.filter = pushed.filter;
            effective_q = std::borrow::Cow::Owned(rewritten);
            if let Some(lp) = pushed.params {
                effective_params = std::borrow::Cow::Owned(lp);
            }
        }
        let q = effective_q.as_ref();
        let params = effective_params.as_ref();
        let mut plan = Self::relational_access(
            &tbl,
            None,
            Some(&q.filter),
            None,
            q.alias.as_deref(),
            q.allow_scan || always_false,
            session.strict_indexes,
            params,
        )?;
        if always_false {
            plan = AccessPlan::PkMultiLookup {
                key_vals: Vec::new(),
            };
        }
        if q.ctes.is_empty()
            && q.alias.is_none()
            && q.conflict_policy.is_none()
            && !session.has_pending_catalog()
            && let Some(fast) = self.try_exec_fast_update(session, &tbl, q, &plan, params)?
        {
            return Ok(fast);
        }
        let candidates = self.fetch_candidates(session, &tbl, &plan, None, true, params)?;

        let mut updated_rows = Vec::new();
        let mut immediate_cols: Option<Vec<String>> = None;
        let mut immediate_rows: Vec<Row> = Vec::new();
        let mut last_insert_id = None;
        let mut affected = 0;
        let caller = self.session_user_snapshot(session)?;
        let incoming_fks = if candidates.is_empty() {
            HashMap::new()
        } else {
            self.incoming_fks_map_for_session(session, &session.database)?
        };
        let filter_has_subq = expr_has_subquery(&q.filter);
        let assign_has_subq = q.assignments.iter().any(|(_, e)| expr_has_subquery(e));
        let need_int_pk_rowid =
            tbl.hidden_rowid_col().is_none() && tbl.rowid_column_name().is_some();

        // Phase 1: Evaluate WHERE against the pre-mutation snapshot (sharing a SubqueryCache)
        // before applying any row writes, preventing UPDATE Halloween anomalies on self-referencing
        // subqueries (e.g. `WHERE id = (SELECT id FROM same_table ... LIMIT 1)`).
        let matched_rows: Vec<RowMap> = if filter_has_subq || q.alias.is_some() {
            let mut sub_cache = subquery::SubqueryCache::default();
            let mut kept = Vec::new();
            for old in candidates {
                let mut eval_row = old.clone();
                if need_int_pk_rowid {
                    attach_rowid_alias(&tbl, &mut eval_row);
                }
                qualify_base_rows(
                    std::slice::from_mut(&mut eval_row),
                    &tbl.name,
                    q.alias.as_deref(),
                    None,
                )?;
                if self.eval_filter_with_ctes(
                    session,
                    &tbl,
                    &q.filter,
                    &eval_row,
                    params,
                    q.allow_scan,
                    filter_has_subq.then_some(&mut sub_cache),
                    &ctes,
                )? {
                    kept.push(old);
                }
            }
            kept
        } else {
            let mut kept = Vec::new();
            for old in candidates {
                let matched = if need_int_pk_rowid {
                    let mut eval_row = old.clone();
                    attach_rowid_alias(&tbl, &mut eval_row);
                    self.eval_filter_with_ctes(
                        session,
                        &tbl,
                        &q.filter,
                        &eval_row,
                        params,
                        q.allow_scan,
                        None,
                        &ctes,
                    )?
                } else {
                    self.eval_filter_with_ctes(
                        session,
                        &tbl,
                        &q.filter,
                        &old,
                        params,
                        q.allow_scan,
                        None,
                        &ctes,
                    )?
                };
                if matched {
                    kept.push(old);
                }
            }
            kept
        };

        // Pre-compute SET assignment values when any assignment contains a subquery so
        // self-referencing SET subqueries observe the pre-mutation snapshot (Halloween-safe),
        // while deferring CHECK constraints and allowing rebasing onto live trigger/FK edits.
        let updates_iter: Vec<PlannedUpdate> = if assign_has_subq {
            let mut planned = Vec::with_capacity(matched_rows.len());
            for old in matched_rows {
                let (_, assigned_pairs, assigned_id) =
                    self.compute_update_assignments(session, &tbl, &old, q, params, &ctes)?;
                planned.push((old, Some((assigned_pairs, assigned_id))));
            }
            planned
        } else {
            matched_rows.into_iter().map(|old| (old, None)).collect()
        };

        let db = session.database.clone();
        let has_unique = Self::all_indexes(&tbl).iter().any(|i| i.unique);
        let defer_unique = updates_iter.len() > 1
            && has_unique
            && matches!(
                q.conflict_policy,
                None | Some(ConflictPolicy::Abort | ConflictPolicy::Rollback)
            );
        let mut deferred_unique_pks: Vec<Vec<u8>> = Vec::new();
        let updated_cols: Vec<String> = q.assignments.iter().map(|(c, _)| c.clone()).collect();
        let returning_immediate = !q.returning.is_empty()
            && (!tbl.triggers.is_empty()
                || q.returning.iter().any(
                    |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
                ));

        for (orig_old, precomputed) in updates_iter {
            let pk_bytes = Self::encode_pk_from_row(&tbl, &orig_old)?;
            let row_sp = if q.conflict_policy == Some(ConflictPolicy::Ignore) {
                let name = format!("__hpql_upd_ign_{}", session.internal_sp_seq);
                session.internal_sp_seq = session.internal_sp_seq.wrapping_add(1);
                self.savepoint_internal_tx_session(session, &name)?;
                Some(name)
            } else {
                None
            };
            let step_res: Result<bool, HpqlError> = (|| {
                // Re-fetch live row in case an earlier row's trigger or self-referencing FK
                // cascade already deleted or modified it.
                let Some(current_old) =
                    Self::fetch_row_by_pk_bytes(session.view(self), &db, &tbl, &pk_bytes)?
                else {
                    return Ok(false);
                };
                let (mut new_row, assigned_id) = if let Some((pairs, aid)) = precomputed {
                    let mut nr = current_old.clone();
                    for (col, val) in pairs {
                        nr.insert(col, val);
                    }
                    if tbl.has_generated_columns() {
                        materialize_generated_columns(&tbl, &mut nr)?;
                    }
                    (nr, aid)
                } else {
                    let (nr, _, aid) = self.compute_update_assignments(
                        session,
                        &tbl,
                        &current_old,
                        q,
                        params,
                        &ctes,
                    )?;
                    (nr, aid)
                };
                let live_old = if tbl.triggers.is_empty() {
                    current_old
                } else {
                    if self.fire_triggers(
                        session,
                        &tbl,
                        hpql_core::TriggerTiming::Before,
                        &trigger::FiredEvent::Update {
                            updated_cols: &updated_cols,
                        },
                        Some(&current_old),
                        Some(&new_row),
                        Some(&pk_bytes),
                    )? == trigger::TriggerOutcome::Ignore
                    {
                        return Ok(false);
                    }
                    // Re-fetch live row AFTER BEFORE UPDATE triggers: never resurrect deleted rows
                    // and never diff indexes against stale pre-trigger column values.
                    let Some(live_old) =
                        Self::fetch_row_by_pk_bytes(session.view(self), &db, &tbl, &pk_bytes)?
                    else {
                        return Ok(false);
                    };
                    if live_old != current_old {
                        let mut rebased = live_old.clone();
                        for col in &updated_cols {
                            if let Some(v) = new_row.get(col) {
                                rebased.insert(col.clone(), v.clone());
                            }
                        }
                        if tbl.has_generated_columns() {
                            materialize_generated_columns(&tbl, &mut rebased)?;
                        }
                        new_row = rebased;
                    }
                    live_old
                };
                if tbl.has_check_constraints() {
                    verify_check_constraints(&tbl, &new_row)?;
                }
                self.verify_foreign_keys_in_cat_filtered(
                    session.view(self),
                    session.pending_catalog(),
                    &db,
                    &tbl,
                    &new_row,
                    Some((&live_old, &updated_cols)),
                )?;
                if q.conflict_policy == Some(ConflictPolicy::Replace) {
                    let conflicts = Self::find_all_conflicts(
                        session.view(self),
                        &db,
                        &tbl,
                        &new_row,
                        None,
                        Some(&pk_bytes),
                    )?;
                    for conflict in conflicts {
                        let Some(live_c) = Self::fetch_row_by_pk_bytes(
                            session.view(self),
                            &db,
                            &tbl,
                            &conflict.pk_bytes,
                        )?
                        else {
                            continue;
                        };
                        if session.recursive_triggers
                            && !tbl.triggers.is_empty()
                            && self.fire_triggers(
                                session,
                                &tbl,
                                hpql_core::TriggerTiming::Before,
                                &trigger::FiredEvent::Delete,
                                Some(&live_c),
                                None,
                                Some(&conflict.pk_bytes),
                            )? == trigger::TriggerOutcome::Ignore
                        {
                            continue;
                        }
                        let Some(live_after) = Self::fetch_row_by_pk_bytes(
                            session.view(self),
                            &db,
                            &tbl,
                            &conflict.pk_bytes,
                        )?
                        else {
                            continue;
                        };
                        let fk_changes = self.delete_row_with_fk(
                            &db,
                            &tbl,
                            &live_after,
                            session.writer()?,
                            caller.as_ref(),
                            &incoming_fks,
                            0,
                        )?;
                        session.total_changes = session.total_changes.saturating_add(fk_changes);
                        if session.recursive_triggers && !tbl.triggers.is_empty() {
                            let _ = self.fire_triggers(
                                session,
                                &tbl,
                                hpql_core::TriggerTiming::After,
                                &trigger::FiredEvent::Delete,
                                Some(&live_after),
                                None,
                                Some(&conflict.pk_bytes),
                            )?;
                        }
                    }
                }
                Self::write_row_with_indexes_opts(
                    &db,
                    &tbl,
                    &pk_bytes,
                    &new_row,
                    Some(&live_old),
                    session.writer()?,
                    !defer_unique,
                )?;
                if defer_unique {
                    deferred_unique_pks.push(pk_bytes.clone());
                }
                let fk_changes = self.propagate_fk_updates(
                    &db,
                    &tbl,
                    &live_old,
                    &new_row,
                    session.writer()?,
                    caller.as_ref(),
                    &incoming_fks,
                    0,
                )?;
                session.total_changes = session.total_changes.saturating_add(fk_changes);
                last_insert_id = assigned_id.or(last_insert_id);
                if returning_immediate {
                    let (cols, prow) = self.project_single_returning_row(
                        session,
                        &tbl,
                        q.alias.as_deref(),
                        &new_row,
                        &q.returning,
                        params,
                        q.allow_scan || !session.strict_indexes,
                        &ctes,
                    )?;
                    if immediate_cols.is_none() {
                        immediate_cols = Some(cols);
                    }
                    immediate_rows.push(prow);
                } else if !q.returning.is_empty() {
                    charge(row_bytes(&new_row), 1)?;
                    updated_rows.push(new_row.clone());
                }
                if !tbl.triggers.is_empty() {
                    let _ = self.fire_triggers(
                        session,
                        &tbl,
                        hpql_core::TriggerTiming::After,
                        &trigger::FiredEvent::Update {
                            updated_cols: &updated_cols,
                        },
                        Some(&live_old),
                        Some(&new_row),
                        Some(&pk_bytes),
                    )?;
                }
                affected += 1;
                Ok(true)
            })();
            match step_res {
                Ok(_) => {
                    if let Some(sp) = row_sp {
                        let _ = self.release_savepoint_tx_session(session, &sp);
                    }
                }
                Err(e) if row_sp.is_some() && Self::is_constraint_error(&e) => {
                    if let Some(sp) = row_sp {
                        let _ = self.rollback_to_savepoint_tx_session(session, &sp);
                        let _ = self.release_savepoint_tx_session(session, &sp);
                    }
                }
                Err(e) => {
                    if let Some(sp) = row_sp {
                        let _ = self.release_savepoint_tx_session(session, &sp);
                    }
                    return Err(Self::apply_conflict_policy_err(q.conflict_policy, e));
                }
            }
        }

        if defer_unique {
            let view = session.view(self);
            for pk in &deferred_unique_pks {
                if let Some(live) = Self::fetch_row_by_pk_bytes(view, &db, &tbl, pk)? {
                    Self::verify_unique_indexes_for_row(view, &db, &tbl, &live, pk)
                        .map_err(|e| Self::apply_conflict_policy_err(q.conflict_policy, e))?;
                }
            }
        }

        if q.returning.is_empty() {
            Ok(QueryResult::Rows {
                columns: Vec::new(),
                rows: Vec::new(),
                next_cursor: None,
                affected,
                last_insert_id,
            })
        } else if returning_immediate {
            Ok(QueryResult::Rows {
                columns: immediate_cols.unwrap_or_default(),
                rows: immediate_rows,
                next_cursor: None,
                affected,
                last_insert_id,
            })
        } else {
            if need_int_pk_rowid {
                for r in &mut updated_rows {
                    attach_rowid_alias(&tbl, r);
                }
            }
            if q.alias.is_some()
                || q.returning.iter().any(
                    |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
                )
            {
                qualify_base_rows(&mut updated_rows, &tbl.name, q.alias.as_deref(), None)?;
            }
            let (columns, projected) = self.project_rows(
                session,
                &tbl,
                q.alias.as_deref(),
                &[],
                &updated_rows,
                &q.returning,
                false,
                params,
                q.allow_scan || !session.strict_indexes,
                &ctes,
            )?;
            Ok(QueryResult::Rows {
                columns,
                rows: projected,
                next_cursor: None,
                affected,
                last_insert_id,
            })
        }
    }

    #[allow(clippy::type_complexity)]
    fn compute_update_assignments(
        &self,
        session: &Session,
        tbl: &TableDef,
        old: &RowMap,
        q: &UpdateQuery,
        params: &Params,
        ctes: &CteEnv,
    ) -> Result<(RowMap, Vec<(String, Value)>, Option<i64>), HpqlError> {
        let need_int_pk_rowid =
            tbl.hidden_rowid_col().is_none() && tbl.rowid_column_name().is_some();
        let any_subq = q.assignments.iter().any(|(_, e)| expr_has_subquery(e));
        let eval_old_owned = if q.alias.is_some() || need_int_pk_rowid || any_subq {
            charge(row_bytes(old), 1)?;
            let mut qualified = old.clone();
            if need_int_pk_rowid {
                attach_rowid_alias(tbl, &mut qualified);
            }
            qualify_base_rows(
                std::slice::from_mut(&mut qualified),
                &tbl.name,
                q.alias.as_deref(),
                None,
            )?;
            Some(qualified)
        } else {
            None
        };
        let eval_old = eval_old_owned.as_ref().unwrap_or(old);

        let mut new_row = old.clone();
        let mut assigned_pairs = Vec::with_capacity(q.assignments.len());
        let mut last_insert_id = None;
        for (col_name, expr) in &q.assignments {
            let col_def = tbl
                .columns
                .iter()
                .find(|c| &c.name == col_name)
                .ok_or_else(|| {
                    let hint = hpql_core::suggest::format_did_you_mean(
                        col_name,
                        tbl.columns.iter().map(|c| c.name.as_str()),
                    );
                    HpqlError::Storage(format!("unknown column `{col_name}`{hint}"))
                })?;
            if col_def.is_generated() {
                return Err(HpqlError::Storage(format!(
                    "cannot update generated column `{}.{col_name}`",
                    tbl.name
                )));
            }
            // Standard SQL / SQLite evaluate all SET RHS expressions against the pre-update row
            // (`eval_old`) rather than observing sequential mutations from earlier SET clauses.
            let val = if let Expr::FuncCall {
                name,
                distinct: false,
                args,
            } = expr
                && name.eq_ignore_ascii_case("last_insert_id")
                && let [arg] = args.as_slice()
            {
                let id = match eval_expr(arg, Some(eval_old), params)? {
                    Value::I64(n) if n >= 0 => n,
                    Value::I32(n) if n >= 0 => i64::from(n),
                    _ => {
                        return Err(HpqlError::TypeMismatch {
                            expected: "nonnegative integer".into(),
                            actual: "invalid LAST_INSERT_ID argument".into(),
                        });
                    }
                };
                last_insert_id = Some(id);
                Value::I64(id)
            } else if expr_has_subquery(expr) {
                self.eval_expr_with_subquery_and_ctes(
                    session,
                    expr,
                    eval_old,
                    params,
                    q.allow_scan,
                    None,
                    ctes,
                )?
            } else {
                eval_expr(expr, Some(eval_old), params)?
            };
            let coerced = coerce_value(val, &col_def.col_type, col_def.nullable, &col_def.name)?;
            assigned_pairs.push((col_name.clone(), coerced.clone()));
            new_row.insert(col_name.clone(), coerced);
        }
        if tbl.has_generated_columns() {
            materialize_generated_columns(tbl, &mut new_row)?;
        }
        Ok((new_row, assigned_pairs, last_insert_id))
    }

    fn index_affected_by_cols(idx: &ResolvedPositionalIndex, set_cols: &[usize]) -> bool {
        if idx.key_references_any_col(set_cols) {
            return true;
        }
        if idx.include_cols.iter().any(|c| set_cols.contains(c)) {
            return true;
        }
        if let Some(wpreds) = &idx.where_preds
            && wpreds.iter().any(|p| p.references_any_col(set_cols))
        {
            return true;
        }
        false
    }

    fn eval_simple_assignment_expr(
        expr: &Expr,
        params: &Params,
    ) -> Result<Option<Value>, HpqlError> {
        match expr {
            Expr::Null => Ok(Some(Value::Null)),
            Expr::Bool(b) => Ok(Some(Value::Bool(*b))),
            Expr::Int(i) => Ok(Some(Value::I64(*i))),
            Expr::Float(f) => Ok(Some(Value::F64(*f))),
            Expr::Str(s) => Ok(Some(Value::Str(s.clone()))),
            Expr::Param(name) => Ok(Some(eval_expr(&Expr::Param(name.clone()), None, params)?)),
            _ => Ok(None),
        }
    }

    /// Zero-`RowMap` positional fast-path `UPDATE` for tables without foreign keys, TTL, vector
    /// indexes, change tracking, or `RETURN` projections.
    ///
    /// Decodes rows directly via positional codec, updates ONLY secondary/covering/partial/FTS
    /// indexes whose columns overlap `SET`, and stages one batch per affected table.
    #[allow(clippy::too_many_lines)]
    fn try_exec_fast_update(
        &self,
        session: &mut Session,
        tbl: &TableDef,
        q: &UpdateQuery,
        plan: &AccessPlan,
        params: &Params,
    ) -> Result<Option<QueryResult>, HpqlError> {
        if !crate::opt::fast_read_enabled()
            || q.conflict_policy.is_some()
            || !q.returning.is_empty()
            || !q.ctes.is_empty()
            || tbl.ttl_column.is_some()
            || tbl.is_composite_pk()
            || !tbl.vector_indexes.is_empty()
            || !tbl.triggers.is_empty()
            || tbl.has_generated_columns()
            || tbl.has_check_constraints()
            || expr_has_subquery(&q.filter)
            || q.assignments.iter().any(|(_, e)| expr_has_subquery(e))
        {
            return Ok(None);
        }
        if !matches!(
            plan,
            AccessPlan::PkLookup { .. } | AccessPlan::IndexScan { .. }
        ) {
            return Ok(None);
        }
        let db = session.database.clone();
        if self.live_hub.has_subscribers_for(&db, &tbl.name)
            || (self.any_change_tracked.load(Ordering::Acquire)
                && changes::is_tracked(&session.writer()?.data, &db, &tbl.name)?)
        {
            return Ok(None);
        }

        let pk_idx = tbl
            .columns
            .iter()
            .position(|c| c.primary_key)
            .ok_or_else(|| {
                HpqlError::Storage(format!("table `{}` has no primary key", tbl.name))
            })?;

        // Compile simple constant/param assignments (fall back if PK is modified or expr is complex).
        let mut set_pairs: Vec<(usize, Value)> = Vec::with_capacity(q.assignments.len());
        let mut set_col_indices: Vec<usize> = Vec::with_capacity(q.assignments.len());
        let mut set_col_names: Vec<&str> = Vec::with_capacity(q.assignments.len());
        for (col_name, expr) in &q.assignments {
            let Some(col_idx) = tbl.columns.iter().position(|c| &c.name == col_name) else {
                return Err(HpqlError::Storage(format!("unknown column `{col_name}`")));
            };
            if col_idx == pk_idx {
                return Ok(None);
            }
            let Some(raw_val) = Self::eval_simple_assignment_expr(expr, params)? else {
                return Ok(None);
            };
            let cdef = &tbl.columns[col_idx];
            let coerced = coerce_value(raw_val, &cdef.col_type, cdef.nullable, &cdef.name)?;
            set_pairs.push((col_idx, coerced));
            if !set_col_indices.contains(&col_idx) {
                set_col_indices.push(col_idx);
                set_col_names.push(cdef.name.as_str());
            }
        }
        // Only fall back to the general FK-checking path when a modified column is itself an
        // outgoing FK or is referenced by an incoming FK on another table.
        if self.any_foreign_keys.load(Ordering::Acquire)
            && (set_col_indices
                .iter()
                .any(|&ci| tbl.columns[ci].foreign_key.is_some())
                || self.has_incoming_fk_for_cols(&db, &tbl.name, &set_col_names)?)
        {
            return Ok(None);
        }

        let mut preds = Vec::new();
        if !fast_read::compile_delete_filter(tbl, &q.filter, params, &mut preds)? {
            return Ok(None);
        }

        // Resolve cached table write metadata and slice ONLY indexes/FTS overlapping `SET` columns!
        let meta = self.get_table_write_meta(&db, tbl, session.has_pending_catalog())?;
        let affected_idx_positions: Vec<usize> = meta
            .resolved_indexes
            .iter()
            .enumerate()
            .filter_map(|(i, idx)| Self::index_affected_by_cols(idx, &set_col_indices).then_some(i))
            .collect();
        let affected_fts_positions: Vec<usize> = meta
            .resolved_fts
            .iter()
            .enumerate()
            .filter_map(|(i, fidx)| {
                fidx.cols
                    .iter()
                    .any(|(c, _)| set_col_indices.contains(c))
                    .then_some(i)
            })
            .collect();
        let no_index_or_fts =
            affected_idx_positions.is_empty() && affected_fts_positions.is_empty();
        // Pre-deduplicated final values per column in `set_col_indices` order for `patch_indexed_row_into`.
        let set_final_vals: Vec<Value> = if no_index_or_fts {
            set_col_indices
                .iter()
                .map(|&ci| {
                    set_pairs
                        .iter()
                        .rev()
                        .find(|(c, _)| *c == ci)
                        .map_or(Value::Null, |(_, v)| v.clone())
                })
                .collect()
        } else {
            Vec::new()
        };

        let data_table = &meta.data_table;
        let mut data_flat = hpql_storage::FlatChangeBatch::with_capacity(1, 256);
        let mut idx_flats: Vec<hpql_storage::FlatChangeBatch> = affected_idx_positions
            .iter()
            .map(|_| hpql_storage::FlatChangeBatch::with_capacity(2, 96))
            .collect();
        let mut fts_flats: Vec<hpql_storage::FlatChangeBatch> = affected_fts_positions
            .iter()
            .map(|_| hpql_storage::FlatChangeBatch::with_capacity(8, 192))
            .collect();
        let mut batch_unique_seen: Vec<HashSet<Vec<u8>>> = affected_idx_positions
            .iter()
            .map(|_| HashSet::new())
            .collect();
        let mut touched_unique_prefixes: Vec<Vec<Vec<u8>>> =
            affected_idx_positions.iter().map(|_| Vec::new()).collect();
        let mut fts_scratch = fts::FtsDocScratch::default();
        let mut val_buf: Vec<u8> = Vec::with_capacity(256);
        let mut old_key_buf: Vec<u8> = Vec::with_capacity(64);
        let mut new_key_buf: Vec<u8> = Vec::with_capacity(64);
        let mut cov_val_buf: Vec<u8> = Vec::with_capacity(128);
        let mut affected = 0u64;

        {
            let view = session.view(self);
            let mut process_row = |pk_bytes: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
                if let Some(iv) = row_codec::IndexedRowView::parse(raw) {
                    if !fast_read::eval_delete_preds_indexed(&preds, &iv)? {
                        return Ok(true);
                    }
                    // Ultra-fast zero-decode patch path when no indexed or FTS column is modified:
                    // checks ONLY modified columns and raw-copies every untouched string/blob column!
                    if no_index_or_fts {
                        let mut any_changed = false;
                        for (&col_idx, new_v) in set_col_indices.iter().zip(&set_final_vals) {
                            if iv.decode_col(col_idx)? != *new_v {
                                any_changed = true;
                                break;
                            }
                        }
                        affected += 1;
                        if !any_changed {
                            return Ok(true);
                        }
                        row_codec::patch_indexed_row_into(
                            &iv,
                            tbl.columns.len(),
                            &set_col_indices,
                            &set_final_vals,
                            &mut val_buf,
                        )?;
                        data_flat.push_put(pk_bytes, &val_buf)?;
                        return Ok(true);
                    }
                }

                let old_vals = decode_positional_for_table(tbl, raw)?;
                if row_codec::IndexedRowView::parse(raw).is_none()
                    && !fast_read::eval_delete_preds_slice(&preds, &old_vals)?
                {
                    return Ok(true);
                }

                let mut any_changed = false;
                for (col_idx, new_v) in &set_pairs {
                    if old_vals[*col_idx] != *new_v {
                        any_changed = true;
                        break;
                    }
                }
                affected += 1;
                if !any_changed {
                    return Ok(true);
                }

                let mut new_vals = old_vals.clone();
                for (col_idx, new_v) in &set_pairs {
                    new_vals[*col_idx] = new_v.clone();
                }

                for (i_pos, &meta_idx) in affected_idx_positions.iter().enumerate() {
                    let idx = &meta.resolved_indexes[meta_idx];
                    let old_matched = idx.where_preds.as_deref().map_or(Ok(true), |wp| {
                        fast_read::eval_delete_preds_slice(wp, &old_vals)
                    })?;
                    let new_matched = idx.where_preds.as_deref().map_or(Ok(true), |wp| {
                        fast_read::eval_delete_preds_slice(wp, &new_vals)
                    })?;

                    old_key_buf.clear();
                    if old_matched {
                        let _ = idx.encode_prefix_from_slice(&old_vals, &mut old_key_buf)?;
                        old_key_buf.extend_from_slice(pk_bytes);
                    }

                    new_key_buf.clear();
                    if new_matched {
                        let new_has_null =
                            idx.encode_prefix_from_slice(&new_vals, &mut new_key_buf)?;
                        let new_prefix_len = new_key_buf.len();
                        new_key_buf.extend_from_slice(pk_bytes);

                        let key_changed = !old_matched || old_key_buf != new_key_buf;
                        if idx.unique && !new_has_null && key_changed {
                            let new_prefix = &new_key_buf[..new_prefix_len];
                            if !batch_unique_seen[i_pos].insert(new_prefix.to_vec()) {
                                return Err(HpqlError::Storage(format!(
                                    "unique constraint violation on `{}`",
                                    idx.table
                                )));
                            }
                            touched_unique_prefixes[i_pos].push(new_prefix.to_vec());
                        }
                    }

                    if old_matched && (!new_matched || old_key_buf != new_key_buf) {
                        idx_flats[i_pos].push_delete(&old_key_buf)?;
                    }
                    if new_matched {
                        if idx.include_cols.is_empty() {
                            idx_flats[i_pos].push_put(&new_key_buf, pk_bytes)?;
                        } else {
                            row_codec::encode_covering_index_value_into(
                                pk_bytes,
                                &new_vals,
                                &idx.include_cols,
                                &mut cov_val_buf,
                            )?;
                            idx_flats[i_pos].push_put(&new_key_buf, &cov_val_buf)?;
                        }
                    }
                }

                if !affected_fts_positions.is_empty()
                    && let Some(pk_val) = old_vals.get(pk_idx)
                {
                    let mut old_texts: Vec<&str> = Vec::with_capacity(4);
                    for (f_pos, &meta_fidx) in affected_fts_positions.iter().enumerate() {
                        let fidx = &meta.resolved_fts[meta_fidx];
                        old_texts.clear();
                        for &(c, _) in &fidx.cols {
                            if let Some(Value::Str(s)) = old_vals.get(c) {
                                old_texts.push(s.as_str());
                            }
                        }
                        fts_scratch.extract_delete_into_flat_changes(
                            fidx,
                            &old_texts,
                            pk_val,
                            &mut fts_flats[f_pos],
                        )?;
                        fts_scratch.extract_into_flat_changes(
                            fidx,
                            &new_vals,
                            pk_val,
                            &mut fts_flats[f_pos],
                        )?;
                    }
                }

                row_codec::encode_indexed_values_into(&new_vals, &mut val_buf)?;
                data_flat.push_put(pk_bytes, &val_buf)?;
                Ok(true)
            };

            match plan {
                AccessPlan::PkLookup { key_val } => {
                    let pk_bytes = encode_key_value(key_val);
                    let _ = view.get_with(data_table, &pk_bytes, &mut |raw| {
                        let _ = process_row(&pk_bytes, raw)?;
                        Ok(())
                    })?;
                }
                AccessPlan::IndexScan {
                    index_name,
                    prefix_vals,
                    ..
                } => {
                    let idx_tbl = Self::idx_table_name(&db, &tbl.name, index_name);
                    let idx_orders = Self::index_column_orders(tbl, index_name);
                    let prefix = Self::encode_index_prefix_vals(prefix_vals, &idx_orders);
                    view.walk_rows(
                        RowScan {
                            data: data_table,
                            index: Some((&idx_tbl, &prefix)),
                            reverse: false,
                        },
                        &mut process_row,
                    )?;
                }
                _ => return Ok(None),
            }
        }

        if !data_flat.is_empty() {
            let tx = session.writer()?;
            tx.lock_flat(&db, &tbl.name, &data_flat)?;
            tx.data.stage_table_flat(data_table.clone(), data_flat)?;
            for ((meta_idx, flat), prefixes) in affected_idx_positions
                .into_iter()
                .zip(idx_flats)
                .zip(touched_unique_prefixes)
            {
                let idx_table = &meta.resolved_indexes[meta_idx].table;
                if !flat.is_empty() {
                    tx.data.stage_table_flat(idx_table.clone(), flat)?;
                }
                for prefix in prefixes {
                    if tx.data.count_prefix(idx_table, &prefix)? > 1 {
                        return Err(HpqlError::Storage(format!(
                            "unique constraint violation on `{idx_table}`"
                        )));
                    }
                }
            }
            for (meta_fidx, flat) in affected_fts_positions.into_iter().zip(fts_flats) {
                if !flat.is_empty() {
                    tx.data
                        .stage_table_flat(meta.resolved_fts[meta_fidx].table.clone(), flat)?;
                }
            }
        }

        Ok(Some(QueryResult::Rows {
            columns: Vec::new(),
            rows: Vec::new(),
            next_cursor: None,
            affected,
            last_insert_id: None,
        }))
    }

    /// Batch positional update by primary key inside an active transaction session.
    ///
    /// Resolves schema and affected indexes once for the entire batch, decodes/encodes rows
    /// positionally with zero `RowMap`s, updates only indexes overlapping `set_cols`, and
    /// stages all operations in one `stage_table` call per affected table.
    #[allow(clippy::too_many_lines)]
    pub fn bulk_update_by_pk_in_session(
        &self,
        session: &mut Session,
        table: &str,
        set_cols: &[&str],
        updates: Vec<(Value, Vec<Value>)>,
    ) -> Result<usize, HpqlError> {
        if set_cols.is_empty() || updates.is_empty() {
            return Ok(0);
        }
        if let Some(tx) = session.tx.as_ref()
            && tx.failed
        {
            return Err(HpqlError::TransactionState(
                "failed transaction rolled back",
            ));
        }
        let sp = if session.in_transaction() {
            let name = format!("__hpql_bulk_upd_{}", session.internal_sp_seq);
            session.internal_sp_seq = session.internal_sp_seq.wrapping_add(1);
            self.savepoint_internal_tx_session(session, &name)?;
            Some(name)
        } else {
            None
        };
        let res = self.bulk_update_by_pk_inner(session, table, set_cols, updates);
        match res {
            Ok(n) => {
                if let Some(sp_name) = sp {
                    self.release_savepoint_tx_session(session, &sp_name)?;
                }
                Ok(n)
            }
            Err(e) => {
                if let Some(sp_name) = sp {
                    let _ = self.rollback_to_savepoint_tx_session(session, &sp_name);
                    let _ = self.release_savepoint_tx_session(session, &sp_name);
                    if let Some(tx) = session.tx.as_mut()
                        && (!session.sqlite_mode || matches!(e, HpqlError::TransactionConflict))
                    {
                        tx.failed = true;
                    }
                }
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn bulk_update_by_pk_inner(
        &self,
        session: &mut Session,
        table: &str,
        set_cols: &[&str],
        updates: Vec<(Value, Vec<Value>)>,
    ) -> Result<usize, HpqlError> {
        let db = session.database.clone();
        let tbl = self.session_table(session, &db, table)?;
        let pk_idx = tbl
            .columns
            .iter()
            .position(|c| c.primary_key)
            .ok_or_else(|| {
                HpqlError::Storage(format!("table `{}` has no primary key", tbl.name))
            })?;
        let pk_col = &tbl.columns[pk_idx];

        let mut set_col_indices: Vec<usize> = Vec::with_capacity(set_cols.len());
        for &col_name in set_cols {
            let col_idx = tbl
                .columns
                .iter()
                .position(|c| c.name == col_name)
                .ok_or_else(|| HpqlError::Storage(format!("unknown column `{col_name}`")))?;
            if col_idx == pk_idx {
                return Err(HpqlError::Storage(
                    "bulk_update_by_pk cannot modify the primary key column".into(),
                ));
            }
            if tbl.columns[col_idx].is_generated() {
                return Err(HpqlError::Storage(format!(
                    "cannot update generated column `{}.{col_name}`",
                    tbl.name
                )));
            }
            if set_col_indices.contains(&col_idx) {
                return Err(HpqlError::Storage(format!(
                    "duplicate column `{col_name}` in bulk_update_by_pk"
                )));
            }
            set_col_indices.push(col_idx);
        }

        let incoming_fks =
            if self.any_foreign_keys.load(Ordering::Acquire) || session.has_pending_catalog() {
                self.incoming_fks_map_for_session(session, &db)?
            } else {
                HashMap::new()
            };

        let needs_fallback = tbl.ttl_column.is_some()
            || tbl.is_composite_pk()
            || !tbl.vector_indexes.is_empty()
            || !tbl.triggers.is_empty()
            || tbl.has_generated_columns()
            || tbl.has_check_constraints()
            || session.has_pending_catalog()
            || tbl.columns.iter().any(|c| c.foreign_key.is_some())
            || incoming_fks.contains_key(&tbl.name)
            || self.live_hub.has_subscribers_for(&db, &tbl.name)
            || (self.any_change_tracked.load(Ordering::Acquire)
                && changes::is_tracked(&session.writer()?.data, &db, &tbl.name)?);

        if needs_fallback {
            let caller = self.session_user_snapshot(session)?;
            let updated_cols: Vec<String> = set_cols.iter().map(|s| (*s).to_owned()).collect();
            let has_unique = Self::all_indexes(&tbl).iter().any(|i| i.unique);
            let defer_unique = updates.len() > 1 && has_unique;
            let mut deferred_unique_pks: Vec<Vec<u8>> = Vec::new();
            let mut affected_count = 0usize;
            for (pk_val, vals) in updates {
                if vals.len() != set_col_indices.len() {
                    return Err(HpqlError::Storage(format!(
                        "bulk_update_by_pk value count mismatch: got {}, expected {}",
                        vals.len(),
                        set_col_indices.len()
                    )));
                }
                let coerced_pk = coerce_value(pk_val, &pk_col.col_type, false, &pk_col.name)?;
                let pk_bytes = encode_key_value(&coerced_pk);
                let Some(current_old) =
                    Self::fetch_row_by_pk_bytes(session.view(self), &db, &tbl, &pk_bytes)?
                else {
                    continue;
                };
                let mut coerced_pairs: Vec<(String, Value)> =
                    Vec::with_capacity(set_col_indices.len());
                let mut new_row = current_old.clone();
                for (&col_idx, v) in set_col_indices.iter().zip(vals) {
                    let cdef = &tbl.columns[col_idx];
                    let coerced = coerce_value(v, &cdef.col_type, cdef.nullable, &cdef.name)?;
                    new_row.insert(cdef.name.clone(), coerced.clone());
                    coerced_pairs.push((cdef.name.clone(), coerced));
                }
                if tbl.has_generated_columns() {
                    materialize_generated_columns(&tbl, &mut new_row)?;
                }
                let live_old = if tbl.triggers.is_empty() {
                    current_old
                } else {
                    if self.fire_triggers(
                        session,
                        &tbl,
                        hpql_core::TriggerTiming::Before,
                        &trigger::FiredEvent::Update {
                            updated_cols: &updated_cols,
                        },
                        Some(&current_old),
                        Some(&new_row),
                        Some(&pk_bytes),
                    )? == trigger::TriggerOutcome::Ignore
                    {
                        continue;
                    }
                    let Some(live_old) =
                        Self::fetch_row_by_pk_bytes(session.view(self), &db, &tbl, &pk_bytes)?
                    else {
                        continue;
                    };
                    if live_old != current_old {
                        let mut rebased = live_old.clone();
                        for (col, val) in &coerced_pairs {
                            rebased.insert(col.clone(), val.clone());
                        }
                        if tbl.has_generated_columns() {
                            materialize_generated_columns(&tbl, &mut rebased)?;
                        }
                        new_row = rebased;
                    }
                    live_old
                };
                if tbl.has_check_constraints() {
                    verify_check_constraints(&tbl, &new_row)?;
                }
                self.verify_foreign_keys_in_cat_filtered(
                    session.view(self),
                    session.pending_catalog(),
                    &db,
                    &tbl,
                    &new_row,
                    Some((&live_old, &updated_cols)),
                )?;
                Self::write_row_with_indexes_opts(
                    &db,
                    &tbl,
                    &pk_bytes,
                    &new_row,
                    Some(&live_old),
                    session.writer()?,
                    !defer_unique,
                )?;
                if defer_unique {
                    deferred_unique_pks.push(pk_bytes.clone());
                }
                let fk_changes = self.propagate_fk_updates(
                    &db,
                    &tbl,
                    &live_old,
                    &new_row,
                    session.writer()?,
                    caller.as_ref(),
                    &incoming_fks,
                    0,
                )?;
                session.total_changes = session.total_changes.saturating_add(fk_changes);
                if !tbl.triggers.is_empty() {
                    let _ = self.fire_triggers(
                        session,
                        &tbl,
                        hpql_core::TriggerTiming::After,
                        &trigger::FiredEvent::Update {
                            updated_cols: &updated_cols,
                        },
                        Some(&live_old),
                        Some(&new_row),
                        Some(&pk_bytes),
                    )?;
                }
                affected_count += 1;
            }
            if defer_unique {
                let view = session.view(self);
                for pk in &deferred_unique_pks {
                    if let Some(live) = Self::fetch_row_by_pk_bytes(view, &db, &tbl, pk)? {
                        Self::verify_unique_indexes_for_row(view, &db, &tbl, &live, pk)?;
                    }
                }
            }
            return Ok(affected_count);
        }

        let affected_indexes: Vec<ResolvedPositionalIndex> =
            Self::resolve_positional_indexes(&db, &tbl)?
                .into_iter()
                .filter(|idx| Self::index_affected_by_cols(idx, &set_col_indices))
                .collect();
        let affected_fts: Vec<fts::ResolvedFulltextIndex> =
            fts::resolve_fulltext_indexes(&db, &tbl)?
                .into_iter()
                .filter(|fidx| fidx.cols.iter().any(|(c, _)| set_col_indices.contains(c)))
                .collect();

        // Precompute minimal column mask needed for reading + index/FTS maintenance so
        // untouched columns are raw-copied without decoding or allocating strings.
        let ncols = tbl.columns.len();
        let mut needed_cols = vec![false; ncols];
        for &c in &set_col_indices {
            needed_cols[c] = true;
        }
        let mut index_include_only = Vec::with_capacity(affected_indexes.len());
        for idx in &affected_indexes {
            let mut key_or_where_touched = false;
            let mut kcols = Vec::new();
            idx.collect_key_cols(&mut kcols);
            for c in kcols {
                needed_cols[c] = true;
                if set_col_indices.contains(&c) {
                    key_or_where_touched = true;
                }
            }
            for &c in &idx.include_cols {
                needed_cols[c] = true;
            }
            if let Some(preds) = &idx.where_preds {
                let mut wcols = Vec::new();
                for p in preds {
                    p.collect_cols(&mut wcols);
                }
                for c in wcols {
                    needed_cols[c] = true;
                    if set_col_indices.contains(&c) {
                        key_or_where_touched = true;
                    }
                }
            }
            index_include_only.push(!key_or_where_touched);
        }
        if !affected_fts.is_empty() {
            needed_cols[pk_idx] = true;
            for fidx in &affected_fts {
                for &(c, _) in &fidx.cols {
                    needed_cols[c] = true;
                }
            }
        }
        let needed_col_list: Vec<usize> = needed_cols
            .iter()
            .enumerate()
            .filter_map(|(i, &b)| b.then_some(i))
            .collect();

        let data_table = Self::data_table_name(&db, &tbl.name);
        let mut data_ops = hpql_storage::FlatChangeBatch::with_capacity(
            updates.len(),
            updates.len().saturating_mul(64),
        );
        let mut idx_ops: Vec<hpql_storage::FlatChangeBatch> = affected_indexes
            .iter()
            .map(|_| {
                hpql_storage::FlatChangeBatch::with_capacity(
                    updates.len(),
                    updates.len().saturating_mul(48),
                )
            })
            .collect();
        let mut fts_ops = vec![Vec::<(Vec<u8>, Option<Vec<u8>>)>::new(); affected_fts.len()];
        let mut batch_unique_seen: Vec<HashSet<Vec<u8>>> =
            affected_indexes.iter().map(|_| HashSet::new()).collect();
        let mut touched_unique_prefixes: Vec<Vec<Vec<u8>>> =
            affected_indexes.iter().map(|_| Vec::new()).collect();
        let mut fts_scratch = fts::FtsDocScratch::default();
        let mut pks_to_lock: Vec<Vec<u8>> = Vec::with_capacity(updates.len());
        let mut val_buf: Vec<u8> = Vec::with_capacity(256);
        let mut old_key_buf: Vec<u8> = Vec::with_capacity(64);
        let mut new_key_buf: Vec<u8> = Vec::with_capacity(64);
        let mut cov_val_buf: Vec<u8> = Vec::with_capacity(128);
        let mut old_vals_buf: Vec<Value> = vec![Value::Null; ncols];
        let mut new_vals_buf: Vec<Value> = vec![Value::Null; ncols];
        let mut affected_count = 0usize;

        let mut encoded_updates: Vec<(Vec<u8>, Vec<Value>)> = Vec::with_capacity(updates.len());
        for (pk_val, vals) in updates {
            if vals.len() != set_col_indices.len() {
                return Err(HpqlError::Storage(format!(
                    "bulk_update_by_pk value count mismatch: got {}, expected {}",
                    vals.len(),
                    set_col_indices.len()
                )));
            }
            let coerced_pk = coerce_value(pk_val, &pk_col.col_type, false, &pk_col.name)?;
            let pk_bytes = encode_key_value(&coerced_pk);
            let mut coerced_vals = Vec::with_capacity(set_col_indices.len());
            for (&col_idx, v) in set_col_indices.iter().zip(vals) {
                let cdef = &tbl.columns[col_idx];
                coerced_vals.push(coerce_value(v, &cdef.col_type, cdef.nullable, &cdef.name)?);
            }
            encoded_updates.push((pk_bytes, coerced_vals));
        }
        // Stably sort by encoded PK bytes so clustered updates hit each decompressed block once,
        // then collapse duplicate PKs keeping the last update (last-write-wins) so secondary/FTS
        // index diffs never emit orphaned keys from an overwritten intermediate update.
        encoded_updates.sort_by(|a, b| a.0.cmp(&b.0));
        let mut deduped_updates: Vec<(Vec<u8>, Vec<Value>, usize)> =
            Vec::with_capacity(encoded_updates.len());
        for (pk_bytes, vals) in encoded_updates {
            if let Some(last) = deduped_updates.last_mut()
                && last.0 == pk_bytes
            {
                last.1 = vals;
                last.2 += 1;
            } else {
                deduped_updates.push((pk_bytes, vals, 1));
            }
        }

        {
            let view = session.view(self);
            let mut data_cursor = hpql_storage::open_point_cursor(view, &data_table)?;
            for (pk_bytes, coerced_set_vals, dup_count) in deduped_updates {
                let mut found_row = false;
                let mut any_changed = false;
                let mut patched_encoded = false;

                let _ = data_cursor.get_with(&pk_bytes, &mut |raw| {
                    found_row = true;
                    if let Some(iv) = row_codec::IndexedRowView::parse(raw) {
                        for &c in &needed_col_list {
                            old_vals_buf[c] = iv.decode_col(c)?;
                        }
                        for (pos, &col_idx) in set_col_indices.iter().enumerate() {
                            if old_vals_buf[col_idx] != coerced_set_vals[pos] {
                                any_changed = true;
                            }
                        }
                        if any_changed {
                            for &c in &needed_col_list {
                                new_vals_buf[c] = old_vals_buf[c].clone();
                            }
                            for (pos, &col_idx) in set_col_indices.iter().enumerate() {
                                new_vals_buf[col_idx] = coerced_set_vals[pos].clone();
                            }
                            row_codec::patch_indexed_row_into(
                                &iv,
                                ncols,
                                &set_col_indices,
                                &coerced_set_vals,
                                &mut val_buf,
                            )?;
                            patched_encoded = true;
                        }
                    } else {
                        let decoded = decode_positional_for_table(&tbl, raw)?;
                        old_vals_buf.clone_from(&decoded);
                        new_vals_buf.clone_from(&decoded);
                        for (pos, &col_idx) in set_col_indices.iter().enumerate() {
                            if new_vals_buf[col_idx] != coerced_set_vals[pos] {
                                new_vals_buf[col_idx] = coerced_set_vals[pos].clone();
                                any_changed = true;
                            }
                        }
                        if any_changed {
                            row_codec::encode_indexed_values_into(&new_vals_buf, &mut val_buf)?;
                            patched_encoded = true;
                        }
                    }
                    Ok(())
                })?;

                if !found_row {
                    continue;
                }
                affected_count += dup_count;
                if !any_changed {
                    continue;
                }
                debug_assert!(patched_encoded);

                for (i_pos, idx) in affected_indexes.iter().enumerate() {
                    if index_include_only[i_pos] {
                        let matched = idx.where_preds.as_deref().map_or(Ok(true), |wp| {
                            fast_read::eval_delete_preds_slice(wp, &new_vals_buf)
                        })?;
                        if matched {
                            new_key_buf.clear();
                            let _ =
                                idx.encode_prefix_from_slice(&new_vals_buf, &mut new_key_buf)?;
                            new_key_buf.extend_from_slice(&pk_bytes);
                            if idx.include_cols.is_empty() {
                                idx_ops[i_pos].push_put(&new_key_buf, &pk_bytes)?;
                            } else {
                                row_codec::encode_covering_index_value_into(
                                    &pk_bytes,
                                    &new_vals_buf,
                                    &idx.include_cols,
                                    &mut cov_val_buf,
                                )?;
                                idx_ops[i_pos].push_put(&new_key_buf, &cov_val_buf)?;
                            }
                        }
                        continue;
                    }

                    let old_matched = idx.where_preds.as_deref().map_or(Ok(true), |wp| {
                        fast_read::eval_delete_preds_slice(wp, &old_vals_buf)
                    })?;
                    let new_matched = idx.where_preds.as_deref().map_or(Ok(true), |wp| {
                        fast_read::eval_delete_preds_slice(wp, &new_vals_buf)
                    })?;

                    old_key_buf.clear();
                    if old_matched {
                        let _ = idx.encode_prefix_from_slice(&old_vals_buf, &mut old_key_buf)?;
                        old_key_buf.extend_from_slice(&pk_bytes);
                    }

                    new_key_buf.clear();
                    if new_matched {
                        let new_has_null =
                            idx.encode_prefix_from_slice(&new_vals_buf, &mut new_key_buf)?;
                        let new_prefix_len = new_key_buf.len();
                        new_key_buf.extend_from_slice(&pk_bytes);

                        let key_changed = !old_matched || old_key_buf != new_key_buf;
                        if idx.unique && !new_has_null && key_changed {
                            let new_prefix = &new_key_buf[..new_prefix_len];
                            if !batch_unique_seen[i_pos].insert(new_prefix.to_vec()) {
                                return Err(HpqlError::Storage(format!(
                                    "unique constraint violation on `{}`",
                                    idx.table
                                )));
                            }
                            touched_unique_prefixes[i_pos].push(new_prefix.to_vec());
                        }
                    }

                    if old_matched && (!new_matched || old_key_buf != new_key_buf) {
                        idx_ops[i_pos].push_delete(&old_key_buf)?;
                    }
                    if new_matched {
                        if idx.include_cols.is_empty() {
                            idx_ops[i_pos].push_put(&new_key_buf, &pk_bytes)?;
                        } else {
                            row_codec::encode_covering_index_value_into(
                                &pk_bytes,
                                &new_vals_buf,
                                &idx.include_cols,
                                &mut cov_val_buf,
                            )?;
                            idx_ops[i_pos].push_put(&new_key_buf, &cov_val_buf)?;
                        }
                    }
                }

                if !affected_fts.is_empty()
                    && let Some(pk_val) = old_vals_buf.get(pk_idx)
                {
                    let mut old_texts: Vec<&str> = Vec::with_capacity(4);
                    for (f_pos, fidx) in affected_fts.iter().enumerate() {
                        old_texts.clear();
                        for &(c, _) in &fidx.cols {
                            if let Some(Value::Str(s)) = old_vals_buf.get(c) {
                                old_texts.push(s.as_str());
                            }
                        }
                        fts_scratch.extract_delete_ops_texts(
                            fidx,
                            &old_texts,
                            pk_val,
                            &mut fts_ops[f_pos],
                        );
                        fts_scratch.extract_into_ops(
                            fidx,
                            &new_vals_buf,
                            pk_val,
                            &mut fts_ops[f_pos],
                        );
                    }
                }

                data_ops.push_put(&pk_bytes, &val_buf)?;
                pks_to_lock.push(pk_bytes);
            }
        }

        if !data_ops.is_empty() {
            let tx = session.writer()?;
            tx.lock_batch(&db, &tbl.name, &pks_to_lock)?;
            tx.data.stage_table_flat(data_table, data_ops)?;
            for ((idx, ops), prefixes) in affected_indexes
                .into_iter()
                .zip(idx_ops)
                .zip(touched_unique_prefixes)
            {
                let idx_table = idx.table;
                if !ops.is_empty() {
                    tx.data.stage_table_flat(idx_table.clone(), ops)?;
                }
                for prefix in prefixes {
                    if tx.data.count_prefix(&idx_table, &prefix)? > 1 {
                        return Err(HpqlError::Storage(format!(
                            "unique constraint violation on `{idx_table}`"
                        )));
                    }
                }
            }
            for (fidx, ops) in affected_fts.into_iter().zip(fts_ops) {
                if !ops.is_empty() {
                    tx.data.stage_table(fidx.table, ops)?;
                }
            }
        }

        Ok(affected_count)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn propagate_fk_updates(
        &self,
        db: &str,
        tbl: &TableDef,
        old_row: &RowMap,
        new_row: &RowMap,
        tx: &mut ActiveTx,
        caller: Option<&UserRecord>,
        incoming_fks: &HashMap<String, Vec<IncomingFk>>,
        depth: usize,
    ) -> Result<u64, HpqlError> {
        if depth >= 32 {
            return Err(HpqlError::ResourceLimit(
                "foreign key update cascade depth exceeded".into(),
            ));
        }
        let Some(fks) = incoming_fks.get(&tbl.name) else {
            return Ok(0);
        };
        let changed_cols: BTreeSet<&str> = tbl
            .columns
            .iter()
            .filter(|c| old_row.get(&c.name) != new_row.get(&c.name))
            .map(|c| c.name.as_str())
            .collect();
        if changed_cols.is_empty() {
            return Ok(0);
        }
        let mut fk_changes = 0u64;
        for fk in fks {
            if !changed_cols.contains(fk.target_col.as_str()) {
                continue;
            }
            let child_tbl = fk.child_table.as_ref();
            let col = &fk.child_col;
            let Some(old_parent_val) = old_row.get(&fk.target_col) else {
                continue;
            };
            let matching_children = Self::matching_fk_children(
                &tx.data,
                db,
                child_tbl,
                &col.name,
                Some(old_parent_val),
            )?;
            if matching_children.is_empty() {
                continue;
            }
            match fk.on_update {
                FkAction::Restrict | FkAction::NoAction => {
                    let visible = caller.is_none_or(|u| u.sees_table(db, &child_tbl.name));
                    if visible {
                        return Err(HpqlError::Storage(format!(
                            "foreign key ON UPDATE RESTRICT violation: `{}.{}` references `{}.{}`",
                            child_tbl.name, col.name, tbl.name, fk.target_col
                        )));
                    }
                    return Err(HpqlError::Storage(
                        "foreign key ON UPDATE RESTRICT violation: row is referenced by another table"
                            .to_owned(),
                    ));
                }
                FkAction::Cascade | FkAction::SetNull => {
                    let replacement = if fk.on_update == FkAction::SetNull {
                        Value::Null
                    } else {
                        new_row.get(&fk.target_col).cloned().unwrap_or(Value::Null)
                    };
                    let coerced =
                        coerce_value(replacement, &col.col_type, col.nullable, &col.name)?;
                    for child in &matching_children {
                        let child_pk_bytes = Self::encode_pk_from_row(child_tbl, child)?;
                        let Some(live_child) =
                            Self::fetch_row_by_pk_bytes(&tx.data, db, child_tbl, &child_pk_bytes)?
                        else {
                            continue;
                        };
                        if !live_child.get(&col.name).is_some_and(|v| {
                            !matches!(v, Value::Null) && values_equal(v, old_parent_val)
                        }) {
                            continue;
                        }
                        let mut updated = live_child.clone();
                        updated.insert(col.name.clone(), coerced.clone());
                        if child_tbl.has_generated_columns() {
                            materialize_generated_columns(child_tbl, &mut updated)?;
                        }
                        if child_tbl.has_check_constraints() {
                            verify_check_constraints(child_tbl, &updated)?;
                        }
                        self.verify_foreign_keys_in_cat(
                            &tx.data,
                            tx.pending_catalog.as_ref(),
                            db,
                            child_tbl,
                            &updated,
                        )?;
                        Self::write_row_with_indexes(
                            db,
                            child_tbl,
                            &child_pk_bytes,
                            &updated,
                            Some(&live_child),
                            tx,
                        )?;
                        fk_changes = fk_changes.saturating_add(1);
                        fk_changes = fk_changes.saturating_add(self.propagate_fk_updates(
                            db,
                            child_tbl,
                            &live_child,
                            &updated,
                            tx,
                            caller,
                            incoming_fks,
                            depth + 1,
                        )?);
                    }
                }
                _ => {}
            }
        }
        Ok(fk_changes)
    }

    // --- DELETE (with FK RESTRICT / CASCADE / SET NULL) ---

    #[allow(clippy::too_many_lines)]
    fn exec_delete(
        &self,
        session: &mut Session,
        q: &DeleteQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let tbl = self.session_table(session, &session.database, &q.table)?;
        if session.sqlite_mode {
            validate_sqlite_dml_columns(&tbl, q.alias.as_deref(), &q.filter, &[], &q.returning)?;
        }
        let ctes = if q.ctes.is_empty() {
            CteEnv::new()
        } else {
            self.eval_ctes(
                session,
                q.with_recursive,
                &q.ctes,
                None,
                params,
                q.allow_scan,
                &CteEnv::new(),
            )?
        };
        let mut effective_q = std::borrow::Cow::Borrowed(q);
        if tbl.columns.iter().any(|c| c.collate_nocase) {
            let specs = collect_single_table_nocase_specs(&tbl, q.alias.as_deref());
            let mut rewritten = q.clone();
            rewritten.filter = tag_nocase_expr(&q.filter, &specs);
            effective_q = std::borrow::Cow::Owned(rewritten);
        }
        let mut effective_params = std::borrow::Cow::Borrowed(params);
        let mut always_false = false;
        if expr_has_subquery(&effective_q.filter)
            && let Some(pushed) = self.push_uncorrelated_in_subqueries(
                session,
                &tbl,
                effective_q.alias.as_deref(),
                &effective_q.filter,
                params,
                effective_q.allow_scan,
                &ctes,
                false,
            )?
        {
            always_false = pushed.always_false;
            let mut rewritten = effective_q.into_owned();
            rewritten.filter = pushed.filter;
            effective_q = std::borrow::Cow::Owned(rewritten);
            if let Some(lp) = pushed.params {
                effective_params = std::borrow::Cow::Owned(lp);
            }
        }
        let q = effective_q.as_ref();
        let params = effective_params.as_ref();
        let mut plan = Self::relational_access(
            &tbl,
            None,
            Some(&q.filter),
            None,
            q.alias.as_deref(),
            q.allow_scan || always_false,
            session.strict_indexes,
            params,
        )?;
        if always_false {
            plan = AccessPlan::PkMultiLookup {
                key_vals: Vec::new(),
            };
        }

        if q.ctes.is_empty()
            && q.alias.is_none()
            && !session.has_pending_catalog()
            && let Some(fast) = self.try_exec_fast_delete(session, &tbl, q, &plan, params)?
        {
            return Ok(fast);
        }

        let candidates = self.fetch_candidates(session, &tbl, &plan, None, true, params)?;

        let mut deleted = Vec::new();
        let mut affected = 0;
        let caller = self.session_user_snapshot(session)?;
        let incoming_fks = if candidates.is_empty() {
            HashMap::new()
        } else {
            self.incoming_fks_map_for_session(session, &session.database)?
        };
        let db = session.database.clone();
        let filter_has_subq = expr_has_subquery(&q.filter);
        let need_int_pk_rowid =
            tbl.hidden_rowid_col().is_none() && tbl.rowid_column_name().is_some();

        // Phase 1: Evaluate WHERE against the pre-delete snapshot before mutating any row.
        let matched_rows: Vec<RowMap> = if filter_has_subq || q.alias.is_some() {
            let mut sub_cache = subquery::SubqueryCache::default();
            let mut kept = Vec::new();
            for row in candidates {
                let mut eval_row = row.clone();
                if need_int_pk_rowid {
                    attach_rowid_alias(&tbl, &mut eval_row);
                }
                qualify_base_rows(
                    std::slice::from_mut(&mut eval_row),
                    &tbl.name,
                    q.alias.as_deref(),
                    None,
                )?;
                if self.eval_filter_with_ctes(
                    session,
                    &tbl,
                    &q.filter,
                    &eval_row,
                    params,
                    q.allow_scan,
                    filter_has_subq.then_some(&mut sub_cache),
                    &ctes,
                )? {
                    kept.push(row);
                }
            }
            kept
        } else {
            let mut kept = Vec::new();
            for row in candidates {
                let matched = if need_int_pk_rowid {
                    let mut eval_row = row.clone();
                    attach_rowid_alias(&tbl, &mut eval_row);
                    self.eval_filter_with_ctes(
                        session,
                        &tbl,
                        &q.filter,
                        &eval_row,
                        params,
                        q.allow_scan,
                        None,
                        &ctes,
                    )?
                } else {
                    self.eval_filter_with_ctes(
                        session,
                        &tbl,
                        &q.filter,
                        &row,
                        params,
                        q.allow_scan,
                        None,
                        &ctes,
                    )?
                };
                if matched {
                    kept.push(row);
                }
            }
            kept
        };

        let returning_immediate = !q.returning.is_empty()
            && (!tbl.triggers.is_empty()
                || q.returning.iter().any(
                    |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
                ));
        let mut immediate_cols: Option<Vec<String>> = None;
        let mut immediate_rows: Vec<Row> = Vec::new();

        for orig_row in matched_rows {
            let pk_bytes = Self::encode_pk_from_row(&tbl, &orig_row)?;
            let Some(live_before) =
                Self::fetch_row_by_pk_bytes(session.view(self), &db, &tbl, &pk_bytes)?
            else {
                continue;
            };
            let live_after = if tbl.triggers.is_empty() {
                live_before
            } else {
                if self.fire_triggers(
                    session,
                    &tbl,
                    hpql_core::TriggerTiming::Before,
                    &trigger::FiredEvent::Delete,
                    Some(&live_before),
                    None,
                    Some(&pk_bytes),
                )? == trigger::TriggerOutcome::Ignore
                {
                    continue;
                }
                // Re-fetch live row AFTER BEFORE DELETE triggers so we neither double-delete
                // nor leave stale secondary/FTS index keys behind if the trigger mutated the row.
                let Some(live_after) =
                    Self::fetch_row_by_pk_bytes(session.view(self), &db, &tbl, &pk_bytes)?
                else {
                    continue;
                };
                live_after
            };
            let fk_changes = self.delete_row_with_fk(
                &db,
                &tbl,
                &live_after,
                session.writer()?,
                caller.as_ref(),
                &incoming_fks,
                0,
            )?;
            session.total_changes = session.total_changes.saturating_add(fk_changes);
            if returning_immediate {
                let (cols, prow) = self.project_single_returning_row(
                    session,
                    &tbl,
                    q.alias.as_deref(),
                    &live_after,
                    &q.returning,
                    params,
                    q.allow_scan || !session.strict_indexes,
                    &ctes,
                )?;
                if immediate_cols.is_none() {
                    immediate_cols = Some(cols);
                }
                immediate_rows.push(prow);
            } else if !q.returning.is_empty() {
                deleted.push(live_after.clone());
            }
            if !tbl.triggers.is_empty() {
                let _ = self.fire_triggers(
                    session,
                    &tbl,
                    hpql_core::TriggerTiming::After,
                    &trigger::FiredEvent::Delete,
                    Some(&live_after),
                    None,
                    Some(&pk_bytes),
                )?;
            }
            affected += 1;
        }

        if q.returning.is_empty() {
            Ok(QueryResult::Rows {
                columns: Vec::new(),
                rows: Vec::new(),
                next_cursor: None,
                affected,
                last_insert_id: None,
            })
        } else if returning_immediate {
            Ok(QueryResult::Rows {
                columns: immediate_cols.unwrap_or_default(),
                rows: immediate_rows,
                next_cursor: None,
                affected,
                last_insert_id: None,
            })
        } else {
            if need_int_pk_rowid {
                for r in &mut deleted {
                    attach_rowid_alias(&tbl, r);
                }
            }
            if q.alias.is_some()
                || q.returning.iter().any(
                    |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
                )
            {
                qualify_base_rows(&mut deleted, &tbl.name, q.alias.as_deref(), None)?;
            }
            let (columns, projected) = self.project_rows(
                session,
                &tbl,
                q.alias.as_deref(),
                &[],
                &deleted,
                &q.returning,
                false,
                params,
                q.allow_scan || !session.strict_indexes,
                &ctes,
            )?;
            Ok(QueryResult::Rows {
                columns,
                rows: projected,
                next_cursor: None,
                affected,
                last_insert_id: None,
            })
        }
    }

    /// Zero-`RowMap` positional fast-path `DELETE` for tables without incoming FKs, vector indexes,
    /// change tracking, or `RETURN` projections.
    ///
    /// Decodes ONLY the filter columns and indexed columns via `IndexedRowView` (`0x04`) and
    /// stages all data + index tombstones in a single storage batch.
    #[allow(clippy::too_many_lines)]
    fn try_exec_fast_delete(
        &self,
        session: &mut Session,
        tbl: &TableDef,
        q: &DeleteQuery,
        plan: &AccessPlan,
        params: &Params,
    ) -> Result<Option<QueryResult>, HpqlError> {
        if !crate::opt::fast_read_enabled()
            || !q.returning.is_empty()
            || !q.ctes.is_empty()
            || tbl.ttl_column.is_some()
            || tbl.is_composite_pk()
            || !tbl.vector_indexes.is_empty()
            || !tbl.triggers.is_empty()
            || tbl.has_virtual_generated_columns()
            || expr_has_subquery(&q.filter)
        {
            return Ok(None);
        }
        if !matches!(
            plan,
            AccessPlan::PkLookup { .. } | AccessPlan::IndexScan { .. }
        ) {
            return Ok(None);
        }
        let db = session.database.clone();
        if self.has_incoming_fk(&db, &tbl.name)? {
            return Ok(None);
        }
        if self.live_hub.has_subscribers_for(&db, &tbl.name)
            || (self.any_change_tracked.load(Ordering::Acquire)
                && changes::is_tracked(&session.writer()?.data, &db, &tbl.name)?)
        {
            return Ok(None);
        }

        // Compile simple filter predicates into column-positional form.
        let mut preds = Vec::new();
        if !fast_read::compile_delete_filter(tbl, &q.filter, params, &mut preds)? {
            return Ok(None);
        }

        let meta = self.get_table_write_meta(&db, tbl, session.has_pending_catalog())?;
        let resolved_indexes = &meta.resolved_indexes;
        let resolved_fts = &meta.resolved_fts;
        let pk_idx = tbl
            .columns
            .iter()
            .position(|c| c.primary_key)
            .ok_or_else(|| {
                HpqlError::Storage(format!("table `{}` has no primary key", tbl.name))
            })?;
        let data_table = &meta.data_table;

        // Collect all columns needed to compute index keys (plus partial-index & FTS cols).
        let mut needed_cols: Vec<usize> = Vec::with_capacity(8);
        for idx in resolved_indexes {
            idx.collect_key_cols(&mut needed_cols);
            if let Some(wpreds) = &idx.where_preds {
                for wp in wpreds {
                    wp.collect_cols(&mut needed_cols);
                }
            }
        }
        if !resolved_fts.is_empty() {
            if !needed_cols.contains(&pk_idx) {
                needed_cols.push(pk_idx);
            }
            for fidx in resolved_fts {
                for &(c, _) in &fidx.cols {
                    if !needed_cols.contains(&c) {
                        needed_cols.push(c);
                    }
                }
            }
        }
        let mut data_deletes = hpql_storage::FlatChangeBatch::with_capacity(1, 32);
        let mut idx_deletes: Vec<hpql_storage::FlatChangeBatch> = resolved_indexes
            .iter()
            .map(|_| hpql_storage::FlatChangeBatch::with_capacity(1, 64))
            .collect();
        let mut fts_deletes: Vec<hpql_storage::FlatChangeBatch> = resolved_fts
            .iter()
            .map(|_| hpql_storage::FlatChangeBatch::with_capacity(8, 128))
            .collect();
        let mut fts_scratch = fts::FtsDocScratch::default();
        let mut key_buf = Vec::with_capacity(64);
        let mut affected = 0u64;

        let mut process_row = |pk_bytes: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
            if let Some(iv) = row_codec::IndexedRowView::parse(raw) {
                if !fast_read::eval_delete_preds_indexed(&preds, &iv)? {
                    return Ok(true);
                }
                // Decode only the indexed columns once per matched row.
                let mut col_cache: Vec<(usize, Value)> = Vec::with_capacity(needed_cols.len());
                for &c in &needed_cols {
                    col_cache.push((c, iv.decode_col(c)?));
                }
                let lookup_col = |c: usize| -> &Value {
                    col_cache
                        .iter()
                        .find(|(ci, _)| *ci == c)
                        .map_or(&Value::Null, |(_, v)| v)
                };
                for (i_pos, idx) in resolved_indexes.iter().enumerate() {
                    if let Some(wpreds) = &idx.where_preds
                        && !fast_read::eval_delete_preds_indexed(wpreds, &iv)?
                    {
                        continue;
                    }
                    key_buf.clear();
                    let _ =
                        idx.encode_prefix_from_lookup(&|c| lookup_col(c).clone(), &mut key_buf)?;
                    key_buf.extend_from_slice(pk_bytes);
                    idx_deletes[i_pos].push_delete(&key_buf)?;
                }
                if !resolved_fts.is_empty() {
                    let pk_val = lookup_col(pk_idx).clone();
                    let mut texts: Vec<&str> = Vec::with_capacity(4);
                    for (f_pos, fidx) in resolved_fts.iter().enumerate() {
                        texts.clear();
                        for &(c, _) in &fidx.cols {
                            if let Value::Str(s) = lookup_col(c) {
                                texts.push(s.as_str());
                            }
                        }
                        fts_scratch.extract_delete_into_flat_changes(
                            fidx,
                            &texts,
                            &pk_val,
                            &mut fts_deletes[f_pos],
                        )?;
                    }
                }
            } else {
                let vals = decode_positional_for_table(tbl, raw)?;
                if !fast_read::eval_delete_preds_slice(&preds, &vals)? {
                    return Ok(true);
                }
                for (i_pos, idx) in resolved_indexes.iter().enumerate() {
                    if let Some(wpreds) = &idx.where_preds
                        && !fast_read::eval_delete_preds_slice(wpreds, &vals)?
                    {
                        continue;
                    }
                    key_buf.clear();
                    let _ = idx.encode_prefix_from_slice(&vals, &mut key_buf)?;
                    key_buf.extend_from_slice(pk_bytes);
                    idx_deletes[i_pos].push_delete(&key_buf)?;
                }
                if !resolved_fts.is_empty()
                    && let Some(pk_val) = vals.get(pk_idx)
                {
                    let mut texts: Vec<&str> = Vec::with_capacity(4);
                    for (f_pos, fidx) in resolved_fts.iter().enumerate() {
                        texts.clear();
                        for &(c, _) in &fidx.cols {
                            if let Some(Value::Str(s)) = vals.get(c) {
                                texts.push(s.as_str());
                            }
                        }
                        fts_scratch.extract_delete_into_flat_changes(
                            fidx,
                            &texts,
                            pk_val,
                            &mut fts_deletes[f_pos],
                        )?;
                    }
                }
            }
            data_deletes.push_delete(pk_bytes)?;
            affected += 1;
            Ok(true)
        };

        {
            let view = session.view(self);
            match plan {
                AccessPlan::PkLookup { key_val } => {
                    let pk_bytes = encode_key_value(key_val);
                    let _ = view.get_with(data_table, &pk_bytes, &mut |raw| {
                        let _ = process_row(&pk_bytes, raw)?;
                        Ok(())
                    })?;
                }
                AccessPlan::IndexScan {
                    index_name,
                    prefix_vals,
                    ..
                } => {
                    let idx_tbl = Self::idx_table_name(&db, &tbl.name, index_name);
                    let idx_orders = Self::index_column_orders(tbl, index_name);
                    let prefix = Self::encode_index_prefix_vals(prefix_vals, &idx_orders);
                    view.walk_rows(
                        RowScan {
                            data: data_table,
                            index: Some((&idx_tbl, &prefix)),
                            reverse: false,
                        },
                        &mut process_row,
                    )?;
                }
                _ => return Ok(None),
            }
        }

        if !data_deletes.is_empty() {
            let tx = session.writer()?;
            tx.lock_flat(&db, &tbl.name, &data_deletes)?;
            tx.data.stage_table_flat(data_table.clone(), data_deletes)?;
            for (idx, deletes) in resolved_indexes.iter().zip(idx_deletes) {
                if !deletes.is_empty() {
                    tx.data.stage_table_flat(idx.table.clone(), deletes)?;
                }
            }
            for (fidx, deletes) in resolved_fts.iter().zip(fts_deletes) {
                if !deletes.is_empty() {
                    tx.data.stage_table_flat(fidx.table.clone(), deletes)?;
                }
            }
        }

        Ok(Some(QueryResult::Rows {
            columns: Vec::new(),
            rows: Vec::new(),
            next_cursor: None,
            affected,
            last_insert_id: None,
        }))
    }

    fn has_incoming_fk(&self, db: &str, table: &str) -> Result<bool, HpqlError> {
        if !self.any_foreign_keys.load(Ordering::Acquire) {
            return Ok(false);
        }
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let Some(db_meta) = cat.databases.get(db) else {
            return Ok(false);
        };
        Ok(db_meta.tables.values().any(|child| {
            child.columns.iter().any(|c| {
                c.foreign_key
                    .as_ref()
                    .is_some_and(|fk| fk.target_table == table)
            })
        }))
    }

    fn has_incoming_fk_for_cols(
        &self,
        db: &str,
        table: &str,
        cols: &[&str],
    ) -> Result<bool, HpqlError> {
        if cols.is_empty() || !self.any_foreign_keys.load(Ordering::Acquire) {
            return Ok(false);
        }
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let Some(db_meta) = cat.databases.get(db) else {
            return Ok(false);
        };
        Ok(db_meta.tables.values().any(|child| {
            child.columns.iter().any(|c| {
                c.foreign_key.as_ref().is_some_and(|fk| {
                    fk.target_table == table && cols.contains(&fk.target_column.as_str())
                })
            })
        }))
    }

    fn incoming_fks_map_for_session(
        &self,
        session: &Session,
        db: &str,
    ) -> Result<HashMap<String, Vec<IncomingFk>>, HpqlError> {
        if !session.foreign_keys {
            return Ok(HashMap::new());
        }
        if let Some(pending) = session.pending_catalog() {
            return Ok(Self::build_incoming_fks_map(pending, db));
        }
        self.incoming_fks_map(db)
    }

    /// Reads persistent `SQLite` database-level integer metadata (`user_version` or `application_id`).
    pub fn get_db_pragma_i64(
        &self,
        db: &str,
        key: &str,
        session: Option<&Session>,
    ) -> Result<i64, HpqlError> {
        let cat = match session {
            Some(s) => self.session_catalog_snapshot(s)?,
            None => self.catalog_snapshot()?,
        };
        let Some(db_meta) = cat.databases.get(db) else {
            return Ok(0);
        };
        Ok(match key {
            "user_version" => db_meta.user_version,
            "application_id" => db_meta.application_id,
            _ => 0,
        })
    }

    /// Persists `SQLite` database-level integer metadata (`user_version` or `application_id`),
    /// participating in the active transaction when `session` has one open.
    pub fn set_db_pragma_i64(
        &self,
        db: &str,
        key: &str,
        val: i64,
        session: Option<&mut Session>,
    ) -> Result<(), HpqlError> {
        if let Some(sess) = session
            && sess.in_transaction()
        {
            let mut next = self.session_catalog_snapshot(sess)?;
            if let Some(db_meta) = next.databases.get_mut(db) {
                match key {
                    "user_version" => db_meta.user_version = val,
                    "application_id" => db_meta.application_id = val,
                    _ => return Ok(()),
                }
                sess.writer()?.pending_catalog = Some(next);
            }
            return Ok(());
        }
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let mut next = cat.clone();
        if let Some(db_meta) = next.databases.get_mut(db) {
            match key {
                "user_version" => db_meta.user_version = val,
                "application_id" => db_meta.application_id = val,
                _ => return Ok(()),
            }
            next.sync_required_features();
            next.save(self.storage.as_ref())?;
            *cat = next;
        }
        Ok(())
    }

    fn committed_sequence_floor(&self, db: &str, table: &str) -> Result<i64, HpqlError> {
        let cached = self.sequences.lock()?.issued_for(db, table);
        if let Some(issued) = cached {
            return Ok(issued.max(0));
        }
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let durable = cat
            .databases
            .get(db)
            .and_then(|d| d.sequences.get(table).copied())
            .unwrap_or(0);
        Ok(durable.max(0))
    }

    fn incoming_fks_map(&self, db: &str) -> Result<HashMap<String, Vec<IncomingFk>>, HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        Ok(Self::build_incoming_fks_map(&cat, db))
    }

    fn build_incoming_fks_map(cat: &Catalog, db: &str) -> HashMap<String, Vec<IncomingFk>> {
        let mut map: HashMap<String, Vec<IncomingFk>> = HashMap::new();
        let Some(db_meta) = cat.databases.get(db) else {
            return map;
        };
        for child_def in db_meta.tables.values() {
            if !child_def.columns.iter().any(|c| c.foreign_key.is_some()) {
                continue;
            }
            let child_table = Arc::new(child_def.clone());
            for col in &child_def.columns {
                let Some(fk) = &col.foreign_key else {
                    continue;
                };
                map.entry(fk.target_table.clone())
                    .or_default()
                    .push(IncomingFk {
                        child_table: Arc::clone(&child_table),
                        child_col: col.clone(),
                        target_col: fk.target_column.clone(),
                        on_delete: fk.on_delete,
                        on_update: fk.on_update,
                    });
            }
        }
        map
    }

    fn session_user_snapshot(&self, session: &Session) -> Result<Option<UserRecord>, HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        Ok(session.user(&cat)?.cloned())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn delete_row_with_fk(
        &self,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
        tx: &mut ActiveTx,
        caller: Option<&UserRecord>,
        incoming_fks: &HashMap<String, Vec<IncomingFk>>,
        depth: usize,
    ) -> Result<u64, HpqlError> {
        if depth >= 32 {
            return Err(HpqlError::ResourceLimit(
                "foreign key cascade depth exceeded".into(),
            ));
        }
        // Hide this row from subsequent cascade scans, including self-references.
        // On any constraint error the entire transaction is discarded.
        // Remove primary row + secondary indexes + vector indexes.
        let pk_bytes = Self::encode_pk_from_row(tbl, row)?;
        let mut ops = vec![BatchOp::Delete {
            table: Self::data_table_name(db, &tbl.name),
            key: pk_bytes.clone(),
        }];
        for idx in Self::all_indexes(tbl) {
            if !Self::index_matches_row_map(&idx, row)? {
                continue;
            }
            ops.push(BatchOp::Delete {
                table: Self::idx_table_name(db, &tbl.name, &idx.name),
                key: Self::encode_index_key(&idx, row, &pk_bytes)?,
            });
        }
        if !tbl.fulltext_indexes.is_empty()
            && !tbl.is_composite_pk()
            && let Ok(pk_col) = Self::pk_col(tbl)
            && let Some(pk_val) = row.get(&pk_col.name)
        {
            fts::emit_fts_delete_ops_map(db, tbl, pk_val, row, &mut ops);
        }
        tx.lock(db, &tbl.name, &pk_bytes)?;
        changes::record(tx, db, tbl, &pk_bytes, Some(row), None)?;
        tx.record_live_change(db, tbl, Some(row), None);
        tx.data.stage(ops)?;
        for vidx in &tbl.vector_indexes {
            hpql_core::budget::retain(96 + pk_bytes.len())?;
            tx.vectors.insert(
                (
                    db.to_owned(),
                    tbl.name.clone(),
                    vidx.column.clone(),
                    pk_bytes.clone(),
                ),
                None,
            );
        }

        let mut fk_changes = u64::from(depth > 0);
        let Some(fks) = incoming_fks.get(&tbl.name) else {
            return Ok(fk_changes);
        };
        for fk in fks {
            let child_tbl = fk.child_table.as_ref();
            let col = &fk.child_col;
            let Some(parent_val) = row.get(&fk.target_col) else {
                continue;
            };
            let matching_children =
                Self::matching_fk_children(&tx.data, db, child_tbl, &col.name, Some(parent_val))?;
            if matching_children.is_empty() {
                continue;
            }
            match fk.on_delete {
                FkAction::Restrict | FkAction::NoAction => {
                    let visible = caller.is_none_or(|u| u.sees_table(db, &child_tbl.name));
                    if visible {
                        return Err(HpqlError::Storage(format!(
                            "foreign key RESTRICT violation: `{}.{}` references `{}`",
                            child_tbl.name, col.name, tbl.name
                        )));
                    }
                    return Err(HpqlError::Storage(
                        "foreign key RESTRICT violation: row is referenced by another table"
                            .to_owned(),
                    ));
                }
                FkAction::Cascade => {
                    for child in &matching_children {
                        let child_pk_bytes = Self::encode_pk_from_row(child_tbl, child)?;
                        let Some(live_child) =
                            Self::fetch_row_by_pk_bytes(&tx.data, db, child_tbl, &child_pk_bytes)?
                        else {
                            continue;
                        };
                        if !live_child.get(&col.name).is_some_and(|v| {
                            !matches!(v, Value::Null) && values_equal(v, parent_val)
                        }) {
                            continue;
                        }
                        fk_changes = fk_changes.saturating_add(self.delete_row_with_fk(
                            db,
                            child_tbl,
                            &live_child,
                            tx,
                            caller,
                            incoming_fks,
                            depth + 1,
                        )?);
                    }
                }
                FkAction::SetNull => {
                    for child in &matching_children {
                        let child_pk_bytes = Self::encode_pk_from_row(child_tbl, child)?;
                        let Some(live_child) =
                            Self::fetch_row_by_pk_bytes(&tx.data, db, child_tbl, &child_pk_bytes)?
                        else {
                            continue;
                        };
                        if !live_child.get(&col.name).is_some_and(|v| {
                            !matches!(v, Value::Null) && values_equal(v, parent_val)
                        }) {
                            continue;
                        }
                        let coerced =
                            coerce_value(Value::Null, &col.col_type, col.nullable, &col.name)?;
                        let mut updated = live_child.clone();
                        updated.insert(col.name.clone(), coerced);
                        if child_tbl.has_generated_columns() {
                            materialize_generated_columns(child_tbl, &mut updated)?;
                        }
                        if child_tbl.has_check_constraints() {
                            verify_check_constraints(child_tbl, &updated)?;
                        }
                        self.verify_foreign_keys_in_cat(
                            &tx.data,
                            tx.pending_catalog.as_ref(),
                            db,
                            child_tbl,
                            &updated,
                        )?;
                        Self::write_row_with_indexes(
                            db,
                            child_tbl,
                            &child_pk_bytes,
                            &updated,
                            Some(&live_child),
                            tx,
                        )?;
                        fk_changes = fk_changes.saturating_add(1);
                        fk_changes = fk_changes.saturating_add(self.propagate_fk_updates(
                            db,
                            child_tbl,
                            &live_child,
                            &updated,
                            tx,
                            caller,
                            incoming_fks,
                            depth + 1,
                        )?);
                    }
                }
                _ => {}
            }
        }

        Ok(fk_changes)
    }

    fn matching_fk_children(
        view: &dyn ReadView,
        db: &str,
        child_tbl: &TableDef,
        child_col: &str,
        parent_val: Option<&Value>,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let Some(parent_val) = parent_val.filter(|v| !matches!(v, Value::Null)) else {
            return Ok(Vec::new());
        };
        Ok(
            join::children_any_index(view, db, child_tbl, child_col, parent_val)?
                .into_iter()
                .filter(|r| {
                    r.get(child_col)
                        .is_some_and(|v| !matches!(v, Value::Null) && values_equal(v, parent_val))
                })
                .collect(),
        )
    }
}

fn eval_column_default(col: &ColumnDef, default: &ColumnDefault) -> Result<Value, HpqlError> {
    match default {
        ColumnDefault::Text(s) => {
            charge(s.len(), 0)?;
            Ok(Value::Str(s.clone()))
        }
        ColumnDefault::CurrentTimestamp => {
            if matches!(col.col_type, ColumnType::Timestamp) {
                Ok(Value::Timestamp(now_micros()))
            } else {
                Ok(default.value())
            }
        }
        ColumnDefault::CurrentDate => {
            if matches!(col.col_type, ColumnType::Date) {
                let days = i32::try_from(now_micros().div_euclid(86_400_000_000)).unwrap_or(0);
                Ok(Value::Date(days))
            } else {
                Ok(default.value())
            }
        }
        ColumnDefault::Expr(sql) => {
            let expr = cached_partial_where_expr(sql)?;
            if expr_has_subquery(&expr) || expr_references_any_col(&expr) {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!(
                        "DEFAULT expression `({sql})` cannot reference columns or subqueries"
                    ),
                });
            }
            eval_expr(&expr, None, &Params::new())
        }
        other => Ok(other.value()),
    }
}

fn expr_references_any_col(expr: &Expr) -> bool {
    match expr {
        Expr::Col(_) | Expr::Param(_) => true,
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            expr_references_any_col(e)
        }
        Expr::Binary { left, right, .. } => {
            expr_references_any_col(left) || expr_references_any_col(right)
        }
        Expr::InList { expr, list, .. } => {
            expr_references_any_col(expr) || list.iter().any(expr_references_any_col)
        }
        Expr::FuncCall { args, .. } => args.iter().any(expr_references_any_col),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, t)| expr_references_any_col(c) || expr_references_any_col(t))
                || else_expr.as_deref().is_some_and(expr_references_any_col)
        }
        _ => false,
    }
}

fn input_value(col: &ColumnDef, input: Option<Value>) -> Result<Value, HpqlError> {
    let value = match (input, &col.default_value) {
        (Some(value), _) => value,
        (None, Some(default)) => eval_column_default(col, default)?,
        (None, None) => Value::Null,
    };
    coerce_value(value, &col.col_type, col.nullable, &col.name)
}

const ROW_CODEC_RAW: u8 = 0x00;
const ROW_CODEC_LZ4: u8 = 0x01;
const ROW_CODEC_POS_RAW: u8 = 0x02;
const ROW_CODEC_POS_LZ4: u8 = 0x03;
const LZ4_MIN_ROW_BYTES: usize = 256;

/// Encodes a row positionally in `tbl.columns` order using `0x04` (offset-indexed)
/// or transparent LZ4 (`0x03`) for large blobs (`>= 4 KiB`).
///
/// `VIRTUAL` generated columns are persisted as `NULL` (1 byte) and recomputed on decode.
pub(crate) fn encode_row_for_table(tbl: &TableDef, row: &RowMap) -> Result<Vec<u8>, HpqlError> {
    let values: Vec<&Value> = tbl
        .columns
        .iter()
        .map(|col| {
            if col.is_virtual_generated() {
                &Value::Null
            } else {
                row.get(&col.name).unwrap_or(&Value::Null)
            }
        })
        .collect();
    let indexed = row_codec::encode_indexed_refs(&values)?;
    if indexed.len() >= 4096 {
        let raw = postcard::to_allocvec(&values)
            .map_err(|e| HpqlError::Storage(format!("positional row encoding failed: {e}")))?;
        let compressed = lz4_flex::compress_prepend_size(&raw);
        if compressed.len() + 1 < indexed.len() {
            let mut out = Vec::with_capacity(1 + compressed.len());
            out.push(ROW_CODEC_POS_LZ4);
            out.extend_from_slice(&compressed);
            return Ok(out);
        }
    }
    Ok(indexed)
}

/// Decodes a row directly into positional `Vec<Value>` in `tbl.columns` order without
/// building a `BTreeMap<String, Value>` when stored with `0x04`/`0x02`/`0x03`.
pub(crate) fn decode_positional_for_table(
    tbl: &TableDef,
    bytes: &[u8],
) -> Result<Vec<Value>, HpqlError> {
    charge(
        32 + bytes.len() + tbl.columns.len() * 24,
        tbl.columns.len().max(1),
    )?;
    let mut vals = if let Some(iv) = row_codec::IndexedRowView::parse(bytes) {
        iv.decode_all(tbl.columns.len())?
    } else if let Some((&tag, rest)) = bytes.split_first() {
        match tag {
            ROW_CODEC_POS_RAW => {
                let mut v: Vec<Value> = postcard::from_bytes(rest).map_err(|e| {
                    HpqlError::Storage(format!("positional row decode failed: {e}"))
                })?;
                if v.len() < tbl.columns.len() {
                    v.resize(tbl.columns.len(), Value::Null);
                }
                v
            }
            ROW_CODEC_POS_LZ4 => {
                charge_decompression(rest)?;
                let plain = lz4_flex::decompress_size_prepended(rest).map_err(|e| {
                    HpqlError::Storage(format!("lz4 positional row decompression failed: {e}"))
                })?;
                let mut v: Vec<Value> = postcard::from_bytes(&plain).map_err(|e| {
                    HpqlError::Storage(format!("lz4 positional row decode failed: {e}"))
                })?;
                if v.len() < tbl.columns.len() {
                    v.resize(tbl.columns.len(), Value::Null);
                }
                v
            }
            _ => {
                let map = decode_row_payload(bytes)?;
                tbl.columns
                    .iter()
                    .map(|col| map.get(&col.name).cloned().unwrap_or(Value::Null))
                    .collect()
            }
        }
    } else {
        let map = decode_row_payload(bytes)?;
        tbl.columns
            .iter()
            .map(|col| map.get(&col.name).cloned().unwrap_or(Value::Null))
            .collect()
    };
    if tbl.has_virtual_generated_columns() {
        let mut row = hydrate_positional_row(tbl, vals);
        materialize_generated_columns(tbl, &mut row)?;
        vals = tbl
            .columns
            .iter()
            .map(|col| row.remove(&col.name).unwrap_or(Value::Null))
            .collect();
    }
    Ok(vals)
}

/// Decodes a row stored with `0x04`, `0x02`/`0x03`, or legacy map codecs (`0x00`/`0x01`).
pub(crate) fn decode_row_for_table(tbl: &TableDef, bytes: &[u8]) -> Result<RowMap, HpqlError> {
    charge(
        64 + bytes.len() + tbl.columns.len() * 128,
        tbl.columns.len().max(1),
    )?;
    let mut row = if let Some(iv) = row_codec::IndexedRowView::parse(bytes) {
        let vals = iv.decode_all(tbl.columns.len())?;
        hydrate_positional_row(tbl, vals)
    } else if let Some((&tag, rest)) = bytes.split_first() {
        match tag {
            ROW_CODEC_POS_RAW => {
                let vals: Vec<Value> = postcard::from_bytes(rest).map_err(|e| {
                    HpqlError::Storage(format!("positional row decode failed: {e}"))
                })?;
                hydrate_positional_row(tbl, vals)
            }
            ROW_CODEC_POS_LZ4 => {
                charge_decompression(rest)?;
                let plain = lz4_flex::decompress_size_prepended(rest).map_err(|e| {
                    HpqlError::Storage(format!("lz4 positional row decompression failed: {e}"))
                })?;
                let vals: Vec<Value> = postcard::from_bytes(&plain).map_err(|e| {
                    HpqlError::Storage(format!("lz4 positional row decode failed: {e}"))
                })?;
                hydrate_positional_row(tbl, vals)
            }
            _ => decode_row_payload(bytes)?,
        }
    } else {
        decode_row_payload(bytes)?
    };
    if tbl.has_virtual_generated_columns() {
        materialize_generated_columns(tbl, &mut row)?;
    }
    Ok(row)
}

/// Computes topological evaluation order for generated columns, failing closed on cycles.
fn generated_topo_order_from_deps(
    tbl: &TableDef,
    deps: &HashMap<usize, Vec<usize>>,
) -> Result<Vec<usize>, HpqlError> {
    let mut gen_cols: Vec<usize> = deps.keys().copied().collect();
    gen_cols.sort_unstable();
    let mut in_degree: HashMap<usize, usize> = gen_cols.iter().map(|&c| (c, 0)).collect();
    let mut dependents: HashMap<usize, Vec<usize>> = HashMap::new();
    for (&col_idx, refs) in deps {
        for &dep in refs {
            if in_degree.contains_key(&dep) {
                *in_degree.entry(col_idx).or_default() += 1;
                dependents.entry(dep).or_default().push(col_idx);
            }
        }
    }
    let mut ready: BTreeSet<usize> = in_degree
        .iter()
        .filter_map(|(&c, &deg)| (deg == 0).then_some(c))
        .collect();
    let mut order = Vec::with_capacity(gen_cols.len());
    while let Some(next) = ready.pop_first() {
        order.push(next);
        if let Some(children) = dependents.get(&next) {
            for &child in children {
                let deg = in_degree.entry(child).or_default();
                *deg = deg.saturating_sub(1);
                if *deg == 0 {
                    ready.insert(child);
                }
            }
        }
    }
    if order.len() != gen_cols.len() {
        let cycle_names: Vec<&str> = gen_cols
            .iter()
            .filter(|c| !order.contains(c))
            .map(|&c| tbl.columns[c].name.as_str())
            .collect();
        return Err(HpqlError::Storage(format!(
            "cyclic generated column dependency on `{}` involving: {}",
            tbl.name,
            cycle_names.join(", ")
        )));
    }
    Ok(order)
}

/// Evaluates all `GENERATED ALWAYS AS (...)` columns in topological dependency order.
pub(crate) fn materialize_generated_columns(
    tbl: &TableDef,
    row: &mut RowMap,
) -> Result<(), HpqlError> {
    let mut deps: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut parsed: HashMap<usize, Arc<Expr>> = HashMap::new();
    for (idx, col) in tbl.columns.iter().enumerate() {
        if let Some(gen_def) = &col.generated {
            let expr = cached_partial_where_expr(&gen_def.expr_sql)?;
            let mut refs = Vec::new();
            validate_deterministic_row_expr(
                tbl,
                &expr,
                &format!("generated column `{}`", col.name),
                &mut refs,
            )?;
            deps.insert(idx, refs);
            parsed.insert(idx, expr);
        }
    }
    if deps.is_empty() {
        return Ok(());
    }
    let order = generated_topo_order_from_deps(tbl, &deps)?;
    let empty_params = Params::new();
    for col_idx in order {
        let col = &tbl.columns[col_idx];
        let expr = &parsed[&col_idx];
        let val = eval_expr(expr, Some(row), &empty_params)?;
        let coerced = coerce_value(val, &col.col_type, col.nullable, &col.name)?;
        row.insert(col.name.clone(), coerced);
    }
    Ok(())
}

/// Enforces all table- and column-level `CHECK (...)` constraints against a materialized row.
///
/// Follows SQL / `SQLite` 3VL semantics: a check passes when it evaluates to truthy or `NULL`,
/// and fails only when it evaluates to `false` or numeric `0`.
pub(crate) fn verify_check_constraints(tbl: &TableDef, row: &RowMap) -> Result<(), HpqlError> {
    if tbl.check_constraints.is_empty() {
        return Ok(());
    }
    let empty_params = Params::new();
    for chk in &tbl.check_constraints {
        let expr = cached_partial_where_expr(&chk.expr_sql)?;
        let val = eval_expr(&expr, Some(row), &empty_params)?;
        if !matches!(val, Value::Null) && !is_truthy(&val) {
            let label = chk
                .name
                .as_deref()
                .map_or_else(|| chk.expr_sql.clone(), ToOwned::to_owned);
            return Err(HpqlError::Storage(format!(
                "CHECK constraint failed on `{}`: {label}",
                tbl.name
            )));
        }
    }
    Ok(())
}

const MAX_DECOMPRESSED_ROW_BYTES: usize = 64 * 1024 * 1024;

fn charge_decompression(bytes: &[u8]) -> Result<(), HpqlError> {
    if let Some(len) = bytes.first_chunk::<4>() {
        let uncompressed = u32::from_le_bytes(*len) as usize;
        if uncompressed > MAX_DECOMPRESSED_ROW_BYTES
            || uncompressed > bytes.len().saturating_mul(256).saturating_add(1024)
        {
            return Err(HpqlError::ResourceLimit(
                "decompressed row exceeds bounds".into(),
            ));
        }
        // Both the decompression buffer and the decoded values can be live.
        charge(uncompressed.saturating_mul(2), 1)?;
    }
    Ok(())
}

pub(super) fn attach_rowid_alias(tbl: &TableDef, map: &mut RowMap) {
    if tbl.hidden_rowid_col().is_none()
        && let Some(real_col) = tbl.rowid_column_name()
        && let Some(v) = map.get(real_col).cloned()
    {
        if map.contains_key("rowid") {
            map.insert("__hpql_rowid_alias".to_owned(), v);
        } else {
            map.insert("rowid".to_owned(), v);
        }
    }
}

fn hydrate_positional_row(tbl: &TableDef, vals: Vec<Value>) -> RowMap {
    let mut map = RowMap::new();
    let mut iter = vals.into_iter();
    for col in &tbl.columns {
        let val = iter.next().unwrap_or(Value::Null);
        map.insert(col.name.clone(), val);
    }
    map
}

/// Encodes a row with `postcard` and applies transparent pure-Rust LZ4 compression
/// when the serialized row is `>= 256` bytes and compresses smaller.
#[allow(dead_code)]
pub(crate) fn encode_row_payload(row: &RowMap) -> Result<Vec<u8>, HpqlError> {
    let raw = postcard::to_allocvec(row)
        .map_err(|e| HpqlError::Storage(format!("row binary encoding failed: {e}")))?;
    if raw.len() >= LZ4_MIN_ROW_BYTES {
        let compressed = lz4_flex::compress_prepend_size(&raw);
        if compressed.len() < raw.len() {
            let mut out = Vec::with_capacity(1 + compressed.len());
            out.push(ROW_CODEC_LZ4);
            out.extend_from_slice(&compressed);
            return Ok(out);
        }
    }
    let mut out = Vec::with_capacity(1 + raw.len());
    out.push(ROW_CODEC_RAW);
    out.extend_from_slice(&raw);
    Ok(out)
}

/// Decodes a row previously encoded by [`encode_row_payload`] (with backwards compatibility
/// for untagged legacy `postcard` rows).
pub(crate) fn decode_row_payload(bytes: &[u8]) -> Result<RowMap, HpqlError> {
    if let Some((&tag, rest)) = bytes.split_first() {
        match tag {
            ROW_CODEC_RAW => {
                if let Ok(map) = postcard::from_bytes(rest) {
                    return Ok(map);
                }
            }
            ROW_CODEC_LZ4 => {
                charge_decompression(rest)?;
                let plain = lz4_flex::decompress_size_prepended(rest).map_err(|e| {
                    HpqlError::Storage(format!("lz4 row decompression failed: {e}"))
                })?;
                return postcard::from_bytes(&plain)
                    .map_err(|e| HpqlError::Storage(format!("corrupt lz4 row payload: {e}")));
            }
            _ => {}
        }
    }
    postcard::from_bytes(bytes)
        .map_err(|e| HpqlError::Storage(format!("corrupt binary row payload: {e}")))
}

// Evaluate each key once. A fallible comparator that substitutes NULL after
// exceeding a limit can violate the ordering contract during a sort.
fn sort_rows(
    rows: &mut Vec<RowMap>,
    order: &[OrderItem],
    params: &Params,
) -> Result<(), HpqlError> {
    if rows.len() < 2 || order.is_empty() {
        return Ok(());
    }
    if spill::should_external_sort(rows) {
        return spill::external_sort_rows(rows, order, params);
    }
    let n = rows.len();
    charge(
        n.saturating_mul(96 + size_of::<Value>() * order.len()),
        n.saturating_mul(order.len())
            .saturating_mul(n.ilog2() as usize),
    )?;
    let mut keyed = Vec::with_capacity(n);
    for row in rows.drain(..) {
        let keys = order
            .iter()
            .map(|item| eval_expr(&item.expr, Some(&row), params))
            .collect::<Result<Vec<_>, _>>()?;
        keyed.push((keys, row));
    }
    keyed.sort_by(|(a, _), (b, _)| compare_keys(a, b, order));
    rows.extend(keyed.into_iter().map(|(_, row)| row));
    Ok(())
}

// Aggregate results and fallback values can have different numeric types.
fn compare_keys(a: &[Value], b: &[Value], order: &[OrderItem]) -> std::cmp::Ordering {
    let sqlite_mode = crate::eval::is_sqlite_mode();
    for ((left, right), item) in a.iter().zip(b).zip(order) {
        if let Some(nulls) = item.nulls {
            match (matches!(left, Value::Null), matches!(right, Value::Null)) {
                (true, true) => continue,
                (true, false) => {
                    return match nulls {
                        NullsOrder::First => std::cmp::Ordering::Less,
                        NullsOrder::Last => std::cmp::Ordering::Greater,
                    };
                }
                (false, true) => {
                    return match nulls {
                        NullsOrder::First => std::cmp::Ordering::Greater,
                        NullsOrder::Last => std::cmp::Ordering::Less,
                    };
                }
                (false, false) => {}
            }
        }
        let ord = if matches!(item.expr, Expr::Collate { nocase: true, .. })
            && let (Value::Str(ls), Value::Str(rs)) = (left, right)
        {
            if sqlite_mode {
                ls.as_bytes()
                    .iter()
                    .map(u8::to_ascii_lowercase)
                    .cmp(rs.as_bytes().iter().map(u8::to_ascii_lowercase))
            } else {
                ls.to_lowercase().cmp(&rs.to_lowercase())
            }
        } else {
            compare_values(left, right)
        };
        if !ord.is_eq() {
            return if item.order == SortOrder::Desc {
                ord.reverse()
            } else {
                ord
            };
        }
    }
    std::cmp::Ordering::Equal
}

fn format_cursor_value(key: &Value) -> String {
    match key {
        Value::Uuid(u) => u.to_string(),
        Value::Str(s) => s.clone(),
        Value::I32(n) => n.to_string(),
        Value::I64(n) | Value::Timestamp(n) => n.to_string(),
        Value::Date(d) => d.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Decimal { mantissa, scale } => {
            if *scale == 0 {
                mantissa.to_string()
            } else {
                let sign = if *mantissa < 0 { "-" } else { "" };
                let digits = mantissa.unsigned_abs().to_string();
                let s = usize::from(*scale);
                if digits.len() <= s {
                    format!("{sign}0.{}{digits}", "0".repeat(s - digits.len()))
                } else {
                    let split = digits.len() - s;
                    format!("{sign}{}.{}", &digits[..split], &digits[split..])
                }
            }
        }
        other => format!("{other:?}"),
    }
}

fn parse_cursor_for_sample(raw: Value, sample: Option<&Value>) -> Value {
    let Value::Str(text) = &raw else {
        return raw;
    };
    match sample {
        Some(Value::I32(_) | Value::I64(_) | Value::Timestamp(_)) => {
            text.parse::<i64>().map_or(raw, Value::I64)
        }
        Some(Value::Date(_)) => text.parse::<i32>().map_or(raw, Value::Date),
        Some(Value::Uuid(_)) => Uuid::parse_str(text).map_or(raw, Value::Uuid),
        Some(Value::Bool(_)) => text.parse::<bool>().map_or(raw, Value::Bool),
        _ => raw,
    }
}

fn page_range(
    rows: &[RowMap],
    pk_name: &str,
    q: &GetQuery,
    params: &Params,
    offset_applied: bool,
) -> Result<(std::ops::Range<usize>, Option<String>), HpqlError> {
    let mut start = 0usize;
    if let Some(cursor_spec) = &q.after {
        let raw_cursor = match cursor_spec {
            CursorSpec::Param(name) => {
                params.get(name).cloned().ok_or_else(|| HpqlError::Syntax {
                    offset: 0,
                    message: format!("missing cursor parameter `${name}`"),
                })?
            }
            CursorSpec::Literal(lit) => Value::Str(lit.clone()),
        };
        let cursor_val =
            parse_cursor_for_sample(raw_cursor, rows.first().and_then(|r| r.get(pk_name)));
        if let Some(pos) = rows
            .iter()
            .position(|r| r.get(pk_name).is_some_and(|v| values_equal(v, &cursor_val)))
        {
            start = pos + 1;
        } else {
            // Cursor row was deleted or does not exist: advance past it in PK order if
            // the result is ordered by PK, rather than silently restarting from offset 0.
            let pk_dir = if q.order_by.is_empty() {
                Some(SortOrder::Asc)
            } else if let [
                OrderItem {
                    expr: Expr::Col(c),
                    order,
                    ..
                },
            ] = q.order_by.as_slice()
                && c.name == pk_name
                && qualifier_matches_table(c.qualifier.as_deref(), &q.table, q.alias.as_deref())
            {
                Some(*order)
            } else {
                None
            };
            start = if let Some(dir) = pk_dir {
                rows.iter()
                    .position(|r| {
                        r.get(pk_name).is_some_and(|v| {
                            let ord = compare_values(v, &cursor_val);
                            match dir {
                                SortOrder::Asc => ord.is_gt(),
                                SortOrder::Desc => ord.is_lt(),
                            }
                        })
                    })
                    .unwrap_or(rows.len())
            } else {
                rows.len()
            };
        }
    }
    if !offset_applied {
        start = start
            .saturating_add(q.offset.unwrap_or_default())
            .min(rows.len());
    }
    let limit = q
        .limit
        .or_else(|| q.near.as_ref().map(|n| n.limit))
        .unwrap_or(usize::MAX);
    let end = start.saturating_add(limit).min(rows.len());
    let cursor = if start < end && end < rows.len() {
        rows[end - 1].get(pk_name).map(format_cursor_value)
    } else {
        None
    };
    Ok((start..end, cursor))
}

fn canonicalize_host(host: &str) -> std::borrow::Cow<'_, str> {
    if let Ok(std::net::IpAddr::V6(v6)) = host.parse::<std::net::IpAddr>()
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        return std::borrow::Cow::Owned(v4.to_string());
    }
    std::borrow::Cow::Borrowed(host)
}

fn cidr_matches(pattern: &str, client: &str) -> bool {
    let Some((net_str, bits_str)) = pattern.split_once('/') else {
        return false;
    };
    let (Ok(net_ip), Ok(client_ip), Ok(prefix_len)) = (
        net_str.parse::<std::net::IpAddr>(),
        client.parse::<std::net::IpAddr>(),
        bits_str.parse::<u32>(),
    ) else {
        return false;
    };
    match (net_ip, client_ip) {
        (std::net::IpAddr::V4(n), std::net::IpAddr::V4(c)) if prefix_len <= 32 => {
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - prefix_len)
            };
            (u32::from(n) & mask) == (u32::from(c) & mask)
        }
        (std::net::IpAddr::V6(n), std::net::IpAddr::V6(c)) if prefix_len <= 128 => {
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - prefix_len)
            };
            (u128::from(n) & mask) == (u128::from(c) & mask)
        }
        _ => false,
    }
}

fn host_matches(pattern: &str, client_host: &str) -> bool {
    let client = canonicalize_host(client_host);
    let client_ref = client.as_ref();
    if pattern == "%" || pattern == client_ref {
        return true;
    }
    if pattern == "localhost" && matches!(client_ref, "127.0.0.1" | "::1" | "unix") {
        return true;
    }
    if pattern.contains('/') {
        return cidr_matches(pattern, client_ref);
    }
    if let Some(prefix) = pattern.strip_suffix('%') {
        if prefix.ends_with('.') || prefix.ends_with(':') {
            return client_ref.starts_with(prefix);
        }
        // Reject ambiguous partial-octet IP prefixes (e.g. `10.0.0.1%` matching `10.0.0.100`).
        if client_ref.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        return client_ref.starts_with(prefix);
    }
    false
}

fn is_transactional_ddl(stmt: &Statement) -> bool {
    matches!(
        stmt,
        Statement::CreateTable { .. }
            | Statement::CreateTrigger { .. }
            | Statement::DropTrigger { .. }
            | Statement::DropTable { .. }
            | Statement::AlterTable { .. }
    )
}

fn is_ddl_or_admin(stmt: &Statement) -> bool {
    matches!(
        stmt,
        Statement::CreateTable { .. }
            | Statement::CreateTrigger { .. }
            | Statement::DropTrigger { .. }
            | Statement::Track { .. }
            | Statement::DropTable { .. }
            | Statement::AlterTable { .. }
            | Statement::CreateDatabase { .. }
            | Statement::DropDatabase { .. }
            | Statement::CreateUser { .. }
            | Statement::AlterUser { .. }
            | Statement::DropUser { .. }
            | Statement::Grant { .. }
            | Statement::Revoke { .. }
    )
}

fn is_session_meta_stmt(stmt: &Statement) -> bool {
    matches!(
        stmt,
        Statement::SetOption { .. }
            | Statement::UseDatabase { .. }
            | Statement::ShowDatabases
            | Statement::ShowTables
            | Statement::ShowUsers
            | Statement::ShowGrants { .. }
            | Statement::ShowIndexes { .. }
            | Statement::ShowColumns { .. }
    )
}

/// Returns true if a statement (including any nested subquery) uses `FOR UPDATE`.
pub fn statement_has_for_update(stmt: &Statement) -> bool {
    fn query_has_for_update(q: &GetQuery) -> bool {
        if q.for_update
            || q.derived
                .as_ref()
                .is_some_and(|s| query_has_for_update(&s.query))
            || q.table_func
                .as_ref()
                .is_some_and(|tf| tf.args.iter().any(expr_has_for_update))
            || q.ctes.iter().any(|c| query_has_for_update(&c.query))
            || q.set_ops.iter().any(|b| query_has_for_update(&b.query))
        {
            return true;
        }
        if q.joins.iter().any(|j| {
            j.subquery.as_deref().is_some_and(query_has_for_update)
                || j.table_func
                    .as_ref()
                    .is_some_and(|tf| tf.args.iter().any(expr_has_for_update))
                || expr_has_for_update(&j.on)
        }) {
            return true;
        }
        if q.filter.as_ref().is_some_and(expr_has_for_update)
            || q.having.as_ref().is_some_and(expr_has_for_update)
            || q.group_by.iter().any(expr_has_for_update)
        {
            return true;
        }
        q.select.iter().any(|item| match item {
            SelectItem::Expr { expr, .. } => expr_has_for_update(expr),
            SelectItem::Nested(n) => n.filter.as_ref().is_some_and(expr_has_for_update),
            _ => false,
        })
    }
    fn expr_has_for_update(expr: &Expr) -> bool {
        match expr {
            Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
                query_has_for_update(sub)
            }
            Expr::InSubquery { expr, subquery, .. } => {
                expr_has_for_update(expr) || query_has_for_update(subquery)
            }
            Expr::Binary { left, right, .. } => {
                expr_has_for_update(left) || expr_has_for_update(right)
            }
            Expr::Not(inner) | Expr::IsNull { expr: inner, .. } => expr_has_for_update(inner),
            Expr::InList { expr, list, .. } => {
                expr_has_for_update(expr) || list.iter().any(expr_has_for_update)
            }
            Expr::Case {
                branches,
                else_expr,
            } => {
                branches
                    .iter()
                    .any(|(c, r)| expr_has_for_update(c) || expr_has_for_update(r))
                    || else_expr.as_deref().is_some_and(expr_has_for_update)
            }
            Expr::GroupConcat(group) => group.expressions().any(expr_has_for_update),
            Expr::FilteredAgg { agg, filter } => {
                expr_has_for_update(agg) || expr_has_for_update(filter)
            }
            Expr::FuncCall { args, .. } => args.iter().any(expr_has_for_update),
            Expr::Exists { filter, .. } => filter.as_deref().is_some_and(expr_has_for_update),
            _ => false,
        }
    }
    match stmt {
        Statement::Get(q) | Statement::Analyze(q) => query_has_for_update(q),
        Statement::Update(q) => {
            expr_has_for_update(&q.filter)
                || q.assignments.iter().any(|(_, e)| expr_has_for_update(e))
        }
        Statement::Delete(q) => expr_has_for_update(&q.filter),
        Statement::Put(q) => {
            q.source
                .as_ref()
                .is_some_and(|(_, source)| query_has_for_update(source))
                || q.rows
                    .iter()
                    .flat_map(|r| r.iter())
                    .any(|(_, e)| expr_has_for_update(e))
        }
        _ => false,
    }
}

fn qualifier_matches_table(qual: Option<&str>, table_name: &str, alias: Option<&str>) -> bool {
    match (qual, alias) {
        (None, _) => true,
        (Some(q), Some(a)) => q == a,
        (Some(q), None) => q == table_name,
    }
}

fn can_hash_join(
    left_rows: &[RowMap],
    right_rows: &[RowMap],
    left_col: &ColRef,
    right_col: &ColRef,
) -> bool {
    let right_unqual = ColRef {
        qualifier: None,
        name: right_col.name.clone(),
    };
    let mut family: Option<u8> = None;
    for rrow in right_rows {
        let rv = resolve_col(&right_unqual, Some(rrow));
        if !matches!(rv, Value::Null) {
            let f = join::hash_family(&rv);
            if let Some(prev) = family {
                if prev != f {
                    return false;
                }
            } else {
                family = Some(f);
            }
        }
    }
    let Some(right_family) = family else {
        return true;
    };
    for lrow in left_rows {
        let lv = resolve_col(left_col, Some(lrow));
        if !matches!(lv, Value::Null) && join::hash_family(&lv) != right_family {
            return false;
        }
    }
    true
}

// A column from the current (or inner-joined) table cannot be resolved during planning.
// A deterministic expression over literals, bound parameters, and qualified outer-row
// columns can be constant-folded once per inner execution before access planning.
fn probe_value(
    expr: &Expr,
    table: &str,
    alias: Option<&str>,
    joins: &[hpql_lang::ast::JoinClause],
    outer: Option<&RowMap>,
    params: &Params,
) -> Option<Value> {
    if let Expr::Col(col) = expr {
        let qualifier = col.qualifier.as_deref()?;
        if qualifier_matches_table(Some(qualifier), table, alias)
            || qualifier_matches_joins(qualifier, joins)
        {
            return None;
        }
        let value = outer?.get(&format!("{qualifier}.{}", col.name))?;
        charge(heap_bytes(value), 1).ok()?;
        return Some(value.clone());
    }
    if !is_foldable_probe_expr(expr, table, alias, joins, outer) {
        return None;
    }
    eval_expr(expr, outer, params).ok()
}

fn qualifier_matches_joins(qualifier: &str, joins: &[hpql_lang::ast::JoinClause]) -> bool {
    joins.iter().any(|j| {
        j.alias.as_deref().unwrap_or(j.table.as_str()) == qualifier
            || (j.alias.is_none() && j.table == qualifier)
    })
}

fn is_foldable_probe_func(name: &str, args: &[Expr]) -> bool {
    match name.to_ascii_lowercase().as_str() {
        "count" | "sum" | "avg" | "total" | "json_group_array" | "json_group_object" | "uuid"
        | "uuid7" | "random" | "randomblob" | "now" | "changes" | "total_changes"
        | "last_insert_rowid" | "raise" => false,
        "min" | "max" if args.len() <= 1 => false,
        "unix_timestamp" if args.is_empty() => false,
        "julianday" | "unixepoch" | "strftime" | "date" | "time" | "datetime" => {
            !args.is_empty()
                && !args
                    .iter()
                    .any(|a| matches!(a, Expr::Str(s) if s.eq_ignore_ascii_case("now")))
        }
        _ => true,
    }
}

fn is_foldable_probe_expr(
    expr: &Expr,
    table: &str,
    alias: Option<&str>,
    joins: &[hpql_lang::ast::JoinClause],
    outer: Option<&RowMap>,
) -> bool {
    match expr {
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::VecLit(_)
        | Expr::Param(_) => true,
        Expr::Col(col) => {
            let Some(qualifier) = col.qualifier.as_deref() else {
                return false;
            };
            if qualifier_matches_table(Some(qualifier), table, alias)
                || qualifier_matches_joins(qualifier, joins)
            {
                return false;
            }
            outer.is_some_and(|o| o.contains_key(&format!("{qualifier}.{}", col.name)))
        }
        Expr::Binary { left, right, .. } => {
            is_foldable_probe_expr(left, table, alias, joins, outer)
                && is_foldable_probe_expr(right, table, alias, joins, outer)
        }
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            is_foldable_probe_expr(e, table, alias, joins, outer)
        }
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => {
            !*distinct
                && is_foldable_probe_func(name, args)
                && args
                    .iter()
                    .all(|a| is_foldable_probe_expr(a, table, alias, joins, outer))
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches.iter().all(|(c, v)| {
                is_foldable_probe_expr(c, table, alias, joins, outer)
                    && is_foldable_probe_expr(v, table, alias, joins, outer)
            }) && else_expr
                .as_deref()
                .is_none_or(|e| is_foldable_probe_expr(e, table, alias, joins, outer))
        }
        Expr::InList { expr, list, .. } => {
            is_foldable_probe_expr(expr, table, alias, joins, outer)
                && list
                    .iter()
                    .all(|item| is_foldable_probe_expr(item, table, alias, joins, outer))
        }
        Expr::GroupConcat(_)
        | Expr::FilteredAgg { .. }
        | Expr::Window { .. }
        | Expr::Exists { .. }
        | Expr::InSubquery { .. }
        | Expr::ExistsSubquery { .. }
        | Expr::ScalarSubquery(_)
        | _ => false,
    }
}

fn sqlite_numeric_affinity_blocks_text_index(
    table: Option<&TableDef>,
    col_name: &str,
    probe_expr: &Expr,
    val: &Value,
) -> bool {
    let Some(tbl) = table else {
        return false;
    };
    crate::eval::is_sqlite_mode()
        && crate::eval::expr_has_col_affinity(probe_expr)
        && crate::eval::is_numeric_value(val)
        && tbl
            .resolve_column_name(col_name)
            .and_then(|n| tbl.columns.iter().find(|c| c.name == n))
            .is_some_and(|c| {
                matches!(
                    c.col_type,
                    ColumnType::Str { .. }
                        | ColumnType::Char(_)
                        | ColumnType::MediumText
                        | ColumnType::LongText
                )
            })
}

fn collect_eq_predicates(
    expr: &Expr,
    table_name: &str,
    alias: Option<&str>,
    outer: Option<&RowMap>,
    params: &Params,
) -> Vec<(String, Value)> {
    collect_eq_predicates_with_joins(expr, None, table_name, alias, &[], outer, params)
}

fn collect_eq_predicates_with_joins(
    expr: &Expr,
    table: Option<&TableDef>,
    table_name: &str,
    alias: Option<&str>,
    joins: &[hpql_lang::ast::JoinClause],
    outer: Option<&RowMap>,
    params: &Params,
) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            out.extend(collect_eq_predicates_with_joins(
                left, table, table_name, alias, joins, outer, params,
            ));
            out.extend(collect_eq_predicates_with_joins(
                right, table, table_name, alias, joins, outer, params,
            ));
        }
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => {
            if let Expr::Col(col) = left.as_ref()
                && !matches!(right.as_ref(), Expr::Collate { nocase: true, .. })
                && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
                && let Some(val) = probe_value(right, table_name, alias, joins, outer, params)
                && !sqlite_numeric_affinity_blocks_text_index(table, &col.name, right, &val)
            {
                out.push((col.name.clone(), val));
            } else if let Expr::Col(col) = right.as_ref()
                && !matches!(left.as_ref(), Expr::Collate { nocase: true, .. })
                && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
                && let Some(val) = probe_value(left, table_name, alias, joins, outer, params)
                && !sqlite_numeric_affinity_blocks_text_index(table, &col.name, left, &val)
            {
                out.push((col.name.clone(), val));
            }
        }
        _ => {}
    }
    out
}

fn select_column_names(
    tbl: &TableDef,
    alias: Option<&str>,
    joined_schemas: &[JoinedSchema],
    select: &[SelectItem],
) -> Result<Vec<String>, HpqlError> {
    let base_qual = alias.unwrap_or(&tbl.name);
    let mut cols = Vec::new();
    for (i, item) in select.iter().enumerate() {
        match item {
            SelectItem::Star => {
                for c in tbl.columns.iter().filter(|c| !c.hidden) {
                    charge(24 + c.name.len(), 1)?;
                    cols.push(c.name.clone());
                }
                for joined in joined_schemas {
                    for c in &joined.columns {
                        charge(24 + c.len(), 1)?;
                        cols.push(c.clone());
                    }
                }
            }
            SelectItem::TableStar(qual) => {
                if let Some(joined) = joined_schemas
                    .iter()
                    .find(|j| j.qualifier == *qual || j.unaliased_table.as_deref() == Some(qual))
                {
                    for c in &joined.columns {
                        charge(24 + c.len(), 1)?;
                        cols.push(c.clone());
                    }
                } else if qual == base_qual || (alias.is_none() && qual == &tbl.name) {
                    for c in tbl.columns.iter().filter(|c| !c.hidden) {
                        charge(24 + c.name.len(), 1)?;
                        cols.push(c.name.clone());
                    }
                } else {
                    return Err(HpqlError::Storage(format!(
                        "unknown table or alias `{qual}` in `{qual}.*`"
                    )));
                }
            }
            SelectItem::Expr { alias: Some(a), .. } => cols.push(a.clone()),
            SelectItem::Expr {
                expr: Expr::Col(ColRef { name, .. }),
                ..
            } => cols.push(name.clone()),
            SelectItem::Expr {
                expr: Expr::Collate { expr, .. },
                ..
            } => match expr.as_ref() {
                Expr::Col(ColRef { name, .. }) => cols.push(name.clone()),
                _ => cols.push(format!("col_{i}")),
            },
            SelectItem::Expr { .. } => cols.push(format!("col_{i}")),
            SelectItem::Nested(n) => cols.push(n.relation.clone()),
        }
    }
    Ok(cols)
}

fn collect_table_schema_cols(tbl: &TableDef, joined_schemas: &[JoinedSchema]) -> Vec<String> {
    let mut cols: Vec<String> = tbl
        .columns
        .iter()
        .filter(|c| !c.hidden)
        .map(|c| c.name.clone())
        .collect();
    if let Some(rid) = tbl.rowid_column_name()
        && !cols.iter().any(|c| c == rid)
    {
        cols.push(rid.to_owned());
    }
    for js in joined_schemas {
        cols.extend(js.columns.iter().cloned());
    }
    cols
}

fn expr_has_aggregate(expr: &Expr) -> bool {
    match expr {
        Expr::GroupConcat(_) | Expr::FilteredAgg { .. } => true,
        // Window functions (`... OVER (...)`) never trigger GROUP BY aggregation.
        Expr::FuncCall { name, args, .. } => match name.to_ascii_uppercase().as_str() {
            "COUNT" | "SUM" | "AVG" | "TOTAL" | "JSON_GROUP_ARRAY" | "JSON_GROUP_OBJECT" => true,
            "MIN" | "MAX" if args.len() <= 1 => true,
            _ => args.iter().any(expr_has_aggregate),
        },
        Expr::Binary { left, right, .. } => expr_has_aggregate(left) || expr_has_aggregate(right),
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            expr_has_aggregate(inner)
        }
        Expr::InList { expr, list, .. } => {
            expr_has_aggregate(expr) || list.iter().any(expr_has_aggregate)
        }
        Expr::InSubquery { expr, .. } => expr_has_aggregate(expr),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, r)| expr_has_aggregate(c) || expr_has_aggregate(r))
                || else_expr.as_deref().is_some_and(expr_has_aggregate)
        }
        _ => false,
    }
}

fn has_aggregates(select: &[SelectItem]) -> bool {
    // LIMIT must apply to the aggregate result, never to its input rows.
    // Descend through scalar wrappers while keeping subqueries in their own scope.
    select
        .iter()
        .any(|item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_aggregate(expr)))
}

#[derive(Clone, Copy)]
struct InSubqueryOpts {
    lhs_is_col: bool,
    nocase: bool,
    negated: bool,
}

struct AggCtx<'a> {
    engine: &'a Engine,
    session: &'a Session,
    params: &'a Params,
    allow_scan: bool,
    ctes: &'a CteEnv,
    cache: &'a mut subquery::SubqueryCache,
}

impl AggCtx<'_> {
    fn eval_row(&mut self, expr: &Expr, row: &RowMap) -> Result<Value, HpqlError> {
        if expr_has_subquery(expr) {
            self.engine.eval_expr_with_subquery_and_ctes(
                self.session,
                expr,
                row,
                self.params,
                self.allow_scan,
                Some(&mut *self.cache),
                self.ctes,
            )
        } else {
            eval_expr(expr, Some(row), self.params)
        }
    }

    fn eval_opt_row(&mut self, expr: &Expr, row: Option<&RowMap>) -> Result<Value, HpqlError> {
        if expr_has_subquery(expr) {
            let empty = RowMap::new();
            self.engine.eval_expr_with_subquery_and_ctes(
                self.session,
                expr,
                row.unwrap_or(&empty),
                self.params,
                self.allow_scan,
                Some(&mut *self.cache),
                self.ctes,
            )
        } else {
            eval_expr(expr, row, self.params)
        }
    }
}

fn eval_having_expr_with_select(
    expr: &Expr,
    select: &[SelectItem],
    rolled_up_terms: &[&Expr],
    bucket: &[&RowMap],
    schema_cols: &[String],
    ctx: &mut AggCtx<'_>,
    select_cache: &mut Vec<Option<Value>>,
) -> Result<bool, HpqlError> {
    let mut ref_names: Vec<String> = Vec::new();
    collect_unqualified_col_names(expr, &mut ref_names);
    let mut alias_hits: Vec<(String, usize)> = Vec::new();
    for name in &ref_names {
        if bucket.first().is_some_and(|r| r.contains_key(name))
            || schema_cols.iter().any(|c| c == name)
        {
            continue;
        }
        if alias_hits.iter().any(|(n, _)| n == name) {
            continue;
        }
        if let Some(idx) = find_select_alias_idx(select, name) {
            alias_hits.push((name.clone(), idx));
        }
    }
    if alias_hits.is_empty() {
        return Ok(is_truthy(&eval_aggregate_expr(expr, bucket, ctx)?));
    }
    if select_cache.len() < select.len() {
        select_cache.resize(select.len(), None);
    }
    let mut local_params = ctx.params.clone();
    let mut replacements: Vec<(String, Expr)> = Vec::with_capacity(alias_hits.len());
    for (name, idx) in alias_hits {
        let val = if let Some(cached) = &select_cache[idx] {
            cached.clone()
        } else {
            let v = if let SelectItem::Expr { expr: sel_expr, .. } = &select[idx] {
                if rolled_up_terms.contains(&sel_expr) {
                    Value::Null
                } else {
                    eval_aggregate_expr(sel_expr, bucket, ctx)?
                }
            } else {
                Value::Null
            };
            select_cache[idx] = Some(v.clone());
            v
        };
        let pname = format!("__hpql_having_sel_{idx}");
        local_params.insert(pname.clone(), val);
        replacements.push((name, Expr::Param(pname)));
    }
    let rewritten = rewrite_unqualified_cols(expr, &replacements);
    let mut local_ctx = AggCtx {
        engine: ctx.engine,
        session: ctx.session,
        params: &local_params,
        allow_scan: ctx.allow_scan,
        ctes: ctx.ctes,
        cache: ctx.cache,
    };
    Ok(is_truthy(&eval_aggregate_expr(
        &rewritten,
        bucket,
        &mut local_ctx,
    )?))
}

fn eval_aggregate_expr(
    expr: &Expr,
    bucket: &[&RowMap],
    ctx: &mut AggCtx<'_>,
) -> Result<Value, HpqlError> {
    charge(0, 1)?;
    match expr {
        Expr::Col(c) => Ok(bucket
            .first()
            .map_or(Value::Null, |r| resolve_col(c, Some(r)))),
        Expr::Binary { left, op, right } => eval_binary_with(left, *op, right, &mut |e| {
            eval_aggregate_expr(e, bucket, ctx)
        }),
        Expr::Not(inner) => match as_tribool(&eval_aggregate_expr(inner, bucket, ctx)?) {
            Some(b) => Ok(Value::Bool(!b)),
            None => Ok(Value::Null),
        },
        Expr::IsNull { expr, negated } => {
            let is_null = matches!(eval_aggregate_expr(expr, bucket, ctx)?, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        Expr::Collate { expr: inner, .. } => eval_aggregate_expr(inner, bucket, ctx),
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let lhs_is_col = crate::eval::expr_has_col_affinity(expr);
            let nocase = crate::eval::expr_collation(expr).unwrap_or(false);
            let lhs = eval_aggregate_expr(expr, bucket, ctx)?;
            eval_in_list_collated(&lhs, lhs_is_col, list, *negated, nocase, &mut |item| {
                eval_aggregate_expr(item, bucket, ctx)
            })
        }
        Expr::InSubquery {
            expr: lhs_expr,
            subquery,
            negated,
        } => {
            let lhs = eval_aggregate_expr(lhs_expr, bucket, ctx)?;
            let lhs_is_col = crate::eval::expr_has_col_affinity(lhs_expr);
            let nocase = crate::eval::expr_collation(lhs_expr).unwrap_or(false);
            let res = ctx.engine.eval_in_subquery_3vl_with_lhs(
                ctx.session,
                lhs,
                InSubqueryOpts {
                    lhs_is_col,
                    nocase,
                    negated: *negated,
                },
                subquery,
                bucket.first().copied(),
                ctx.params,
                ctx.allow_scan,
                Some(&mut *ctx.cache),
                ctx.ctes,
            )?;
            Ok(match res {
                Some(b) => Value::Bool(b),
                None => Value::Null,
            })
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (cond, result) in branches {
                if is_truthy(&eval_aggregate_expr(cond, bucket, ctx)?) {
                    return eval_aggregate_expr(result, bucket, ctx);
                }
            }
            match else_expr {
                Some(fallback) => eval_aggregate_expr(fallback, bucket, ctx),
                None => Ok(Value::Null),
            }
        }
        Expr::GroupConcat(group) => group::concatenate(group, bucket, ctx),
        Expr::FilteredAgg { agg, filter } => {
            let mut filtered: Vec<&RowMap> = Vec::with_capacity(bucket.len());
            for &row in bucket {
                let cond_val = ctx.eval_row(filter, row)?;
                if is_truthy(&cond_val) {
                    filtered.push(row);
                }
            }
            eval_aggregate_expr(agg, &filtered, ctx)
        }
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => eval_aggregate_func(expr, name, *distinct, args, bucket, ctx),
        _ => {
            let first = bucket.first().copied();
            ctx.eval_opt_row(expr, first)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn eval_aggregate_func(
    expr: &Expr,
    name: &str,
    distinct: bool,
    args: &[Expr],
    bucket: &[&RowMap],
    ctx: &mut AggCtx<'_>,
) -> Result<Value, HpqlError> {
    match name.to_ascii_uppercase().as_str() {
        "COALESCE" | "IFNULL" => first_non_null(args, |arg| eval_aggregate_expr(arg, bucket, ctx)),
        "ROUND" => crate::eval::eval_round(args, |arg| eval_aggregate_expr(arg, bucket, ctx)),
        "COUNT" => eval_count_aggregate(distinct, args, bucket, ctx),
        "SUM" | "AVG" | "TOTAL" => eval_sum_avg_aggregate(name, distinct, args, bucket, ctx),
        "JSON_GROUP_ARRAY" => eval_json_group_array_aggregate(distinct, args, bucket, ctx),
        "JSON_GROUP_OBJECT" => eval_json_group_object_aggregate(args, bucket, ctx),
        "MIN" | "MAX" if args.len() >= 2 => {
            let nocase = args
                .iter()
                .find_map(crate::eval::expr_collation)
                .unwrap_or(false);
            let sqlite_mode = crate::eval::is_sqlite_mode();
            let mut best: Option<Value> = None;
            for arg in args {
                let v = eval_aggregate_expr(arg, bucket, ctx)?;
                if matches!(v, Value::Null) {
                    return Ok(Value::Null);
                }
                best = Some(match best {
                    None => v,
                    Some(curr) => {
                        let ord = if nocase && let (Value::Str(a), Value::Str(b)) = (&v, &curr) {
                            if sqlite_mode {
                                a.as_bytes()
                                    .iter()
                                    .map(u8::to_ascii_lowercase)
                                    .cmp(b.as_bytes().iter().map(u8::to_ascii_lowercase))
                            } else {
                                a.to_lowercase().cmp(&b.to_lowercase())
                            }
                        } else {
                            compare_values(&v, &curr)
                        };
                        let take_new = if name.eq_ignore_ascii_case("MIN") {
                            ord == std::cmp::Ordering::Less
                        } else {
                            ord == std::cmp::Ordering::Greater
                        };
                        if take_new { v } else { curr }
                    }
                });
            }
            Ok(best.unwrap_or(Value::Null))
        }
        "MIN" | "MAX" => {
            let arg = args.first().ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!("{name}() expects 1 argument"),
            })?;
            let nocase = crate::eval::expr_collation(arg).unwrap_or(false);
            let sqlite_mode = crate::eval::is_sqlite_mode();
            let mut best: Option<Value> = None;
            for r in bucket {
                let v = ctx.eval_row(arg, r)?;
                if matches!(v, Value::Null) {
                    continue;
                }
                best = Some(match best {
                    None => v,
                    Some(curr) => {
                        let ord = if nocase && let (Value::Str(a), Value::Str(b)) = (&v, &curr) {
                            if sqlite_mode {
                                a.as_bytes()
                                    .iter()
                                    .map(u8::to_ascii_lowercase)
                                    .cmp(b.as_bytes().iter().map(u8::to_ascii_lowercase))
                            } else {
                                a.to_lowercase().cmp(&b.to_lowercase())
                            }
                        } else {
                            compare_values(&v, &curr)
                        };
                        let take_new = if name.eq_ignore_ascii_case("MIN") {
                            ord == std::cmp::Ordering::Less
                        } else {
                            ord == std::cmp::Ordering::Greater
                        };
                        if take_new { v } else { curr }
                    }
                });
            }
            Ok(best.unwrap_or(Value::Null))
        }
        "IIF" | "IF" if !distinct && args.len() == 3 => {
            let cond = is_truthy(&eval_aggregate_expr(&args[0], bucket, ctx)?);
            let branch = if cond { &args[1] } else { &args[2] };
            eval_aggregate_expr(branch, bucket, ctx)
        }
        "LOWER" | "UPPER" => {
            let arg = args.first().ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!("{name}() expects 1 argument"),
            })?;
            match eval_aggregate_expr(arg, bucket, ctx)? {
                Value::Null => Ok(Value::Null),
                Value::Str(s) => {
                    charge(s.len().saturating_mul(3), 1)?;
                    if name.eq_ignore_ascii_case("LOWER") {
                        Ok(Value::Str(s.to_lowercase()))
                    } else {
                        Ok(Value::Str(s.to_uppercase()))
                    }
                }
                other => Err(HpqlError::TypeMismatch {
                    expected: "str".to_owned(),
                    actual: format!("{other:?}"),
                }),
            }
        }
        _ => {
            let first = bucket.first().copied();
            if args
                .iter()
                .any(|a| expr_has_aggregate(a) || expr_has_subquery(a))
            {
                let mut local_params = ctx.params.clone();
                let mut rewritten_args = Vec::with_capacity(args.len());
                for (i, arg) in args.iter().enumerate() {
                    if expr_has_aggregate(arg) || expr_has_subquery(arg) {
                        let v = eval_aggregate_expr(arg, bucket, ctx)?;
                        let pname = format!("__hpql_agg_arg_{i}");
                        local_params.insert(pname.clone(), v);
                        let param_expr = Expr::Param(pname);
                        rewritten_args.push(match crate::eval::expr_collation(arg) {
                            Some(nocase) => Expr::Collate {
                                expr: Box::new(param_expr),
                                nocase,
                            },
                            None => param_expr,
                        });
                    } else {
                        rewritten_args.push(arg.clone());
                    }
                }
                let rewritten = Expr::FuncCall {
                    name: name.to_owned(),
                    distinct,
                    args: rewritten_args,
                };
                return eval_expr(&rewritten, first, &local_params);
            }
            ctx.eval_opt_row(expr, first)
        }
    }
}

fn eval_json_group_array_aggregate(
    distinct: bool,
    args: &[Expr],
    bucket: &[&RowMap],
    ctx: &mut AggCtx<'_>,
) -> Result<Value, HpqlError> {
    let [arg] = args else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_group_array() expects 1 argument".to_owned(),
        });
    };
    let mut seen = distinct.then(std::collections::HashSet::new);
    let mut seen_null = false;
    let mut arr = Vec::with_capacity(bucket.len());
    for r in bucket {
        let v = ctx.eval_row(arg, r)?;
        if let Some(ref mut set) = seen {
            if matches!(v, Value::Null) {
                if seen_null {
                    continue;
                }
                seen_null = true;
            } else {
                charge(64 + heap_bytes(&v), 1)?;
                if let Some(key) = group::DistinctValue::new(v.clone())
                    && !set.insert(key)
                {
                    continue;
                }
            }
        }
        charge(32, 1)?;
        arr.push(crate::eval::hpql_to_json_value(&v)?);
    }
    crate::eval::serialize_json_value(&serde_json::Value::Array(arr))
}

fn eval_json_group_object_aggregate(
    args: &[Expr],
    bucket: &[&RowMap],
    ctx: &mut AggCtx<'_>,
) -> Result<Value, HpqlError> {
    let [key_expr, val_expr] = args else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_group_object() expects 2 arguments".to_owned(),
        });
    };
    let mut map = serde_json::Map::with_capacity(bucket.len());
    for r in bucket {
        let k = ctx.eval_row(key_expr, r)?;
        let key_str = match k {
            Value::Null => continue,
            Value::Str(s) | Value::Json(s) => s,
            Value::I32(n) => n.to_string(),
            Value::I64(n) | Value::Timestamp(n) => n.to_string(),
            Value::F64(f) => f.to_string(),
            Value::Bool(b) => if b { "1" } else { "0" }.to_owned(),
            Value::Uuid(u) => u.to_string(),
            other => {
                charge(heap_bytes(&other).saturating_mul(4), 1)?;
                format!("{other:?}")
            }
        };
        let v = ctx.eval_row(val_expr, r)?;
        charge(key_str.len() + 32, 1)?;
        map.insert(key_str, crate::eval::hpql_to_json_value(&v)?);
    }
    crate::eval::serialize_json_value(&serde_json::Value::Object(map))
}

fn eval_count_aggregate(
    distinct: bool,
    args: &[Expr],
    bucket: &[&RowMap],
    ctx: &mut AggCtx<'_>,
) -> Result<Value, HpqlError> {
    let Some(arg) = args.first() else {
        return Ok(Value::I64(i64::try_from(bucket.len()).unwrap_or(0)));
    };
    if !distinct && matches!(arg, Expr::Str(s) if s == "*") {
        return Ok(Value::I64(i64::try_from(bucket.len()).unwrap_or(0)));
    }
    if distinct {
        let mut seen = std::collections::HashSet::with_capacity(bucket.len().min(1024));
        let mut count = 0_i64;
        for r in bucket {
            let v = ctx.eval_row(arg, r)?;
            if matches!(v, Value::Null) {
                continue;
            }
            charge(64 + heap_bytes(&v), 1)?;
            match group::DistinctValue::new(v) {
                Some(key) => {
                    if seen.insert(key) {
                        count += 1;
                    }
                }
                None => count += 1,
            }
        }
        return Ok(Value::I64(count));
    }
    let mut count = 0_i64;
    for r in bucket {
        if !matches!(ctx.eval_row(arg, r)?, Value::Null) {
            count += 1;
        }
    }
    Ok(Value::I64(count))
}

#[allow(clippy::too_many_lines)]
fn eval_sum_avg_aggregate(
    name: &str,
    distinct: bool,
    args: &[Expr],
    bucket: &[&RowMap],
    ctx: &mut AggCtx<'_>,
) -> Result<Value, HpqlError> {
    let arg = args.first().ok_or_else(|| HpqlError::Syntax {
        offset: 0,
        message: format!("{name}() expects 1 argument"),
    })?;
    let mut seen = distinct.then(std::collections::HashSet::new);
    // Preserve exact integer or Decimal totals until the required result type is known.
    let mut integral = 0_i128;
    let mut decimal: Option<(i128, u8)> = None;
    let mut floating = None;
    let mut count = 0_u64;
    let sqlite_mode = crate::eval::is_sqlite_mode();
    for r in bucket {
        let parse_sqlite_sum_text = |raw: &str| {
            let trimmed = raw.trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
            if let Ok(n) = trimmed.parse::<i64>() {
                Value::I64(n)
            } else {
                Value::F64(crate::eval::parse_sqlite_leading_f64(raw))
            }
        };
        let val = match ctx.eval_row(arg, r)? {
            Value::Bool(v) => Value::I64(i64::from(v)),
            Value::Str(ref s) | Value::Json(ref s) if sqlite_mode => parse_sqlite_sum_text(s),
            Value::Bytes(ref b) if sqlite_mode => {
                let s = String::from_utf8_lossy(b);
                parse_sqlite_sum_text(&s)
            }
            other => other,
        };
        if !matches!(
            val,
            Value::I32(_) | Value::I64(_) | Value::F64(_) | Value::Decimal { .. }
        ) {
            continue;
        }
        if let Some(ref mut set) = seen {
            charge(64, 1)?;
            if let Some(key) = group::DistinctValue::new(val.clone())
                && !set.insert(key)
            {
                continue;
            }
        }
        match val {
            Value::I32(v) => integral += i128::from(v),
            Value::I64(v) => integral += i128::from(v),
            Value::F64(v) => *floating.get_or_insert(0.0) += v,
            Value::Decimal { mantissa, scale } => match decimal {
                None => decimal = Some((mantissa, scale)),
                Some((acc, acc_scale)) => {
                    let target_scale = acc_scale.max(scale);
                    let lhs = rescale_decimal_checked(acc, acc_scale, target_scale)
                        .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                    let rhs = rescale_decimal_checked(mantissa, scale, target_scale)
                        .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                    let sum = lhs
                        .checked_add(rhs)
                        .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                    decimal = Some((sum, target_scale));
                }
            },
            _ => continue,
        }
        count += 1;
    }
    let is_total = name.eq_ignore_ascii_case("TOTAL");
    if count == 0 {
        return Ok(if is_total {
            Value::F64(0.0)
        } else {
            Value::Null
        });
    }
    let average = name.eq_ignore_ascii_case("AVG");
    if !average && !is_total && floating.is_none() {
        if let Some((dec_m, dec_s)) = decimal {
            let int_scaled = rescale_decimal_checked(integral, 0, dec_s)
                .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
            let total = dec_m
                .checked_add(int_scaled)
                .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
            return Ok(Value::Decimal {
                mantissa: total,
                scale: dec_s,
            });
        }
        return i64::try_from(integral)
            .map(Value::I64)
            .map_err(|_| HpqlError::Storage("integer SUM overflow".into()));
    }
    let dec_f64 = match decimal {
        Some((m, s)) => group::decimal_to_f64_lossy(m, s),
        None => 0.0,
    };
    #[allow(clippy::cast_precision_loss)]
    let sum = integral as f64 + dec_f64 + floating.unwrap_or(0.0);
    if !sum.is_finite() {
        return Err(HpqlError::Storage(
            "aggregate floating-point overflow".into(),
        ));
    }
    if average {
        #[allow(clippy::cast_precision_loss)]
        let avg = sum / (count as f64);
        Ok(Value::F64(avg))
    } else {
        Ok(Value::F64(sum))
    }
}

fn format_col_type(ty: &ColumnType) -> String {
    match ty {
        ColumnType::Bool => "bool".to_owned(),
        ColumnType::I16 => "i16".to_owned(),
        ColumnType::U32 => "u32".to_owned(),
        ColumnType::Char(n) => format!("char({n})"),
        ColumnType::VarBinary(n) => format!("varbinary({n})"),
        ColumnType::Blob => "blob".to_owned(),
        ColumnType::MediumText => "mediumtext".to_owned(),
        ColumnType::LongText => "longtext".to_owned(),
        ColumnType::I32 => "i32".to_owned(),
        ColumnType::I64 => "i64".to_owned(),
        ColumnType::F64 => "f64".to_owned(),
        ColumnType::Decimal { precision, scale } => format!("decimal({precision},{scale})"),
        ColumnType::Str { max_len: Some(n) } => format!("str({n})"),
        ColumnType::Bytes => "bytes".to_owned(),
        ColumnType::Uuid => "uuid".to_owned(),
        ColumnType::Uuid7 => "uuid7".to_owned(),
        ColumnType::Timestamp => "timestamp".to_owned(),
        ColumnType::Date => "date".to_owned(),
        ColumnType::Enum(_) => "enum".to_owned(),
        ColumnType::Json => "json".to_owned(),
        ColumnType::VecF32(d) => format!("vec<f32,{d}>"),
        ColumnType::VecF16(d) => format!("vec<f16,{d}>"),
        _ => "str".to_owned(),
    }
}

fn row_bytes(row: &RowMap) -> usize {
    64 + row
        .iter()
        .map(|(key, value)| 128 + key.len() + heap_bytes(value))
        .sum::<usize>()
}

fn charge_join(left: &RowMap, right: &RowMap, prefix: &str) -> Result<(), HpqlError> {
    charge(
        row_bytes(left) + 2 * row_bytes(right) + right.len() * prefix.len(),
        1,
    )
}

fn build_nested_buckets(
    parent_vals: &[&Value],
    all_children: Vec<RowMap>,
    target_col: &str,
) -> Result<NestedBuckets, HpqlError> {
    if all_children.is_empty() || parent_vals.is_empty() {
        return Ok(NestedBuckets::Linear(Vec::new()));
    }
    let mut family: Option<u8> = None;
    let mut hashable = true;
    for &pv in parent_vals {
        let f = join::hash_family(pv);
        if f > 9 || matches!(pv, Value::F64(x) if x.is_nan()) || family.is_some_and(|p| p != f) {
            hashable = false;
            break;
        }
        family = Some(f);
    }
    if hashable {
        for child in &all_children {
            if let Some(cv) = child.get(target_col)
                && !matches!(cv, Value::Null)
            {
                let f = join::hash_family(cv);
                if f > 9
                    || matches!(cv, Value::F64(x) if x.is_nan())
                    || family.is_some_and(|p| p != f)
                {
                    hashable = false;
                    break;
                }
                family = Some(f);
            }
        }
    }
    let Some(family) = family.filter(|_| hashable) else {
        return Ok(NestedBuckets::Linear(all_children));
    };
    charge(
        parent_vals.len().saturating_mul(64) + all_children.len().saturating_mul(64),
        parent_vals.len() + all_children.len(),
    )?;
    let mut remaining: HashMap<Vec<u8>, usize> = HashMap::with_capacity(parent_vals.len());
    for &pv in parent_vals {
        *remaining.entry(join::hash_key(pv)).or_insert(0) += 1;
    }
    let mut buckets: HashMap<Vec<u8>, Vec<RowMap>> = HashMap::with_capacity(remaining.len());
    for child in all_children {
        if let Some(cv) = child.get(target_col)
            && !matches!(cv, Value::Null)
        {
            let key = join::hash_key(cv);
            if remaining.contains_key(&key) {
                buckets.entry(key).or_default().push(child);
            }
        }
    }
    Ok(NestedBuckets::Hashed {
        family,
        buckets,
        remaining,
    })
}

fn take_nested_children(
    pref: &mut PrefetchedNested,
    parent_row: &RowMap,
) -> Result<Vec<RowMap>, HpqlError> {
    let Some(pv) = parent_row.get(&pref.source_col) else {
        return Ok(Vec::new());
    };
    if matches!(pv, Value::Null) {
        return Ok(Vec::new());
    }
    match &mut pref.buckets {
        NestedBuckets::Hashed {
            family,
            buckets,
            remaining,
        } => {
            if join::hash_family(pv) != *family {
                return Ok(Vec::new());
            }
            let key = join::hash_key(pv);
            let Some(count) = remaining.get_mut(&key) else {
                return Ok(Vec::new());
            };
            if *count <= 1 {
                remaining.remove(&key);
                Ok(buckets.remove(&key).unwrap_or_default())
            } else {
                *count -= 1;
                let rows = buckets.get(&key).cloned().unwrap_or_default();
                charge(rows.iter().map(row_bytes).sum(), rows.len())?;
                Ok(rows)
            }
        }
        NestedBuckets::Linear(all) => {
            let mut out = Vec::new();
            for child in all.iter() {
                if child
                    .get(&pref.target_col)
                    .is_some_and(|cv| values_equal(cv, pv))
                {
                    charge(row_bytes(child), 1)?;
                    out.push(child.clone());
                }
            }
            Ok(out)
        }
    }
}

fn eval_vector_filter(
    filter: &Expr,
    tbl: &TableDef,
    alias: Option<&str>,
    row: &RowMap,
    needs_qual: bool,
    params: &Params,
) -> Result<bool, HpqlError> {
    if !needs_qual {
        return Ok(is_truthy(&eval_expr(filter, Some(row), params)?));
    }
    let mut qualified = row.clone();
    qualify_base_rows(std::slice::from_mut(&mut qualified), &tbl.name, alias, None)?;
    Ok(is_truthy(&eval_expr(filter, Some(&qualified), params)?))
}

pub(super) fn table_func_columns(name: &str) -> Result<Vec<String>, HpqlError> {
    if name.eq_ignore_ascii_case("json_each") {
        Ok(crate::eval::JSON_EACH_COLUMNS
            .iter()
            .map(|c| (*c).to_owned())
            .collect())
    } else {
        Err(HpqlError::Syntax {
            offset: 0,
            message: format!("unknown table-valued function `{name}`"),
        })
    }
}

fn eval_table_func(
    tf: &hpql_lang::ast::TableFunc,
    outer_row: Option<&RowMap>,
    params: &Params,
) -> Result<(Vec<String>, Vec<Row>), HpqlError> {
    let cols = table_func_columns(&tf.name)?;
    let args = tf
        .args
        .iter()
        .map(|arg| eval_expr(arg, outer_row, params))
        .collect::<Result<Vec<_>, _>>()?;
    let rows = crate::eval::eval_json_each(&args)?;
    Ok((cols, rows))
}

fn expr_has_qualifier(expr: &Expr) -> bool {
    match expr {
        Expr::Col(c) => c.qualifier.is_some(),
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } => expr_has_qualifier(inner),
        Expr::Binary { left, right, .. } => expr_has_qualifier(left) || expr_has_qualifier(right),
        Expr::InList { expr, list, .. } => {
            expr_has_qualifier(expr) || list.iter().any(expr_has_qualifier)
        }
        Expr::GroupConcat(group) => group.expressions().any(expr_has_qualifier),
        Expr::FilteredAgg { agg, filter } => expr_has_qualifier(agg) || expr_has_qualifier(filter),
        Expr::FuncCall { args, .. } => args.iter().any(expr_has_qualifier),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, v)| expr_has_qualifier(c) || expr_has_qualifier(v))
                || else_expr.as_deref().is_some_and(expr_has_qualifier)
        }
        _ => false,
    }
}

fn qualify_base_rows(
    rows: &mut [RowMap],
    table_name: &str,
    alias: Option<&str>,
    outer_row: Option<&RowMap>,
) -> Result<(), HpqlError> {
    qualify_base_rows_with_reserved(rows, table_name, alias, outer_row, None)
}

fn qualify_base_rows_with_reserved(
    rows: &mut [RowMap],
    table_name: &str,
    alias: Option<&str>,
    outer_row: Option<&RowMap>,
    reserved_unqual: Option<&HashSet<String>>,
) -> Result<(), HpqlError> {
    let extra = outer_row.map_or(0, row_bytes);
    let active_qual = alias.unwrap_or(table_name);
    for r in rows {
        charge(row_bytes(r) * 2 + extra + r.len() * active_qual.len(), 1)?;
        let qualified: Vec<(String, Value)> = r
            .iter()
            .filter(|(k, _)| !k.contains('.'))
            .map(|(k, v)| (format!("{active_qual}.{k}"), v.clone()))
            .collect();
        for (qk, v) in qualified {
            r.entry(qk).or_insert(v);
        }
        if let Some(outer) = outer_row {
            for (ok, ov) in outer {
                if ok.contains('.') {
                    if !r.contains_key(ok) {
                        r.insert(ok.clone(), ov.clone());
                    }
                } else if !r.contains_key(ok)
                    && reserved_unqual.is_none_or(|res| !res.contains(ok.as_str()))
                {
                    r.insert(ok.clone(), ov.clone());
                }
            }
        }
    }
    Ok(())
}

fn expr_has_subquery(expr: &Expr) -> bool {
    match expr {
        Expr::ScalarSubquery(_)
        | Expr::ExistsSubquery { .. }
        | Expr::InSubquery { .. }
        | Expr::Exists { .. } => true,
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            expr_has_subquery(inner)
        }
        Expr::Binary { left, right, .. } => expr_has_subquery(left) || expr_has_subquery(right),
        Expr::InList { expr, list, .. } => {
            expr_has_subquery(expr) || list.iter().any(expr_has_subquery)
        }
        Expr::GroupConcat(group) => group.expressions().any(expr_has_subquery),
        Expr::FilteredAgg { agg, filter } => expr_has_subquery(agg) || expr_has_subquery(filter),
        Expr::FuncCall { args, .. } => args.iter().any(expr_has_subquery),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, v)| expr_has_subquery(c) || expr_has_subquery(v))
                || else_expr.as_deref().is_some_and(expr_has_subquery)
        }
        _ => false,
    }
}

fn decode_live_rows(tbl: &TableDef, raw_rows: &[Vec<u8>]) -> Result<Vec<RowMap>, HpqlError> {
    let ttl_idx = Engine::ttl_col_idx(tbl);
    let now = if ttl_idx.is_some() { now_micros() } else { 0 };
    let no_vgen = !tbl.has_virtual_generated_columns();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        if no_vgen
            && ttl_idx.is_some()
            && let Some(iv) = row_codec::IndexedRowView::parse(raw)
            && Engine::is_expired_indexed(&iv, ttl_idx, now)
        {
            continue;
        }
        let map = decode_row_for_table(tbl, raw)?;
        if ttl_idx.is_none() || !Engine::is_expired(tbl, &map, now) {
            rows.push(map);
        }
    }
    Ok(rows)
}

fn collect_in_predicates(
    expr: &Expr,
    table: Option<&TableDef>,
    table_name: &str,
    alias: Option<&str>,
    joins: &[hpql_lang::ast::JoinClause],
    outer: Option<&RowMap>,
    params: &Params,
) -> Vec<(String, Vec<Value>)> {
    let mut out = Vec::new();
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            out.extend(collect_in_predicates(
                left, table, table_name, alias, joins, outer, params,
            ));
            out.extend(collect_in_predicates(
                right, table, table_name, alias, joins, outer, params,
            ));
        }
        Expr::InList {
            expr: lhs,
            list,
            negated: false,
        } => {
            if let Expr::Col(col) = lhs.as_ref()
                && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
            {
                let mut vals = Vec::with_capacity(list.len());
                let mut all_ok = true;
                for item in list {
                    if !matches!(item, Expr::Collate { nocase: true, .. })
                        && let Some(v) = probe_value(item, table_name, alias, joins, outer, params)
                        && !sqlite_numeric_affinity_blocks_text_index(table, &col.name, item, &v)
                    {
                        vals.push(v);
                    } else {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok && !vals.is_empty() {
                    out.push((col.name.clone(), vals));
                }
            }
        }
        _ => {}
    }
    out
}

fn collect_single_table_nocase_specs(tbl: &TableDef, alias: Option<&str>) -> NocaseColSpecs {
    let mut specs = NocaseColSpecs::default();
    let qual = alias.unwrap_or(&tbl.name).to_owned();
    for c in &tbl.columns {
        if c.collate_nocase {
            specs.qualified.push((qual.clone(), c.name.clone()));
            if alias.is_some() {
                specs.qualified.push((tbl.name.clone(), c.name.clone()));
            }
            specs.unqualified.push(c.name.clone());
        }
    }
    specs
}

#[derive(Default)]
pub(super) struct NocaseColSpecs {
    pub(super) qualified: Vec<(String, String)>,
    pub(super) unqualified: Vec<String>,
}

impl NocaseColSpecs {
    pub(super) fn is_empty(&self) -> bool {
        self.qualified.is_empty() && self.unqualified.is_empty()
    }

    fn matches(&self, col: &ColRef) -> bool {
        if let Some(q) = &col.qualifier {
            self.qualified
                .iter()
                .any(|(tq, cn)| tq.eq_ignore_ascii_case(q) && cn.eq_ignore_ascii_case(&col.name))
        } else {
            self.unqualified
                .iter()
                .any(|cn| cn.eq_ignore_ascii_case(&col.name))
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn tag_nocase_expr(expr: &Expr, specs: &NocaseColSpecs) -> Expr {
    match expr {
        Expr::Col(c) if specs.matches(c) => Expr::Collate {
            expr: Box::new(expr.clone()),
            nocase: true,
        },
        Expr::Not(inner) => Expr::Not(Box::new(tag_nocase_expr(inner, specs))),
        Expr::IsNull {
            expr: inner,
            negated,
        } => Expr::IsNull {
            expr: Box::new(tag_nocase_expr(inner, specs)),
            negated: *negated,
        },
        Expr::Binary { left, op, right } => {
            let is_cmp = matches!(
                op,
                BinOp::Eq
                    | BinOp::NotEq
                    | BinOp::Is
                    | BinOp::IsNot
                    | BinOp::Lt
                    | BinOp::LtEq
                    | BinOp::Gt
                    | BinOp::GtEq
            );
            let l_tagged = if is_cmp
                && matches!(left.as_ref(), Expr::Col(_))
                && matches!(right.as_ref(), Expr::Collate { .. })
            {
                left.as_ref().clone()
            } else {
                tag_nocase_expr(left, specs)
            };
            let r_tagged = if is_cmp
                && matches!(right.as_ref(), Expr::Col(_))
                && matches!(left.as_ref(), Expr::Collate { .. })
            {
                right.as_ref().clone()
            } else {
                tag_nocase_expr(right, specs)
            };
            Expr::Binary {
                left: Box::new(l_tagged),
                op: *op,
                right: Box::new(r_tagged),
            }
        }
        Expr::InList {
            expr: inner,
            list,
            negated,
        } => Expr::InList {
            expr: Box::new(tag_nocase_expr(inner, specs)),
            list: list.iter().map(|e| tag_nocase_expr(e, specs)).collect(),
            negated: *negated,
        },
        Expr::InSubquery {
            expr: inner,
            subquery,
            negated,
        } => Expr::InSubquery {
            expr: Box::new(tag_nocase_expr(inner, specs)),
            subquery: subquery.clone(),
            negated: *negated,
        },
        Expr::Case {
            branches,
            else_expr,
        } => Expr::Case {
            branches: branches
                .iter()
                .map(|(c, v)| (tag_nocase_expr(c, specs), tag_nocase_expr(v, specs)))
                .collect(),
            else_expr: else_expr
                .as_deref()
                .map(|e| Box::new(tag_nocase_expr(e, specs))),
        },
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => Expr::FuncCall {
            name: name.clone(),
            distinct: *distinct,
            args: args.iter().map(|a| tag_nocase_expr(a, specs)).collect(),
        },
        Expr::Window { func, over } => Expr::Window {
            func: Box::new(tag_nocase_expr(func, specs)),
            over: hpql_lang::ast::WindowSpec {
                partition_by: over
                    .partition_by
                    .iter()
                    .map(|e| tag_nocase_expr(e, specs))
                    .collect(),
                order_by: over
                    .order_by
                    .iter()
                    .map(|o| OrderItem {
                        expr: tag_nocase_expr(&o.expr, specs),
                        order: o.order,
                        nulls: o.nulls,
                    })
                    .collect(),
                frame: over.frame,
            },
        },
        Expr::GroupConcat(g) => Expr::GroupConcat(Box::new(hpql_lang::ast::GroupConcat {
            distinct: g.distinct,
            value: tag_nocase_expr(&g.value, specs),
            order_by: g
                .order_by
                .iter()
                .map(|o| OrderItem {
                    expr: tag_nocase_expr(&o.expr, specs),
                    order: o.order,
                    nulls: o.nulls,
                })
                .collect(),
            separator: tag_nocase_expr(&g.separator, specs),
        })),
        Expr::FilteredAgg { agg, filter } => Expr::FilteredAgg {
            agg: Box::new(tag_nocase_expr(agg, specs)),
            filter: Box::new(tag_nocase_expr(filter, specs)),
        },
        _ => expr.clone(),
    }
}

fn resolve_order_ordinals(tbl: &TableDef, q: &GetQuery) -> Result<Option<GetQuery>, HpqlError> {
    if !q.order_by.iter().any(|o| matches!(o.expr, Expr::Int(_))) {
        return Ok(None);
    }
    let mut expanded: Vec<Expr> = Vec::new();
    for item in &q.select {
        match item {
            SelectItem::Star => {
                for c in tbl.columns.iter().filter(|c| !c.hidden) {
                    expanded.push(Expr::Col(ColRef {
                        qualifier: None,
                        name: c.name.clone(),
                    }));
                }
            }
            SelectItem::Expr { expr, .. } => expanded.push(expr.clone()),
            _ => expanded.push(Expr::Null),
        }
    }
    let mut rewritten = q.clone();
    let sqlite_mode = crate::eval::is_sqlite_mode();
    for o in &mut rewritten.order_by {
        if let Expr::Int(ord) = o.expr {
            if ord >= 1
                && let Ok(idx) = usize::try_from(ord - 1)
                && idx < expanded.len()
            {
                o.expr = expanded[idx].clone();
            } else if sqlite_mode {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!("ORDER BY term out of range: {ord}"),
                });
            }
        }
    }
    Ok(Some(rewritten))
}

impl Engine {
    fn apply_column_collations_to_get(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
    ) -> Option<GetQuery> {
        let mut specs = collect_single_table_nocase_specs(tbl, q.alias.as_deref());
        for j in &q.joins {
            if j.subquery.is_none()
                && j.table_func.is_none()
                && let Ok(jtbl) = self.session_table(session, &session.database, &j.table)
            {
                let jqual = j.alias.as_deref().unwrap_or(&jtbl.name);
                for c in &jtbl.columns {
                    if c.collate_nocase {
                        specs.qualified.push((jqual.to_owned(), c.name.clone()));
                        if j.alias.is_some() {
                            specs.qualified.push((jtbl.name.clone(), c.name.clone()));
                        }
                        if !tbl
                            .columns
                            .iter()
                            .any(|bc| bc.name.eq_ignore_ascii_case(&c.name))
                        {
                            specs.unqualified.push(c.name.clone());
                        }
                    }
                }
            }
        }
        if specs.is_empty() {
            return None;
        }
        let mut out = q.clone();
        if let Some(f) = &out.filter {
            out.filter = Some(tag_nocase_expr(f, &specs));
        }
        for j in &mut out.joins {
            j.on = tag_nocase_expr(&j.on, &specs);
        }
        for o in &mut out.order_by {
            o.expr = tag_nocase_expr(&o.expr, &specs);
        }
        for g in &mut out.group_by {
            *g = tag_nocase_expr(g, &specs);
        }
        if let Some(h) = &out.having {
            out.having = Some(tag_nocase_expr(h, &specs));
        }
        for item in &mut out.select {
            if let SelectItem::Expr { expr, .. } = item {
                *expr = tag_nocase_expr(expr, &specs);
            }
        }
        Some(out)
    }
}

fn coerce_for_table_col(table: &TableDef, col_name: &str, val: &Value) -> Value {
    if let Some(col) = table.columns.iter().find(|c| c.name == col_name) {
        match crate::eval::coerce_exact_eq_probe(val, &col.col_type, col.nullable, &col.name) {
            crate::eval::EqProbe::Match(coerced) => return coerced,
            crate::eval::EqProbe::Impossible => return Value::Null,
            crate::eval::EqProbe::Passthrough(v) => return v,
        }
    }
    val.clone()
}

fn collect_and_conjuncts<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    if let Expr::Binary {
        left,
        op: BinOp::And,
        right,
    } = expr
    {
        collect_and_conjuncts(left, out);
        collect_and_conjuncts(right, out);
    } else {
        out.push(expr);
    }
}

pub(crate) fn cached_partial_where_expr(where_sql: &str) -> Result<Arc<Expr>, HpqlError> {
    static CACHE: std::sync::OnceLock<std::sync::RwLock<HashMap<String, Arc<Expr>>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read()
        && let Some(expr) = guard.get(where_sql)
    {
        return Ok(Arc::clone(expr));
    }
    let parsed = Arc::new(hpql_lang::parse_expr(where_sql)?);
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= 2048 {
            guard.clear();
        }
        guard.insert(where_sql.to_owned(), Arc::clone(&parsed));
    }
    Ok(parsed)
}

fn get_has_values_call(q: &GetQuery) -> bool {
    q.ctes.iter().any(|c| get_has_values_call(&c.query))
        || q.derived
            .as_ref()
            .is_some_and(|d| get_has_values_call(&d.query))
        || q.table_func
            .as_ref()
            .is_some_and(|tf| tf.args.iter().any(expr_has_values_call))
        || q.joins.iter().any(|j| {
            expr_has_values_call(&j.on)
                || j.subquery.as_deref().is_some_and(get_has_values_call)
                || j.table_func
                    .as_ref()
                    .is_some_and(|tf| tf.args.iter().any(expr_has_values_call))
        })
        || q.filter.as_ref().is_some_and(expr_has_values_call)
        || q.group_by.iter().any(expr_has_values_call)
        || q.having.as_ref().is_some_and(expr_has_values_call)
        || q.order_by.iter().any(|o| expr_has_values_call(&o.expr))
        || q.limit_expr.as_ref().is_some_and(expr_has_values_call)
        || q.offset_expr.as_ref().is_some_and(expr_has_values_call)
        || q.select.iter().any(|item| match item {
            SelectItem::Expr { expr, .. } => expr_has_values_call(expr),
            SelectItem::Nested(n) => {
                n.filter.as_ref().is_some_and(expr_has_values_call)
                    || n.order_by.iter().any(|o| expr_has_values_call(&o.expr))
            }
            _ => false,
        })
        || q.set_ops.iter().any(|b| get_has_values_call(&b.query))
        || q.set_order_by.iter().any(|o| expr_has_values_call(&o.expr))
        || q.set_limit_expr.as_ref().is_some_and(expr_has_values_call)
        || q.set_offset_expr.as_ref().is_some_and(expr_has_values_call)
}

fn expr_has_values_call(expr: &Expr) -> bool {
    match expr {
        Expr::FuncCall {
            name,
            args,
            distinct: false,
        } if name.eq_ignore_ascii_case("values")
            && matches!(args.as_slice(), [Expr::Col(c)] if c.qualifier.is_none()) =>
        {
            true
        }
        Expr::FuncCall { args, .. } => args.iter().any(expr_has_values_call),
        Expr::Binary { left, right, .. } => {
            expr_has_values_call(left) || expr_has_values_call(right)
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            expr_has_values_call(inner)
        }
        Expr::InList { expr, list, .. } => {
            expr_has_values_call(expr) || list.iter().any(expr_has_values_call)
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, v)| expr_has_values_call(c) || expr_has_values_call(v))
                || else_expr.as_deref().is_some_and(expr_has_values_call)
        }
        Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
            get_has_values_call(sub)
        }
        Expr::InSubquery { expr, subquery, .. } => {
            expr_has_values_call(expr) || get_has_values_call(subquery)
        }
        Expr::Window { func, over } => {
            expr_has_values_call(func)
                || over.partition_by.iter().any(expr_has_values_call)
                || over.order_by.iter().any(|o| expr_has_values_call(&o.expr))
        }
        Expr::GroupConcat(g) => g.expressions().any(expr_has_values_call),
        Expr::FilteredAgg { agg, filter } => {
            expr_has_values_call(agg) || expr_has_values_call(filter)
        }
        _ => false,
    }
}

fn bind_conflict_values_get(
    q: &GetQuery,
    incoming: &RowMap,
    params: &mut Params,
    next_id: &mut usize,
) -> Result<GetQuery, HpqlError> {
    let mut out = q.clone();
    for cte in &mut out.ctes {
        cte.query = bind_conflict_values_get(&cte.query, incoming, params, next_id)?;
    }
    if let Some(d) = &mut out.derived {
        d.query = bind_conflict_values_get(&d.query, incoming, params, next_id)?;
    }
    if let Some(tf) = &mut out.table_func {
        for arg in &mut tf.args {
            *arg = bind_conflict_values(arg, incoming, params, next_id)?;
        }
    }
    for j in &mut out.joins {
        if let Some(sub) = &mut j.subquery {
            **sub = bind_conflict_values_get(sub, incoming, params, next_id)?;
        }
        if let Some(tf) = &mut j.table_func {
            for arg in &mut tf.args {
                *arg = bind_conflict_values(arg, incoming, params, next_id)?;
            }
        }
        j.on = bind_conflict_values(&j.on, incoming, params, next_id)?;
    }
    if let Some(f) = &mut out.filter {
        *f = bind_conflict_values(f, incoming, params, next_id)?;
    }
    for g in &mut out.group_by {
        *g = bind_conflict_values(g, incoming, params, next_id)?;
    }
    if let Some(h) = &mut out.having {
        *h = bind_conflict_values(h, incoming, params, next_id)?;
    }
    for o in &mut out.order_by {
        o.expr = bind_conflict_values(&o.expr, incoming, params, next_id)?;
    }
    if let Some(le) = &mut out.limit_expr {
        *le = bind_conflict_values(le, incoming, params, next_id)?;
    }
    if let Some(oe) = &mut out.offset_expr {
        *oe = bind_conflict_values(oe, incoming, params, next_id)?;
    }
    for item in &mut out.select {
        if let SelectItem::Expr { expr, .. } = item {
            *expr = bind_conflict_values(expr, incoming, params, next_id)?;
        }
    }
    for b in &mut out.set_ops {
        b.query = bind_conflict_values_get(&b.query, incoming, params, next_id)?;
    }
    for o in &mut out.set_order_by {
        o.expr = bind_conflict_values(&o.expr, incoming, params, next_id)?;
    }
    if let Some(le) = &mut out.set_limit_expr {
        *le = bind_conflict_values(le, incoming, params, next_id)?;
    }
    if let Some(oe) = &mut out.set_offset_expr {
        *oe = bind_conflict_values(oe, incoming, params, next_id)?;
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
fn bind_conflict_values(
    expr: &Expr,
    incoming: &RowMap,
    params: &mut Params,
    next_id: &mut usize,
) -> Result<Expr, HpqlError> {
    match expr {
        Expr::FuncCall {
            name,
            args,
            distinct: false,
        } if name.eq_ignore_ascii_case("values")
            && let [Expr::Col(col)] = args.as_slice()
            && col.qualifier.is_none() =>
        {
            let val = incoming
                .get(&col.name)
                .ok_or_else(|| {
                    HpqlError::Storage(format!("unknown incoming column `{}`", col.name))
                })?
                .clone();
            let pname = format!("__hpql_val_{}", *next_id);
            *next_id += 1;
            params.insert(pname.clone(), val);
            Ok(Expr::Param(pname))
        }
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => Ok(Expr::FuncCall {
            name: name.clone(),
            distinct: *distinct,
            args: args
                .iter()
                .map(|a| bind_conflict_values(a, incoming, params, next_id))
                .collect::<Result<Vec<_>, _>>()?,
        }),
        Expr::Binary { left, op, right } => Ok(Expr::Binary {
            left: Box::new(bind_conflict_values(left, incoming, params, next_id)?),
            op: *op,
            right: Box::new(bind_conflict_values(right, incoming, params, next_id)?),
        }),
        Expr::Not(inner) => Ok(Expr::Not(Box::new(bind_conflict_values(
            inner, incoming, params, next_id,
        )?))),
        Expr::IsNull { expr, negated } => Ok(Expr::IsNull {
            expr: Box::new(bind_conflict_values(expr, incoming, params, next_id)?),
            negated: *negated,
        }),
        Expr::Collate { expr, nocase } => Ok(Expr::Collate {
            expr: Box::new(bind_conflict_values(expr, incoming, params, next_id)?),
            nocase: *nocase,
        }),
        Expr::InList {
            expr,
            list,
            negated,
        } => Ok(Expr::InList {
            expr: Box::new(bind_conflict_values(expr, incoming, params, next_id)?),
            list: list
                .iter()
                .map(|e| bind_conflict_values(e, incoming, params, next_id))
                .collect::<Result<Vec<_>, _>>()?,
            negated: *negated,
        }),
        Expr::Case {
            branches,
            else_expr,
        } => {
            let mut bound_branches = Vec::with_capacity(branches.len());
            for (c, v) in branches {
                bound_branches.push((
                    bind_conflict_values(c, incoming, params, next_id)?,
                    bind_conflict_values(v, incoming, params, next_id)?,
                ));
            }
            let bound_else = else_expr
                .as_deref()
                .map(|e| bind_conflict_values(e, incoming, params, next_id))
                .transpose()?
                .map(Box::new);
            Ok(Expr::Case {
                branches: bound_branches,
                else_expr: bound_else,
            })
        }
        Expr::ScalarSubquery(sub) => Ok(Expr::ScalarSubquery(Box::new(bind_conflict_values_get(
            sub, incoming, params, next_id,
        )?))),
        Expr::ExistsSubquery { subquery, negated } => Ok(Expr::ExistsSubquery {
            subquery: Box::new(bind_conflict_values_get(
                subquery, incoming, params, next_id,
            )?),
            negated: *negated,
        }),
        Expr::InSubquery {
            expr,
            subquery,
            negated,
        } => Ok(Expr::InSubquery {
            expr: Box::new(bind_conflict_values(expr, incoming, params, next_id)?),
            subquery: Box::new(bind_conflict_values_get(
                subquery, incoming, params, next_id,
            )?),
            negated: *negated,
        }),
        Expr::Window { func, over } => Ok(Expr::Window {
            func: Box::new(bind_conflict_values(func, incoming, params, next_id)?),
            over: hpql_lang::ast::WindowSpec {
                partition_by: over
                    .partition_by
                    .iter()
                    .map(|e| bind_conflict_values(e, incoming, params, next_id))
                    .collect::<Result<Vec<_>, _>>()?,
                order_by: over
                    .order_by
                    .iter()
                    .map(|o| {
                        Ok(OrderItem {
                            expr: bind_conflict_values(&o.expr, incoming, params, next_id)?,
                            order: o.order,
                            nulls: o.nulls,
                        })
                    })
                    .collect::<Result<Vec<_>, HpqlError>>()?,
                frame: over.frame,
            },
        }),
        Expr::GroupConcat(g) => Ok(Expr::GroupConcat(Box::new(hpql_lang::ast::GroupConcat {
            distinct: g.distinct,
            value: bind_conflict_values(&g.value, incoming, params, next_id)?,
            order_by: g
                .order_by
                .iter()
                .map(|o| {
                    Ok(OrderItem {
                        expr: bind_conflict_values(&o.expr, incoming, params, next_id)?,
                        order: o.order,
                        nulls: o.nulls,
                    })
                })
                .collect::<Result<Vec<_>, HpqlError>>()?,
            separator: bind_conflict_values(&g.separator, incoming, params, next_id)?,
        }))),
        Expr::FilteredAgg { agg, filter } => Ok(Expr::FilteredAgg {
            agg: Box::new(bind_conflict_values(agg, incoming, params, next_id)?),
            filter: Box::new(bind_conflict_values(filter, incoming, params, next_id)?),
        }),
        other => Ok(other.clone()),
    }
}

/// Validates that `expr` is a deterministic, row-local expression over `tbl`'s columns
/// (no subqueries, `$params`, window/aggregate functions, unknown columns, or non-deterministic
/// functions such as `now()`, `uuid()`, `uuid7()`, `randomblob()`, or `'now'`/`'localtime'`
/// datetime calls), appending every referenced column index to `out_cols`.
#[allow(clippy::too_many_lines)]
pub(crate) fn validate_deterministic_row_expr(
    tbl: &TableDef,
    expr: &Expr,
    context: &str,
    out_cols: &mut Vec<usize>,
) -> Result<(), HpqlError> {
    match expr {
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::VecLit(_) => Ok(()),
        Expr::Param(name) => Err(HpqlError::Storage(format!(
            "parameter `${name}` is not allowed in {context} on `{}`",
            tbl.name
        ))),
        Expr::Col(col) => {
            if let Some(q) = &col.qualifier
                && q != &tbl.name
            {
                return Err(HpqlError::Storage(format!(
                    "{context} references unknown table qualifier `{q}` on `{}`",
                    tbl.name
                )));
            }
            let pos = tbl
                .columns
                .iter()
                .position(|c| c.name == col.name)
                .ok_or_else(|| {
                    let hint = hpql_core::suggest::format_did_you_mean(
                        &col.name,
                        tbl.columns.iter().map(|c| c.name.as_str()),
                    );
                    HpqlError::Storage(format!(
                        "{context} references unknown column `{}` on `{}`{hint}",
                        col.name, tbl.name
                    ))
                })?;
            if !out_cols.contains(&pos) {
                out_cols.push(pos);
            }
            Ok(())
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            validate_deterministic_row_expr(tbl, inner, context, out_cols)
        }
        Expr::Binary { left, right, .. } => {
            validate_deterministic_row_expr(tbl, left, context, out_cols)?;
            validate_deterministic_row_expr(tbl, right, context, out_cols)
        }
        Expr::InList {
            expr: inner, list, ..
        } => {
            validate_deterministic_row_expr(tbl, inner, context, out_cols)?;
            for item in list {
                validate_deterministic_row_expr(tbl, item, context, out_cols)?;
            }
            Ok(())
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (cond, val) in branches {
                validate_deterministic_row_expr(tbl, cond, context, out_cols)?;
                validate_deterministic_row_expr(tbl, val, context, out_cols)?;
            }
            if let Some(fallback) = else_expr {
                validate_deterministic_row_expr(tbl, fallback, context, out_cols)?;
            }
            Ok(())
        }
        Expr::FuncCall { name, args, .. } => {
            let low = name.to_ascii_lowercase();
            match low.as_str() {
                "now" | "uuid" | "uuid7" | "randomblob" | "changes" | "total_changes"
                | "last_insert_rowid" | "raise" => {
                    return Err(HpqlError::Storage(format!(
                        "non-deterministic function `{name}()` is not allowed in {context} on `{}`",
                        tbl.name
                    )));
                }
                "unix_timestamp" if args.is_empty() => {
                    return Err(HpqlError::Storage(format!(
                        "non-deterministic function `{name}()` is not allowed in {context} on `{}`",
                        tbl.name
                    )));
                }
                "count" | "sum" | "avg" | "group_concat" | "json_group_array"
                | "json_group_object" | "row_number" | "rank" | "dense_rank" | "lag" | "lead" => {
                    return Err(HpqlError::Storage(format!(
                        "aggregate/window function `{name}()` is not allowed in {context} on `{}`",
                        tbl.name
                    )));
                }
                "min" | "max" if args.len() <= 1 => {
                    return Err(HpqlError::Storage(format!(
                        "aggregate/window function `{name}()` is not allowed in {context} on `{}`",
                        tbl.name
                    )));
                }
                "julianday" | "unixepoch" | "strftime" | "date" | "time" | "datetime" => {
                    let ts_idx = usize::from(low == "strftime");
                    if args.len() <= ts_idx {
                        return Err(HpqlError::Storage(format!(
                            "non-deterministic `{name}()` without explicit timestamp is not allowed in {context} on `{}`",
                            tbl.name
                        )));
                    }
                    if matches!(&args[ts_idx], Expr::Str(s) if s.eq_ignore_ascii_case("now")) {
                        return Err(HpqlError::Storage(format!(
                            "non-deterministic `{name}('now')` is not allowed in {context} on `{}`",
                            tbl.name
                        )));
                    }
                    for modifier in &args[ts_idx + 1..] {
                        if matches!(modifier, Expr::Str(s) if s.eq_ignore_ascii_case("localtime")) {
                            return Err(HpqlError::Storage(format!(
                                "non-deterministic `localtime` modifier in `{name}()` is not allowed in {context} on `{}`",
                                tbl.name
                            )));
                        }
                    }
                }
                _ => {}
            }
            for arg in args {
                validate_deterministic_row_expr(tbl, arg, context, out_cols)?;
            }
            Ok(())
        }
        Expr::ScalarSubquery(_)
        | Expr::InSubquery { .. }
        | Expr::ExistsSubquery { .. }
        | Expr::Exists { .. } => Err(HpqlError::Storage(format!(
            "subqueries are not allowed in {context} on `{}`",
            tbl.name
        ))),
        Expr::Window { .. } | Expr::GroupConcat(_) | Expr::FilteredAgg { .. } => {
            Err(HpqlError::Storage(format!(
                "window/aggregate expressions are not allowed in {context} on `{}`",
                tbl.name
            )))
        }
        _ => Err(HpqlError::Storage(format!(
            "unsupported expression in {context} on `{}`",
            tbl.name
        ))),
    }
}

/// Canonicalizes a row-local expression for structural AST matching against expression index
/// keys and partial index predicates: strips matching table/alias qualifiers, lowercases
/// function names, and optionally substitutes bound `$params`.
pub(crate) fn canonicalize_table_expr(
    expr: &Expr,
    table: &str,
    alias: Option<&str>,
) -> Option<Expr> {
    canonicalize_table_expr_with_params(expr, table, alias, None)
}

#[allow(clippy::too_many_lines)]
fn canonicalize_table_expr_with_params(
    expr: &Expr,
    table: &str,
    alias: Option<&str>,
    params: Option<&Params>,
) -> Option<Expr> {
    match expr {
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::VecLit(_) => Some(expr.clone()),
        Expr::Param(name) => {
            if let Some(val) = params.and_then(|p| p.get(name)) {
                match val {
                    Value::Null => Some(Expr::Null),
                    Value::Bool(b) => Some(Expr::Bool(*b)),
                    Value::I32(n) => Some(Expr::Int(i64::from(*n))),
                    Value::I64(n) => Some(Expr::Int(*n)),
                    Value::F64(f) => Some(Expr::Float(*f)),
                    Value::Str(s) => Some(Expr::Str(s.clone())),
                    _ => Some(expr.clone()),
                }
            } else {
                Some(expr.clone())
            }
        }
        Expr::Col(col) => {
            if !qualifier_matches_table(col.qualifier.as_deref(), table, alias) {
                return None;
            }
            Some(Expr::Col(ColRef {
                qualifier: None,
                name: col.name.clone(),
            }))
        }
        Expr::Not(inner) => Some(Expr::Not(Box::new(canonicalize_table_expr_with_params(
            inner, table, alias, params,
        )?))),
        Expr::Collate {
            expr: inner,
            nocase,
        } => Some(Expr::Collate {
            expr: Box::new(canonicalize_table_expr_with_params(
                inner, table, alias, params,
            )?),
            nocase: *nocase,
        }),
        Expr::IsNull {
            expr: inner,
            negated,
        } => Some(Expr::IsNull {
            expr: Box::new(canonicalize_table_expr_with_params(
                inner, table, alias, params,
            )?),
            negated: *negated,
        }),
        Expr::Binary { left, op, right } => Some(Expr::Binary {
            left: Box::new(canonicalize_table_expr_with_params(
                left, table, alias, params,
            )?),
            op: *op,
            right: Box::new(canonicalize_table_expr_with_params(
                right, table, alias, params,
            )?),
        }),
        Expr::InList {
            expr: inner,
            list,
            negated,
        } => {
            let ci = canonicalize_table_expr_with_params(inner, table, alias, params)?;
            let mut clist = Vec::with_capacity(list.len());
            for item in list {
                clist.push(canonicalize_table_expr_with_params(
                    item, table, alias, params,
                )?);
            }
            Some(Expr::InList {
                expr: Box::new(ci),
                list: clist,
                negated: *negated,
            })
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            let mut cbranches = Vec::with_capacity(branches.len());
            for (c, v) in branches {
                cbranches.push((
                    canonicalize_table_expr_with_params(c, table, alias, params)?,
                    canonicalize_table_expr_with_params(v, table, alias, params)?,
                ));
            }
            let celse = match else_expr.as_deref() {
                Some(e) => Some(Box::new(canonicalize_table_expr_with_params(
                    e, table, alias, params,
                )?)),
                None => None,
            };
            Some(Expr::Case {
                branches: cbranches,
                else_expr: celse,
            })
        }
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => {
            let mut cargs = Vec::with_capacity(args.len());
            for a in args {
                cargs.push(canonicalize_table_expr_with_params(
                    a, table, alias, params,
                )?);
            }
            Some(Expr::FuncCall {
                name: name.to_ascii_lowercase(),
                distinct: *distinct,
                args: cargs,
            })
        }
        _ => None,
    }
}

/// Lenient partial-predicate canonicalizer: strips matching `table`/`alias` qualifiers
/// and lowercases function names while preserving outer/foreign-table columns and arbitrary
/// sub-expressions (so `json_extract(alias.col, '$.k') = outer.id` still matches
/// `json_extract(col, '$.k') IS NOT NULL` during partial-index implication checks).
#[allow(clippy::too_many_lines)]
fn canonicalize_partial_expr_lenient(
    expr: &Expr,
    table: &str,
    alias: Option<&str>,
    params: Option<&Params>,
) -> Expr {
    match expr {
        Expr::Param(name) => {
            if let Some(val) = params.and_then(|p| p.get(name)) {
                match val {
                    Value::Null => Expr::Null,
                    Value::Bool(b) => Expr::Bool(*b),
                    Value::I32(n) => Expr::Int(i64::from(*n)),
                    Value::I64(n) => Expr::Int(*n),
                    Value::F64(f) => Expr::Float(*f),
                    Value::Str(s) => Expr::Str(s.clone()),
                    _ => expr.clone(),
                }
            } else {
                expr.clone()
            }
        }
        Expr::Col(col) => {
            if qualifier_matches_table(col.qualifier.as_deref(), table, alias) {
                Expr::Col(ColRef {
                    qualifier: None,
                    name: col.name.clone(),
                })
            } else {
                expr.clone()
            }
        }
        Expr::Not(inner) => Expr::Not(Box::new(canonicalize_partial_expr_lenient(
            inner, table, alias, params,
        ))),
        Expr::Collate {
            expr: inner,
            nocase,
        } => Expr::Collate {
            expr: Box::new(canonicalize_partial_expr_lenient(
                inner, table, alias, params,
            )),
            nocase: *nocase,
        },
        Expr::IsNull {
            expr: inner,
            negated,
        } => Expr::IsNull {
            expr: Box::new(canonicalize_partial_expr_lenient(
                inner, table, alias, params,
            )),
            negated: *negated,
        },
        Expr::Binary { left, op, right } => Expr::Binary {
            left: Box::new(canonicalize_partial_expr_lenient(
                left, table, alias, params,
            )),
            op: *op,
            right: Box::new(canonicalize_partial_expr_lenient(
                right, table, alias, params,
            )),
        },
        Expr::InList {
            expr: inner,
            list,
            negated,
        } => Expr::InList {
            expr: Box::new(canonicalize_partial_expr_lenient(
                inner, table, alias, params,
            )),
            list: list
                .iter()
                .map(|item| canonicalize_partial_expr_lenient(item, table, alias, params))
                .collect(),
            negated: *negated,
        },
        Expr::InSubquery {
            expr: inner,
            subquery,
            negated,
        } => Expr::InSubquery {
            expr: Box::new(canonicalize_partial_expr_lenient(
                inner, table, alias, params,
            )),
            subquery: subquery.clone(),
            negated: *negated,
        },
        Expr::Case {
            branches,
            else_expr,
        } => Expr::Case {
            branches: branches
                .iter()
                .map(|(c, v)| {
                    (
                        canonicalize_partial_expr_lenient(c, table, alias, params),
                        canonicalize_partial_expr_lenient(v, table, alias, params),
                    )
                })
                .collect(),
            else_expr: else_expr
                .as_deref()
                .map(|e| Box::new(canonicalize_partial_expr_lenient(e, table, alias, params))),
        },
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => Expr::FuncCall {
            name: name.to_ascii_lowercase(),
            distinct: *distinct,
            args: args
                .iter()
                .map(|a| canonicalize_partial_expr_lenient(a, table, alias, params))
                .collect(),
        },
        other => other.clone(),
    }
}

fn normalize_raw_partial(
    expr: &Expr,
    table: &str,
    alias: Option<&str>,
    params: Option<&Params>,
) -> NormPred {
    let canon = canonicalize_table_expr_with_params(expr, table, alias, params)
        .unwrap_or_else(|| canonicalize_partial_expr_lenient(expr, table, alias, params));
    // Treat `json_valid(x) = 1` / `json_valid(x) = true` identically to bare `json_valid(x)`.
    if let Expr::Binary {
        left,
        op: BinOp::Eq,
        right,
    } = &canon
    {
        if matches!(right.as_ref(), Expr::Bool(true) | Expr::Int(1))
            && matches!(left.as_ref(), Expr::FuncCall { name, .. } if name == "json_valid")
        {
            return NormPred::Raw(left.as_ref().clone());
        }
        if matches!(left.as_ref(), Expr::Bool(true) | Expr::Int(1))
            && matches!(right.as_ref(), Expr::FuncCall { name, .. } if name == "json_valid")
        {
            return NormPred::Raw(right.as_ref().clone());
        }
    }
    NormPred::Raw(canon)
}

#[derive(Debug, Clone, PartialEq)]
enum PartialAtom {
    Cmp {
        col: String,
        op: BinOp,
        val: Value,
    },
    IsNull {
        col: String,
        negated: bool,
    },
    InList {
        col: String,
        negated: bool,
        vals: Vec<Value>,
    },
    Truthy {
        col: String,
        negated: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
enum NormPred {
    Atom(PartialAtom),
    And(Vec<Self>),
    Or(Vec<Self>),
    Not(Box<Self>),
    Raw(Expr),
}

fn eval_const_or_param_val(expr: &Expr, params: Option<&Params>) -> Option<Value> {
    match expr {
        Expr::Null => Some(Value::Null),
        Expr::Bool(b) => Some(Value::Bool(*b)),
        Expr::Int(i) => Some(Value::I64(*i)),
        Expr::Float(f) => Some(Value::F64(*f)),
        Expr::Str(s) => Some(Value::Str(s.clone())),
        Expr::Param(name) => params?.get(name).cloned(),
        _ => None,
    }
}

fn flip_cmp_op(op: BinOp) -> BinOp {
    match op {
        BinOp::Lt => BinOp::Gt,
        BinOp::LtEq => BinOp::GtEq,
        BinOp::Gt => BinOp::Lt,
        BinOp::GtEq => BinOp::LtEq,
        other => other,
    }
}

fn negate_cmp_op(op: BinOp) -> Option<BinOp> {
    match op {
        BinOp::Eq => Some(BinOp::NotEq),
        BinOp::NotEq => Some(BinOp::Eq),
        BinOp::Lt => Some(BinOp::GtEq),
        BinOp::LtEq => Some(BinOp::Gt),
        BinOp::Gt => Some(BinOp::LtEq),
        BinOp::GtEq => Some(BinOp::Lt),
        _ => None,
    }
}

fn negate_norm_pred(pred: NormPred) -> NormPred {
    match pred {
        NormPred::Not(inner) => *inner,
        NormPred::And(items) => NormPred::Or(items.into_iter().map(negate_norm_pred).collect()),
        NormPred::Or(items) => NormPred::And(items.into_iter().map(negate_norm_pred).collect()),
        NormPred::Atom(PartialAtom::Cmp { col, op, val }) => {
            if let Some(neg) = negate_cmp_op(op) {
                NormPred::Atom(PartialAtom::Cmp { col, op: neg, val })
            } else {
                NormPred::Not(Box::new(NormPred::Atom(PartialAtom::Cmp { col, op, val })))
            }
        }
        NormPred::Atom(PartialAtom::IsNull { col, negated }) => {
            NormPred::Atom(PartialAtom::IsNull {
                col,
                negated: !negated,
            })
        }
        NormPred::Atom(PartialAtom::InList { col, negated, vals }) => {
            NormPred::Atom(PartialAtom::InList {
                col,
                negated: !negated,
                vals,
            })
        }
        NormPred::Atom(PartialAtom::Truthy { col, negated }) => {
            NormPred::Atom(PartialAtom::Truthy {
                col,
                negated: !negated,
            })
        }
        other @ NormPred::Raw(_) => NormPred::Not(Box::new(other)),
    }
}

#[allow(clippy::too_many_lines)]
fn normalize_partial_expr(
    expr: &Expr,
    table: &str,
    alias: Option<&str>,
    params: Option<&Params>,
) -> NormPred {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            let mut items = Vec::new();
            for side in [left.as_ref(), right.as_ref()] {
                match normalize_partial_expr(side, table, alias, params) {
                    NormPred::And(sub) => items.extend(sub),
                    other => items.push(other),
                }
            }
            NormPred::And(items)
        }
        Expr::Binary {
            left,
            op: BinOp::Or,
            right,
        } => {
            let mut items = Vec::new();
            for side in [left.as_ref(), right.as_ref()] {
                match normalize_partial_expr(side, table, alias, params) {
                    NormPred::Or(sub) => items.extend(sub),
                    other => items.push(other),
                }
            }
            NormPred::Or(items)
        }
        Expr::Not(inner) => {
            if let Expr::Col(col) = inner.as_ref()
                && qualifier_matches_table(col.qualifier.as_deref(), table, alias)
            {
                return NormPred::Atom(PartialAtom::Truthy {
                    col: col.name.clone(),
                    negated: true,
                });
            }
            negate_norm_pred(normalize_partial_expr(inner, table, alias, params))
        }
        Expr::Col(col) if qualifier_matches_table(col.qualifier.as_deref(), table, alias) => {
            NormPred::Atom(PartialAtom::Truthy {
                col: col.name.clone(),
                negated: false,
            })
        }
        Expr::IsNull {
            expr: inner,
            negated,
        } => {
            if let Expr::Col(col) = inner.as_ref()
                && qualifier_matches_table(col.qualifier.as_deref(), table, alias)
            {
                return NormPred::Atom(PartialAtom::IsNull {
                    col: col.name.clone(),
                    negated: *negated,
                });
            }
            normalize_raw_partial(expr, table, alias, params)
        }
        Expr::Binary { left, op, right }
            if matches!(
                op,
                BinOp::Eq | BinOp::NotEq | BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq
            ) =>
        {
            if let Expr::Col(col) = left.as_ref()
                && qualifier_matches_table(col.qualifier.as_deref(), table, alias)
                && let Some(val) = eval_const_or_param_val(right, params)
            {
                return NormPred::Atom(PartialAtom::Cmp {
                    col: col.name.clone(),
                    op: *op,
                    val,
                });
            }
            if let Expr::Col(col) = right.as_ref()
                && qualifier_matches_table(col.qualifier.as_deref(), table, alias)
                && let Some(val) = eval_const_or_param_val(left, params)
            {
                return NormPred::Atom(PartialAtom::Cmp {
                    col: col.name.clone(),
                    op: flip_cmp_op(*op),
                    val,
                });
            }
            normalize_raw_partial(expr, table, alias, params)
        }
        Expr::InList {
            expr: inner,
            list,
            negated,
        } => {
            if let Expr::Col(col) = inner.as_ref()
                && qualifier_matches_table(col.qualifier.as_deref(), table, alias)
            {
                let mut vals = Vec::with_capacity(list.len());
                let mut all_const = true;
                for item in list {
                    if let Some(v) = eval_const_or_param_val(item, params) {
                        vals.push(v);
                    } else {
                        all_const = false;
                        break;
                    }
                }
                if all_const {
                    return NormPred::Atom(PartialAtom::InList {
                        col: col.name.clone(),
                        negated: *negated,
                        vals,
                    });
                }
            }
            normalize_raw_partial(expr, table, alias, params)
        }
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } if name.eq_ignore_ascii_case("between") && args.len() == 3 => {
            if let Expr::Col(col) = &args[0]
                && qualifier_matches_table(col.qualifier.as_deref(), table, alias)
                && let (Some(lo), Some(hi)) = (
                    eval_const_or_param_val(&args[1], params),
                    eval_const_or_param_val(&args[2], params),
                )
            {
                return NormPred::And(vec![
                    NormPred::Atom(PartialAtom::Cmp {
                        col: col.name.clone(),
                        op: BinOp::GtEq,
                        val: lo,
                    }),
                    NormPred::Atom(PartialAtom::Cmp {
                        col: col.name.clone(),
                        op: BinOp::LtEq,
                        val: hi,
                    }),
                ]);
            }
            normalize_raw_partial(expr, table, alias, params)
        }
        _ => normalize_raw_partial(expr, table, alias, params),
    }
}

fn atom_col(atom: &PartialAtom) -> &str {
    match atom {
        PartialAtom::Cmp { col, .. }
        | PartialAtom::IsNull { col, .. }
        | PartialAtom::InList { col, .. }
        | PartialAtom::Truthy { col, .. } => col,
    }
}

/// Returns `true` when cross-value implication between `a` and `b` is sound under both
/// strict HPQL typing and `SQLite` column numeric affinity (which coerces numeric-looking
/// strings like `'1'` / `'1.0'` when compared against a numeric column).
fn partial_vals_affinity_safe(a: &Value, b: &Value) -> bool {
    let a_num = crate::eval::is_numeric_value(a);
    let b_num = crate::eval::is_numeric_value(b);
    if a_num && b_num {
        return true;
    }
    if a_num != b_num {
        return false;
    }
    let is_num_str = |v: &Value| matches!(v, Value::Str(s) if crate::eval::parse_sqlite_numeric_str(s).is_some());
    !is_num_str(a) && !is_num_str(b)
}

#[allow(clippy::too_many_lines)]
fn atom_implies(have: &PartialAtom, need: &PartialAtom) -> bool {
    if atom_col(have) != atom_col(need) {
        return false;
    }
    if have == need {
        return true;
    }
    match (have, need) {
        (PartialAtom::Cmp { .. }, PartialAtom::IsNull { negated: true, .. })
        | (PartialAtom::Truthy { .. }, PartialAtom::IsNull { negated: true, .. }) => true,
        (PartialAtom::InList { vals, .. }, PartialAtom::IsNull { negated: true, .. }) => {
            !vals.is_empty()
        }
        (
            PartialAtom::Cmp {
                op: BinOp::Eq,
                val: v,
                ..
            },
            PartialAtom::Cmp { op, val: w, .. },
        ) if !matches!(v, Value::Null)
            && !matches!(w, Value::Null)
            && partial_vals_affinity_safe(v, w) =>
        {
            matches!(eval_binary_values(v, *op, w), Ok(Value::Bool(true)))
        }
        (
            PartialAtom::Cmp {
                op: BinOp::Eq,
                val: v,
                ..
            },
            PartialAtom::InList {
                negated: false,
                vals,
                ..
            },
        ) if !matches!(v, Value::Null) => vals.iter().any(|w| {
            !matches!(w, Value::Null) && partial_vals_affinity_safe(v, w) && values_equal(v, w)
        }),
        (
            PartialAtom::Cmp {
                op: BinOp::Eq,
                val: v,
                ..
            },
            PartialAtom::InList {
                negated: true,
                vals,
                ..
            },
        ) if !matches!(v, Value::Null) => vals.iter().all(|w| {
            !matches!(w, Value::Null) && partial_vals_affinity_safe(v, w) && !values_equal(v, w)
        }),
        (
            PartialAtom::InList {
                col,
                negated: false,
                vals,
            },
            need_atom,
        ) if !vals.is_empty() && !vals.iter().any(|v| matches!(v, Value::Null)) => {
            vals.iter().all(|v| {
                atom_implies(
                    &PartialAtom::Cmp {
                        col: col.clone(),
                        op: BinOp::Eq,
                        val: v.clone(),
                    },
                    need_atom,
                )
            })
        }
        (
            PartialAtom::InList {
                negated: true,
                vals,
                ..
            },
            PartialAtom::Cmp {
                op: BinOp::NotEq,
                val: w,
                ..
            },
        ) if !matches!(w, Value::Null) && !vals.iter().any(|v| matches!(v, Value::Null)) => vals
            .iter()
            .any(|v| partial_vals_affinity_safe(v, w) && values_equal(v, w)),
        (
            PartialAtom::Cmp {
                op: h_op,
                val: h_val,
                ..
            },
            PartialAtom::Cmp {
                op: n_op,
                val: n_val,
                ..
            },
        ) if !matches!(h_val, Value::Null)
            && !matches!(n_val, Value::Null)
            && partial_vals_affinity_safe(h_val, n_val) =>
        {
            match (h_op, n_op) {
                (BinOp::Gt, BinOp::Gt | BinOp::GtEq | BinOp::NotEq)
                | (BinOp::GtEq, BinOp::GtEq) => {
                    matches!(
                        eval_binary_values(h_val, BinOp::GtEq, n_val),
                        Ok(Value::Bool(true))
                    )
                }
                (BinOp::GtEq, BinOp::Gt | BinOp::NotEq) => {
                    matches!(
                        eval_binary_values(h_val, BinOp::Gt, n_val),
                        Ok(Value::Bool(true))
                    )
                }
                (BinOp::Lt, BinOp::Lt | BinOp::LtEq | BinOp::NotEq)
                | (BinOp::LtEq, BinOp::LtEq) => {
                    matches!(
                        eval_binary_values(h_val, BinOp::LtEq, n_val),
                        Ok(Value::Bool(true))
                    )
                }
                (BinOp::LtEq, BinOp::Lt | BinOp::NotEq) => {
                    matches!(
                        eval_binary_values(h_val, BinOp::Lt, n_val),
                        Ok(Value::Bool(true))
                    )
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn unwrap_collate(mut expr: &Expr) -> &Expr {
    while let Expr::Collate { expr: inner, .. } = expr {
        expr = inner;
    }
    expr
}

/// In 3-valued SQL logic, strict comparisons, `BETWEEN`, `LIKE`/`ILIKE`/`GLOB`,
/// `CONTAINS`/`STARTS_WITH`, non-empty `IN`/`NOT IN`, and positive `IN (SELECT ...)`
/// against `target` evaluate to `UNKNOWN` or `FALSE` (never `TRUE`) when `target IS NULL`,
/// regardless of whether the other side is a literal, unbound `$param`, correlated outer
/// column, or runtime `NULL`.
fn raw_expr_implies_not_null(raw: &Expr, target: &Expr) -> bool {
    let target = unwrap_collate(target);
    let matches_target = |e: &Expr| unwrap_collate(e) == target;
    match raw {
        Expr::Binary {
            left,
            op:
                BinOp::Eq
                | BinOp::NotEq
                | BinOp::Lt
                | BinOp::LtEq
                | BinOp::Gt
                | BinOp::GtEq
                | BinOp::Like
                | BinOp::ILike
                | BinOp::Glob
                | BinOp::Contains
                | BinOp::StartsWith,
            right,
        } => matches_target(left) || matches_target(right),
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } if name.eq_ignore_ascii_case("between") && args.len() == 3 => matches_target(&args[0]),
        Expr::InList { expr, list, .. } if !list.is_empty() => matches_target(expr),
        Expr::InSubquery {
            expr,
            negated: false,
            ..
        } => matches_target(expr),
        _ => false,
    }
}

const MAX_NORM_IMPLIES_STEPS: usize = 512;
const MAX_NORM_IMPLIES_DEPTH: usize = 64;

fn norm_implies(have: &NormPred, need: &NormPred) -> bool {
    let mut steps = 0usize;
    norm_implies_bounded(have, need, 0, &mut steps)
}

#[allow(clippy::too_many_lines)]
fn norm_implies_bounded(have: &NormPred, need: &NormPred, depth: usize, steps: &mut usize) -> bool {
    if depth > MAX_NORM_IMPLIES_DEPTH || *steps >= MAX_NORM_IMPLIES_STEPS {
        return false;
    }
    *steps += 1;
    if have == need {
        return true;
    }
    if let NormPred::And(needs) = need {
        return needs
            .iter()
            .all(|n| norm_implies_bounded(have, n, depth + 1, steps));
    }
    if let NormPred::Or(haves) = have {
        return !haves.is_empty()
            && haves
                .iter()
                .all(|h| norm_implies_bounded(h, need, depth + 1, steps));
    }
    if let NormPred::And(haves) = have {
        if haves
            .iter()
            .any(|h| norm_implies_bounded(h, need, depth + 1, steps))
        {
            return true;
        }
        if let NormPred::Or(needs) = need {
            return needs
                .iter()
                .any(|n| norm_implies_bounded(have, n, depth + 1, steps));
        }
        return false;
    }
    if let NormPred::Or(needs) = need {
        if needs
            .iter()
            .any(|n| norm_implies_bounded(have, n, depth + 1, steps))
        {
            return true;
        }
        if let NormPred::Atom(PartialAtom::InList {
            col,
            negated: false,
            vals,
        }) = have
            && !vals.is_empty()
            && !vals.iter().any(|v| matches!(v, Value::Null))
        {
            return vals.iter().all(|v| {
                norm_implies_bounded(
                    &NormPred::Atom(PartialAtom::Cmp {
                        col: col.clone(),
                        op: BinOp::Eq,
                        val: v.clone(),
                    }),
                    need,
                    depth + 1,
                    steps,
                )
            });
        }
        return false;
    }
    if let (NormPred::Atom(h), NormPred::Atom(n)) = (have, need) {
        return atom_implies(h, n);
    }
    if let (NormPred::Raw(raw), NormPred::Atom(PartialAtom::IsNull { col, negated: true })) =
        (have, need)
    {
        let target = Expr::Col(ColRef {
            qualifier: None,
            name: col.clone(),
        });
        return raw_expr_implies_not_null(raw, &target);
    }
    if let (
        NormPred::Raw(raw),
        NormPred::Raw(Expr::IsNull {
            expr: target,
            negated: true,
        }),
    ) = (have, need)
    {
        return raw_expr_implies_not_null(raw, target);
    }
    if let (
        NormPred::Atom(atom),
        NormPred::Raw(Expr::IsNull {
            expr: target,
            negated: true,
        }),
    ) = (have, need)
        && let Expr::Col(c) = unwrap_collate(target)
        && c.qualifier.is_none()
    {
        return atom_implies(
            atom,
            &PartialAtom::IsNull {
                col: c.name.clone(),
                negated: true,
            },
        );
    }
    false
}

pub(crate) fn filter_implies_partial_index(
    filter: Option<&Expr>,
    where_sql: Option<&str>,
    table: &str,
    alias: Option<&str>,
    params: Option<&Params>,
) -> bool {
    let Some(sql) = where_sql else {
        return true;
    };
    let Some(q_filter) = filter else {
        return false;
    };
    let Ok(idx_expr) = cached_partial_where_expr(sql) else {
        return false;
    };
    let have = normalize_partial_expr(q_filter, table, alias, params);
    let need = normalize_partial_expr(&idx_expr, table, None, None);
    norm_implies(&have, &need)
}

pub(crate) fn partial_index_implies_expr(
    idx_where: &Expr,
    query_conjunct: &Expr,
    table: &str,
    alias: Option<&str>,
    params: Option<&Params>,
) -> bool {
    let have = normalize_partial_expr(idx_where, table, None, None);
    let need = normalize_partial_expr(query_conjunct, table, alias, params);
    norm_implies(&have, &need)
}

const fn is_text_column_type(ct: &ColumnType) -> bool {
    matches!(
        ct,
        ColumnType::Str { .. }
            | ColumnType::Char(_)
            | ColumnType::MediumText
            | ColumnType::LongText
    )
}

pub(super) fn is_ordered_column_type(ct: &ColumnType) -> bool {
    matches!(
        ct,
        ColumnType::I16
            | ColumnType::U32
            | ColumnType::I32
            | ColumnType::I64
            | ColumnType::F64
            | ColumnType::Decimal { .. }
            | ColumnType::Date
            | ColumnType::Timestamp
            | ColumnType::Bool
            | ColumnType::Uuid
            | ColumnType::Uuid7
            | ColumnType::Str { .. }
            | ColumnType::Char(_)
            | ColumnType::MediumText
            | ColumnType::LongText
            | ColumnType::Enum(_)
            | ColumnType::Bytes
            | ColumnType::Blob
            | ColumnType::VarBinary(_)
    )
}

pub(super) fn next_key_prefix(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|&b| b != u8::MAX)?;
    let mut end = prefix[..=last].to_vec();
    end[last] += 1;
    Some(end)
}

fn rewrite_sql_column_ident(sql: &str, old_col: &str, new_col: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\'' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        i += 1;
                        if i < bytes.len() && bytes[i] == b'\'' {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                out.push_str(&sql[start..i]);
            }
            b'`' | b'"' => {
                let quote = b;
                let start = i;
                i += 1;
                let content_start = i;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == quote {
                        let content_end = i;
                        i += 1;
                        if i < bytes.len() && bytes[i] == quote {
                            i += 1;
                            continue;
                        }
                        closed = true;
                        let inner = &sql[content_start..content_end];
                        if inner == old_col {
                            out.push(quote as char);
                            out.push_str(new_col);
                            out.push(quote as char);
                        } else {
                            out.push_str(&sql[start..i]);
                        }
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    out.push_str(&sql[start..]);
                }
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &sql[start..i];
                let mut k = i;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                let followed_by_lparen = k < bytes.len() && bytes[k] == b'(';
                if ident == old_col && !followed_by_lparen {
                    out.push_str(new_col);
                } else {
                    out.push_str(ident);
                }
            }
            _ => {
                let ch = sql[i..].chars().next().expect("valid utf-8 boundary");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn collect_range_predicates(
    expr: &Expr,
    table: Option<&TableDef>,
    table_name: &str,
    alias: Option<&str>,
    joins: &[hpql_lang::ast::JoinClause],
    outer: Option<&RowMap>,
    params: &Params,
) -> Vec<(String, BinOp, Value)> {
    let mut out = Vec::new();
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            out.extend(collect_range_predicates(
                left, table, table_name, alias, joins, outer, params,
            ));
            out.extend(collect_range_predicates(
                right, table, table_name, alias, joins, outer, params,
            ));
        }
        Expr::Binary { left, op, right }
            if matches!(op, BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq) =>
        {
            if let Expr::Col(col) = left.as_ref()
                && !matches!(right.as_ref(), Expr::Collate { nocase: true, .. })
                && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
                && let Some(val) = probe_value(right, table_name, alias, joins, outer, params)
                && !matches!(val, Value::Null)
                && !sqlite_numeric_affinity_blocks_text_index(table, &col.name, right, &val)
            {
                out.push((col.name.clone(), *op, val));
            } else if let Expr::Col(col) = right.as_ref()
                && !matches!(left.as_ref(), Expr::Collate { nocase: true, .. })
                && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
                && let Some(val) = probe_value(left, table_name, alias, joins, outer, params)
                && !matches!(val, Value::Null)
                && !sqlite_numeric_affinity_blocks_text_index(table, &col.name, left, &val)
            {
                let flipped = match op {
                    BinOp::Lt => BinOp::Gt,
                    BinOp::LtEq => BinOp::GtEq,
                    BinOp::Gt => BinOp::Lt,
                    BinOp::GtEq => BinOp::LtEq,
                    other => *other,
                };
                out.push((col.name.clone(), flipped, val));
            }
        }
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } if name.eq_ignore_ascii_case("between") && args.len() == 3 => {
            if let Expr::Col(col) = &args[0]
                && !matches!(&args[1], Expr::Collate { nocase: true, .. })
                && !matches!(&args[2], Expr::Collate { nocase: true, .. })
                && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
            {
                if let Some(lo) = probe_value(&args[1], table_name, alias, joins, outer, params)
                    && !matches!(lo, Value::Null)
                    && !sqlite_numeric_affinity_blocks_text_index(table, &col.name, &args[1], &lo)
                {
                    out.push((col.name.clone(), BinOp::GtEq, lo));
                }
                if let Some(hi) = probe_value(&args[2], table_name, alias, joins, outer, params)
                    && !matches!(hi, Value::Null)
                    && !sqlite_numeric_affinity_blocks_text_index(table, &col.name, &args[2], &hi)
                {
                    out.push((col.name.clone(), BinOp::LtEq, hi));
                }
            }
        }
        _ => {}
    }
    out
}

/// Computes `(start_key_inclusive, end_key_exclusive)` for range predicates on a single
/// primary-key or trailing index column. Returns `None` if no valid range bound exists.
#[allow(clippy::too_many_lines)]
pub(super) fn compute_col_range_bounds(
    prefix: &[u8],
    col_def: &ColumnDef,
    order: SortOrder,
    is_pk: bool,
    bounds: &[(BinOp, Value)],
) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    if bounds.is_empty() || !is_ordered_column_type(&col_def.col_type) {
        return None;
    }
    let mut start: Vec<u8> = prefix.to_vec();
    let mut end: Option<Vec<u8>> = if prefix.is_empty() {
        None
    } else {
        next_key_prefix(prefix)
    };
    let mut has_start = false;
    let mut has_end = false;
    let mut any_valid = false;

    for (op, raw_val) in bounds {
        if matches!(raw_val, Value::Null) {
            continue;
        }
        let mut eff_op = *op;
        let candidate = crate::eval::apply_sqlite_numeric_affinity(raw_val, &col_def.col_type)
            .unwrap_or_else(|| raw_val.clone());
        let coerced = if crate::eval::is_sqlite_mode()
            && is_text_column_type(&col_def.col_type)
            && crate::eval::is_numeric_value(&candidate)
            && let Some(text) = crate::eval::sqlite_num_to_text(&candidate)
        {
            match coerce_value(
                Value::Str(text),
                &col_def.col_type,
                col_def.nullable,
                &col_def.name,
            ) {
                Ok(v) => v,
                Err(_) => continue,
            }
        } else if matches!(col_def.col_type, ColumnType::F64)
            && let Value::I64(n) = candidate
        {
            #[allow(clippy::cast_precision_loss)]
            let f = n as f64;
            let cmp = crate::eval::compare_decimal_f64(i128::from(n), 0, f);
            eff_op = match (eff_op, cmp) {
                (BinOp::Lt, std::cmp::Ordering::Greater) => BinOp::LtEq,
                (BinOp::LtEq, std::cmp::Ordering::Less) => BinOp::Lt,
                (BinOp::Gt, std::cmp::Ordering::Less) => BinOp::GtEq,
                (BinOp::GtEq, std::cmp::Ordering::Greater) => BinOp::Gt,
                (other, _) => other,
            };
            Value::F64(f)
        } else if matches!(
            col_def.col_type,
            ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64
        ) && let Value::F64(f) = candidate
        {
            if f.is_nan() {
                return Some((vec![0xFF], Some(vec![0x00])));
            }
            let (min_v, max_v, max_excl_f): (i64, i64, f64) = match col_def.col_type {
                ColumnType::I16 => (
                    i64::from(i16::MIN),
                    i64::from(i16::MAX),
                    f64::from(i16::MAX) + 1.0,
                ),
                ColumnType::U32 => (0, i64::from(u32::MAX), f64::from(u32::MAX) + 1.0),
                ColumnType::I32 => (
                    i64::from(i32::MIN),
                    i64::from(i32::MAX),
                    f64::from(i32::MAX) + 1.0,
                ),
                _ => (i64::MIN, i64::MAX, 9_223_372_036_854_775_808.0),
            };
            #[allow(clippy::cast_precision_loss)]
            let min_f = min_v as f64;
            if f < min_f {
                if matches!(eff_op, BinOp::Lt | BinOp::LtEq) {
                    return Some((vec![0xFF], Some(vec![0x00])));
                }
                continue;
            }
            if f >= max_excl_f {
                if matches!(eff_op, BinOp::Gt | BinOp::GtEq) {
                    return Some((vec![0xFF], Some(vec![0x00])));
                }
                continue;
            }
            let int_bound = if f.fract() == 0.0 {
                #[allow(clippy::cast_possible_truncation)]
                let n = (f as i64).clamp(min_v, max_v);
                n
            } else {
                match eff_op {
                    BinOp::Lt | BinOp::LtEq => {
                        eff_op = BinOp::LtEq;
                        #[allow(clippy::cast_possible_truncation)]
                        let n = (f.floor() as i64).clamp(min_v, max_v);
                        n
                    }
                    BinOp::Gt | BinOp::GtEq => {
                        eff_op = BinOp::GtEq;
                        let c = f.ceil();
                        if c >= max_excl_f {
                            return Some((vec![0xFF], Some(vec![0x00])));
                        }
                        #[allow(clippy::cast_possible_truncation)]
                        let n = (c as i64).clamp(min_v, max_v);
                        n
                    }
                    _ => continue,
                }
            };
            match coerce_value(
                Value::I64(int_bound),
                &col_def.col_type,
                col_def.nullable,
                &col_def.name,
            ) {
                Ok(v) => v,
                Err(_) => continue,
            }
        } else {
            match coerce_value(
                candidate,
                &col_def.col_type,
                col_def.nullable,
                &col_def.name,
            ) {
                Ok(v) => v,
                Err(_) => continue,
            }
        };
        if matches!(coerced, Value::Null) {
            continue;
        }
        any_valid = true;
        let mut full = Vec::with_capacity(prefix.len() + 16);
        full.extend_from_slice(prefix);
        if is_pk {
            encode_key_value_into(&coerced, &mut full);
        } else {
            encode_index_component(&coerced, order, &mut full);
        }
        // Map SQL inequality to byte-order `[start, end)` depending on column sort direction.
        let (is_lower, inclusive) = match (order, eff_op) {
            (SortOrder::Asc, BinOp::GtEq) | (SortOrder::Desc, BinOp::LtEq) => (true, true),
            (SortOrder::Asc, BinOp::Gt) | (SortOrder::Desc, BinOp::Lt) => (true, false),
            (SortOrder::Asc, BinOp::Lt) | (SortOrder::Desc, BinOp::Gt) => (false, false),
            (SortOrder::Asc, BinOp::LtEq) | (SortOrder::Desc, BinOp::GtEq) => (false, true),
            _ => continue,
        };
        if is_lower {
            let candidate = if inclusive {
                full
            } else {
                match next_key_prefix(&full) {
                    Some(k) => k,
                    None => {
                        // Overflow past all possible keys -> empty range.
                        return Some((vec![0xFF], Some(vec![0x00])));
                    }
                }
            };
            if !has_start || candidate > start {
                start = candidate;
                has_start = true;
            }
        } else {
            let candidate = if inclusive {
                next_key_prefix(&full)
            } else {
                Some(full)
            };
            if let Some(cand) = candidate
                && (!has_end || end.as_ref().is_none_or(|cur| cand < *cur))
            {
                end = Some(cand);
                has_end = true;
            }
        }
    }
    if !any_valid {
        return None;
    }
    // Skip leading/trailing NULLs in secondary indexes when only one side of the range is bounded.
    if !is_pk && col_def.nullable {
        if order == SortOrder::Asc && !has_start {
            let mut non_null_start = Vec::with_capacity(prefix.len() + 1);
            non_null_start.extend_from_slice(prefix);
            non_null_start.push(0x01);
            start = non_null_start;
        } else if order == SortOrder::Desc && !has_end {
            let mut non_null_end = Vec::with_capacity(prefix.len() + 1);
            non_null_end.extend_from_slice(prefix);
            non_null_end.push(0xFF);
            if end.as_ref().is_none_or(|cur| non_null_end < *cur) {
                end = Some(non_null_end);
            }
        }
    }
    Some((start, end))
}

fn compute_pk_range_bounds(
    pk_col: &ColumnDef,
    range_preds: &[(String, BinOp, Value)],
) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let pk_bounds: Vec<(BinOp, Value)> = range_preds
        .iter()
        .filter(|(c, _, _)| c == &pk_col.name)
        .map(|(_, op, v)| (*op, v.clone()))
        .collect();
    compute_col_range_bounds(&[], pk_col, SortOrder::Asc, true, &pk_bounds)
}

fn collect_null_predicates(
    expr: &Expr,
    table_name: &str,
    alias: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    fn extract_col(expr: &Expr) -> Option<&ColRef> {
        match expr {
            Expr::Col(c) => Some(c),
            Expr::Collate { expr: inner, .. } => extract_col(inner),
            _ => None,
        }
    }
    fn walk(
        expr: &Expr,
        table_name: &str,
        alias: Option<&str>,
        is_null: &mut Vec<String>,
        is_not_null: &mut Vec<String>,
    ) {
        match expr {
            Expr::Binary {
                left,
                op: BinOp::And,
                right,
            } => {
                walk(left, table_name, alias, is_null, is_not_null);
                walk(right, table_name, alias, is_null, is_not_null);
            }
            Expr::IsNull {
                expr: inner,
                negated,
            } => {
                if let Some(col) = extract_col(inner)
                    && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
                {
                    let target = if *negated { is_not_null } else { is_null };
                    if !target.iter().any(|c| c == &col.name) {
                        target.push(col.name.clone());
                    }
                }
            }
            Expr::Not(inner) => match inner.as_ref() {
                Expr::Not(double) => walk(double, table_name, alias, is_null, is_not_null),
                Expr::IsNull {
                    expr: target_expr,
                    negated,
                } => {
                    if let Some(col) = extract_col(target_expr)
                        && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
                    {
                        let target = if *negated { is_null } else { is_not_null };
                        if !target.iter().any(|c| c == &col.name) {
                            target.push(col.name.clone());
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    let mut is_null = Vec::new();
    let mut is_not_null = Vec::new();
    walk(expr, table_name, alias, &mut is_null, &mut is_not_null);
    (is_null, is_not_null)
}

fn expr_is_column_or_collate(expr: &Expr, col: &str) -> bool {
    match expr {
        Expr::Col(c) => c.qualifier.is_none() && c.name == col,
        Expr::Collate { expr: inner, .. } => expr_is_column_or_collate(inner, col),
        _ => false,
    }
}

fn collect_eq_expr_predicates(
    expr: &Expr,
    table_name: &str,
    alias: Option<&str>,
    joins: &[hpql_lang::ast::JoinClause],
    outer: Option<&RowMap>,
    params: &Params,
) -> Vec<(Expr, Value)> {
    let mut out = Vec::new();
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            out.extend(collect_eq_expr_predicates(
                left, table_name, alias, joins, outer, params,
            ));
            out.extend(collect_eq_expr_predicates(
                right, table_name, alias, joins, outer, params,
            ));
        }
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => {
            if !matches!(left.as_ref(), Expr::Col(_))
                && let Some(val) = probe_value(right, table_name, alias, joins, outer, params)
                && let Some(canon) = canonicalize_table_expr(left, table_name, alias)
            {
                out.push((canon, val));
            } else if !matches!(right.as_ref(), Expr::Col(_))
                && let Some(val) = probe_value(left, table_name, alias, joins, outer, params)
                && let Some(canon) = canonicalize_table_expr(right, table_name, alias)
            {
                out.push((canon, val));
            } else if matches!(left.as_ref(), Expr::Col(_))
                && matches!(right.as_ref(), Expr::Collate { nocase: true, .. })
                && let Some(val) = probe_value(right, table_name, alias, joins, outer, params)
                && let Some(canon_col) = canonicalize_table_expr(left, table_name, alias)
            {
                out.push((
                    Expr::Collate {
                        expr: Box::new(canon_col),
                        nocase: true,
                    },
                    val,
                ));
            } else if matches!(right.as_ref(), Expr::Col(_))
                && matches!(left.as_ref(), Expr::Collate { nocase: true, .. })
                && let Some(val) = probe_value(left, table_name, alias, joins, outer, params)
                && let Some(canon_col) = canonicalize_table_expr(right, table_name, alias)
            {
                out.push((
                    Expr::Collate {
                        expr: Box::new(canon_col),
                        nocase: true,
                    },
                    val,
                ));
            }
        }
        _ => {}
    }
    out
}

fn collect_in_expr_predicates(
    expr: &Expr,
    table_name: &str,
    alias: Option<&str>,
    joins: &[hpql_lang::ast::JoinClause],
    outer: Option<&RowMap>,
    params: &Params,
) -> Vec<(Expr, Vec<Value>)> {
    let mut out = Vec::new();
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            out.extend(collect_in_expr_predicates(
                left, table_name, alias, joins, outer, params,
            ));
            out.extend(collect_in_expr_predicates(
                right, table_name, alias, joins, outer, params,
            ));
        }
        Expr::InList {
            expr: lhs,
            list,
            negated: false,
        } if !matches!(lhs.as_ref(), Expr::Col(_)) => {
            if let Some(canon) = canonicalize_table_expr(lhs, table_name, alias) {
                let mut vals = Vec::with_capacity(list.len());
                let mut all_ok = true;
                for item in list {
                    if let Some(v) = probe_value(item, table_name, alias, joins, outer, params) {
                        vals.push(v);
                    } else {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok && !vals.is_empty() {
                    out.push((canon, vals));
                }
            }
        }
        _ => {}
    }
    out
}

fn collect_range_expr_predicates(
    expr: &Expr,
    table_name: &str,
    alias: Option<&str>,
    joins: &[hpql_lang::ast::JoinClause],
    outer: Option<&RowMap>,
    params: &Params,
) -> Vec<(Expr, BinOp, Value)> {
    let mut out = Vec::new();
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            out.extend(collect_range_expr_predicates(
                left, table_name, alias, joins, outer, params,
            ));
            out.extend(collect_range_expr_predicates(
                right, table_name, alias, joins, outer, params,
            ));
        }
        Expr::Binary { left, op, right }
            if matches!(op, BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq) =>
        {
            if !matches!(left.as_ref(), Expr::Col(_))
                && let Some(val) = probe_value(right, table_name, alias, joins, outer, params)
                && !matches!(val, Value::Null)
                && let Some(canon) = canonicalize_table_expr(left, table_name, alias)
            {
                out.push((canon, *op, val));
            } else if !matches!(right.as_ref(), Expr::Col(_))
                && let Some(val) = probe_value(left, table_name, alias, joins, outer, params)
                && !matches!(val, Value::Null)
                && let Some(canon) = canonicalize_table_expr(right, table_name, alias)
            {
                out.push((canon, flip_cmp_op(*op), val));
            } else if matches!(left.as_ref(), Expr::Col(_))
                && matches!(right.as_ref(), Expr::Collate { nocase: true, .. })
                && let Some(val) = probe_value(right, table_name, alias, joins, outer, params)
                && !matches!(val, Value::Null)
                && let Some(canon_col) = canonicalize_table_expr(left, table_name, alias)
            {
                out.push((
                    Expr::Collate {
                        expr: Box::new(canon_col),
                        nocase: true,
                    },
                    *op,
                    val,
                ));
            } else if matches!(right.as_ref(), Expr::Col(_))
                && matches!(left.as_ref(), Expr::Collate { nocase: true, .. })
                && let Some(val) = probe_value(left, table_name, alias, joins, outer, params)
                && !matches!(val, Value::Null)
                && let Some(canon_col) = canonicalize_table_expr(right, table_name, alias)
            {
                out.push((
                    Expr::Collate {
                        expr: Box::new(canon_col),
                        nocase: true,
                    },
                    flip_cmp_op(*op),
                    val,
                ));
            }
        }
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } if name.eq_ignore_ascii_case("between")
            && args.len() == 3
            && !matches!(&args[0], Expr::Col(_)) =>
        {
            if let Some(canon) = canonicalize_table_expr(&args[0], table_name, alias) {
                if let Some(lo) = probe_value(&args[1], table_name, alias, joins, outer, params)
                    && !matches!(lo, Value::Null)
                {
                    out.push((canon.clone(), BinOp::GtEq, lo));
                }
                if let Some(hi) = probe_value(&args[2], table_name, alias, joins, outer, params)
                    && !matches!(hi, Value::Null)
                {
                    out.push((canon, BinOp::LtEq, hi));
                }
            }
        }
        _ => {}
    }
    out
}

fn compute_expr_range_bounds(
    prefix: &[u8],
    order: SortOrder,
    bounds: &[(BinOp, Value)],
) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    if bounds.is_empty() {
        return None;
    }
    let mut start: Vec<u8> = prefix.to_vec();
    let mut end: Option<Vec<u8>> = if prefix.is_empty() {
        None
    } else {
        next_key_prefix(prefix)
    };
    let mut has_start = false;
    let mut has_end = false;
    let mut any_valid = false;

    for (op, raw_val) in bounds {
        if matches!(raw_val, Value::Null) {
            continue;
        }
        any_valid = true;
        let mut full = Vec::with_capacity(prefix.len() + 16);
        full.extend_from_slice(prefix);
        encode_index_component(raw_val, order, &mut full);
        let (is_lower, inclusive) = match (order, op) {
            (SortOrder::Asc, BinOp::GtEq) | (SortOrder::Desc, BinOp::LtEq) => (true, true),
            (SortOrder::Asc, BinOp::Gt) | (SortOrder::Desc, BinOp::Lt) => (true, false),
            (SortOrder::Asc, BinOp::Lt) | (SortOrder::Desc, BinOp::Gt) => (false, false),
            (SortOrder::Asc, BinOp::LtEq) | (SortOrder::Desc, BinOp::GtEq) => (false, true),
            _ => continue,
        };
        if is_lower {
            let candidate = if inclusive {
                full
            } else {
                match next_key_prefix(&full) {
                    Some(k) => k,
                    None => return Some((vec![0xFF], Some(vec![0x00]))),
                }
            };
            if !has_start || candidate > start {
                start = candidate;
                has_start = true;
            }
        } else {
            let candidate = if inclusive {
                next_key_prefix(&full)
            } else {
                Some(full)
            };
            if let Some(cand) = candidate
                && (!has_end || end.as_ref().is_none_or(|cur| cand < *cur))
            {
                end = Some(cand);
                has_end = true;
            }
        }
    }
    if !any_valid {
        return None;
    }
    if order == SortOrder::Asc && !has_start {
        let mut non_null_start = Vec::with_capacity(prefix.len() + 1);
        non_null_start.extend_from_slice(prefix);
        non_null_start.push(0x01);
        start = non_null_start;
    } else if order == SortOrder::Desc && !has_end {
        let mut non_null_end = Vec::with_capacity(prefix.len() + 1);
        non_null_end.extend_from_slice(prefix);
        non_null_end.push(0xFF);
        if end.as_ref().is_none_or(|cur| non_null_end < *cur) {
            end = Some(non_null_end);
        }
    }
    Some((start, end))
}

/// Recognizes desugared row-value tuple lexicographic predicates of the form
/// `(e0 > v0) OR (e0 = v0 AND ((e1 > v1) OR ...))` inside top-level `AND` conjuncts,
/// returning `(terms, final_op)` so composite index scans can seek directly to `(v0, v1, ...)`.
fn extract_keyset_tuple_chains(
    expr: &Expr,
    table_name: &str,
    alias: Option<&str>,
    params: &Params,
) -> Vec<(Vec<(Expr, Value)>, BinOp)> {
    fn parse_chain(
        e: &Expr,
        table_name: &str,
        alias: Option<&str>,
        params: &Params,
        expected_strict: Option<BinOp>,
        out: &mut Vec<(Expr, Value)>,
    ) -> Option<BinOp> {
        if let Expr::Binary {
            left,
            op: BinOp::Or,
            right,
        } = e
            && let Expr::Binary {
                left: sl,
                op: sop,
                right: sr,
            } = left.as_ref()
            && matches!(sop, BinOp::Lt | BinOp::Gt)
            && expected_strict.is_none_or(|exp| exp == *sop)
            && let Expr::Binary {
                left: eq_expr,
                op: BinOp::And,
                right: tail,
            } = right.as_ref()
            && let Expr::Binary {
                left: el,
                op: BinOp::Eq,
                right: er,
            } = eq_expr.as_ref()
            && sl == el
            && sr == er
            && let Some(val) = probe_value(sr, table_name, alias, &[], None, params)
            && !matches!(val, Value::Null)
            && let Some(canon) = canonicalize_table_expr(sl, table_name, alias)
        {
            out.push((canon, val));
            return parse_chain(tail, table_name, alias, params, Some(*sop), out);
        }
        if let Some(strict) = expected_strict
            && let Expr::Binary { left, op, right } = e
            && ((strict == BinOp::Gt && matches!(op, BinOp::Gt | BinOp::GtEq))
                || (strict == BinOp::Lt && matches!(op, BinOp::Lt | BinOp::LtEq)))
            && let Some(val) = probe_value(right, table_name, alias, &[], None, params)
            && !matches!(val, Value::Null)
            && let Some(canon) = canonicalize_table_expr(left, table_name, alias)
        {
            out.push((canon, val));
            return Some(*op);
        }
        None
    }

    let mut chains = Vec::new();
    if let Expr::Binary {
        left,
        op: BinOp::And,
        right,
    } = expr
    {
        chains.extend(extract_keyset_tuple_chains(left, table_name, alias, params));
        chains.extend(extract_keyset_tuple_chains(
            right, table_name, alias, params,
        ));
    } else {
        let mut terms = Vec::new();
        if let Some(final_op) = parse_chain(expr, table_name, alias, params, None, &mut terms)
            && terms.len() >= 2
        {
            chains.push((terms, final_op));
        }
    }
    chains
}

#[allow(clippy::too_many_arguments)]
fn tighten_keyset_range_bounds(
    table: &TableDef,
    idx: &IndexDef,
    prefix_len: usize,
    base_prefix: &[u8],
    filter: Option<&Expr>,
    alias: Option<&str>,
    params: Option<&Params>,
    start_key: &mut Vec<u8>,
    end_key: &mut Option<Vec<u8>>,
) {
    let (Some(flt), Some(p)) = (filter, params) else {
        return;
    };
    let chains = extract_keyset_tuple_chains(flt, &table.name, alias, p);
    for (terms, final_op) in chains {
        if prefix_len + terms.len() > idx.columns.len() {
            continue;
        }
        let Some(&(_, first_ord)) = idx.columns.get(prefix_len) else {
            continue;
        };
        // All matched tuple columns must share a uniform sort direction in the index.
        let mut full = Vec::with_capacity(base_prefix.len() + terms.len() * 16);
        full.extend_from_slice(base_prefix);
        let mut matched_all = true;
        for (offset, (term_expr, val)) in terms.iter().enumerate() {
            let slot = prefix_len + offset;
            let (col_name, ord) = &idx.columns[slot];
            if *ord != first_ord {
                matched_all = false;
                break;
            }
            if let Some(expr_sql) = idx.key_expr_at(slot) {
                let Ok(parsed) = cached_partial_where_expr(expr_sql) else {
                    matched_all = false;
                    break;
                };
                let Some(idx_canon) = canonicalize_table_expr(&parsed, &table.name, None) else {
                    matched_all = false;
                    break;
                };
                if idx_canon != *term_expr {
                    matched_all = false;
                    break;
                }
                let coerced = coerce_expr_index_probe(&parsed, val);
                encode_index_component(&coerced, *ord, &mut full);
            } else {
                let col_match = matches!(
                    term_expr,
                    Expr::Col(c) if c.qualifier.is_none() && c.name == *col_name
                );
                if !col_match {
                    matched_all = false;
                    break;
                }
                let coerced = coerce_for_table_col(table, col_name, val);
                encode_index_component(&coerced, *ord, &mut full);
            }
        }
        if !matched_all {
            continue;
        }
        let (is_lower, inclusive) = match (first_ord, final_op) {
            (SortOrder::Asc, BinOp::GtEq) | (SortOrder::Desc, BinOp::LtEq) => (true, true),
            (SortOrder::Asc, BinOp::Gt) | (SortOrder::Desc, BinOp::Lt) => (true, false),
            (SortOrder::Asc, BinOp::Lt) | (SortOrder::Desc, BinOp::Gt) => (false, false),
            (SortOrder::Asc, BinOp::LtEq) | (SortOrder::Desc, BinOp::GtEq) => (false, true),
            _ => continue,
        };
        if is_lower {
            if let Some(cand) = if inclusive {
                Some(full)
            } else {
                next_key_prefix(&full)
            } && cand > *start_key
            {
                *start_key = cand;
            }
        } else if let Some(cand) = if inclusive {
            next_key_prefix(&full)
        } else {
            Some(full)
        } && end_key.as_ref().is_none_or(|cur| cand < *cur)
        {
            *end_key = Some(cand);
        }
    }
}

fn expr_produces_bool(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Bool(_)
            | Expr::Not(_)
            | Expr::IsNull { .. }
            | Expr::InList { .. }
            | Expr::Exists { .. }
            | Expr::ExistsSubquery { .. }
            | Expr::InSubquery { .. }
            | Expr::Binary {
                op: BinOp::Eq
                    | BinOp::NotEq
                    | BinOp::Is
                    | BinOp::IsNot
                    | BinOp::Lt
                    | BinOp::LtEq
                    | BinOp::Gt
                    | BinOp::GtEq
                    | BinOp::And
                    | BinOp::Or
                    | BinOp::Like
                    | BinOp::ILike
                    | BinOp::Glob,
                ..
            }
    )
}

fn normalize_expr_index_val(expr: &Expr, val: Value) -> Value {
    if matches!(expr, Expr::Collate { nocase: true, .. })
        && let Value::Str(s) = val
    {
        return Value::Str(s.to_ascii_lowercase());
    }
    val
}

fn coerce_expr_index_probe(expr: &Expr, val: &Value) -> Value {
    if matches!(expr, Expr::Collate { nocase: true, .. })
        && let Value::Str(s) = val
    {
        return Value::Str(s.to_ascii_lowercase());
    }
    if expr_produces_bool(expr) {
        return match val {
            Value::I64(0) | Value::I32(0) => Value::Bool(false),
            Value::I64(1) | Value::I32(1) => Value::Bool(true),
            other => other.clone(),
        };
    }
    val.clone()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ResolvedIndexHint {
    None,
    NotIndexed,
    /// Restrict access planning to the table's primary key (`sqlite_autoindex_<table>_1`).
    PrimaryKey,
    /// Restrict access planning to a specific named secondary/unique index.
    NamedIndex(String),
}

fn parse_sqlite_autoindex(hint: &str, table_name: &str) -> Option<usize> {
    const PREFIX: &str = "sqlite_autoindex_";
    if !hint
        .get(..PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(PREFIX))
    {
        return None;
    }
    let after_prefix = &hint[PREFIX.len()..];
    if !after_prefix
        .get(..table_name.len())
        .is_some_and(|t| t.eq_ignore_ascii_case(table_name))
    {
        return None;
    }
    let tail = after_prefix.get(table_name.len()..)?.strip_prefix('_')?;
    if tail.is_empty() || !tail.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let slot = tail.parse::<usize>().ok()?;
    (slot >= 1).then_some(slot)
}

fn is_auto_table_unique_name(idx_name: &str, table_name: &str) -> bool {
    let Some(after_uq) = idx_name.strip_prefix("uq_") else {
        return false;
    };
    let Some(after_tbl) = after_uq
        .get(..table_name.len())
        .filter(|t| t.eq_ignore_ascii_case(table_name))
        .and_then(|_| after_uq.get(table_name.len()..))
    else {
        return false;
    };
    let Some(num) = after_tbl.strip_prefix('_') else {
        return false;
    };
    !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn select_best_index_plan(
    table: &TableDef,
    filter: Option<&Expr>,
    alias: Option<&str>,
    params: Option<&Params>,
    eq_preds: &[(String, Value)],
    in_preds: &[(String, Vec<Value>)],
    range_preds: &[(String, BinOp, Value)],
    is_null_cols: &[String],
    is_not_null_cols: &[String],
    eq_expr_preds: &[(Expr, Value)],
    in_expr_preds: &[(Expr, Vec<Value>)],
    range_expr_preds: &[(Expr, BinOp, Value)],
    page: Option<&GetQuery>,
    forced_name: Option<&str>,
    minmax_col: Option<&str>,
) -> Result<Option<(AccessPlan, bool)>, HpqlError> {
    enum MatchedEq<'a> {
        Col(&'a String, &'a Value),
        Expr(Value),
        IsNull,
    }
    enum InSlot<'a> {
        Col(&'a String, Vec<Value>),
        Expr(Vec<Value>),
    }
    enum Trailing<'a> {
        None,
        InComposite(Vec<InSlot<'a>>),
        RangeCol {
            col_name: String,
            col_order: SortOrder,
            bounds: Vec<(BinOp, Value)>,
        },
        RangeExpr {
            col_order: SortOrder,
            bounds: Vec<(BinOp, Value)>,
        },
        RangeNotNull {
            col_order: SortOrder,
        },
    }
    struct Candidate<'a> {
        score: i32,
        idx: IndexDef,
        orders: Vec<SortOrder>,
        eq: Vec<MatchedEq<'a>>,
        trailing: Trailing<'a>,
        ordered: Option<SortOrder>,
    }
    const MAX_MULTI_SCAN_PREFIXES: usize = 4096;
    let mut forced_found = false;
    let mut best: Option<Candidate<'_>> = None;
    for idx in Engine::all_indexes(table) {
        if let Some(hint) = forced_name {
            if idx.name != hint {
                continue;
            }
            forced_found = true;
        }
        if !filter_implies_partial_index(
            filter,
            idx.where_sql.as_deref(),
            &table.name,
            alias,
            params,
        ) {
            if let Some(hint) = forced_name {
                return Err(HpqlError::Storage(format!("cannot use index: {hint}")));
            }
            continue;
        }
        let mut eq = Vec::new();
        let mut trailing = Trailing::None;
        let mut in_slots: Vec<InSlot<'_>> = Vec::new();
        let mut in_product = 1usize;
        for (slot, (col, ord)) in idx.columns.iter().enumerate() {
            if let Some(expr_sql) = idx.key_expr_at(slot) {
                let Ok(parsed) = cached_partial_where_expr(expr_sql) else {
                    break;
                };
                let Some(idx_canon) = canonicalize_table_expr(&parsed, &table.name, None) else {
                    break;
                };
                if let Some((_, val)) = eq_expr_preds.iter().find(|(e, _)| *e == idx_canon) {
                    let coerced = coerce_expr_index_probe(&parsed, val);
                    if in_slots.is_empty() {
                        eq.push(MatchedEq::Expr(coerced));
                    } else {
                        in_slots.push(InSlot::Expr(vec![coerced]));
                    }
                } else if expr_is_column_or_collate(&idx_canon, col)
                    && is_null_cols.iter().any(|c| c == col)
                {
                    if in_slots.is_empty() {
                        eq.push(MatchedEq::IsNull);
                    } else {
                        in_slots.push(InSlot::Expr(vec![Value::Null]));
                    }
                } else if let Some((_, vals)) = in_expr_preds
                    .iter()
                    .filter(|(e, _)| *e == idx_canon)
                    .min_by_key(|(_, v)| v.len())
                {
                    let next_prod = in_product.saturating_mul(vals.len().max(1));
                    if !in_slots.is_empty() && next_prod > MAX_MULTI_SCAN_PREFIXES {
                        break;
                    }
                    let coerced: Vec<Value> = vals
                        .iter()
                        .map(|v| coerce_expr_index_probe(&parsed, v))
                        .collect();
                    in_product = next_prod;
                    in_slots.push(InSlot::Expr(coerced));
                } else if in_slots.is_empty() {
                    let expr_bounds: Vec<(BinOp, Value)> = range_expr_preds
                        .iter()
                        .filter(|(e, _, _)| *e == idx_canon)
                        .map(|(_, op, v)| (*op, coerce_expr_index_probe(&parsed, v)))
                        .collect();
                    if !expr_bounds.is_empty() {
                        trailing = Trailing::RangeExpr {
                            col_order: *ord,
                            bounds: expr_bounds,
                        };
                    } else if expr_is_column_or_collate(&idx_canon, col)
                        && is_not_null_cols.iter().any(|c| c == col)
                        && idx.where_sql.as_deref().is_none_or(|w| {
                            !cached_partial_where_expr(w).is_ok_and(|iw| {
                                partial_index_implies_expr(
                                    &iw,
                                    &Expr::IsNull {
                                        expr: Box::new(Expr::Col(ColRef {
                                            qualifier: None,
                                            name: col.clone(),
                                        })),
                                        negated: true,
                                    },
                                    &table.name,
                                    None,
                                    params,
                                )
                            })
                        })
                    {
                        trailing = Trailing::RangeNotNull { col_order: *ord };
                    }
                    break;
                } else {
                    break;
                }
            } else if let Some((c, v)) = eq_preds.iter().find(|(c, _)| c == col) {
                if in_slots.is_empty() {
                    eq.push(MatchedEq::Col(c, v));
                } else {
                    in_slots.push(InSlot::Col(c, vec![v.clone()]));
                }
            } else if is_null_cols.iter().any(|c| c == col) {
                if in_slots.is_empty() {
                    eq.push(MatchedEq::IsNull);
                } else {
                    in_slots.push(InSlot::Expr(vec![Value::Null]));
                }
            } else if let Some((c, vals)) = in_preds
                .iter()
                .filter(|(c, _)| c == col)
                .min_by_key(|(_, v)| v.len())
            {
                let next_prod = in_product.saturating_mul(vals.len().max(1));
                if !in_slots.is_empty() && next_prod > MAX_MULTI_SCAN_PREFIXES {
                    break;
                }
                in_product = next_prod;
                in_slots.push(InSlot::Col(c, vals.clone()));
            } else if in_slots.is_empty() {
                let col_def = table.columns.iter().find(|c| &c.name == col);
                let col_bounds: Vec<(BinOp, Value)> = range_preds
                    .iter()
                    .filter(|(c, _, _)| c == col)
                    .map(|(_, op, v)| (*op, v.clone()))
                    .collect();
                if !col_bounds.is_empty()
                    && col_def.is_some_and(|cd| is_ordered_column_type(&cd.col_type))
                {
                    trailing = Trailing::RangeCol {
                        col_name: col.clone(),
                        col_order: *ord,
                        bounds: col_bounds,
                    };
                } else if is_not_null_cols.iter().any(|c| c == col)
                    && idx.where_sql.as_deref().is_none_or(|w| {
                        !cached_partial_where_expr(w).is_ok_and(|iw| {
                            partial_index_implies_expr(
                                &iw,
                                &Expr::IsNull {
                                    expr: Box::new(Expr::Col(ColRef {
                                        qualifier: None,
                                        name: col.clone(),
                                    })),
                                    negated: true,
                                },
                                &table.name,
                                None,
                                params,
                            )
                        })
                    })
                {
                    trailing = Trailing::RangeNotNull { col_order: *ord };
                }
                break;
            } else {
                break;
            }
        }
        let in_matched_cols = in_slots.len();
        if !in_slots.is_empty() {
            trailing = Trailing::InComposite(in_slots);
        }
        let is_partial = idx.where_sql.is_some();
        let has_trailing_in = in_matched_cols > 0;
        let has_trailing_range = matches!(
            trailing,
            Trailing::RangeCol { .. }
                | Trailing::RangeExpr { .. }
                | Trailing::RangeNotNull { .. }
        );
        let is_trailing_not_null = matches!(trailing, Trailing::RangeNotNull { .. });
        let count = eq.len() + in_matched_cols + usize::from(has_trailing_range);
        let order_suffix_start = if has_trailing_range { eq.len() } else { count };
        let ordered = page
            .filter(|_| !has_trailing_in)
            .and_then(|q| scan::traversal_index(table, &idx, order_suffix_start, q));
        let minmax_ordered = minmax_col.is_some_and(|mc| {
            !has_trailing_in
                && idx.key_expr_at(order_suffix_start).is_none()
                && idx
                    .columns
                    .get(order_suffix_start)
                    .is_some_and(|(col, _)| col == mc)
        });
        let pure_order_match = count == 0
            && !is_partial
            && ordered.is_some()
            && page.is_some_and(|q| !q.order_by.is_empty());
        if forced_name.is_none()
            && count == 0
            && !is_partial
            && !pure_order_match
            && !minmax_ordered
        {
            continue;
        }
        let mut score = if count == 0 {
            if minmax_ordered {
                45
            } else if pure_order_match {
                if filter.is_none() { 40 } else { 30 }
            } else {
                50
            }
        } else if is_trailing_not_null {
            i32::try_from(eq.len()).unwrap_or(0) * 100 + 35
        } else if has_trailing_range {
            i32::try_from(eq.len()).unwrap_or(0) * 100 + 60
        } else {
            i32::try_from(count).unwrap_or(1) * 100
        };
        if is_partial {
            score += 25;
        }
        if !idx.include.is_empty() {
            score += 15;
        }
        if ordered.is_some()
            && page.is_some_and(|q| !q.order_by.is_empty())
            && (count > 0 || filter.is_none())
        {
            score += 80;
        }
        if count > 0 && minmax_ordered {
            score += 120;
        }
        if idx.unique && !has_trailing_range && count == idx.columns.len() {
            score += 50;
        }
        for (col, _) in &idx.columns[..count] {
            score += column_selectivity_bonus(col);
        }
        if has_trailing_in {
            score -= 10;
        }
        if best.as_ref().is_none_or(|b| score > b.score) {
            let orders = idx.columns.iter().map(|(_, o)| *o).collect();
            best = Some(Candidate {
                score,
                idx,
                orders,
                eq,
                trailing,
                ordered,
            });
        }
    }

    if let Some(hint) = forced_name
        && !forced_found
    {
        return Err(HpqlError::Storage(format!("no such index: {hint}")));
    }

    let Some(choice) = best else {
        return Ok(None);
    };
    let mut prefix_vals = Vec::with_capacity(choice.eq.len());
    for matched in choice.eq {
        match matched {
            MatchedEq::Col(col, val) => {
                charge(size_of::<Value>() + heap_bytes(val), 1)?;
                if let Some(cd) = table.columns.iter().find(|c| c.name == *col) {
                    match crate::eval::coerce_exact_eq_probe(
                        val,
                        &cd.col_type,
                        cd.nullable,
                        &cd.name,
                    ) {
                        crate::eval::EqProbe::Match(coerced) => prefix_vals.push(coerced),
                        crate::eval::EqProbe::Impossible => {
                            return Ok(Some((
                                AccessPlan::IndexMultiScan {
                                    index_name: choice.idx.name.clone(),
                                    prefixes: Vec::new(),
                                },
                                false,
                            )));
                        }
                        crate::eval::EqProbe::Passthrough(v) => prefix_vals.push(v),
                    }
                } else {
                    prefix_vals.push(val.clone());
                }
            }
            MatchedEq::Expr(val) => {
                charge(size_of::<Value>() + heap_bytes(&val), 1)?;
                prefix_vals.push(val);
            }
            MatchedEq::IsNull => {
                charge(size_of::<Value>(), 1)?;
                prefix_vals.push(Value::Null);
            }
        }
    }
    let choice_name = choice.idx.name.clone();
    match choice.trailing {
        Trailing::None => Ok(Some((
            AccessPlan::IndexScan {
                index_name: choice_name,
                ordered: choice.ordered,
                prefix_vals,
            },
            false,
        ))),
        Trailing::RangeNotNull { col_order } => {
            let base = Engine::encode_index_prefix_vals(&prefix_vals, &choice.orders);
            let (start_key, end_key) = match col_order {
                SortOrder::Asc => {
                    let mut start = Vec::with_capacity(base.len() + 1);
                    start.extend_from_slice(&base);
                    start.push(0x01);
                    let end = if base.is_empty() {
                        None
                    } else {
                        next_key_prefix(&base)
                    };
                    (start, end)
                }
                SortOrder::Desc => {
                    let mut end = Vec::with_capacity(base.len() + 1);
                    end.extend_from_slice(&base);
                    end.push(0xFF);
                    (base, Some(end))
                }
            };
            let is_not_null_only = prefix_vals.is_empty();
            Ok(Some((
                AccessPlan::IndexRangeScan {
                    index_name: choice_name,
                    prefix_len: prefix_vals.len(),
                    start_key,
                    end_key,
                    ordered: choice.ordered,
                },
                is_not_null_only,
            )))
        }
        Trailing::RangeCol {
            col_name,
            col_order,
            bounds,
        } => {
            let base = Engine::encode_index_prefix_vals(&prefix_vals, &choice.orders);
            let col_def = table
                .columns
                .iter()
                .find(|c| c.name == col_name)
                .ok_or_else(|| HpqlError::Storage(format!("unknown column `{col_name}`")))?;
            let Some((mut start_key, mut end_key)) =
                compute_col_range_bounds(&base, col_def, col_order, false, &bounds)
            else {
                return if prefix_vals.is_empty() && forced_name.is_none() {
                    Ok(None)
                } else {
                    Ok(Some((
                        AccessPlan::IndexScan {
                            index_name: choice_name,
                            ordered: choice.ordered,
                            prefix_vals,
                        },
                        false,
                    )))
                };
            };
            tighten_keyset_range_bounds(
                table,
                &choice.idx,
                prefix_vals.len(),
                &base,
                filter,
                alias,
                params,
                &mut start_key,
                &mut end_key,
            );
            Ok(Some((
                AccessPlan::IndexRangeScan {
                    index_name: choice_name,
                    prefix_len: prefix_vals.len(),
                    start_key,
                    end_key,
                    ordered: choice.ordered,
                },
                false,
            )))
        }
        Trailing::RangeExpr { col_order, bounds } => {
            let base = Engine::encode_index_prefix_vals(&prefix_vals, &choice.orders);
            let Some((mut start_key, mut end_key)) =
                compute_expr_range_bounds(&base, col_order, &bounds)
            else {
                return if prefix_vals.is_empty() && forced_name.is_none() {
                    Ok(None)
                } else {
                    Ok(Some((
                        AccessPlan::IndexScan {
                            index_name: choice_name,
                            ordered: choice.ordered,
                            prefix_vals,
                        },
                        false,
                    )))
                };
            };
            tighten_keyset_range_bounds(
                table,
                &choice.idx,
                prefix_vals.len(),
                &base,
                filter,
                alias,
                params,
                &mut start_key,
                &mut end_key,
            );
            Ok(Some((
                AccessPlan::IndexRangeScan {
                    index_name: choice_name,
                    prefix_len: prefix_vals.len(),
                    start_key,
                    end_key,
                    ordered: choice.ordered,
                },
                false,
            )))
        }
        Trailing::InComposite(slots) => {
            let base = Engine::encode_index_prefix_vals(&prefix_vals, &choice.orders);
            let mut prefixes = vec![base];
            for (offset, slot) in slots.into_iter().enumerate() {
                let slot_order = choice
                    .orders
                    .get(prefix_vals.len() + offset)
                    .copied()
                    .unwrap_or(SortOrder::Asc);
                let mut seen = std::collections::HashSet::new();
                let mut comps = Vec::new();
                match slot {
                    InSlot::Col(col, values) => {
                        let col_def = table.columns.iter().find(|c| c.name == *col);
                        for val in &values {
                            charge(80 + heap_bytes(val), 1)?;
                            let coerced = if let Some(cd) = col_def {
                                match crate::eval::coerce_exact_eq_probe(
                                    val,
                                    &cd.col_type,
                                    cd.nullable,
                                    &cd.name,
                                ) {
                                    crate::eval::EqProbe::Impossible => continue,
                                    crate::eval::EqProbe::Match(v)
                                    | crate::eval::EqProbe::Passthrough(v) => v,
                                }
                            } else {
                                val.clone()
                            };
                            let mut comp = Vec::new();
                            encode_index_component(&coerced, slot_order, &mut comp);
                            if seen.insert(comp.clone()) {
                                comps.push(comp);
                            }
                        }
                    }
                    InSlot::Expr(values) => {
                        for val in &values {
                            charge(80 + heap_bytes(val), 1)?;
                            let mut comp = Vec::new();
                            encode_index_component(val, slot_order, &mut comp);
                            if seen.insert(comp.clone()) {
                                comps.push(comp);
                            }
                        }
                    }
                }
                let max_in_composite_prefixes: usize = 4_096;
                let Some(next_cap) = prefixes.len().checked_mul(comps.len()) else {
                    return Ok(None);
                };
                if next_cap > max_in_composite_prefixes {
                    return Ok(None);
                }
                charge(next_cap.saturating_mul(32), 1)?;
                let mut next_prefixes = Vec::with_capacity(next_cap);
                for p in &prefixes {
                    for comp in &comps {
                        let len = p.len() + comp.len();
                        charge(32 + len, 1)?;
                        let mut bytes = Vec::with_capacity(len);
                        bytes.extend_from_slice(p);
                        bytes.extend_from_slice(comp);
                        next_prefixes.push(bytes);
                    }
                }
                prefixes = next_prefixes;
                if prefixes.is_empty() {
                    break;
                }
            }
            Ok(Some((
                AccessPlan::IndexMultiScan {
                    index_name: choice_name,
                    prefixes,
                },
                false,
            )))
        }
    }
}

struct PushedInSubqueries {
    filter: Expr,
    params: Option<Params>,
    always_false: bool,
}

const MAX_IN_SUBQUERY_PUSH: usize = 4096;

impl Engine {
    fn value_to_const_expr(
        val: Value,
        params: &Params,
        extra_params: &mut Option<Params>,
        param_seq: &mut usize,
    ) -> Expr {
        match val {
            Value::Null => Expr::Null,
            Value::Bool(b) => Expr::Bool(b),
            Value::I32(n) => Expr::Int(i64::from(n)),
            Value::I64(n) => Expr::Int(n),
            Value::F64(f) if f.is_finite() => Expr::Float(f),
            Value::Str(s) => Expr::Str(s),
            other => {
                let pname = format!("__hpql_subq_const_{}", *param_seq);
                *param_seq += 1;
                extra_params
                    .get_or_insert_with(|| params.clone())
                    .insert(pname.clone(), other);
                Expr::Param(pname)
            }
        }
    }

    /// Pre-plan pushdown of uncorrelated subqueries in `WHERE`:
    /// 1. Materializes uncorrelated top-level `WHERE col IN (SELECT ...)` conjuncts into
    ///    `Expr::InList` (or `always_false` when empty / NULL-only) whenever the LHS targets
    ///    a PK column, index column, or expression index key of `tbl`.
    /// 2. Constant-folds uncorrelated scalar subqueries `(SELECT ...)` appearing anywhere in
    ///    `WHERE` (e.g. inside `BETWEEN (SELECT ...) AND (SELECT ...) + 999999`, `=`, `<`/`>`,
    ///    arithmetic, or `COALESCE`) into constant literals/params before `plan_access`,
    ///    unlocking `INDEX_RANGE_SCAN`, `PK_LOOKUP`, and `STREAM MIN_MAX` seeks.
    #[allow(clippy::too_many_arguments)]
    fn push_uncorrelated_in_subqueries(
        &self,
        session: &Session,
        tbl: &TableDef,
        alias: Option<&str>,
        filter: &Expr,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
        explain_mode: bool,
    ) -> Result<Option<PushedInSubqueries>, HpqlError> {
        let mut changed = false;
        let mut always_false = false;
        let mut extra_params: Option<Params> = None;
        let mut param_seq = 0usize;
        let mut scalar_cache: Vec<(&GetQuery, Value)> = Vec::new();

        let rewritten = self.rewrite_top_level_in_subqueries(
            session,
            tbl,
            alias,
            filter,
            params,
            allow_scan,
            ctes,
            true,
            false,
            explain_mode,
            &mut changed,
            &mut always_false,
            &mut extra_params,
            &mut param_seq,
            &mut scalar_cache,
        )?;
        if !changed {
            return Ok(None);
        }
        Ok(Some(PushedInSubqueries {
            filter: rewritten,
            params: extra_params,
            always_false,
        }))
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools
    )]
    fn rewrite_top_level_in_subqueries<'a>(
        &self,
        session: &Session,
        tbl: &TableDef,
        alias: Option<&str>,
        expr: &'a Expr,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
        at_top_bool: bool,
        in_or_branch: bool,
        explain_mode: bool,
        changed: &mut bool,
        always_false: &mut bool,
        extra_params: &mut Option<Params>,
        param_seq: &mut usize,
        scalar_cache: &mut Vec<(&'a GetQuery, Value)>,
    ) -> Result<Expr, HpqlError> {
        match expr {
            Expr::Binary { left, op, right } => {
                let is_and = *op == BinOp::And;
                let is_or = *op == BinOp::Or;
                let child_top = at_top_bool && (is_and || is_or);
                let child_in_or = in_or_branch || is_or;
                let new_left = self.rewrite_top_level_in_subqueries(
                    session,
                    tbl,
                    alias,
                    left,
                    params,
                    allow_scan,
                    ctes,
                    child_top,
                    child_in_or,
                    explain_mode,
                    changed,
                    always_false,
                    extra_params,
                    param_seq,
                    scalar_cache,
                )?;
                let new_right = if child_top && is_and && !in_or_branch && *always_false {
                    (**right).clone()
                } else {
                    self.rewrite_top_level_in_subqueries(
                        session,
                        tbl,
                        alias,
                        right,
                        params,
                        allow_scan,
                        ctes,
                        child_top,
                        child_in_or,
                        explain_mode,
                        changed,
                        always_false,
                        extra_params,
                        param_seq,
                        scalar_cache,
                    )?
                };
                Ok(Expr::Binary {
                    left: Box::new(new_left),
                    op: *op,
                    right: Box::new(new_right),
                })
            }
            Expr::Not(inner) => Ok(Expr::Not(Box::new(self.rewrite_top_level_in_subqueries(
                session,
                tbl,
                alias,
                inner,
                params,
                allow_scan,
                ctes,
                false,
                true,
                explain_mode,
                changed,
                always_false,
                extra_params,
                param_seq,
                scalar_cache,
            )?))),
            Expr::IsNull {
                expr: inner,
                negated,
            } => Ok(Expr::IsNull {
                expr: Box::new(self.rewrite_top_level_in_subqueries(
                    session,
                    tbl,
                    alias,
                    inner,
                    params,
                    allow_scan,
                    ctes,
                    false,
                    true,
                    explain_mode,
                    changed,
                    always_false,
                    extra_params,
                    param_seq,
                    scalar_cache,
                )?),
                negated: *negated,
            }),
            Expr::Collate {
                expr: inner,
                nocase,
            } => Ok(Expr::Collate {
                expr: Box::new(self.rewrite_top_level_in_subqueries(
                    session,
                    tbl,
                    alias,
                    inner,
                    params,
                    allow_scan,
                    ctes,
                    false,
                    true,
                    explain_mode,
                    changed,
                    always_false,
                    extra_params,
                    param_seq,
                    scalar_cache,
                )?),
                nocase: *nocase,
            }),
            Expr::FuncCall {
                name,
                distinct,
                args,
            } => {
                let mut new_args = Vec::with_capacity(args.len());
                for arg in args {
                    new_args.push(self.rewrite_top_level_in_subqueries(
                        session,
                        tbl,
                        alias,
                        arg,
                        params,
                        allow_scan,
                        ctes,
                        false,
                        true,
                        explain_mode,
                        changed,
                        always_false,
                        extra_params,
                        param_seq,
                        scalar_cache,
                    )?);
                }
                Ok(Expr::FuncCall {
                    name: name.clone(),
                    distinct: *distinct,
                    args: new_args,
                })
            }
            Expr::InList {
                expr: lhs,
                list,
                negated,
            } => {
                let new_lhs = self.rewrite_top_level_in_subqueries(
                    session,
                    tbl,
                    alias,
                    lhs,
                    params,
                    allow_scan,
                    ctes,
                    false,
                    true,
                    explain_mode,
                    changed,
                    always_false,
                    extra_params,
                    param_seq,
                    scalar_cache,
                )?;
                let mut new_list = Vec::with_capacity(list.len());
                for item in list {
                    new_list.push(self.rewrite_top_level_in_subqueries(
                        session,
                        tbl,
                        alias,
                        item,
                        params,
                        allow_scan,
                        ctes,
                        false,
                        true,
                        explain_mode,
                        changed,
                        always_false,
                        extra_params,
                        param_seq,
                        scalar_cache,
                    )?);
                }
                Ok(Expr::InList {
                    expr: Box::new(new_lhs),
                    list: new_list,
                    negated: *negated,
                })
            }
            Expr::Case {
                branches,
                else_expr,
            } => {
                let mut new_branches = Vec::with_capacity(branches.len());
                for (cond, val) in branches {
                    new_branches.push((
                        self.rewrite_top_level_in_subqueries(
                            session,
                            tbl,
                            alias,
                            cond,
                            params,
                            allow_scan,
                            ctes,
                            false,
                            true,
                            explain_mode,
                            changed,
                            always_false,
                            extra_params,
                            param_seq,
                            scalar_cache,
                        )?,
                        self.rewrite_top_level_in_subqueries(
                            session,
                            tbl,
                            alias,
                            val,
                            params,
                            allow_scan,
                            ctes,
                            false,
                            true,
                            explain_mode,
                            changed,
                            always_false,
                            extra_params,
                            param_seq,
                            scalar_cache,
                        )?,
                    ));
                }
                let new_else = match else_expr {
                    Some(e) => Some(Box::new(self.rewrite_top_level_in_subqueries(
                        session,
                        tbl,
                        alias,
                        e,
                        params,
                        allow_scan,
                        ctes,
                        false,
                        true,
                        explain_mode,
                        changed,
                        always_false,
                        extra_params,
                        param_seq,
                        scalar_cache,
                    )?)),
                    None => None,
                };
                Ok(Expr::Case {
                    branches: new_branches,
                    else_expr: new_else,
                })
            }
            Expr::ScalarSubquery(subquery)
                if subquery::is_uncorrelated(self, session, subquery, ctes) =>
            {
                if let Some((_, cached)) =
                    scalar_cache.iter().find(|(q, _)| *q == subquery.as_ref())
                {
                    *changed = true;
                    return Ok(Self::value_to_const_expr(
                        cached.clone(),
                        params,
                        extra_params,
                        param_seq,
                    ));
                }
                let Ok(QueryResult::Rows {
                    columns,
                    rows: sub_rows,
                    ..
                }) = self
                    .exec_get_with_context(session, subquery, None, params, allow_scan, ctes, None)
                else {
                    return Ok(expr.clone());
                };
                // Leave multi-row or multi-column scalar subqueries unfolded so runtime
                // error semantics in conditional branches (CASE / OR / empty table) stay exact.
                if columns.len() != 1 || sub_rows.len() > 1 {
                    return Ok(expr.clone());
                }
                let val = sub_rows
                    .into_iter()
                    .next()
                    .and_then(|r| r.values.into_iter().next())
                    .unwrap_or(Value::Null);
                charge(64 + heap_bytes(&val), 1)?;
                scalar_cache.push((subquery.as_ref(), val.clone()));
                *changed = true;
                Ok(Self::value_to_const_expr(
                    val,
                    params,
                    extra_params,
                    param_seq,
                ))
            }
            Expr::InSubquery {
                expr: lhs,
                subquery,
                negated,
            } => {
                let new_lhs = self.rewrite_top_level_in_subqueries(
                    session,
                    tbl,
                    alias,
                    lhs,
                    params,
                    allow_scan,
                    ctes,
                    false,
                    true,
                    explain_mode,
                    changed,
                    always_false,
                    extra_params,
                    param_seq,
                    scalar_cache,
                )?;
                if !at_top_bool
                    || *negated
                    || !Self::lhs_is_indexable_for_table(&new_lhs, tbl, alias)
                    || !subquery::is_uncorrelated(self, session, subquery, ctes)
                {
                    return Ok(Expr::InSubquery {
                        expr: Box::new(new_lhs),
                        subquery: subquery.clone(),
                        negated: *negated,
                    });
                }
                let sub_res = self
                    .exec_get_with_context(session, subquery, None, params, allow_scan, ctes, None);
                let QueryResult::Rows { rows: sub_rows, .. } = (match sub_res {
                    Ok(res) => res,
                    Err(HpqlError::Syntax { message, .. })
                        if explain_mode
                            && (message.contains("unbound parameter")
                                || message.contains("unbound FTS MATCH parameter")) =>
                    {
                        *changed = true;
                        let dummy = Self::dummy_const_expr_for_lhs(&new_lhs, tbl);
                        return Ok(Expr::InList {
                            expr: Box::new(new_lhs),
                            list: vec![dummy],
                            negated: false,
                        });
                    }
                    Err(e) => return Err(e),
                }) else {
                    return Ok(Expr::InSubquery {
                        expr: Box::new(new_lhs),
                        subquery: subquery.clone(),
                        negated: *negated,
                    });
                };
                let mut distinct_vals: Vec<Value> = Vec::with_capacity(sub_rows.len().min(256));
                let mut seen = std::collections::HashSet::with_capacity(sub_rows.len().min(256));
                let mut overflow = false;
                for row in sub_rows {
                    let val = row.values.into_iter().next().unwrap_or(Value::Null);
                    if matches!(val, Value::Null) {
                        continue;
                    }
                    let Some(dv) = group::DistinctValue::new(val.clone()) else {
                        overflow = true;
                        break;
                    };
                    if seen.insert(dv) {
                        if distinct_vals.len() >= MAX_IN_SUBQUERY_PUSH {
                            overflow = true;
                            break;
                        }
                        charge(64 + heap_bytes(&val), 1)?;
                        distinct_vals.push(val);
                    }
                }
                if overflow {
                    return Ok(Expr::InSubquery {
                        expr: Box::new(new_lhs),
                        subquery: subquery.clone(),
                        negated: *negated,
                    });
                }
                *changed = true;
                if distinct_vals.is_empty() {
                    if !in_or_branch {
                        *always_false = true;
                    }
                    return Ok(Expr::Bool(false));
                }
                let mut list = Vec::with_capacity(distinct_vals.len());
                for val in distinct_vals {
                    list.push(Self::value_to_const_expr(
                        val,
                        params,
                        extra_params,
                        param_seq,
                    ));
                }
                Ok(Expr::InList {
                    expr: Box::new(new_lhs),
                    list,
                    negated: false,
                })
            }
            _ => Ok(expr.clone()),
        }
    }

    fn lhs_is_indexable_for_table(lhs: &Expr, tbl: &TableDef, alias: Option<&str>) -> bool {
        if let Expr::Col(col) = lhs {
            if !qualifier_matches_table(col.qualifier.as_deref(), &tbl.name, alias) {
                return false;
            }
            let target_col = if tbl.columns.iter().any(|c| c.name == col.name) {
                col.name.as_str()
            } else if hpql_core::is_rowid_alias(&col.name) {
                let Some(rid) = tbl.rowid_column_name() else {
                    return false;
                };
                rid
            } else {
                return false;
            };
            if tbl.pk_column_names().contains(&target_col) {
                return true;
            }
            return Self::all_indexes(tbl).into_iter().any(|idx| {
                idx.columns
                    .iter()
                    .enumerate()
                    .any(|(slot, (c, _))| idx.key_expr_at(slot).is_none() && c == target_col)
            });
        }
        if tbl.indexes.iter().any(IndexDef::has_expr_keys)
            && let Some(lhs_canon) = canonicalize_table_expr(lhs, &tbl.name, alias)
        {
            for idx in Self::all_indexes(tbl) {
                for slot in 0..idx.columns.len() {
                    if let Some(expr_sql) = idx.key_expr_at(slot)
                        && let Ok(parsed) = cached_partial_where_expr(expr_sql)
                        && let Some(idx_canon) = canonicalize_table_expr(&parsed, &tbl.name, None)
                        && idx_canon == lhs_canon
                    {
                        return true;
                    }
                }
            }
        }
        false
    }
}

impl Engine {
    fn sort_rows_with_subquery(
        &self,
        session: &Session,
        rows: &mut Vec<RowMap>,
        order: &[OrderItem],
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<(), HpqlError> {
        if rows.len() < 2 || order.is_empty() {
            return Ok(());
        }
        if !order.iter().any(|item| expr_has_subquery(&item.expr)) {
            return sort_rows(rows, order, params);
        }
        let n = rows.len();
        charge(
            n.saturating_mul(96 + size_of::<Value>() * order.len()),
            n.saturating_mul(order.len())
                .saturating_mul(n.ilog2() as usize),
        )?;
        let mut sub_cache = subquery::SubqueryCache::default();
        let mut keyed = Vec::with_capacity(n);
        for row in rows.drain(..) {
            let mut keys = Vec::with_capacity(order.len());
            for item in order {
                let v = if expr_has_subquery(&item.expr) {
                    self.eval_expr_with_subquery_and_ctes(
                        session,
                        &item.expr,
                        &row,
                        params,
                        allow_scan,
                        Some(&mut sub_cache),
                        ctes,
                    )?
                } else {
                    eval_expr(&item.expr, Some(&row), params)?
                };
                keys.push(v);
            }
            keyed.push((keys, row));
        }
        keyed.sort_by(|(a, _), (b, _)| compare_keys(a, b, order));
        rows.extend(keyed.into_iter().map(|(_, row)| row));
        Ok(())
    }

    fn eval_limit_expr(
        &self,
        session: &Session,
        expr: &Expr,
        outer: Option<&RowMap>,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<Option<usize>, HpqlError> {
        let val = if expr_has_subquery(expr) {
            let empty = RowMap::new();
            self.eval_expr_with_subquery_and_ctes(
                session,
                expr,
                outer.unwrap_or(&empty),
                params,
                allow_scan,
                None,
                ctes,
            )?
        } else {
            eval_expr(expr, outer, params)?
        };
        match val {
            Value::I64(n) if n >= 0 => Ok(Some(usize::try_from(n).unwrap_or(usize::MAX))),
            Value::I32(n) if n >= 0 => Ok(Some(usize::try_from(n).unwrap_or(usize::MAX))),
            Value::I64(_) | Value::I32(_) | Value::Null => Ok(None),
            other => Err(HpqlError::TypeMismatch {
                expected: "integer".into(),
                actual: format!("{other:?}"),
            }),
        }
    }

    fn eval_offset_expr(
        &self,
        session: &Session,
        expr: &Expr,
        outer: Option<&RowMap>,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<Option<usize>, HpqlError> {
        let val = if expr_has_subquery(expr) {
            let empty = RowMap::new();
            self.eval_expr_with_subquery_and_ctes(
                session,
                expr,
                outer.unwrap_or(&empty),
                params,
                allow_scan,
                None,
                ctes,
            )?
        } else {
            eval_expr(expr, outer, params)?
        };
        match val {
            Value::I64(n) => Ok(Some(usize::try_from(n.max(0)).unwrap_or(usize::MAX))),
            Value::I32(n) => Ok(Some(usize::try_from(n.max(0)).unwrap_or(usize::MAX))),
            Value::Null => Ok(None),
            other => Err(HpqlError::TypeMismatch {
                expected: "integer".into(),
                actual: format!("{other:?}"),
            }),
        }
    }

    fn resolve_query_limits<'a>(
        &self,
        session: &Session,
        q: &'a GetQuery,
        outer: Option<&RowMap>,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<std::borrow::Cow<'a, GetQuery>, HpqlError> {
        if q.limit_expr.is_none()
            && q.offset_expr.is_none()
            && q.set_limit_expr.is_none()
            && q.set_offset_expr.is_none()
        {
            return Ok(std::borrow::Cow::Borrowed(q));
        }
        let mut out = q.clone();
        if let Some(expr) = out.limit_expr.take() {
            out.limit = self.eval_limit_expr(session, &expr, outer, params, allow_scan, ctes)?;
        }
        if let Some(expr) = out.offset_expr.take() {
            out.offset = self.eval_offset_expr(session, &expr, outer, params, allow_scan, ctes)?;
        }
        if let Some(expr) = out.set_limit_expr.take() {
            out.set_limit =
                self.eval_limit_expr(session, &expr, outer, params, allow_scan, ctes)?;
        }
        if let Some(expr) = out.set_offset_expr.take() {
            out.set_offset =
                self.eval_offset_expr(session, &expr, outer, params, allow_scan, ctes)?;
        }
        Ok(std::borrow::Cow::Owned(out))
    }
}

fn column_selectivity_bonus(col_name: &str) -> i32 {
    let low = col_name.to_ascii_lowercase();
    if low == "sha"
        || low.ends_with("_sha")
        || low == "uuid"
        || low == "email"
        || low == "token_hash"
        || low == "token"
        || low == "context_hash"
        || low == "full_path"
        || low == "lower_name"
        || low == "name"
    {
        30
    } else if low == "task_id" || low == "run_id" || low == "job_id" || low == "issue_id" {
        15
    } else if low.starts_with("is_") || low == "status" || low == "type" {
        -10
    } else {
        0
    }
}

fn col_matches_right(col: &ColRef, right_prefix: &str, right_table: &str) -> bool {
    col.qualifier
        .as_deref()
        .is_some_and(|q| q == right_prefix || (!right_table.is_empty() && q == right_table))
}

fn expr_refs_right_cols(
    expr: &Expr,
    right_prefix: &str,
    right_table: &str,
    right_has_col: &dyn Fn(&str) -> bool,
    in_subquery: bool,
) -> bool {
    match expr {
        Expr::Col(c) => {
            if col_matches_right(c, right_prefix, right_table) {
                return true;
            }
            if !in_subquery && c.qualifier.is_none() && right_has_col(&c.name) {
                return true;
            }
            false
        }
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            expr_refs_right_cols(e, right_prefix, right_table, right_has_col, in_subquery)
        }
        Expr::Binary { left, right, .. } => {
            expr_refs_right_cols(left, right_prefix, right_table, right_has_col, in_subquery)
                || expr_refs_right_cols(
                    right,
                    right_prefix,
                    right_table,
                    right_has_col,
                    in_subquery,
                )
        }
        Expr::InList { expr, list, .. } => {
            expr_refs_right_cols(expr, right_prefix, right_table, right_has_col, in_subquery)
                || list.iter().any(|e| {
                    expr_refs_right_cols(e, right_prefix, right_table, right_has_col, in_subquery)
                })
        }
        Expr::FuncCall { args, .. } => args.iter().any(|a| {
            expr_refs_right_cols(a, right_prefix, right_table, right_has_col, in_subquery)
        }),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches.iter().any(|(c, v)| {
                expr_refs_right_cols(c, right_prefix, right_table, right_has_col, in_subquery)
                    || expr_refs_right_cols(
                        v,
                        right_prefix,
                        right_table,
                        right_has_col,
                        in_subquery,
                    )
            }) || else_expr.as_deref().is_some_and(|e| {
                expr_refs_right_cols(e, right_prefix, right_table, right_has_col, in_subquery)
            })
        }
        Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
            get_refs_right_outer_cols(sub, right_prefix, right_table, right_has_col)
        }
        Expr::InSubquery { expr, subquery, .. } => {
            expr_refs_right_cols(expr, right_prefix, right_table, right_has_col, in_subquery)
                || get_refs_right_outer_cols(subquery, right_prefix, right_table, right_has_col)
        }
        Expr::Window { .. }
        | Expr::GroupConcat(_)
        | Expr::FilteredAgg { .. }
        | Expr::Exists { .. } => true,
        _ => false,
    }
}

fn get_refs_right_outer_cols(
    q: &GetQuery,
    right_prefix: &str,
    right_table: &str,
    right_has_col: &dyn Fn(&str) -> bool,
) -> bool {
    // If the subquery itself aliases its FROM table to the same qualifier, outer refs are shadowed.
    let self_qual = q.alias.as_deref().unwrap_or(&q.table);
    if self_qual == right_prefix || (!right_table.is_empty() && self_qual == right_table) {
        return false;
    }
    if q.ctes
        .iter()
        .any(|c| get_refs_right_outer_cols(&c.query, right_prefix, right_table, right_has_col))
    {
        return true;
    }
    if q.derived.as_deref().is_some_and(|d| {
        get_refs_right_outer_cols(&d.query, right_prefix, right_table, right_has_col)
    }) {
        return true;
    }
    if q.table_func.as_ref().is_some_and(|tf| {
        tf.args
            .iter()
            .any(|a| expr_refs_right_cols(a, right_prefix, right_table, right_has_col, true))
    }) {
        return true;
    }
    for j in &q.joins {
        if j.subquery
            .as_deref()
            .is_some_and(|s| get_refs_right_outer_cols(s, right_prefix, right_table, right_has_col))
        {
            return true;
        }
        if expr_refs_right_cols(&j.on, right_prefix, right_table, right_has_col, true) {
            return true;
        }
    }
    q.filter
        .as_ref()
        .is_some_and(|f| expr_refs_right_cols(f, right_prefix, right_table, right_has_col, true))
        || q.group_by
            .iter()
            .any(|g| expr_refs_right_cols(g, right_prefix, right_table, right_has_col, true))
        || q.having.as_ref().is_some_and(|h| {
            expr_refs_right_cols(h, right_prefix, right_table, right_has_col, true)
        })
        || q.order_by
            .iter()
            .any(|o| expr_refs_right_cols(&o.expr, right_prefix, right_table, right_has_col, true))
        || q.select.iter().any(|item| match item {
            SelectItem::Expr { expr, .. } => {
                expr_refs_right_cols(expr, right_prefix, right_table, right_has_col, true)
            }
            _ => false,
        })
        || q.set_ops
            .iter()
            .any(|b| get_refs_right_outer_cols(&b.query, right_prefix, right_table, right_has_col))
}

fn extract_right_expr_probe(
    on: &Expr,
    right_prefix: &str,
    right_table: &str,
    right_cols: &[String],
) -> Option<(ColRef, Expr, Option<Expr>)> {
    let mut conjuncts: Vec<&Expr> = Vec::new();
    collect_and_conjuncts(on, &mut conjuncts);
    let has_col = |name: &str| right_cols.iter().any(|c| c == name);
    let mut best: Option<(i32, usize, ColRef, Expr)> = None;

    for (idx, conj) in conjuncts.iter().enumerate() {
        let Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } = conj
        else {
            continue;
        };
        if crate::eval::expr_collation(left)
            .or_else(|| crate::eval::expr_collation(right))
            .unwrap_or(false)
        {
            continue;
        }
        let cand = match (left.as_ref(), right.as_ref()) {
            (Expr::Col(rc), probe) | (probe, Expr::Col(rc))
                if col_matches_right(rc, right_prefix, right_table)
                    && has_col(&rc.name)
                    && !expr_refs_right_cols(probe, right_prefix, right_table, &has_col, false) =>
            {
                Some((rc.clone(), probe.clone()))
            }
            _ => None,
        };
        let Some((rc, probe_expr)) = cand else {
            continue;
        };
        if matches!(probe_expr, Expr::Col(_)) {
            continue;
        }
        let score = if expr_has_subquery(&probe_expr) {
            100
        } else {
            50
        };
        if best.as_ref().is_none_or(|b| score > b.0) {
            best = Some((score, idx, rc, probe_expr));
        }
    }

    let (_, chosen_idx, rc, probe_expr) = best?;
    let residual_terms: Vec<Expr> = conjuncts
        .into_iter()
        .enumerate()
        .filter(|&(i, _)| i != chosen_idx)
        .map(|(_, c)| c.clone())
        .collect();
    Some((rc, probe_expr, build_balanced_and(residual_terms)))
}

pub(super) fn build_balanced_and(terms: Vec<Expr>) -> Option<Expr> {
    fn combine(iter: &mut std::vec::IntoIter<Expr>, n: usize) -> Expr {
        if n == 1 {
            return iter.next().expect("counted conjunct");
        }
        let left = n.div_ceil(2);
        Expr::Binary {
            left: Box::new(combine(iter, left)),
            op: BinOp::And,
            right: Box::new(combine(iter, n - left)),
        }
    }
    let n = terms.len();
    (n > 0).then(|| combine(&mut terms.into_iter(), n))
}

#[allow(clippy::type_complexity)]
fn extract_right_index_probe<'a>(
    on: &Expr,
    right_prefix: &str,
    right_table: &str,
    right_tbl: &'a TableDef,
) -> Option<(ColRef, Expr, Option<Expr>, join::ProbeIndex<'a>)> {
    let mut conjuncts: Vec<&Expr> = Vec::new();
    collect_and_conjuncts(on, &mut conjuncts);
    let has_col = |name: &str| right_tbl.resolve_column_name(name).is_some();
    let mut best: Option<(i32, usize, ColRef, Expr, join::ProbeIndex<'a>)> = None;

    for (idx, conj) in conjuncts.iter().enumerate() {
        let Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } = conj
        else {
            continue;
        };
        if crate::eval::expr_collation(left)
            .or_else(|| crate::eval::expr_collation(right))
            .unwrap_or(false)
        {
            continue;
        }
        let cand = match (left.as_ref(), right.as_ref()) {
            (Expr::Col(rc), probe) | (probe, Expr::Col(rc))
                if col_matches_right(rc, right_prefix, right_table)
                    && !expr_refs_right_cols(probe, right_prefix, right_table, &has_col, false) =>
            {
                Some((rc.clone(), probe.clone()))
            }
            _ => None,
        };
        let Some((rc, probe_expr)) = cand else {
            continue;
        };
        // Bare left-column equalities are already handled by hash/candidate equijoin.
        if matches!(probe_expr, Expr::Col(_)) {
            continue;
        }
        let Some(probe_idx) = join::resolve_probe_index(right_tbl, &rc.name) else {
            continue;
        };
        let mut score = match probe_idx.access {
            join::Lookup::Primary => 100,
            join::Lookup::Secondary(_, _) if !probe_idx.composite => 60,
            join::Lookup::Secondary(_, _) => 40,
        };
        if expr_has_subquery(&probe_expr) {
            score += 50;
        }
        if best.as_ref().is_none_or(|b| score > b.0) {
            best = Some((score, idx, rc, probe_expr, probe_idx));
        }
    }

    let (_, chosen_idx, rc, probe_expr, probe_idx) = best?;
    let residual_terms: Vec<Expr> = conjuncts
        .into_iter()
        .enumerate()
        .filter(|&(i, _)| i != chosen_idx)
        .map(|(_, c)| c.clone())
        .collect();
    Some((
        rc,
        probe_expr,
        build_balanced_and(residual_terms),
        probe_idx,
    ))
}

fn extract_equijoin_cols(
    expr: &Expr,
    right_prefix: &str,
    right_table: &str,
) -> Option<(ColRef, ColRef)> {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => extract_equijoin_cols(left, right_prefix, right_table)
            .or_else(|| extract_equijoin_cols(right, right_prefix, right_table)),
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => {
            if let (Expr::Col(lc), Expr::Col(rc)) = (left.as_ref(), right.as_ref()) {
                let l_is_right = lc.qualifier.as_deref().is_some_and(|q| {
                    q == right_prefix || (!right_table.is_empty() && q == right_table)
                });
                let r_is_right = rc.qualifier.as_deref().is_some_and(|q| {
                    q == right_prefix || (!right_table.is_empty() && q == right_table)
                });
                if r_is_right && !l_is_right {
                    return Some((lc.clone(), rc.clone()));
                }
                if l_is_right && !r_is_right {
                    return Some((rc.clone(), lc.clone()));
                }
            }
            None
        }
        _ => None,
    }
}

struct UniqueRhsJoinDriver {
    join_idx: usize,
    rhs_tbl: Arc<TableDef>,
    rhs_plan: AccessPlan,
    rhs_filter: Expr,
}

fn synthetic_rhs_get_query(join: &hpql_lang::ast::JoinClause, filter: Option<Expr>) -> GetQuery {
    GetQuery {
        ctes: Vec::new(),
        with_recursive: false,
        table: join.table.clone(),
        alias: join.alias.clone(),
        index_hint: join.index_hint.clone(),
        derived: None,
        table_func: None,
        joins: Vec::new(),
        filter,
        allow_scan: false,
        near: None,
        group_by: Vec::new(),
        grouping: hpql_lang::ast::Grouping::Ordinary,
        having: None,
        order_by: Vec::new(),
        limit: None,
        limit_expr: None,
        offset: None,
        offset_expr: None,
        after: None,
        distinct: false,
        for_update: false,
        select: Vec::new(),
        set_ops: Vec::new(),
        set_order_by: Vec::new(),
        set_limit: None,
        set_limit_expr: None,
        set_offset: None,
        set_offset_expr: None,
    }
}

fn expr_only_refs_right_or_outer(
    expr: &Expr,
    right_prefix: &str,
    right_table: &str,
    outer_row: Option<&RowMap>,
) -> bool {
    match expr {
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::VecLit(_)
        | Expr::Param(_) => true,
        Expr::Col(c) => {
            let Some(q) = c.qualifier.as_deref() else {
                return false;
            };
            if q == right_prefix || (!right_table.is_empty() && q == right_table) {
                return true;
            }
            outer_row.is_some_and(|o| o.contains_key(&format!("{q}.{}", c.name)))
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            expr_only_refs_right_or_outer(inner, right_prefix, right_table, outer_row)
        }
        Expr::Binary { left, right, .. } => {
            expr_only_refs_right_or_outer(left, right_prefix, right_table, outer_row)
                && expr_only_refs_right_or_outer(right, right_prefix, right_table, outer_row)
        }
        Expr::InList { expr, list, .. } => {
            expr_only_refs_right_or_outer(expr, right_prefix, right_table, outer_row)
                && list
                    .iter()
                    .all(|e| expr_only_refs_right_or_outer(e, right_prefix, right_table, outer_row))
        }
        Expr::FuncCall {
            distinct: false,
            args,
            ..
        } => args
            .iter()
            .all(|a| expr_only_refs_right_or_outer(a, right_prefix, right_table, outer_row)),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches.iter().all(|(c, v)| {
                expr_only_refs_right_or_outer(c, right_prefix, right_table, outer_row)
                    && expr_only_refs_right_or_outer(v, right_prefix, right_table, outer_row)
            }) && else_expr.as_deref().is_none_or(|e| {
                expr_only_refs_right_or_outer(e, right_prefix, right_table, outer_row)
            })
        }
        _ => false,
    }
}

fn expr_uses_qualifier(expr: &Expr, target: &str) -> bool {
    match expr {
        Expr::Col(c) => c.qualifier.as_deref() == Some(target),
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            expr_uses_qualifier(e, target)
        }
        Expr::Binary { left, right, .. } => {
            expr_uses_qualifier(left, target) || expr_uses_qualifier(right, target)
        }
        Expr::InList { expr, list, .. } => {
            expr_uses_qualifier(expr, target) || list.iter().any(|e| expr_uses_qualifier(e, target))
        }
        Expr::FuncCall { args, .. } => args.iter().any(|a| expr_uses_qualifier(a, target)),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, v)| expr_uses_qualifier(c, target) || expr_uses_qualifier(v, target))
                || else_expr
                    .as_deref()
                    .is_some_and(|e| expr_uses_qualifier(e, target))
        }
        Expr::GroupConcat(gc) => {
            expr_uses_qualifier(&gc.value, target)
                || expr_uses_qualifier(&gc.separator, target)
                || gc
                    .order_by
                    .iter()
                    .any(|o| expr_uses_qualifier(&o.expr, target))
        }
        Expr::FilteredAgg { agg, filter } => {
            expr_uses_qualifier(agg, target) || expr_uses_qualifier(filter, target)
        }
        _ => false,
    }
}

fn expr_refs_right_qualifier(expr: &Expr, right_prefix: &str, right_table: &str) -> bool {
    expr_uses_qualifier(expr, right_prefix)
        || (!right_table.is_empty() && expr_uses_qualifier(expr, right_table))
}

fn extract_rhs_single_table_filter(
    join: &hpql_lang::ast::JoinClause,
    where_filter: Option<&Expr>,
    outer_row: Option<&RowMap>,
) -> Option<Expr> {
    let right_prefix = join.alias.as_deref().unwrap_or(&join.table);
    let right_table = if join.alias.is_some() {
        ""
    } else {
        join.table.as_str()
    };
    let mut conjuncts = Vec::new();
    collect_and_conjuncts(&join.on, &mut conjuncts);
    if join.kind == JoinKind::Inner
        && let Some(wf) = where_filter
    {
        collect_and_conjuncts(wf, &mut conjuncts);
    }
    let mut terms: Vec<Expr> = Vec::new();
    for c in conjuncts {
        if expr_refs_right_qualifier(c, right_prefix, right_table) {
            if expr_only_refs_right_or_outer(c, right_prefix, right_table, outer_row) {
                terms.push(c.clone());
            } else if let Expr::Binary {
                left,
                op:
                    BinOp::Eq
                    | BinOp::NotEq
                    | BinOp::Lt
                    | BinOp::LtEq
                    | BinOp::Gt
                    | BinOp::GtEq
                    | BinOp::Like
                    | BinOp::ILike
                    | BinOp::Glob
                    | BinOp::Contains
                    | BinOp::StartsWith,
                right,
            } = c
            {
                // Strict comparison between a right-table expression and a left-table expression
                // implies `right_side IS NOT NULL` for every matching RHS row (even on LEFT JOIN!).
                for side in [left.as_ref(), right.as_ref()] {
                    if expr_refs_right_qualifier(side, right_prefix, right_table)
                        && expr_only_refs_right_or_outer(side, right_prefix, right_table, outer_row)
                    {
                        terms.push(Expr::IsNull {
                            expr: Box::new(side.clone()),
                            negated: true,
                        });
                    }
                }
            }
        }
    }
    build_balanced_and(terms)
}

fn collect_equijoin_expr_pairs(
    expr: &Expr,
    right_prefix: &str,
    right_table: &str,
    sample_left: &RowMap,
    outer_row: Option<&RowMap>,
    out: &mut Vec<(ColRef, Expr)>,
) {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            collect_equijoin_expr_pairs(
                left,
                right_prefix,
                right_table,
                sample_left,
                outer_row,
                out,
            );
            collect_equijoin_expr_pairs(
                right,
                right_prefix,
                right_table,
                sample_left,
                outer_row,
                out,
            );
        }
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => {
            if let Expr::Col(lc) = left.as_ref()
                && !col_matches_right(lc, right_prefix, right_table)
                && col_exists_in_row(lc, sample_left)
                && expr_refs_right_qualifier(right, right_prefix, right_table)
                && expr_only_refs_right_or_outer(right, right_prefix, right_table, outer_row)
            {
                out.push((lc.clone(), right.as_ref().clone()));
            } else if let Expr::Col(lc) = right.as_ref()
                && !col_matches_right(lc, right_prefix, right_table)
                && col_exists_in_row(lc, sample_left)
                && expr_refs_right_qualifier(left, right_prefix, right_table)
                && expr_only_refs_right_or_outer(left, right_prefix, right_table, outer_row)
            {
                out.push((lc.clone(), left.as_ref().clone()));
            }
        }
        _ => {}
    }
}

fn col_exists_in_row(col: &ColRef, row: &RowMap) -> bool {
    match &col.qualifier {
        Some(q) => row.contains_key(&format!("{q}.{}", col.name)),
        None => row.contains_key(&col.name),
    }
}

struct WhereSelectAlias {
    name: String,
    cache_key: String,
    expr: Expr,
    deps: Vec<usize>,
    has_subquery: bool,
    has_qualifier: bool,
}

struct WhereAliasPlan {
    rewritten_filter: Option<Expr>,
    computed: Vec<WhereSelectAlias>,
}

fn filter_may_reference_select_alias(select: &[SelectItem], filter: &Expr) -> bool {
    if !select
        .iter()
        .any(|it| matches!(it, SelectItem::Expr { alias: Some(_), .. }))
    {
        return false;
    }
    let mut refs = Vec::new();
    collect_unqualified_col_names(filter, &mut refs);
    refs.iter()
        .any(|name| find_select_alias_idx(select, name).is_some())
}

fn find_select_alias_idx(select: &[SelectItem], name: &str) -> Option<usize> {
    select
        .iter()
        .position(|it| matches!(it, SelectItem::Expr { alias: Some(a), .. } if a == name))
        .or_else(|| {
            select.iter().position(|it| {
                matches!(it, SelectItem::Expr { alias: Some(a), .. } if a.eq_ignore_ascii_case(name))
            })
        })
}

fn collect_unqualified_col_names(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Col(c) if c.qualifier.is_none() && !out.iter().any(|n| n == &c.name) => {
            out.push(c.name.clone());
        }
        Expr::Binary { left, right, .. } => {
            collect_unqualified_col_names(left, out);
            collect_unqualified_col_names(right, out);
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            collect_unqualified_col_names(inner, out);
        }
        Expr::InList { expr, list, .. } => {
            collect_unqualified_col_names(expr, out);
            for item in list {
                collect_unqualified_col_names(item, out);
            }
        }
        Expr::InSubquery { expr, .. } => {
            // Only inspect the outer LHS expression; the subquery has its own column scope.
            collect_unqualified_col_names(expr, out);
        }
        Expr::FuncCall { args, .. } => {
            for a in args {
                collect_unqualified_col_names(a, out);
            }
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (c, v) in branches {
                collect_unqualified_col_names(c, out);
                collect_unqualified_col_names(v, out);
            }
            if let Some(e) = else_expr {
                collect_unqualified_col_names(e, out);
            }
        }
        Expr::GroupConcat(group) => {
            for e in group.expressions() {
                collect_unqualified_col_names(e, out);
            }
        }
        Expr::FilteredAgg { agg, filter } => {
            collect_unqualified_col_names(agg, out);
            collect_unqualified_col_names(filter, out);
        }
        _ => {}
    }
}

fn rewrite_unqualified_cols(expr: &Expr, replacements: &[(String, Expr)]) -> Expr {
    if replacements.is_empty() {
        return expr.clone();
    }
    match expr {
        Expr::Col(c) if c.qualifier.is_none() => {
            if let Some((_, repl)) = replacements
                .iter()
                .find(|(n, _)| n == &c.name || n.eq_ignore_ascii_case(&c.name))
            {
                return repl.clone();
            }
            expr.clone()
        }
        Expr::Binary { left, op, right } => Expr::Binary {
            left: Box::new(rewrite_unqualified_cols(left, replacements)),
            op: *op,
            right: Box::new(rewrite_unqualified_cols(right, replacements)),
        },
        Expr::Not(inner) => Expr::Not(Box::new(rewrite_unqualified_cols(inner, replacements))),
        Expr::IsNull {
            expr: inner,
            negated,
        } => Expr::IsNull {
            expr: Box::new(rewrite_unqualified_cols(inner, replacements)),
            negated: *negated,
        },
        Expr::Collate {
            expr: inner,
            nocase,
        } => Expr::Collate {
            expr: Box::new(rewrite_unqualified_cols(inner, replacements)),
            nocase: *nocase,
        },
        Expr::InList {
            expr: lhs,
            list,
            negated,
        } => Expr::InList {
            expr: Box::new(rewrite_unqualified_cols(lhs, replacements)),
            list: list
                .iter()
                .map(|i| rewrite_unqualified_cols(i, replacements))
                .collect(),
            negated: *negated,
        },
        Expr::InSubquery {
            expr: lhs,
            subquery,
            negated,
        } => Expr::InSubquery {
            expr: Box::new(rewrite_unqualified_cols(lhs, replacements)),
            subquery: subquery.clone(),
            negated: *negated,
        },
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => Expr::FuncCall {
            name: name.clone(),
            distinct: *distinct,
            args: args
                .iter()
                .map(|a| rewrite_unqualified_cols(a, replacements))
                .collect(),
        },
        Expr::Case {
            branches,
            else_expr,
        } => Expr::Case {
            branches: branches
                .iter()
                .map(|(c, v)| {
                    (
                        rewrite_unqualified_cols(c, replacements),
                        rewrite_unqualified_cols(v, replacements),
                    )
                })
                .collect(),
            else_expr: else_expr
                .as_deref()
                .map(|e| Box::new(rewrite_unqualified_cols(e, replacements))),
        },
        Expr::FilteredAgg { agg, filter } => Expr::FilteredAgg {
            agg: Box::new(rewrite_unqualified_cols(agg, replacements)),
            filter: Box::new(rewrite_unqualified_cols(filter, replacements)),
        },
        other => other.clone(),
    }
}

fn select_item_is_where_eligible(expr: &Expr) -> bool {
    let single = [SelectItem::Expr {
        expr: expr.clone(),
        alias: None,
    }];
    !has_aggregates(&single) && !has_window_functions(&single)
}

#[allow(clippy::too_many_lines)]
fn plan_where_select_aliases(
    select: &[SelectItem],
    filter: &Expr,
    known_cols: &std::collections::HashSet<String>,
    allow_bare_col_rewrite: bool,
) -> Option<WhereAliasPlan> {
    // O(S) alias lookup table + lowercased known-column set (replaces O(S^2) scans).
    let mut alias_by_lower: HashMap<String, usize> = HashMap::new();
    for (idx, it) in select.iter().enumerate() {
        if let SelectItem::Expr {
            alias: Some(alias), ..
        } = it
        {
            alias_by_lower
                .entry(alias.to_ascii_lowercase())
                .or_insert(idx);
        }
    }
    if alias_by_lower.is_empty() {
        return None;
    }
    let mut initial_refs = Vec::new();
    collect_unqualified_col_names(filter, &mut initial_refs);
    if initial_refs.is_empty() {
        return None;
    }

    let known_lower: std::collections::HashSet<String> =
        known_cols.iter().map(|k| k.to_ascii_lowercase()).collect();
    let is_known =
        |name: &str| known_cols.contains(name) || known_lower.contains(&name.to_ascii_lowercase());

    // Iterative post-order DFS resolving transitive alias dependencies in topological order
    // with O(1) call-stack depth (immune to deep alias chains) and cycle detection.
    let mut ordered_select_idxs: Vec<usize> = Vec::new();
    let mut visited: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut visiting: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut stack: Vec<(usize, bool)> = Vec::new();

    for name in &initial_refs {
        if is_known(name) {
            continue;
        }
        let Some(&start_idx) = alias_by_lower.get(&name.to_ascii_lowercase()) else {
            continue;
        };
        if visited.contains(&start_idx) {
            continue;
        }
        stack.push((start_idx, false));
        while let Some((idx, expanded)) = stack.pop() {
            if expanded {
                visiting.remove(&idx);
                if visited.insert(idx) {
                    ordered_select_idxs.push(idx);
                }
                continue;
            }
            if visited.contains(&idx) || !visiting.insert(idx) {
                continue;
            }
            if let SelectItem::Expr { expr, .. } = &select[idx]
                && select_item_is_where_eligible(expr)
            {
                stack.push((idx, true));
                let mut dep_refs = Vec::new();
                collect_unqualified_col_names(expr, &mut dep_refs);
                for dep in dep_refs.into_iter().rev() {
                    if is_known(&dep) {
                        continue;
                    }
                    if let Some(&dep_idx) = alias_by_lower.get(&dep.to_ascii_lowercase())
                        && !visited.contains(&dep_idx)
                        && !visiting.contains(&dep_idx)
                    {
                        stack.push((dep_idx, false));
                    }
                }
            } else {
                visiting.remove(&idx);
                visited.insert(idx);
            }
        }
    }
    if ordered_select_idxs.is_empty() {
        return None;
    }

    let mut bare_rewrites: Vec<(String, Expr)> = Vec::new();
    let mut computed: Vec<WhereSelectAlias> = Vec::new();
    let mut computed_by_lower: HashMap<String, usize> = HashMap::new();

    for sel_idx in ordered_select_idxs {
        let SelectItem::Expr {
            expr,
            alias: Some(alias_name),
        } = &select[sel_idx]
        else {
            continue;
        };
        let eff_expr = rewrite_unqualified_cols(expr, &bare_rewrites);
        if allow_bare_col_rewrite && matches!(eff_expr, Expr::Col(_)) {
            bare_rewrites.push((alias_name.clone(), eff_expr));
            continue;
        }
        let mut dep_refs = Vec::new();
        collect_unqualified_col_names(&eff_expr, &mut dep_refs);
        let mut deps: Vec<usize> = Vec::new();
        let mut seen_deps: std::collections::HashSet<usize> = std::collections::HashSet::new();
        for r in &dep_refs {
            if let Some(&pos) = computed_by_lower.get(&r.to_ascii_lowercase())
                && seen_deps.insert(pos)
            {
                deps.push(pos);
            }
        }
        let pos = computed.len();
        computed_by_lower
            .entry(alias_name.to_ascii_lowercase())
            .or_insert(pos);
        computed.push(WhereSelectAlias {
            name: alias_name.clone(),
            cache_key: format!("\0sel:{sel_idx}"),
            has_subquery: expr_has_subquery(&eff_expr),
            has_qualifier: expr_has_qualifier(&eff_expr),
            expr: eff_expr,
            deps,
        });
    }

    let rewritten_filter =
        (!bare_rewrites.is_empty()).then(|| rewrite_unqualified_cols(filter, &bare_rewrites));
    if rewritten_filter.is_none() && computed.is_empty() {
        return None;
    }
    Some(WhereAliasPlan {
        rewritten_filter,
        computed,
    })
}

impl Engine {
    fn collect_query_known_cols(
        &self,
        session: &Session,
        tbl: &TableDef,
        joins: &[hpql_lang::ast::JoinClause],
        outer_row: Option<&RowMap>,
        ctes: &CteEnv,
    ) -> std::collections::HashSet<String> {
        let mut cols: std::collections::HashSet<String> =
            std::collections::HashSet::with_capacity(tbl.columns.len() + 4);
        for c in &tbl.columns {
            cols.insert(c.name.clone());
        }
        if tbl.rowid_column_name().is_some() {
            cols.insert("rowid".to_owned());
            cols.insert("_rowid_".to_owned());
            cols.insert("oid".to_owned());
        }
        for join in joins {
            if let Some(cte) = ctes.get(&join.table) {
                for c in &cte.columns {
                    cols.insert(c.clone());
                }
            } else if join.subquery.is_none()
                && join.table_func.is_none()
                && let Ok(jtbl) = self.session_table(session, &session.database, &join.table)
            {
                for c in &jtbl.columns {
                    cols.insert(c.name.clone());
                }
            }
        }
        if let Some(outer) = outer_row {
            for k in outer.keys() {
                if !k.contains('.') {
                    cols.insert(k.clone());
                }
            }
        }
        cols
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_aliases_for_expr(
        &self,
        session: &Session,
        expr: &Expr,
        row: &mut RowMap,
        aliases: &[WhereSelectAlias],
        resolved: &mut [bool],
        params: &Params,
        allow_scan: bool,
        mut cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<(), HpqlError> {
        let mut refs = Vec::new();
        collect_unqualified_col_names(expr, &mut refs);
        if refs.is_empty() {
            return Ok(());
        }
        for (pos, a) in aliases.iter().enumerate() {
            if resolved[pos] {
                continue;
            }
            if !refs
                .iter()
                .any(|r| r == &a.name || r.eq_ignore_ascii_case(&a.name))
            {
                continue;
            }
            self.eval_single_where_alias(
                session,
                pos,
                row,
                aliases,
                resolved,
                params,
                allow_scan,
                cache.as_deref_mut(),
                ctes,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_single_where_alias(
        &self,
        session: &Session,
        pos: usize,
        row: &mut RowMap,
        aliases: &[WhereSelectAlias],
        resolved: &mut [bool],
        params: &Params,
        allow_scan: bool,
        mut cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<(), HpqlError> {
        if resolved[pos] {
            return Ok(());
        }
        // Evaluate transitive dependencies iteratively in post-order (O(1) stack depth).
        let mut stack: Vec<(usize, bool)> = vec![(pos, false)];
        while let Some((cur, deps_done)) = stack.pop() {
            if resolved[cur] {
                continue;
            }
            hpql_core::budget::check_interrupt()?;
            let a = &aliases[cur];
            // A real in-scope table/joined column always takes precedence over a SELECT alias.
            if row.contains_key(&a.name) {
                resolved[cur] = true;
                continue;
            }
            if !deps_done {
                let mut pushed_dep = false;
                for &dep in a.deps.iter().rev() {
                    if !resolved[dep] {
                        if !pushed_dep {
                            stack.push((cur, true));
                            pushed_dep = true;
                        }
                        stack.push((dep, false));
                    }
                }
                if pushed_dep {
                    continue;
                }
            }
            let val = if a.has_subquery {
                self.eval_expr_with_subquery_and_ctes(
                    session,
                    &a.expr,
                    row,
                    params,
                    allow_scan,
                    cache.as_deref_mut(),
                    ctes,
                )?
            } else {
                eval_expr(&a.expr, Some(row), params)?
            };
            charge(heap_bytes(&val) + a.name.len() + 32, 1)?;
            row.insert(a.cache_key.clone(), val.clone());
            row.insert(a.name.clone(), val);
            resolved[cur] = true;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_filter_with_aliases(
        &self,
        session: &Session,
        tbl: Option<&TableDef>,
        expr: &Expr,
        row: &mut RowMap,
        aliases: &[WhereSelectAlias],
        params: &Params,
        allow_scan: bool,
        cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<bool, HpqlError> {
        let mut resolved = vec![false; aliases.len()];
        Ok(self
            .eval_filter_3vl_with_aliases(
                session,
                tbl,
                expr,
                row,
                aliases,
                &mut resolved,
                params,
                allow_scan,
                cache,
                ctes,
            )?
            .unwrap_or(false))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_filter_3vl_with_aliases(
        &self,
        session: &Session,
        tbl: Option<&TableDef>,
        expr: &Expr,
        row: &mut RowMap,
        aliases: &[WhereSelectAlias],
        resolved: &mut [bool],
        params: &Params,
        allow_scan: bool,
        mut cache: Option<&mut subquery::SubqueryCache>,
        ctes: &CteEnv,
    ) -> Result<Option<bool>, HpqlError> {
        match expr {
            Expr::Binary {
                left,
                op: BinOp::And,
                right,
            } => {
                let l = self.eval_filter_3vl_with_aliases(
                    session,
                    tbl,
                    left,
                    row,
                    aliases,
                    resolved,
                    params,
                    allow_scan,
                    cache.as_deref_mut(),
                    ctes,
                )?;
                if l == Some(false) {
                    return Ok(Some(false));
                }
                let r = self.eval_filter_3vl_with_aliases(
                    session, tbl, right, row, aliases, resolved, params, allow_scan, cache, ctes,
                )?;
                Ok(match (l, r) {
                    (Some(true), Some(true)) => Some(true),
                    (_, Some(false)) => Some(false),
                    _ => None,
                })
            }
            Expr::Binary {
                left,
                op: BinOp::Or,
                right,
            } => {
                let l = self.eval_filter_3vl_with_aliases(
                    session,
                    tbl,
                    left,
                    row,
                    aliases,
                    resolved,
                    params,
                    allow_scan,
                    cache.as_deref_mut(),
                    ctes,
                )?;
                if l == Some(true) {
                    return Ok(Some(true));
                }
                let r = self.eval_filter_3vl_with_aliases(
                    session, tbl, right, row, aliases, resolved, params, allow_scan, cache, ctes,
                )?;
                Ok(match (l, r) {
                    (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                })
            }
            Expr::Not(inner) => Ok(self
                .eval_filter_3vl_with_aliases(
                    session, tbl, inner, row, aliases, resolved, params, allow_scan, cache, ctes,
                )?
                .map(|b| !b)),
            _ => {
                self.ensure_aliases_for_expr(
                    session,
                    expr,
                    row,
                    aliases,
                    resolved,
                    params,
                    allow_scan,
                    cache.as_deref_mut(),
                    ctes,
                )?;
                self.eval_filter_3vl(session, tbl, expr, row, params, allow_scan, cache, ctes)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn populate_order_by_aliases(
        &self,
        session: &Session,
        rows: &mut [RowMap],
        order_by: &[OrderItem],
        aliases: &[WhereSelectAlias],
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<(), HpqlError> {
        let mut needed: Vec<usize> = Vec::new();
        for item in order_by {
            let mut refs = Vec::new();
            collect_unqualified_col_names(&item.expr, &mut refs);
            for (pos, a) in aliases.iter().enumerate() {
                if !needed.contains(&pos)
                    && refs
                        .iter()
                        .any(|r| r == &a.name || r.eq_ignore_ascii_case(&a.name))
                {
                    needed.push(pos);
                }
            }
        }
        if needed.is_empty() {
            return Ok(());
        }
        let mut sub_cache = subquery::SubqueryCache::default();
        for row in rows {
            let mut resolved: Vec<bool> = aliases
                .iter()
                .map(|a| row.contains_key(&a.cache_key) || row.contains_key(&a.name))
                .collect();
            for &pos in &needed {
                self.eval_single_where_alias(
                    session,
                    pos,
                    row,
                    aliases,
                    &mut resolved,
                    params,
                    allow_scan,
                    Some(&mut sub_cache),
                    ctes,
                )?;
            }
        }
        Ok(())
    }
}

fn extract_equijoin_cols_for_left(
    expr: &Expr,
    right_prefix: &str,
    right_table: &str,
    allowed_left: &[&str],
) -> Option<(ColRef, ColRef)> {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => extract_equijoin_cols_for_left(left, right_prefix, right_table, allowed_left).or_else(
            || extract_equijoin_cols_for_left(right, right_prefix, right_table, allowed_left),
        ),
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => {
            if let (Expr::Col(lc), Expr::Col(rc)) = (left.as_ref(), right.as_ref()) {
                let l_is_right = lc.qualifier.as_deref().is_some_and(|q| {
                    q == right_prefix || (!right_table.is_empty() && q == right_table)
                });
                let r_is_right = rc.qualifier.as_deref().is_some_and(|q| {
                    q == right_prefix || (!right_table.is_empty() && q == right_table)
                });
                if r_is_right
                    && !l_is_right
                    && lc
                        .qualifier
                        .as_deref()
                        .is_some_and(|q| allowed_left.contains(&q))
                {
                    return Some((lc.clone(), rc.clone()));
                }
                if l_is_right
                    && !r_is_right
                    && rc
                        .qualifier
                        .as_deref()
                        .is_some_and(|q| allowed_left.contains(&q))
                {
                    return Some((rc.clone(), lc.clone()));
                }
            }
            None
        }
        _ => None,
    }
}

struct SqliteColScope {
    /// `(primary_qualifier_lower, cols_lower)` for each known table/CTE in scope.
    tables: Vec<(String, HashSet<String>)>,
    /// Qualifiers belonging to dynamic subqueries / table-functions (not yet materialized).
    dynamic_quals: HashSet<String>,
    /// Lowercased keys available from an enclosing correlated `outer_row`.
    outer_cols: HashSet<String>,
    /// Lowercased `SELECT ... AS alias` names available in `WHERE`/`GROUP BY`/`HAVING`/`ORDER BY`.
    select_aliases: HashSet<String>,
}

impl SqliteColScope {
    fn validate_col(&self, col: &ColRef, allow_select_aliases: bool) -> Result<(), HpqlError> {
        let name_lo = col.name.to_ascii_lowercase();
        if let Some(q) = &col.qualifier {
            let q_lo = q.to_ascii_lowercase();
            if self.dynamic_quals.contains(&q_lo) {
                return Ok(());
            }
            let qual_key = format!("{q_lo}.{name_lo}");
            if self.outer_cols.contains(&qual_key) {
                return Ok(());
            }
            for (tqual, cols) in &self.tables {
                if tqual == &q_lo && cols.contains(&name_lo) {
                    return Ok(());
                }
            }
            return Err(HpqlError::Syntax {
                offset: 0,
                message: format!("no such column: {q}.{}", col.name),
            });
        }
        if self.tables.iter().any(|(_, cols)| cols.contains(&name_lo)) {
            return Ok(());
        }
        if !self.dynamic_quals.is_empty() {
            return Ok(());
        }
        if self.outer_cols.contains(&name_lo) {
            return Ok(());
        }
        if allow_select_aliases && self.select_aliases.contains(&name_lo) {
            return Ok(());
        }
        Err(HpqlError::Syntax {
            offset: 0,
            message: format!("no such column: {}", col.name),
        })
    }

    fn validate_expr(&self, expr: &Expr, allow_select_aliases: bool) -> Result<(), HpqlError> {
        match expr {
            Expr::Col(col) => self.validate_col(col, allow_select_aliases),
            Expr::Not(inner)
            | Expr::IsNull { expr: inner, .. }
            | Expr::Collate { expr: inner, .. }
            | Expr::InSubquery { expr: inner, .. } => {
                self.validate_expr(inner, allow_select_aliases)
            }
            Expr::Binary { left, right, .. } => {
                self.validate_expr(left, allow_select_aliases)?;
                self.validate_expr(right, allow_select_aliases)
            }
            Expr::InList {
                expr: inner, list, ..
            } => {
                self.validate_expr(inner, allow_select_aliases)?;
                for item in list {
                    self.validate_expr(item, allow_select_aliases)?;
                }
                Ok(())
            }
            Expr::FuncCall { name, args, .. } => {
                let skip_first = name.eq_ignore_ascii_case("raise")
                    && matches!(
                        args.first(),
                        Some(Expr::Col(c))
                            if c.qualifier.is_none()
                                && (c.name.eq_ignore_ascii_case("ignore")
                                    || c.name.eq_ignore_ascii_case("rollback")
                                    || c.name.eq_ignore_ascii_case("abort")
                                    || c.name.eq_ignore_ascii_case("fail"))
                    );
                for arg in args.iter().skip(usize::from(skip_first)) {
                    self.validate_expr(arg, allow_select_aliases)?;
                }
                Ok(())
            }
            Expr::Case {
                branches,
                else_expr,
            } => {
                for (cond, val) in branches {
                    self.validate_expr(cond, allow_select_aliases)?;
                    self.validate_expr(val, allow_select_aliases)?;
                }
                if let Some(el) = else_expr {
                    self.validate_expr(el, allow_select_aliases)?;
                }
                Ok(())
            }
            Expr::Window { func, over } => {
                self.validate_expr(func, allow_select_aliases)?;
                for p in &over.partition_by {
                    self.validate_expr(p, allow_select_aliases)?;
                }
                for o in &over.order_by {
                    self.validate_expr(&o.expr, allow_select_aliases)?;
                }
                Ok(())
            }
            Expr::GroupConcat(gc) => {
                self.validate_expr(&gc.value, allow_select_aliases)?;
                for o in &gc.order_by {
                    self.validate_expr(&o.expr, allow_select_aliases)?;
                }
                self.validate_expr(&gc.separator, allow_select_aliases)
            }
            Expr::FilteredAgg { agg, filter } => {
                self.validate_expr(agg, allow_select_aliases)?;
                self.validate_expr(filter, allow_select_aliases)
            }
            Expr::ScalarSubquery(_)
            | Expr::ExistsSubquery { .. }
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Str(_)
            | Expr::Bool(_)
            | Expr::VecLit(_)
            | Expr::Null
            | Expr::Param(_)
            | _ => Ok(()),
        }
    }
}

fn table_sqlite_col_set(tbl: &TableDef) -> HashSet<String> {
    let mut cols: HashSet<String> = HashSet::with_capacity(tbl.columns.len() + 4);
    for c in &tbl.columns {
        cols.insert(c.name.to_ascii_lowercase());
    }
    if tbl.rowid_column_name().is_some() {
        cols.insert("rowid".to_owned());
        cols.insert("_rowid_".to_owned());
        cols.insert("oid".to_owned());
    }
    if !tbl.fulltext_indexes.is_empty() {
        cols.insert(tbl.name.to_ascii_lowercase());
        cols.insert("rank".to_owned());
    }
    cols
}

fn collect_select_aliases(select: &[SelectItem]) -> HashSet<String> {
    let mut aliases = HashSet::new();
    for item in select {
        if let SelectItem::Expr { alias: Some(a), .. } = item {
            aliases.insert(a.to_ascii_lowercase());
        }
    }
    aliases
}

pub(super) fn validate_sqlite_derived_columns(
    columns: &[String],
    q: &GetQuery,
    outer_row: Option<&RowMap>,
) -> Result<(), HpqlError> {
    let qual = q.alias.as_deref().unwrap_or(&q.table).to_ascii_lowercase();
    let cols: HashSet<String> = columns.iter().map(|c| c.to_ascii_lowercase()).collect();
    let outer_cols = outer_row
        .map(|m| m.keys().map(|k| k.to_ascii_lowercase()).collect())
        .unwrap_or_default();
    let scope = SqliteColScope {
        tables: vec![(qual, cols)],
        dynamic_quals: HashSet::new(),
        outer_cols,
        select_aliases: collect_select_aliases(&q.select),
    };
    validate_get_query_clauses(&scope, q)
}

fn validate_get_query_clauses(scope: &SqliteColScope, q: &GetQuery) -> Result<(), HpqlError> {
    let mut select_scope = SqliteColScope {
        tables: scope.tables.clone(),
        dynamic_quals: scope.dynamic_quals.clone(),
        outer_cols: scope.outer_cols.clone(),
        select_aliases: HashSet::new(),
    };
    for item in &q.select {
        if let SelectItem::Expr { expr, alias } = item {
            select_scope.validate_expr(expr, !select_scope.select_aliases.is_empty())?;
            if let Some(a) = alias {
                select_scope.select_aliases.insert(a.to_ascii_lowercase());
            }
        }
    }
    for j in &q.joins {
        scope.validate_expr(&j.on, false)?;
    }
    if let Some(filter) = &q.filter {
        scope.validate_expr(filter, true)?;
    }
    for g in &q.group_by {
        scope.validate_expr(g, true)?;
    }
    if let Some(having) = &q.having {
        scope.validate_expr(having, true)?;
    }
    for o in &q.order_by {
        scope.validate_expr(&o.expr, true)?;
    }
    Ok(())
}

fn validate_sqlite_dml_columns(
    tbl: &TableDef,
    alias: Option<&str>,
    filter: &Expr,
    assignments: &[(String, Expr)],
    returning: &[SelectItem],
) -> Result<(), HpqlError> {
    let cols = table_sqlite_col_set(tbl);
    let mut tables = Vec::with_capacity(2);
    if let Some(a) = alias {
        tables.push((a.to_ascii_lowercase(), cols.clone()));
    } else {
        tables.push((tbl.name.to_ascii_lowercase(), cols));
    }
    let scope = SqliteColScope {
        tables,
        dynamic_quals: HashSet::new(),
        outer_cols: HashSet::new(),
        select_aliases: HashSet::new(),
    };
    scope.validate_expr(filter, false)?;
    for (_, val_expr) in assignments {
        scope.validate_expr(val_expr, false)?;
    }
    for item in returning {
        if let SelectItem::Expr { expr, .. } = item {
            scope.validate_expr(expr, false)?;
        }
    }
    Ok(())
}

impl Engine {
    fn validate_sqlite_get_columns(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        outer_row: Option<&RowMap>,
        ctes: &CteEnv,
    ) -> Result<(), HpqlError> {
        let mut tables = Vec::with_capacity(1 + q.joins.len());
        let mut dynamic_quals = HashSet::new();

        let base_qual = q.alias.as_deref().unwrap_or(&tbl.name).to_ascii_lowercase();
        tables.push((base_qual, table_sqlite_col_set(tbl)));

        for j in &q.joins {
            let j_qual = j.alias.as_deref().unwrap_or(&j.table).to_ascii_lowercase();
            if j.subquery.is_some() || j.table_func.is_some() {
                dynamic_quals.insert(j_qual);
            } else if let Some(cte) = ctes.get(&j.table) {
                let cset: HashSet<String> = cte
                    .columns
                    .iter()
                    .take(cte.visible_cols)
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                tables.push((j_qual, cset));
            } else if let Ok(jtbl) = self.session_table(session, &session.database, &j.table) {
                tables.push((j_qual, table_sqlite_col_set(&jtbl)));
            } else {
                dynamic_quals.insert(j_qual);
            }
        }

        let outer_cols = outer_row
            .map(|m| m.keys().map(|k| k.to_ascii_lowercase()).collect())
            .unwrap_or_default();

        let scope = SqliteColScope {
            tables,
            dynamic_quals,
            outer_cols,
            select_aliases: collect_select_aliases(&q.select),
        };
        validate_get_query_clauses(&scope, q)
    }
}

#[cfg(test)]
mod partial_index_tests {
    use super::*;
    use hpql_lang::parse_expr;

    #[test]
    fn partial_not_null_implication_handles_unbound_params_and_preserves_3vl_soundness()
    -> Result<(), HpqlError> {
        let idx_where = "target IS NOT NULL";
        let idx_expr = parse_expr(idx_where)?;

        // Unbound parameterized comparisons, BETWEEN, LIKE, expressions, and non-empty IN / NOT IN imply IS NOT NULL.
        for (positive, alias) in [
            ("target = $t", None),
            ("$t = target", None),
            ("items.target = $t", None),
            ("t.target = $p", Some("t")),
            ("target != $t", None),
            ("target < $t", None),
            ("target <= $t", None),
            ("target > $t", None),
            ("target >= $t", None),
            ("BETWEEN(target, $lo, $hi)", None),
            ("target IN ($a, $b)", None),
            ("target NOT IN ($a, $b)", None),
            ("target = lower($p)", None),
            ("target LIKE $pat", None),
            ("target = $a OR target = $b", None),
        ] {
            let expr = parse_expr(positive)?;
            assert!(
                filter_implies_partial_index(Some(&expr), Some(idx_where), "items", alias, None),
                "expected `{positive}` to imply `{idx_where}`"
            );
            // Reverse direction must NEVER drop parameterized predicates from residual_preds!
            assert!(
                !partial_index_implies_expr(&idx_expr, &expr, "items", alias, None),
                "`{idx_where}` must NEVER imply `{positive}`"
            );
        }

        // Exact `target IS NOT NULL` IS dropped by `partial_index_implies_expr`.
        assert!(partial_index_implies_expr(
            &idx_expr,
            &parse_expr("target IS NOT NULL")?,
            "items",
            Some("t"),
            None
        ));

        // 3-valued logic negative guards: MUST NOT match `WHERE target IS NOT NULL`!
        for negative in [
            "NOT (target = $t AND other = 1)",
            "NOT (target = $t)",
            "target IS $t",
            "target IS NOT $t",
            "target IS NULL",
            "other_tbl.target = $t",
            "target = $t OR other = 1",
        ] {
            let expr = parse_expr(negative)?;
            assert!(
                !filter_implies_partial_index(
                    Some(&expr),
                    Some(idx_where),
                    "items",
                    Some("t"),
                    None
                ),
                "expected `{negative}` NOT to imply `{idx_where}`"
            );
        }

        // Empty `IN ()` / `NOT IN ()` MUST NOT match `WHERE target IS NOT NULL` (`NULL NOT IN ()` is TRUE).
        let empty_not_in = Expr::InList {
            expr: Box::new(Expr::Col(ColRef {
                qualifier: None,
                name: "target".into(),
            })),
            list: Vec::new(),
            negated: true,
        };
        assert!(!filter_implies_partial_index(
            Some(&empty_not_in),
            Some(idx_where),
            "items",
            None,
            None
        ));
        Ok(())
    }
}

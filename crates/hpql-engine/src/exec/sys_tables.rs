#![forbid(unsafe_code)]

//! Queryable read-only virtual `_hpql_*` system tables.
//!
//! Supported virtual tables (intercepted before physical catalog lookups so `WHERE`,
//! `ORDER BY`, `LIMIT`, `OFFSET`, `GROUP BY`, `JOIN`, `EXPLAIN`, and both native `GET`
//! and `SQLite`-compatible `SELECT` work seamlessly):
//! - `_hpql_tables`: tables in the active database visible to the caller.
//! - `_hpql_columns`: column definitions for visible tables in the active database.
//! - `_hpql_indexes`: btree, vector, and full-text indexes for visible tables.
//! - `_hpql_triggers`: trigger definitions for visible tables in the active database.
//! - `_hpql_foreign_keys`: foreign key definitions for visible tables in the active database.
//! - `_hpql_checks`: check constraint definitions for visible tables in the active database.
//! - `_hpql_budget`: active session budget limits, work used, and dialect policy.
//! - `_hpql_metrics`: point-in-time observer counters and engine diagnostics.
//! - `_hpql_live_subscriptions`: active off-write live change-stream subscriptions.
//! - `_hpql_sessions` / `_hpql_processes`: active server sessions and running queries (Admin-only).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use hpql_core::{FkAction, GeneratedStorage, HpqlError, Row, TriggerEvent, TriggerTiming, Value};

use super::compose::MaterializedCte;
use super::{Engine, Session, format_col_type};

/// Snapshot of one active client session registered with the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSessionInfo {
    pub session_id: u64,
    pub username: String,
    pub client_host: String,
    pub database: String,
    pub in_transaction: bool,
    pub state: String,
    pub current_query: Option<String>,
    pub connected_at_ms: i64,
    pub last_active_at_ms: i64,
    pub query_started_at_ms: Option<i64>,
    pub queries_executed: u64,
}

#[derive(Debug, Default)]
pub(crate) struct SessionRegistry {
    sessions: RwLock<BTreeMap<u64, ActiveSessionInfo>>,
}

/// RAII guard unregistering an active session on drop.
#[derive(Debug)]
pub struct ActiveSessionGuard {
    registry: Arc<SessionRegistry>,
    session_id: u64,
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.registry.sessions.write() {
            map.remove(&self.session_id);
        }
    }
}

/// RAII guard marking a session as running a query and reverting to idle on drop.
#[derive(Debug)]
pub struct ActiveQueryGuard {
    registry: Arc<SessionRegistry>,
    session_id: u64,
    finished: bool,
}

impl ActiveQueryGuard {
    /// Marks the query finished and records the post-statement database and transaction state.
    pub fn finish(mut self, database: &str, in_transaction: bool) {
        self.finished = true;
        self.registry
            .finish_query(self.session_id, Some(database), Some(in_transaction));
    }
}

impl Drop for ActiveQueryGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.registry.finish_query(self.session_id, None, None);
        }
    }
}

#[inline]
fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn redact_session_query(sql: &str) -> String {
    const MAX_QUERY_BYTES: usize = 512;
    let trimmed = sql.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("IDENTIFIED BY") {
        return "<redacted credential statement>".to_owned();
    }
    if trimmed.len() <= MAX_QUERY_BYTES {
        return trimmed.to_owned();
    }
    let mut end = MAX_QUERY_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

impl SessionRegistry {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn register(
        self: &Arc<Self>,
        session_id: u64,
        username: String,
        client_host: String,
        database: String,
    ) -> ActiveSessionGuard {
        let now = now_epoch_ms();
        if let Ok(mut map) = self.sessions.write() {
            map.insert(
                session_id,
                ActiveSessionInfo {
                    session_id,
                    username,
                    client_host,
                    database,
                    in_transaction: false,
                    state: "idle".to_owned(),
                    current_query: None,
                    connected_at_ms: now,
                    last_active_at_ms: now,
                    query_started_at_ms: None,
                    queries_executed: 0,
                },
            );
        }
        ActiveSessionGuard {
            registry: Arc::clone(self),
            session_id,
        }
    }

    pub(crate) fn begin_query(
        self: &Arc<Self>,
        session_id: u64,
        database: &str,
        in_transaction: bool,
        query: &str,
    ) -> ActiveQueryGuard {
        let now = now_epoch_ms();
        let redacted = redact_session_query(query);
        if let Ok(mut map) = self.sessions.write()
            && let Some(entry) = map.get_mut(&session_id)
        {
            database.clone_into(&mut entry.database);
            entry.in_transaction = in_transaction;
            entry.state.clear();
            entry.state.push_str("running");
            entry.current_query = Some(redacted);
            entry.last_active_at_ms = now;
            entry.query_started_at_ms = Some(now);
        }
        ActiveQueryGuard {
            registry: Arc::clone(self),
            session_id,
            finished: false,
        }
    }

    fn finish_query(&self, session_id: u64, database: Option<&str>, in_transaction: Option<bool>) {
        let now = now_epoch_ms();
        if let Ok(mut map) = self.sessions.write()
            && let Some(entry) = map.get_mut(&session_id)
        {
            if let Some(db) = database {
                db.clone_into(&mut entry.database);
            }
            if let Some(in_tx) = in_transaction {
                entry.in_transaction = in_tx;
            }
            entry.state.clear();
            entry.state.push_str("idle");
            entry.current_query = None;
            entry.last_active_at_ms = now;
            entry.query_started_at_ms = None;
            entry.queries_executed = entry.queries_executed.saturating_add(1);
        }
    }

    pub(crate) fn update_state(&self, session_id: u64, database: &str, in_transaction: bool) {
        let now = now_epoch_ms();
        if let Ok(mut map) = self.sessions.write()
            && let Some(entry) = map.get_mut(&session_id)
        {
            database.clone_into(&mut entry.database);
            entry.in_transaction = in_transaction;
            entry.last_active_at_ms = now;
        }
    }

    pub(crate) fn snapshot(&self) -> Vec<ActiveSessionInfo> {
        self.sessions
            .read()
            .map(|map| map.values().cloned().collect())
            .unwrap_or_default()
    }
}

pub(super) fn format_fk_action(action: FkAction) -> &'static str {
    match action {
        FkAction::Cascade => "CASCADE",
        FkAction::SetNull => "SET NULL",
        FkAction::NoAction => "NO ACTION",
        _ => "RESTRICT",
    }
}

pub(super) fn format_trigger_timing(timing: TriggerTiming) -> &'static str {
    match timing {
        TriggerTiming::Before => "BEFORE",
        _ => "AFTER",
    }
}

pub(super) fn format_trigger_event(event: &TriggerEvent) -> (&'static str, Option<String>) {
    match event {
        TriggerEvent::Insert => ("INSERT", None),
        TriggerEvent::Delete => ("DELETE", None),
        TriggerEvent::Update { columns } => ("UPDATE", columns.as_ref().map(|c| c.join(", "))),
        _ => ("UNKNOWN", None),
    }
}

pub(super) fn format_trigger_body(stmts: &[String]) -> String {
    stmts
        .iter()
        .map(|s| {
            let trimmed = s.trim();
            if trimmed.ends_with(';') {
                trimmed.to_owned()
            } else {
                format!("{trimmed};")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Canonical virtual read-only system table names.
pub(crate) const VIRTUAL_SYSTEM_TABLES: &[&str] = &[
    "_hpql_tables",
    "_hpql_columns",
    "_hpql_indexes",
    "_hpql_triggers",
    "_hpql_foreign_keys",
    "_hpql_checks",
    "_hpql_budget",
    "_hpql_metrics",
    "_hpql_live_subscriptions",
    "_hpql_sessions",
    "_hpql_processes",
];

/// Returns `true` if `name` identifies a built-in read-only virtual system table.
#[inline]
pub(crate) fn is_virtual_system_table(name: &str) -> bool {
    if name.len() < 6 || !name.as_bytes()[..6].eq_ignore_ascii_case(b"_hpql_") {
        return false;
    }
    VIRTUAL_SYSTEM_TABLES
        .iter()
        .any(|&t| t.eq_ignore_ascii_case(name))
}

/// Returns `true` for operational virtual tables strictly requiring `ADMIN` privilege.
#[inline]
pub(crate) fn requires_admin_privilege(name: &str) -> bool {
    name.eq_ignore_ascii_case("_hpql_sessions") || name.eq_ignore_ascii_case("_hpql_processes")
}

/// Returns `true` for operational virtual tables requiring `METRICS` or `ADMIN` privilege.
#[inline]
pub(crate) fn requires_metrics_privilege(name: &str) -> bool {
    name.eq_ignore_ascii_case("_hpql_metrics")
        || name.eq_ignore_ascii_case("_hpql_live_subscriptions")
}

/// Returns `true` for catalog virtual tables scoped to the session's active database.
#[inline]
pub(crate) fn is_catalog_scoped(name: &str) -> bool {
    name.eq_ignore_ascii_case("_hpql_tables")
        || name.eq_ignore_ascii_case("_hpql_columns")
        || name.eq_ignore_ascii_case("_hpql_indexes")
        || name.eq_ignore_ascii_case("_hpql_triggers")
        || name.eq_ignore_ascii_case("_hpql_foreign_keys")
        || name.eq_ignore_ascii_case("_hpql_checks")
}

/// Returns `true` for session-local virtual tables visible to any authenticated caller.
#[inline]
pub(crate) fn is_session_scoped(name: &str) -> bool {
    name.eq_ignore_ascii_case("_hpql_budget")
}

/// Returns `true` if `name` uses the reserved `_hpql_*` virtual system table namespace.
#[inline]
pub(crate) fn is_reserved_virtual_table_name(name: &str) -> bool {
    name.len() >= 6 && name.as_bytes()[..6].eq_ignore_ascii_case(b"_hpql_")
}

/// Returns the static column names for a virtual system table (for join schema planning).
#[allow(clippy::too_many_lines)]
pub(crate) fn virtual_system_columns(name: &str) -> Option<Vec<String>> {
    let cols: &[&str] = if name.eq_ignore_ascii_case("_hpql_tables") {
        &[
            "database",
            "table_name",
            "column_count",
            "index_count",
            "vector_index_count",
            "fulltext_index_count",
            "trigger_count",
            "check_count",
            "has_ttl",
            "ttl_column",
            "without_rowid",
            "temporary",
            "primary_key",
            "foreign_key_count",
            "row_count",
        ]
    } else if name.eq_ignore_ascii_case("_hpql_columns") {
        &[
            "database",
            "table_name",
            "ordinal",
            "column_name",
            "col_type",
            "nullable",
            "primary_key",
            "unique",
            "auto_increment",
            "generated",
            "has_default",
            "type_sql",
            "pk_ordinal",
            "default_sql",
            "generated_expr",
            "generated_storage",
            "collation",
        ]
    } else if name.eq_ignore_ascii_case("_hpql_indexes") {
        &[
            "database",
            "table_name",
            "index_name",
            "index_kind",
            "columns",
            "unique",
            "partial",
            "include_columns",
            "where_sql",
            "has_expr_keys",
            "key_exprs",
        ]
    } else if name.eq_ignore_ascii_case("_hpql_triggers") {
        &[
            "database",
            "table_name",
            "trigger_name",
            "timing",
            "event",
            "update_columns",
            "when_expr",
            "body",
        ]
    } else if name.eq_ignore_ascii_case("_hpql_foreign_keys") {
        &[
            "database",
            "table_name",
            "column_name",
            "referenced_table",
            "referenced_column",
            "on_delete",
            "on_update",
        ]
    } else if name.eq_ignore_ascii_case("_hpql_checks") {
        &[
            "database",
            "table_name",
            "ordinal",
            "constraint_name",
            "expression",
        ]
    } else if name.eq_ignore_ascii_case("_hpql_budget") {
        &[
            "budget_active",
            "work_used",
            "pool_bytes_limit",
            "memory_bytes_limit",
            "work_units_limit",
            "strict_indexes",
            "sqlite_mode",
            "dialect",
        ]
    } else if name.eq_ignore_ascii_case("_hpql_metrics") {
        &["metric", "value"]
    } else if name.eq_ignore_ascii_case("_hpql_live_subscriptions") {
        &[
            "subscription_id",
            "database",
            "table_name",
            "capacity",
            "lagged_dropped",
        ]
    } else if name.eq_ignore_ascii_case("_hpql_sessions")
        || name.eq_ignore_ascii_case("_hpql_processes")
    {
        &[
            "session_id",
            "username",
            "client_host",
            "database",
            "in_transaction",
            "state",
            "current_query",
            "connected_at_ms",
            "last_active_at_ms",
            "query_elapsed_ms",
            "queries_executed",
        ]
    } else {
        return None;
    };
    Some(cols.iter().map(|&c| c.to_owned()).collect())
}

#[inline]
fn to_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[inline]
fn u64_to_i64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl Engine {
    /// Materializes a built-in virtual `_hpql_*` system table as a [`MaterializedCte`],
    /// returning `Ok(None)` immediately for normal user tables.
    pub(super) fn eval_virtual_system_table(
        &self,
        session: &Session,
        name: &str,
    ) -> Result<Option<MaterializedCte>, HpqlError> {
        if !is_virtual_system_table(name) {
            return Ok(None);
        }
        let cte = if name.eq_ignore_ascii_case("_hpql_tables") {
            self.build_sys_tables(session)?
        } else if name.eq_ignore_ascii_case("_hpql_columns") {
            self.build_sys_columns(session)?
        } else if name.eq_ignore_ascii_case("_hpql_indexes") {
            self.build_sys_indexes(session)?
        } else if name.eq_ignore_ascii_case("_hpql_triggers") {
            self.build_sys_triggers(session)?
        } else if name.eq_ignore_ascii_case("_hpql_foreign_keys") {
            self.build_sys_foreign_keys(session)?
        } else if name.eq_ignore_ascii_case("_hpql_checks") {
            self.build_sys_checks(session)?
        } else if name.eq_ignore_ascii_case("_hpql_budget") {
            self.build_sys_budget(session)?
        } else if name.eq_ignore_ascii_case("_hpql_metrics") {
            self.build_sys_metrics(session)?
        } else if name.eq_ignore_ascii_case("_hpql_live_subscriptions") {
            self.build_sys_live_subscriptions(session)?
        } else if name.eq_ignore_ascii_case("_hpql_sessions")
            || name.eq_ignore_ascii_case("_hpql_processes")
        {
            self.build_sys_sessions(session, name)?
        } else {
            return Err(HpqlError::PermissionDenied(format!(
                "unsupported virtual system table `{name}`"
            )));
        };
        Ok(Some(cte))
    }

    fn build_sys_tables(&self, session: &Session) -> Result<MaterializedCte, HpqlError> {
        let cols = virtual_system_columns("_hpql_tables").expect("sys columns");
        let cat = self.session_catalog_snapshot(session)?;
        let caller = session.user(&cat)?;
        let db = &session.database;
        if let Some(user) = caller {
            Self::authorize_db_access(user, db)?;
        }
        let view = session.view(self);
        let mut rows = Vec::new();
        if let Some(db_meta) = cat.databases.get(db) {
            for tbl in db_meta.tables.values() {
                if let Some(user) = caller
                    && !user.sees_table(db, &tbl.name)
                {
                    continue;
                }
                let visible_cols = tbl.columns.iter().filter(|c| !c.hidden).count();
                let fk_count = tbl
                    .columns
                    .iter()
                    .filter(|c| !c.hidden && c.foreign_key.is_some())
                    .count();
                let data_tbl = Self::data_table_name(db, &tbl.name);
                let row_count = view.row_count(&data_tbl).unwrap_or(0);
                let pk_cols = tbl.pk_column_names().join(", ");
                rows.push(Row {
                    values: vec![
                        Value::Str(db.clone()),
                        Value::Str(tbl.name.clone()),
                        Value::I64(to_i64(visible_cols)),
                        Value::I64(to_i64(tbl.indexes.len())),
                        Value::I64(to_i64(tbl.vector_indexes.len())),
                        Value::I64(to_i64(tbl.fulltext_indexes.len())),
                        Value::I64(to_i64(tbl.triggers.len())),
                        Value::I64(to_i64(tbl.check_constraints.len())),
                        Value::Bool(tbl.ttl_column.is_some()),
                        tbl.ttl_column
                            .as_ref()
                            .map_or(Value::Null, |c| Value::Str(c.clone())),
                        Value::Bool(tbl.without_rowid),
                        Value::Bool(tbl.temporary),
                        Value::Str(pk_cols),
                        Value::I64(to_i64(fk_count)),
                        Value::I64(u64_to_i64(row_count)),
                    ],
                });
            }
        }
        Ok(MaterializedCte::new(cols, rows))
    }

    fn build_sys_columns(&self, session: &Session) -> Result<MaterializedCte, HpqlError> {
        let cols = virtual_system_columns("_hpql_columns").expect("sys columns");
        let cat = self.session_catalog_snapshot(session)?;
        let caller = session.user(&cat)?;
        let db = &session.database;
        if let Some(user) = caller {
            Self::authorize_db_access(user, db)?;
        }
        let mut rows = Vec::new();
        if let Some(db_meta) = cat.databases.get(db) {
            for tbl in db_meta.tables.values() {
                if let Some(user) = caller
                    && !user.sees_table(db, &tbl.name)
                {
                    continue;
                }
                let pk_names = tbl.pk_column_names();
                for (ord, col) in tbl.columns.iter().filter(|c| !c.hidden).enumerate() {
                    let pk_ordinal = pk_names
                        .iter()
                        .position(|&p| p == col.name)
                        .map_or(Value::Null, |pos| Value::I64(to_i64(pos + 1)));
                    let default_sql = col
                        .default_value
                        .as_ref()
                        .map_or(Value::Null, |d| Value::Str(d.literal()));
                    let (gen_expr, gen_storage) = match &col.generated {
                        Some(g) => (
                            Value::Str(g.expr_sql.clone()),
                            Value::Str(
                                match g.storage {
                                    GeneratedStorage::Stored => "STORED",
                                    _ => "VIRTUAL",
                                }
                                .to_owned(),
                            ),
                        ),
                        None => (Value::Null, Value::Null),
                    };
                    let collation = if col.collate_nocase {
                        "NOCASE"
                    } else {
                        "BINARY"
                    };
                    rows.push(Row {
                        values: vec![
                            Value::Str(db.clone()),
                            Value::Str(tbl.name.clone()),
                            Value::I64(to_i64(ord)),
                            Value::Str(col.name.clone()),
                            Value::Str(format!("{:?}", col.col_type)),
                            Value::Bool(col.nullable),
                            Value::Bool(col.primary_key),
                            Value::Bool(col.unique),
                            Value::Bool(col.auto_increment),
                            Value::Bool(col.generated.is_some()),
                            Value::Bool(col.default_value.is_some()),
                            Value::Str(format_col_type(&col.col_type)),
                            pk_ordinal,
                            default_sql,
                            gen_expr,
                            gen_storage,
                            Value::Str(collation.to_owned()),
                        ],
                    });
                }
            }
        }
        Ok(MaterializedCte::new(cols, rows))
    }

    fn build_sys_indexes(&self, session: &Session) -> Result<MaterializedCte, HpqlError> {
        let cols = virtual_system_columns("_hpql_indexes").expect("sys columns");
        let cat = self.session_catalog_snapshot(session)?;
        let caller = session.user(&cat)?;
        let db = &session.database;
        if let Some(user) = caller {
            Self::authorize_db_access(user, db)?;
        }
        let mut rows = Vec::new();
        if let Some(db_meta) = cat.databases.get(db) {
            for tbl in db_meta.tables.values() {
                if let Some(user) = caller
                    && !user.sees_table(db, &tbl.name)
                {
                    continue;
                }
                for idx in &tbl.indexes {
                    let key_cols: Vec<String> = idx
                        .columns
                        .iter()
                        .map(|(name, order)| format!("{name} {order:?}"))
                        .collect();
                    let has_expr_keys = idx.has_expr_keys();
                    let key_exprs = if has_expr_keys {
                        serde_json::to_string(&idx.key_exprs).map_or(Value::Null, Value::Str)
                    } else {
                        Value::Null
                    };
                    rows.push(Row {
                        values: vec![
                            Value::Str(db.clone()),
                            Value::Str(tbl.name.clone()),
                            Value::Str(idx.name.clone()),
                            Value::Str("btree".to_owned()),
                            Value::Str(key_cols.join(", ")),
                            Value::Bool(idx.unique),
                            Value::Bool(idx.where_sql.is_some()),
                            Value::Str(idx.include.join(", ")),
                            idx.where_sql
                                .as_ref()
                                .map_or(Value::Null, |w| Value::Str(w.clone())),
                            Value::Bool(has_expr_keys),
                            key_exprs,
                        ],
                    });
                }
                for vidx in &tbl.vector_indexes {
                    rows.push(Row {
                        values: vec![
                            Value::Str(db.clone()),
                            Value::Str(tbl.name.clone()),
                            Value::Str(vidx.name.clone()),
                            Value::Str("vector".to_owned()),
                            Value::Str(vidx.column.clone()),
                            Value::Bool(false),
                            Value::Bool(false),
                            Value::Str(format!("{:?}", vidx.metric)),
                            Value::Null,
                            Value::Bool(false),
                            Value::Null,
                        ],
                    });
                }
                for fidx in &tbl.fulltext_indexes {
                    let fcols: Vec<String> = fidx
                        .columns
                        .iter()
                        .map(|(name, weight)| format!("{name}:{weight}"))
                        .collect();
                    rows.push(Row {
                        values: vec![
                            Value::Str(db.clone()),
                            Value::Str(tbl.name.clone()),
                            Value::Str(fidx.name.clone()),
                            Value::Str("fulltext".to_owned()),
                            Value::Str(fcols.join(", ")),
                            Value::Bool(false),
                            Value::Bool(false),
                            Value::Str(format!("{:?}", fidx.tokenizer)),
                            Value::Null,
                            Value::Bool(false),
                            Value::Null,
                        ],
                    });
                }
            }
        }
        Ok(MaterializedCte::new(cols, rows))
    }

    fn build_sys_triggers(&self, session: &Session) -> Result<MaterializedCte, HpqlError> {
        let cols = virtual_system_columns("_hpql_triggers").expect("sys columns");
        let cat = self.session_catalog_snapshot(session)?;
        let caller = session.user(&cat)?;
        let db = &session.database;
        if let Some(user) = caller {
            Self::authorize_db_access(user, db)?;
        }
        let mut rows = Vec::new();
        if let Some(db_meta) = cat.databases.get(db) {
            for tbl in db_meta.tables.values() {
                if let Some(user) = caller
                    && !user.sees_table(db, &tbl.name)
                {
                    continue;
                }
                for tr in &tbl.triggers {
                    let (ev, upd_cols) = format_trigger_event(&tr.event);
                    rows.push(Row {
                        values: vec![
                            Value::Str(db.clone()),
                            Value::Str(tbl.name.clone()),
                            Value::Str(tr.name.clone()),
                            Value::Str(format_trigger_timing(tr.timing).to_owned()),
                            Value::Str(ev.to_owned()),
                            upd_cols.map_or(Value::Null, Value::Str),
                            tr.when_expr
                                .as_ref()
                                .map_or(Value::Null, |w| Value::Str(w.clone())),
                            Value::Str(format_trigger_body(&tr.body_statements)),
                        ],
                    });
                }
            }
        }
        Ok(MaterializedCte::new(cols, rows))
    }

    fn build_sys_foreign_keys(&self, session: &Session) -> Result<MaterializedCte, HpqlError> {
        let cols = virtual_system_columns("_hpql_foreign_keys").expect("sys columns");
        let cat = self.session_catalog_snapshot(session)?;
        let caller = session.user(&cat)?;
        let db = &session.database;
        if let Some(user) = caller {
            Self::authorize_db_access(user, db)?;
        }
        let mut rows = Vec::new();
        if let Some(db_meta) = cat.databases.get(db) {
            for tbl in db_meta.tables.values() {
                if let Some(user) = caller
                    && !user.sees_table(db, &tbl.name)
                {
                    continue;
                }
                for col in tbl.columns.iter().filter(|c| !c.hidden) {
                    let Some(fk) = &col.foreign_key else {
                        continue;
                    };
                    rows.push(Row {
                        values: vec![
                            Value::Str(db.clone()),
                            Value::Str(tbl.name.clone()),
                            Value::Str(col.name.clone()),
                            Value::Str(fk.target_table.clone()),
                            Value::Str(fk.target_column.clone()),
                            Value::Str(format_fk_action(fk.on_delete).to_owned()),
                            Value::Str(format_fk_action(fk.on_update).to_owned()),
                        ],
                    });
                }
            }
        }
        Ok(MaterializedCte::new(cols, rows))
    }

    fn build_sys_checks(&self, session: &Session) -> Result<MaterializedCte, HpqlError> {
        let cols = virtual_system_columns("_hpql_checks").expect("sys columns");
        let cat = self.session_catalog_snapshot(session)?;
        let caller = session.user(&cat)?;
        let db = &session.database;
        if let Some(user) = caller {
            Self::authorize_db_access(user, db)?;
        }
        let mut rows = Vec::new();
        if let Some(db_meta) = cat.databases.get(db) {
            for tbl in db_meta.tables.values() {
                if let Some(user) = caller
                    && !user.sees_table(db, &tbl.name)
                {
                    continue;
                }
                for (ord, ck) in tbl.check_constraints.iter().enumerate() {
                    rows.push(Row {
                        values: vec![
                            Value::Str(db.clone()),
                            Value::Str(tbl.name.clone()),
                            Value::I64(to_i64(ord)),
                            ck.name
                                .as_ref()
                                .map_or(Value::Null, |n| Value::Str(n.clone())),
                            Value::Str(ck.expr_sql.clone()),
                        ],
                    });
                }
            }
        }
        Ok(MaterializedCte::new(cols, rows))
    }

    fn build_sys_sessions(
        &self,
        session: &Session,
        table_name: &str,
    ) -> Result<MaterializedCte, HpqlError> {
        let cat = self.session_catalog_snapshot(session)?;
        if let Some(user) = session.user(&cat)?
            && Self::authorize_table_privilege(user, "*", "*", super::Privilege::Admin).is_err()
        {
            return Err(HpqlError::PermissionDenied(format!(
                "user `{}@{}` lacks Admin privilege for virtual table `{table_name}`",
                user.username, user.host
            )));
        }
        let cols = virtual_system_columns("_hpql_sessions").expect("sys columns");
        let now = now_epoch_ms();
        let rows = self
            .sessions
            .snapshot()
            .into_iter()
            .map(|info| {
                let elapsed = info.query_started_at_ms.map_or(Value::Null, |started| {
                    Value::I64(now.saturating_sub(started))
                });
                Row {
                    values: vec![
                        Value::I64(u64_to_i64(info.session_id)),
                        Value::Str(info.username),
                        Value::Str(info.client_host),
                        Value::Str(info.database),
                        Value::Bool(info.in_transaction),
                        Value::Str(info.state),
                        info.current_query.map_or(Value::Null, Value::Str),
                        Value::I64(info.connected_at_ms),
                        Value::I64(info.last_active_at_ms),
                        elapsed,
                        Value::I64(u64_to_i64(info.queries_executed)),
                    ],
                }
            })
            .collect();
        Ok(MaterializedCte::new(cols, rows))
    }

    fn build_sys_budget(&self, session: &Session) -> Result<MaterializedCte, HpqlError> {
        let cols = virtual_system_columns("_hpql_budget").expect("sys columns");
        let active = hpql_core::budget::is_active();
        let work_used =
            hpql_core::budget::work_used().map_or(Value::Null, |w| Value::I64(to_i64(w)));
        let can_view_pool = if session.is_authenticated() {
            let cat = self.session_catalog_snapshot(session)?;
            match session.user(&cat)? {
                Some(user) => {
                    Self::authorize_table_privilege(user, "*", "*", super::Privilege::Metrics)
                        .is_ok()
                        || Self::authorize_table_privilege(user, "*", "*", super::Privilege::Admin)
                            .is_ok()
                }
                None => false,
            }
        } else {
            true
        };
        let (pool_lim, mem_lim, work_lim) = match hpql_core::budget::limits() {
            Some((pool, mem, work)) => (
                if can_view_pool {
                    Value::I64(to_i64(pool))
                } else {
                    Value::Null
                },
                Value::I64(to_i64(mem)),
                Value::I64(to_i64(work)),
            ),
            None => (Value::Null, Value::Null, Value::Null),
        };
        let dialect = if session.sqlite_mode {
            "sqlite"
        } else {
            "hpql"
        };
        let rows = vec![Row {
            values: vec![
                Value::Bool(active),
                work_used,
                pool_lim,
                mem_lim,
                work_lim,
                Value::Bool(session.strict_indexes),
                Value::Bool(session.sqlite_mode),
                Value::Str(dialect.to_owned()),
            ],
        }];
        Ok(MaterializedCte::new(cols, rows))
    }

    fn build_sys_metrics(&self, session: &Session) -> Result<MaterializedCte, HpqlError> {
        let cat = self.session_catalog_snapshot(session)?;
        if let Some(user) = session.user(&cat)?
            && Self::authorize_table_privilege(user, "*", "*", super::Privilege::Metrics).is_err()
            && Self::authorize_table_privilege(user, "*", "*", super::Privilege::Admin).is_err()
        {
            return Err(HpqlError::PermissionDenied(format!(
                "user `{}@{}` lacks Metrics or Admin privilege for virtual table `_hpql_metrics`",
                user.username, user.host
            )));
        }
        let cols = virtual_system_columns("_hpql_metrics").expect("sys columns");
        let obs = self.observer();
        let snap = obs.snapshot().unwrap_or_default();
        let (zm_evaluated, zm_skipped) = crate::opt::zonemap_stats();
        let entries: [(&str, i64); 25] = [
            ("observer_active", i64::from(!obs.is_noop())),
            ("queries_total", u64_to_i64(snap.queries_total)),
            ("queries_ok", u64_to_i64(snap.queries_ok)),
            ("queries_err", u64_to_i64(snap.queries_err)),
            ("reads_total", u64_to_i64(snap.reads_total)),
            ("writes_total", u64_to_i64(snap.writes_total)),
            ("ddl_total", u64_to_i64(snap.ddl_total)),
            ("virtual_reads_total", u64_to_i64(snap.virtual_reads_total)),
            (
                "query_elapsed_us_total",
                u64_to_i64(snap.query_elapsed_us_total),
            ),
            ("rows_total", u64_to_i64(snap.rows_total)),
            ("commits_total", u64_to_i64(snap.commits_total)),
            ("commits_err", u64_to_i64(snap.commits_err)),
            (
                "commit_elapsed_us_total",
                u64_to_i64(snap.commit_elapsed_us_total),
            ),
            ("spills_total", u64_to_i64(snap.spills_total)),
            ("spill_bytes_total", u64_to_i64(snap.spill_bytes_total)),
            ("live_events_dropped", u64_to_i64(snap.live_events_dropped)),
            ("slow_query_trips", u64_to_i64(snap.slow_query_trips)),
            ("slow_query_latched", i64::from(snap.slow_query_latched)),
            (
                "schema_generation",
                u64_to_i64(self.schema_generation.load(Ordering::Acquire)),
            ),
            ("write_generation", u64_to_i64(self.write_generation())),
            (
                "live_active_subscriptions",
                to_i64(self.live_hub.active_subscriptions()),
            ),
            (
                "live_total_published",
                u64_to_i64(self.live_hub.total_published()),
            ),
            (
                "live_total_dropped",
                u64_to_i64(self.live_hub.total_dropped()),
            ),
            ("zonemap_blocks_skipped", u64_to_i64(zm_skipped)),
            ("zonemap_blocks_evaluated", u64_to_i64(zm_evaluated)),
        ];
        let rows = entries
            .into_iter()
            .map(|(k, v)| Row {
                values: vec![Value::Str(k.to_owned()), Value::I64(v)],
            })
            .collect();
        Ok(MaterializedCte::new(cols, rows))
    }

    fn build_sys_live_subscriptions(
        &self,
        session: &Session,
    ) -> Result<MaterializedCte, HpqlError> {
        let cat = self.session_catalog_snapshot(session)?;
        let caller = session.user(&cat)?;
        if let Some(user) = caller
            && Self::authorize_table_privilege(user, "*", "*", super::Privilege::Metrics).is_err()
            && Self::authorize_table_privilege(user, "*", "*", super::Privilege::Admin).is_err()
        {
            return Err(HpqlError::PermissionDenied(format!(
                "user `{}@{}` lacks Metrics or Admin privilege for virtual table `_hpql_live_subscriptions`",
                user.username, user.host
            )));
        }
        let cols = virtual_system_columns("_hpql_live_subscriptions").expect("sys columns");
        let rows = self
            .live_hub
            .subscriptions_info()
            .into_iter()
            .filter(|info| match caller {
                None => true,
                Some(user) if user.is_global_admin() => true,
                Some(user) => {
                    info.database == session.database
                        && user.sees_table(&info.database, &info.table)
                }
            })
            .map(|info| Row {
                values: vec![
                    Value::I64(u64_to_i64(info.subscription_id)),
                    Value::Str(info.database),
                    Value::Str(info.table),
                    Value::I64(to_i64(info.capacity)),
                    Value::I64(u64_to_i64(info.lagged_dropped)),
                ],
            })
            .collect();
        Ok(MaterializedCte::new(cols, rows))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hpql_core::HpqlError;
    use hpql_core::observe::MetricsObserver;
    use hpql_storage::PackedStorage;

    use super::*;
    use crate::{Engine, Params, QueryResult, Session};

    #[test]
    #[allow(clippy::too_many_lines)]
    fn virtual_system_tables_query_join_filter_and_enforce_rbac() -> Result<(), HpqlError> {
        let storage = Arc::new(PackedStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let metrics = Arc::new(MetricsObserver::new());
        engine.set_observer(Arc::clone(&metrics) as Arc<dyn hpql_core::observe::ExecutionObserver>);

        let mut admin = Session::default();
        let p = Params::new();

        engine.execute_str(
            &mut admin,
            "TABLE accounts {
                id i64 PRIMARY KEY,
                email str UNIQUE,
                balance i64 CHECK (balance >= 0),
                INDEX idx_balance (balance)
            };",
            &p,
        )?;
        engine.execute_str(
            &mut admin,
            "TABLE secrets { id i64 PRIMARY KEY, token str };",
            &p,
        )?;
        engine.execute_str(
            &mut admin,
            "CREATE USER 'reader'@'127.0.0.1' IDENTIFIED BY 'pw123';",
            &p,
        )?;
        engine.execute_str(
            &mut admin,
            "GRANT READ ON default.accounts TO 'reader'@'127.0.0.1';",
            &p,
        )?;

        // 1. Admin sees both tables and can filter/order/join virtual system tables!
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut admin,
            "GET _hpql_tables ORDER BY table_name ASC SELECT table_name, check_count;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].values[0], Value::Str("accounts".into()));
        assert_eq!(rows[0].values[1], Value::I64(1));
        assert_eq!(rows[1].values[0], Value::Str("secrets".into()));

        // 2. _hpql_columns & _hpql_indexes + JOIN between virtual system tables.
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut admin,
            "GET _hpql_columns WHERE table_name = 'accounts' ORDER BY ordinal ASC SELECT column_name, primary_key;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].values[0], Value::Str("id".into()));
        assert_eq!(rows[0].values[1], Value::Bool(true));

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut admin,
            "GET _hpql_tables t JOIN _hpql_indexes i ON t.table_name = i.table_name WHERE i.index_name = 'idx_balance' SELECT t.table_name, i.index_kind;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0], Value::Str("accounts".into()));
        assert_eq!(rows[0].values[1], Value::Str("btree".into()));

        // 3. _hpql_budget & _hpql_metrics & _hpql_live_subscriptions work seamlessly!
        let _sub = engine.subscribe_live("default", "accounts", 8);
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut admin,
            "GET _hpql_live_subscriptions WHERE table_name = 'accounts' SELECT table_name, capacity;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[1], Value::I64(8));

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut admin,
            "GET _hpql_metrics WHERE metric = 'queries_total' SELECT value;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert!(matches!(rows[0].values[0], Value::I64(n) if n >= 5));

        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut admin, "GET _hpql_budget SELECT dialect;", &p)?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[0], Value::Str("hpql".into()));

        // 4. EXPLAIN reports VIRTUAL_SYSTEM_TABLE cleanly.
        let QueryResult::Explain(plan) =
            engine.execute_str(&mut admin, "EXPLAIN GET _hpql_tables;", &p)?
        else {
            panic!("expected explain");
        };
        assert!(plan.contains("VIRTUAL_SYSTEM_TABLE"));

        // 5. RBAC enforcement: `reader` sees ONLY `accounts` (NOT `secrets`), can read
        //    `_hpql_budget`, and is DENIED `_hpql_metrics` and `_hpql_live_subscriptions`!
        let user = engine.authenticate("reader", "pw123", "127.0.0.1")?;
        let mut reader = engine.authenticated_session(user, false, Some("default".into()))?;

        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut reader, "GET _hpql_tables SELECT table_name;", &p)?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0], Value::Str("accounts".into()));

        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut reader, "GET _hpql_columns SELECT table_name;", &p)?
        else {
            panic!("expected rows");
        };
        assert!(
            rows.iter()
                .all(|r| r.values[0] == Value::Str("accounts".into()))
        );

        assert!(
            engine
                .execute_str(&mut reader, "GET _hpql_budget;", &p)
                .is_ok()
        );
        // Active budget reports exact (pool, memory, work) ceilings to admin,
        // and redacts global pool_bytes_limit for non-admin/non-metrics tenants.
        let limits = hpql_core::budget::QueryLimits::new(512_000_000, 64_000_000, 10_000_000);
        let (_, admin_res) = limits.start().run(|| {
            engine.execute_str(
                &mut admin,
                "GET _hpql_budget SELECT budget_active, pool_bytes_limit, memory_bytes_limit, work_units_limit;",
                &p,
            )
        });
        let QueryResult::Rows { rows, .. } = admin_res? else {
            panic!("expected rows");
        };
        assert_eq!(
            rows[0].values,
            vec![
                Value::Bool(true),
                Value::I64(512_000_000),
                Value::I64(64_000_000),
                Value::I64(10_000_000),
            ]
        );
        let (_, reader_res) = limits.start().run(|| {
            engine.execute_str(
                &mut reader,
                "GET _hpql_budget SELECT budget_active, pool_bytes_limit, memory_bytes_limit, work_units_limit;",
                &p,
            )
        });
        let QueryResult::Rows { rows, .. } = reader_res? else {
            panic!("expected rows");
        };
        assert_eq!(
            rows[0].values,
            vec![
                Value::Bool(true),
                Value::Null,
                Value::I64(64_000_000),
                Value::I64(10_000_000),
            ]
        );
        assert!(matches!(
            engine.execute_str(&mut reader, "GET _hpql_metrics;", &p),
            Err(HpqlError::PermissionDenied(_))
        ));
        assert!(matches!(
            engine.execute_str(&mut reader, "GET _hpql_live_subscriptions;", &p),
            Err(HpqlError::PermissionDenied(_))
        ));
        Ok(())
    }
}

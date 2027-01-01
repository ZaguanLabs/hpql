#![forbid(unsafe_code)]

//! Queryable read-only virtual `_hpql_*` system tables.
//!
//! Supported virtual tables (intercepted before physical catalog lookups so `WHERE`,
//! `ORDER BY`, `LIMIT`, `OFFSET`, `GROUP BY`, `JOIN`, `EXPLAIN`, and both native `GET`
//! and `SQLite`-compatible `SELECT` work seamlessly):
//! - `_hpql_tables`: tables in the active database visible to the caller.
//! - `_hpql_columns`: column definitions for visible tables in the active database.
//! - `_hpql_indexes`: btree, vector, and full-text indexes for visible tables.
//! - `_hpql_budget`: active session budget limits, work used, and dialect policy.
//! - `_hpql_metrics`: point-in-time observer counters and engine diagnostics.
//! - `_hpql_live_subscriptions`: active off-write live change-stream subscriptions.

use std::sync::atomic::Ordering;

use hpql_core::{HpqlError, Row, Value};

use super::compose::MaterializedCte;
use super::{Engine, Session};

/// Canonical virtual read-only system table names.
pub(crate) const VIRTUAL_SYSTEM_TABLES: &[&str] = &[
    "_hpql_tables",
    "_hpql_columns",
    "_hpql_indexes",
    "_hpql_budget",
    "_hpql_metrics",
    "_hpql_live_subscriptions",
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
        } else if name.eq_ignore_ascii_case("_hpql_budget") {
            self.build_sys_budget(session)?
        } else if name.eq_ignore_ascii_case("_hpql_metrics") {
            self.build_sys_metrics(session)?
        } else if name.eq_ignore_ascii_case("_hpql_live_subscriptions") {
            self.build_sys_live_subscriptions(session)?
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
        let mut rows = Vec::new();
        if let Some(db_meta) = cat.databases.get(db) {
            for tbl in db_meta.tables.values() {
                if let Some(user) = caller
                    && !user.sees_table(db, &tbl.name)
                {
                    continue;
                }
                let visible_cols = tbl.columns.iter().filter(|c| !c.hidden).count();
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
                for (ord, col) in tbl.columns.iter().filter(|c| !c.hidden).enumerate() {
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
                        ],
                    });
                }
            }
        }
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

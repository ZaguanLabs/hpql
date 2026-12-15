#![forbid(unsafe_code)]

//! Deterministic planner and query executor for `hpql-engine`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use hpql_core::{
    ColumnDef, ColumnType, FkAction, HpqlError, IndexDef, Row, SortOrder, TableDef, Value,
    VectorMetric,
};
use hpql_crypto::{
    hash_password, mysql_native_hash, verify_mysql_native_scramble, verify_password,
};
use hpql_lang::ast::{
    AlterAction, BinOp, ColRef, ConflictAction, DeleteQuery, Expr, GetQuery, JoinKind,
    NestedSelect, PutQuery, SelectItem, Statement, UpdateQuery,
};
use hpql_storage::{BatchOp, FlatVectorIndex, StorageEngine, VectorIndex};
use uuid::Uuid;

use crate::catalog::{Catalog, DatabaseMeta, GrantRecord, Privilege, UserRecord};
use crate::eval::{
    Params, RowMap, coerce_value, compare_values, encode_key_value, eval_expr, is_truthy,
    now_micros, resolve_col, values_equal,
};
use crate::locks::RowLockManager;

static NEXT_LOCAL_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Result returned by executing an HPQL statement.
#[derive(Debug, Clone, PartialEq)]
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

/// Per-session execution state.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: u64,
    pub database: String,
    pub strict_indexes: bool,
    tx_undo: Option<Vec<BatchOp>>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            id: NEXT_LOCAL_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            database: "default".to_owned(),
            strict_indexes: true,
            tx_undo: None,
        }
    }
}

/// Chosen physical access path for a query.
#[derive(Debug, Clone)]
enum AccessPlan {
    PkLookup {
        key_val: Value,
    },
    PkMultiLookup {
        key_vals: Vec<Value>,
    },
    IndexScan {
        index_name: String,
        index_col: String,
        prefix_vals: Vec<Value>,
    },
    IndexMultiScan {
        index_name: String,
        prefixes: Vec<Vec<Value>>,
    },
    VectorSearch {
        index_name: String,
        column: String,
        metric: VectorMetric,
        limit: usize,
    },
    FullScan,
}

type VectorIndexMap = HashMap<(String, String, String), Arc<FlatVectorIndex>>;
type TableCacheMap = HashMap<(String, String), Arc<TableDef>>;

/// Core `hpql` execution engine.
pub struct Engine {
    storage: Arc<dyn StorageEngine>,
    catalog: RwLock<Catalog>,
    table_cache: RwLock<TableCacheMap>,
    vectors: RwLock<VectorIndexMap>,
    locks: RowLockManager,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

impl Engine {
    /// Opens an [`Engine`] backed by `storage`, loading catalog metadata and rebuilding vector indexes.
    pub fn open(storage: Arc<dyn StorageEngine>) -> Result<Self, HpqlError> {
        let catalog = Catalog::load(storage.as_ref())?;
        let engine = Self {
            storage,
            catalog: RwLock::new(catalog),
            table_cache: RwLock::new(HashMap::new()),
            vectors: RwLock::new(HashMap::new()),
            locks: RowLockManager::default(),
        };
        engine.rebuild_vector_indexes()?;
        Ok(engine)
    }

    /// Releases all `FOR UPDATE` row locks held by `session_id` (call on disconnect).
    pub fn release_session_locks(&self, session_id: u64) {
        self.locks.release_all(session_id);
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
            // Backfill `mysql_native_hash` on an existing bootstrap admin created prior to v0.2.
            let key = Catalog::user_key(username, "%");
            if let Some(existing) = cat.users.get_mut(&key)
                && existing.mysql_native_hash.is_none()
                && verify_password(password, &existing.password_hash).unwrap_or(false)
            {
                existing.mysql_native_hash = Some(mysql_native_hash(password));
                cat.save(self.storage.as_ref())?;
            }
            return Ok(false);
        }
        let password_hash = hash_password(password)?;
        let native_hash = mysql_native_hash(password);
        let key = Catalog::user_key(username, "%");
        cat.users.insert(
            key,
            UserRecord {
                username: username.to_owned(),
                host: "%".to_owned(),
                password_hash,
                mysql_native_hash: Some(native_hash),
                grants: vec![GrantRecord {
                    privilege: Privilege::All,
                    database: "*".to_owned(),
                    table: "*".to_owned(),
                }],
            },
        );
        cat.save(self.storage.as_ref())?;
        Ok(true)
    }

    /// Returns all live user records matching `username` and `client_host` (without verifying passwords).
    pub fn find_matching_users(
        &self,
        username: &str,
        client_host: &str,
    ) -> Result<Vec<UserRecord>, HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        Ok(cat
            .users
            .values()
            .filter(|u| u.username == username && host_matches(&u.host, client_host))
            .cloned()
            .collect())
    }

    /// Authenticates a user with `Argon2id` and `MariaDB`-style host pattern matching.
    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
        client_host: &str,
    ) -> Result<UserRecord, HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        for user in cat.users.values() {
            if user.username == username
                && host_matches(&user.host, client_host)
                && verify_password(password, &user.password_hash).unwrap_or(false)
            {
                return Ok(user.clone());
            }
        }
        Err(HpqlError::AuthFailed)
    }

    /// Authenticates a user using a `mysql_native_password` challenge-response scramble
    /// verified in constant time against the user's encrypted catalog hash.
    pub fn authenticate_mysql_native(
        &self,
        username: &str,
        client_host: &str,
        salt: &[u8],
        scramble: &[u8],
    ) -> Result<UserRecord, HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        for user in cat.users.values() {
            if user.username == username
                && host_matches(&user.host, client_host)
                && let Some(ref stage2) = user.mysql_native_hash
                && verify_mysql_native_scramble(stage2, salt, scramble)
            {
                return Ok(user.clone());
            }
        }
        Err(HpqlError::AuthFailed)
    }

    /// Verifies that `user` holds at least one grant covering `db` (or `*`).
    pub fn authorize_db_access(user: &UserRecord, db: &str) -> Result<(), HpqlError> {
        let allowed = user
            .grants
            .iter()
            .any(|g| g.database == "*" || g.database == db);
        if allowed {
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

    /// Checks whether `user` holds sufficient privileges to execute `stmt` in `db`.
    pub fn authorize(user: &UserRecord, db: &str, stmt: &Statement) -> Result<(), HpqlError> {
        let (needed, target_db, target_table) = match stmt {
            Statement::Get(q) => (Privilege::Read, db, q.table.as_str()),
            Statement::Put(q) => (Privilege::Write, db, q.table.as_str()),
            Statement::Update(q) => (Privilege::Write, db, q.table.as_str()),
            Statement::Delete(q) => (Privilege::Write, db, q.table.as_str()),
            Statement::CreateTable { table, .. } => (Privilege::Ddl, db, table.name.as_str()),
            Statement::AlterTable { table, .. } => (Privilege::Ddl, db, table.as_str()),
            Statement::DropTable { name, .. } => (Privilege::Ddl, db, name.as_str()),
            Statement::Explain(inner) => return Self::authorize(user, db, inner),
            Statement::UseDatabase { name } => return Self::authorize_db_access(user, name),
            Statement::ShowDatabases
            | Statement::ShowTables
            | Statement::ShowIndexes { .. }
            | Statement::ShowColumns { .. }
            | Statement::SetOption { .. }
            | Statement::Begin
            | Statement::Commit
            | Statement::Rollback => return Ok(()),
            // Admin DDL (`CREATE/DROP DATABASE`, `CREATE USER`, `GRANT`, `REVOKE`, `SHOW USERS`) and any future variants.
            _ => (Privilege::Admin, "*", "*"),
        };

        Self::authorize_table_privilege(user, target_db, target_table, needed)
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

    /// Executes a parsed [`Statement`].
    pub fn execute(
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
            Statement::ShowDatabases => self.exec_show_databases(),
            Statement::ShowTables => self.exec_show_tables(session),
            Statement::ShowUsers => self.exec_show_users(),
            Statement::ShowIndexes { table } => self.exec_show_indexes(session, table),
            Statement::ShowColumns { table } => self.exec_show_columns(session, table),
            Statement::CreateUser {
                username,
                host,
                password,
                if_not_exists,
            } => self.exec_create_user(username, host, password, *if_not_exists),
            Statement::Grant {
                privileges,
                database,
                table,
                username,
                host,
            } => self.exec_grant(privileges, database, table, username, host),
            Statement::Revoke {
                privileges,
                database,
                table,
                username,
                host,
            } => self.exec_revoke(privileges, database, table, username, host),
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
            Statement::Get(q) => self.exec_get(session, q, params),
            Statement::Put(q) => self.exec_put(session, q, params),
            Statement::Update(q) => self.exec_update(session, q, params),
            Statement::Delete(q) => self.exec_delete(session, q, params),
            Statement::Explain(inner) => self.exec_explain(session, inner, params),
            Statement::Begin => {
                if session.tx_undo.is_some() {
                    return Err(HpqlError::Storage("transaction already active".to_owned()));
                }
                session.tx_undo = Some(Vec::new());
                Ok(QueryResult::Message("TX BEGIN".to_owned()))
            }
            Statement::Commit => {
                if session.tx_undo.take().is_none() {
                    return Err(HpqlError::Storage("no active transaction to commit".to_owned()));
                }
                self.locks.release_all(session.id);
                Ok(QueryResult::Message("TX COMMIT".to_owned()))
            }
            Statement::Rollback => {
                let Some(mut undo_ops) = session.tx_undo.take() else {
                    return Err(HpqlError::Storage("no active transaction to rollback".to_owned()));
                };
                undo_ops.reverse();
                let res = self.storage.apply_batch(&undo_ops);
                self.locks.release_all(session.id);
                res?;
                self.rebuild_vector_indexes()?;
                Ok(QueryResult::Message("TX ROLLBACK".to_owned()))
            }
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

    /// Validates that a table definition is well-formed.
    pub fn validate_table(table: &TableDef) -> Result<(), HpqlError> {
        if table.name.is_empty() {
            return Err(HpqlError::InvalidIdentifier(
                "table name cannot be empty".to_owned(),
            ));
        }
        if !table.columns.iter().any(|c| c.primary_key) {
            return Err(HpqlError::Storage(format!(
                "table `{}` must define a PRIMARY KEY column",
                table.name
            )));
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
        table
            .columns
            .iter()
            .find(|c| c.primary_key)
            .ok_or_else(|| HpqlError::Storage(format!("table `{}` has no PRIMARY KEY", table.name)))
    }

    fn all_indexes(table: &TableDef) -> Vec<IndexDef> {
        let mut out = table.indexes.clone();
        for col in &table.columns {
            if col.unique && !col.primary_key {
                let name = format!("__uq_{}", col.name);
                if !out.iter().any(|i| i.name == name) {
                    out.push(IndexDef {
                        name,
                        columns: vec![(col.name.clone(), SortOrder::Asc)],
                        unique: true,
                    });
                }
            }
        }
        out
    }

    fn get_table(&self, db: &str, table: &str) -> Result<Arc<TableDef>, HpqlError> {
        let key = (db.to_owned(), table.to_owned());
        if let Ok(cache) = self.table_cache.read()
            && let Some(def) = cache.get(&key)
        {
            return Ok(Arc::clone(def));
        }
        let def = {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            let db_meta = cat
                .databases
                .get(db)
                .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
            let tbl = db_meta
                .tables
                .get(table)
                .cloned()
                .ok_or_else(|| HpqlError::Storage(format!("table `{db}.{table}` does not exist")))?;
            Arc::new(tbl)
        };
        if let Ok(mut cache) = self.table_cache.write() {
            cache.insert(key, Arc::clone(&def));
        }
        Ok(def)
    }

    fn invalidate_table_cache(&self, db: &str, table: Option<&str>) {
        if let Ok(mut cache) = self.table_cache.write() {
            match table {
                Some(t) => {
                    cache.remove(&(db.to_owned(), t.to_owned()));
                }
                None => {
                    cache.retain(|(d, _), _| d != db);
                }
            }
        }
    }

    fn rebuild_vector_indexes(&self) -> Result<(), HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?
            .clone();

        for (db_name, db_meta) in &cat.databases {
            for (tbl_name, tbl_def) in &db_meta.tables {
                if tbl_def.vector_indexes.is_empty() {
                    continue;
                }
                let rows = self.scan_table_rows(db_name, tbl_def)?;
                for vidx in &tbl_def.vector_indexes {
                    let dim = tbl_def
                        .columns
                        .iter()
                        .find(|c| c.name == vidx.column)
                        .and_then(|c| match c.col_type {
                            ColumnType::VecF32(d) | ColumnType::VecF16(d) => Some(d as usize),
                            _ => None,
                        })
                        .unwrap_or(0);
                    let index = Arc::new(FlatVectorIndex::new(dim, vidx.metric));
                    let pk_name = &Self::pk_col(tbl_def)?.name;
                    for row in &rows {
                        if let (Some(pk), Some(Value::VecF32(vec))) =
                            (row.get(pk_name), row.get(&vidx.column))
                        {
                            index.upsert(&encode_key_value(pk), vec)?;
                        }
                    }
                    let mut guard = self
                        .vectors
                        .write()
                        .map_err(|_| HpqlError::Storage("vector map lock poisoned".to_owned()))?;
                    guard.insert(
                        (db_name.clone(), tbl_name.clone(), vidx.column.clone()),
                        index,
                    );
                }
            }
        }
        Ok(())
    }

    // --- Admin & DDL ---

    fn exec_create_db(&self, name: &str, if_not_exists: bool) -> Result<QueryResult, HpqlError> {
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
        cat.databases.insert(
            name.to_owned(),
            DatabaseMeta {
                name: name.to_owned(),
                tables: BTreeMap::new(),
                sequences: BTreeMap::new(),
            },
        );
        cat.save(self.storage.as_ref())?;
        Ok(QueryResult::Message(format!("CREATED DATABASE `{name}`")))
    }

    fn purge_table_storage(&self, db: &str, tbl: &TableDef) -> Result<(), HpqlError> {
        let mut ops = Vec::new();
        let data_tbl = Self::data_table_name(db, &tbl.name);
        for (k, _) in self.storage.scan_all(&data_tbl)? {
            ops.push(BatchOp::Delete {
                table: data_tbl.clone(),
                key: k,
            });
        }
        for idx in Self::all_indexes(tbl) {
            let idx_tbl = Self::idx_table_name(db, &tbl.name, &idx.name);
            for (k, _) in self.storage.scan_all(&idx_tbl)? {
                ops.push(BatchOp::Delete {
                    table: idx_tbl.clone(),
                    key: k,
                });
            }
        }
        if !ops.is_empty() {
            self.storage.apply_batch(&ops)?;
        }
        Ok(())
    }

    fn exec_drop_db(&self, name: &str, if_exists: bool) -> Result<QueryResult, HpqlError> {
        let removed_tables: Vec<TableDef> = {
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            let Some(db_meta) = cat.databases.remove(name) else {
                if if_exists {
                    return Ok(QueryResult::Message(format!(
                        "DATABASE `{name}` did not exist"
                    )));
                }
                return Err(HpqlError::Storage(format!(
                    "database `{name}` does not exist"
                )));
            };
            cat.save(self.storage.as_ref())?;
            db_meta.tables.into_values().collect()
        };
        for tbl in &removed_tables {
            self.purge_table_storage(name, tbl)?;
        }
        self.invalidate_table_cache(name, None);
        Ok(QueryResult::Message(format!("DROPPED DATABASE `{name}`")))
    }

    fn exec_use_db(&self, session: &mut Session, name: &str) -> Result<QueryResult, HpqlError> {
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

    fn exec_show_databases(&self) -> Result<QueryResult, HpqlError> {
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let rows = cat
            .databases
            .keys()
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
        let cat = self
            .catalog
            .read()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let db = cat.databases.get(&session.database).ok_or_else(|| {
            HpqlError::Storage(format!("database `{}` does not exist", session.database))
        })?;
        let rows = db
            .tables
            .keys()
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
        let tbl = self.get_table(&session.database, table)?;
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
        let tbl = self.get_table(&session.database, table)?;
        let rows = tbl
            .columns
            .iter()
            .map(|c| Row {
                values: vec![
                    Value::Str(c.name.clone()),
                    Value::Str(format_col_type(&c.col_type)),
                    Value::Bool(c.nullable),
                    Value::Bool(c.primary_key),
                    Value::Bool(c.auto_increment),
                    Value::Bool(c.unique),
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
            ],
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    fn exec_create_user(
        &self,
        username: &str,
        host: &str,
        password: &str,
        if_not_exists: bool,
    ) -> Result<QueryResult, HpqlError> {
        let key = Catalog::user_key(username, host);
        let password_hash = hash_password(password)?;
        let native_hash = mysql_native_hash(password);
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
        cat.users.insert(
            key.clone(),
            UserRecord {
                username: username.to_owned(),
                host: host.to_owned(),
                password_hash,
                mysql_native_hash: Some(native_hash),
                grants: Vec::new(),
            },
        );
        cat.save(self.storage.as_ref())?;
        Ok(QueryResult::Message(format!("CREATED USER `{key}`")))
    }

    fn exec_grant(
        &self,
        privileges: &[String],
        database: &str,
        table: &str,
        username: &str,
        host: &str,
    ) -> Result<QueryResult, HpqlError> {
        let key = Catalog::user_key(username, host);
        let parsed: Vec<Privilege> = privileges
            .iter()
            .map(|p| Privilege::parse(p))
            .collect::<Result<_, _>>()?;
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let user = cat
            .users
            .get_mut(&key)
            .ok_or_else(|| HpqlError::Storage(format!("user `{key}` does not exist")))?;
        for priv_kind in parsed {
            let rec = GrantRecord {
                privilege: priv_kind,
                database: database.to_owned(),
                table: table.to_owned(),
            };
            if !user.grants.contains(&rec) {
                user.grants.push(rec);
            }
        }
        cat.save(self.storage.as_ref())?;
        Ok(QueryResult::Message(format!(
            "GRANTED ON `{database}.{table}` TO `{key}`"
        )))
    }

    fn exec_revoke(
        &self,
        privileges: &[String],
        database: &str,
        table: &str,
        username: &str,
        host: &str,
    ) -> Result<QueryResult, HpqlError> {
        let key = Catalog::user_key(username, host);
        let parsed: Vec<Privilege> = privileges
            .iter()
            .map(|p| Privilege::parse(p))
            .collect::<Result<_, _>>()?;
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let user = cat
            .users
            .get_mut(&key)
            .ok_or_else(|| HpqlError::Storage(format!("user `{key}` does not exist")))?;
        user.grants.retain(|g| {
            !(g.database == database && g.table == table && parsed.contains(&g.privilege))
        });
        cat.save(self.storage.as_ref())?;
        Ok(QueryResult::Message(format!(
            "REVOKED ON `{database}.{table}` FROM `{key}`"
        )))
    }

    fn exec_create_table(
        &self,
        session: &Session,
        table: &TableDef,
        if_not_exists: bool,
    ) -> Result<QueryResult, HpqlError> {
        Self::validate_table(table)?;
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let db = cat.databases.get_mut(&session.database).ok_or_else(|| {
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

        // Register any native vector indexes in memory.
        for vidx in &table.vector_indexes {
            let dim = table
                .columns
                .iter()
                .find(|c| c.name == vidx.column)
                .and_then(|c| match c.col_type {
                    ColumnType::VecF32(d) | ColumnType::VecF16(d) => Some(d as usize),
                    _ => None,
                })
                .ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "vector index column `{}` must have type vec<f32, N>",
                        vidx.column
                    ))
                })?;
            let mut vecs = self
                .vectors
                .write()
                .map_err(|_| HpqlError::Storage("vector map lock poisoned".to_owned()))?;
            vecs.insert(
                (
                    session.database.clone(),
                    table.name.clone(),
                    vidx.column.clone(),
                ),
                Arc::new(FlatVectorIndex::new(dim, vidx.metric)),
            );
        }

        db.tables.insert(table.name.clone(), table.clone());
        cat.save(self.storage.as_ref())?;
        self.invalidate_table_cache(&session.database, Some(&table.name));
        Ok(QueryResult::Message(format!(
            "CREATED TABLE `{}`",
            table.name
        )))
    }

    fn exec_alter_table(
        &self,
        session: &Session,
        table_name: &str,
        actions: &[AlterAction],
    ) -> Result<QueryResult, HpqlError> {
        let old_tbl = (*self.get_table(&session.database, table_name)?).clone();
        let mut tbl = old_tbl.clone();
        let mut new_indexes: Vec<IndexDef> = Vec::new();
        let mut rebuild_vectors = false;
        let mut dropped_column = false;

        for action in actions {
            match action {
                AlterAction::AddColumn(col) => {
                    if tbl.columns.iter().any(|c| c.name == col.name) {
                        return Err(HpqlError::Storage(format!(
                            "column `{}` already exists on `{table_name}`",
                            col.name
                        )));
                    }
                    tbl.columns.push(col.clone());
                }
                AlterAction::AddIndex(idx) => {
                    if tbl.indexes.iter().any(|i| i.name == idx.name) {
                        return Err(HpqlError::Storage(format!(
                            "index `{}` already exists on `{table_name}`",
                            idx.name
                        )));
                    }
                    tbl.indexes.push(idx.clone());
                    new_indexes.push(idx.clone());
                }
                AlterAction::AddVectorIndex(vidx) => {
                    tbl.vector_indexes.push(vidx.clone());
                    rebuild_vectors = true;
                }
                AlterAction::DropColumn(col_name) => {
                    let before = tbl.columns.len();
                    tbl.columns.retain(|c| &c.name != col_name);
                    if tbl.columns.len() == before {
                        return Err(HpqlError::Storage(format!(
                            "column `{col_name}` does not exist on `{table_name}`"
                        )));
                    }
                    dropped_column = true;
                }
                AlterAction::DropIndex(idx_name) => {
                    let before = tbl.indexes.len();
                    tbl.indexes.retain(|i| &i.name != idx_name);
                    if tbl.indexes.len() == before {
                        return Err(HpqlError::Storage(format!(
                            "index `{idx_name}` does not exist on `{table_name}`"
                        )));
                    }
                }
                _ => {
                    return Err(HpqlError::Syntax {
                        offset: 0,
                        message: "unsupported ALTER TABLE action".to_owned(),
                    });
                }
            }
        }

        Self::validate_table(&tbl)?;

        // Rewrite positional row payloads when columns are dropped so column ordinals stay aligned.
        if dropped_column {
            self.rewrite_rows_for_schema(&session.database, &old_tbl, &tbl)?;
        }

        // Backfill newly added secondary indexes atomically from existing rows.
        if !new_indexes.is_empty() {
            let pk_col = Self::pk_col(&tbl)?;
            let read_schema = if dropped_column { &tbl } else { &old_tbl };
            let existing = self.scan_table_rows(&session.database, read_schema)?;
            let mut ops = Vec::with_capacity(existing.len() * new_indexes.len());
            for row in &existing {
                if let Some(pk_val) = row.get(&pk_col.name) {
                    let pk_bytes = encode_key_value(pk_val);
                    for idx in &new_indexes {
                        ops.push(BatchOp::Put {
                            table: Self::idx_table_name(&session.database, &tbl.name, &idx.name),
                            key: Self::encode_index_key(idx, row, &pk_bytes),
                            value: pk_bytes.clone(),
                        });
                    }
                }
            }
            self.storage.apply_batch(&ops)?;
        }

        {
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            let db = cat.databases.get_mut(&session.database).ok_or_else(|| {
                HpqlError::Storage(format!("database `{}` does not exist", session.database))
            })?;
            db.tables.insert(tbl.name.clone(), tbl);
            cat.save(self.storage.as_ref())?;
        }
        self.invalidate_table_cache(&session.database, Some(table_name));
        if rebuild_vectors {
            self.rebuild_vector_indexes()?;
        }

        Ok(QueryResult::Message(format!("ALTERED TABLE `{table_name}`")))
    }

    fn rewrite_rows_for_schema(
        &self,
        db: &str,
        old_tbl: &TableDef,
        new_tbl: &TableDef,
    ) -> Result<(), HpqlError> {
        let pk_col = Self::pk_col(new_tbl)?;
        let existing = self.scan_table_rows(db, old_tbl)?;
        let data_tbl = Self::data_table_name(db, &new_tbl.name);
        let mut ops = Vec::with_capacity(existing.len());
        for row in &existing {
            if let Some(pk_val) = row.get(&pk_col.name) {
                let pk_bytes = encode_key_value(pk_val);
                let payload = encode_row_for_table(new_tbl, row)?;
                ops.push(BatchOp::Put {
                    table: data_tbl.clone(),
                    key: pk_bytes,
                    value: payload,
                });
            }
        }
        self.storage.apply_batch(&ops)
    }

    fn exec_drop_table(
        &self,
        session: &Session,
        name: &str,
        if_exists: bool,
    ) -> Result<QueryResult, HpqlError> {
        let removed_tbl = {
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            let db = cat.databases.get_mut(&session.database).ok_or_else(|| {
                HpqlError::Storage(format!("database `{}` does not exist", session.database))
            })?;
            let Some(t) = db.tables.remove(name) else {
                if if_exists {
                    return Ok(QueryResult::Message(format!(
                        "TABLE `{name}` did not exist"
                    )));
                }
                return Err(HpqlError::Storage(format!("table `{name}` does not exist")));
            };
            cat.save(self.storage.as_ref())?;
            t
        };
        self.purge_table_storage(&session.database, &removed_tbl)?;
        self.invalidate_table_cache(&session.database, Some(name));
        Ok(QueryResult::Message(format!("DROPPED TABLE `{name}`")))
    }

    // --- Deterministic Planner ---

    fn plan_access(
        table: &TableDef,
        alias: Option<&str>,
        filter: Option<&Expr>,
        near: Option<&hpql_lang::ast::NearClause>,
        allow_scan: bool,
        strict: bool,
        params: &Params,
    ) -> Result<AccessPlan, HpqlError> {
        if let Some(near_clause) = near {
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
            return Ok(AccessPlan::VectorSearch {
                index_name: vidx.name.clone(),
                column: vidx.column.clone(),
                metric: vidx.metric,
                limit: near_clause.limit,
            });
        }

        let pk_col = Self::pk_col(table)?;
        let eq_preds = filter.map_or_else(Vec::new, |f| {
            collect_eq_predicates(f, &table.name, alias, params)
        });
        let in_preds = filter.map_or_else(Vec::new, |f| {
            collect_in_predicates(f, &table.name, alias, params)
        });

        // 1. Primary key exact or IN-list lookup
        if let Some((_, val)) = eq_preds.iter().find(|(col, _)| col == &pk_col.name) {
            return Ok(AccessPlan::PkLookup {
                key_val: val.clone(),
            });
        }
        if let Some((_, vals)) = in_preds.iter().find(|(col, _)| col == &pk_col.name) {
            return Ok(AccessPlan::PkMultiLookup {
                key_vals: vals.clone(),
            });
        }

        // 2. Best secondary or unique index (multi-column composite prefix + trailing IN-list + selectivity scoring)
        if let Some(best) = select_best_index_plan(table, &eq_preds, &in_preds) {
            return Ok(best);
        }

        // 3. Explicit full scan or non-strict mode
        if allow_scan || !strict {
            return Ok(AccessPlan::FullScan);
        }

        let hint_col = eq_preds
            .first()
            .map_or_else(|| "<column>".to_owned(), |(c, _)| c.clone());
        Err(HpqlError::UnindexedQuery {
            table: table.name.clone(),
            hint: format!("add `INDEX idx_{hint_col} ({hint_col})` or use explicit `SCAN`"),
        })
    }

    fn exec_explain(
        &self,
        session: &Session,
        stmt: &Statement,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        match stmt {
            Statement::Get(q) => {
                let tbl = self.get_table(&session.database, &q.table)?;
                let plan = Self::plan_access(
                    &tbl,
                    q.alias.as_deref(),
                    q.filter.as_ref(),
                    q.near.as_ref(),
                    q.allow_scan,
                    session.strict_indexes,
                    params,
                )?;
                let plan_desc = match &plan {
                    AccessPlan::PkLookup { .. } => "PK_LOOKUP".to_owned(),
                    AccessPlan::PkMultiLookup { key_vals } => {
                        format!("PK_MULTI_LOOKUP (keys={})", key_vals.len())
                    }
                    AccessPlan::IndexScan {
                        index_name,
                        prefix_vals,
                        ..
                    } => {
                        format!("INDEX_SCAN USING {index_name} (cols={})", prefix_vals.len())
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
                    AccessPlan::VectorSearch {
                        index_name,
                        column,
                        metric,
                        limit,
                    } => {
                        format!("VECTOR_SEARCH {index_name}({column}, {metric:?}, limit={limit})")
                    }
                    AccessPlan::FullScan => "FULL_SCAN (explicit SCAN)".to_owned(),
                };
                let mut lines = vec![format!("ACCESS {}: {plan_desc}", tbl.name)];
                for j in &q.joins {
                    lines.push(format!("JOIN {:?} {}", j.kind, j.table));
                }
                for item in &q.select {
                    if let SelectItem::Nested(n) = item {
                        lines.push(format!("NESTED_FK {}", n.relation));
                    }
                }
                if q.for_update {
                    lines.push("LOCK FOR_UPDATE".to_owned());
                }
                Ok(QueryResult::Explain(lines.join("\n")))
            }
            _ => Ok(QueryResult::Explain(format!("DIRECT_EXEC {stmt:?}"))),
        }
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
        let tbl = self.get_table(db, table)?;
        self.scan_table_rows(db, &tbl)
    }

    /// Restores a full [`Catalog`] and all table rows atomically, rebuilding secondary & vector indexes.
    pub fn restore_snapshot(
        &self,
        catalog: Catalog,
        data: Vec<(String, String, Vec<RowMap>)>,
    ) -> Result<(usize, usize), HpqlError> {
        {
            let mut cat = self
                .catalog
                .write()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            *cat = catalog;
            cat.save(self.storage.as_ref())?;
        }
        if let Ok(mut cache) = self.table_cache.write() {
            cache.clear();
        }

        let mut restored_tables = 0usize;
        let mut restored_rows = 0usize;
        for (db_name, tbl_name, rows) in data {
            restored_tables += 1;
            if !rows.is_empty() {
                restored_rows += self.bulk_insert_rows(&db_name, &tbl_name, rows)?;
            }
        }
        self.rebuild_vector_indexes()?;
        Ok((restored_tables, restored_rows))
    }

    /// High-speed bulk insert committing a chunk of rows + secondary indexes in one atomic batch.
    pub fn bulk_insert_rows(
        &self,
        db: &str,
        table_name: &str,
        raw_rows: Vec<RowMap>,
    ) -> Result<usize, HpqlError> {
        if raw_rows.is_empty() {
            return Ok(0);
        }
        let tbl = self.get_table(db, table_name)?;
        let pk_col = Self::pk_col(&tbl)?;
        let indexes = Self::all_indexes(&tbl);
        let data_tbl = Self::data_table_name(db, &tbl.name);

        let mut ops = Vec::with_capacity(raw_rows.len() * (1 + indexes.len()));
        let mut count = 0usize;
        let mut max_auto_pk: Option<i64> = None;

        for mut incoming in raw_rows {
            if !incoming.contains_key(&pk_col.name) && pk_col.col_type == ColumnType::Uuid7 {
                incoming.insert(pk_col.name.clone(), Value::Uuid(Uuid::now_v7()));
            }
            let mut row = RowMap::new();
            for col in &tbl.columns {
                let raw_val = incoming.remove(&col.name).unwrap_or(Value::Null);
                let coerced = coerce_value(raw_val, &col.col_type, col.nullable, &col.name)?;
                row.insert(col.name.clone(), coerced);
            }
            let pk_val = row
                .get(&pk_col.name)
                .ok_or_else(|| HpqlError::Storage("missing primary key value".to_owned()))?;
            if pk_col.auto_increment {
                let numeric_pk = match pk_val {
                    Value::I64(n) => Some(*n),
                    Value::I32(n) => Some(i64::from(*n)),
                    _ => None,
                };
                if let Some(n) = numeric_pk {
                    max_auto_pk = Some(max_auto_pk.map_or(n, |cur| cur.max(n)));
                }
            }
            let pk_bytes = encode_key_value(pk_val);
            let payload = encode_row_for_table(&tbl, &row)?;

            ops.push(BatchOp::Put {
                table: data_tbl.clone(),
                key: pk_bytes.clone(),
                value: payload,
            });
            for idx in &indexes {
                ops.push(BatchOp::Put {
                    table: Self::idx_table_name(db, &tbl.name, &idx.name),
                    key: Self::encode_index_key(idx, &row, &pk_bytes),
                    value: pk_bytes.clone(),
                });
            }
            count += 1;
        }

        self.storage.apply_batch(&ops)?;
        if let Some(max_id) = max_auto_pk {
            let _ = self.next_sequence_val(db, &tbl.name, Some(max_id))?;
        }
        Ok(count)
    }

    fn scan_table_rows_window(
        &self,
        db: &str,
        table: &TableDef,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let pairs =
            self.storage
                .scan_window(&Self::data_table_name(db, &table.name), offset, limit)?;
        let now = now_micros();
        let mut rows = Vec::with_capacity(pairs.len());
        for (_, raw) in pairs {
            let map = decode_row_for_table(table, &raw)?;
            if !Self::is_expired(table, &map, now) {
                rows.push(map);
            }
        }
        Ok(rows)
    }

    fn scan_table_rows(&self, db: &str, table: &TableDef) -> Result<Vec<RowMap>, HpqlError> {
        let pairs = self
            .storage
            .scan_all(&Self::data_table_name(db, &table.name))?;
        let now = now_micros();
        let mut rows = Vec::with_capacity(pairs.len());
        for (_, raw) in pairs {
            let map = decode_row_for_table(table, &raw)?;
            if !Self::is_expired(table, &map, now) {
                rows.push(map);
            }
        }
        Ok(rows)
    }

    fn fetch_row_by_pk_bytes(
        &self,
        db: &str,
        table: &TableDef,
        pk_bytes: &[u8],
    ) -> Result<Option<RowMap>, HpqlError> {
        let Some(raw) = self
            .storage
            .get(&Self::data_table_name(db, &table.name), pk_bytes)?
        else {
            return Ok(None);
        };
        let map = decode_row_for_table(table, &raw)?;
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

    fn encode_index_key(idx: &IndexDef, row: &RowMap, pk_bytes: &[u8]) -> Vec<u8> {
        let mut key = Vec::new();
        for (col, _) in &idx.columns {
            let val = row.get(col).unwrap_or(&Value::Null);
            key.extend_from_slice(&encode_key_value(val));
            key.push(0x00);
        }
        key.extend_from_slice(pk_bytes);
        key
    }

    fn encode_index_prefix_vals(vals: &[Value]) -> Vec<u8> {
        let mut key = Vec::new();
        for val in vals {
            key.extend_from_slice(&encode_key_value(val));
            key.push(0x00);
        }
        key
    }

    // --- PUT (Insert / Upsert) ---

    fn exec_put(
        &self,
        session: &mut Session,
        q: &PutQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let tbl = self.get_table(&session.database, &q.table)?;
        let pk_col = Self::pk_col(&tbl)?;

        let mut incoming = RowMap::new();
        for (col_name, expr) in &q.fields {
            let val = eval_expr(expr, None, params)?;
            incoming.insert(col_name.clone(), val);
        }

        self.populate_auto_pk(&session.database, &tbl, pk_col, &mut incoming)?;

        // Validate and coerce all columns.
        let mut row = RowMap::new();
        for col in &tbl.columns {
            let raw_val = incoming.remove(&col.name).unwrap_or(Value::Null);
            let coerced = coerce_value(raw_val, &col.col_type, col.nullable, &col.name)?;
            row.insert(col.name.clone(), coerced);
        }

        // Enforce foreign key references (parent must exist).
        self.verify_foreign_keys(&session.database, &tbl, &row)?;

        let pk_val = row
            .get(&pk_col.name)
            .ok_or_else(|| HpqlError::Storage("missing primary key value".to_owned()))?
            .clone();
        let pk_bytes = encode_key_value(&pk_val);

        // Check PK / unique conflicts.
        let existing_pk = self.find_conflict_pk(&session.database, &tbl, &row, &pk_bytes)?;
        let (final_row, old_row, final_pk_bytes) = if let Some((conflict_pk, old)) = existing_pk {
            match &q.on_conflict {
                None => {
                    return Err(HpqlError::Storage(format!(
                        "unique or primary key conflict on table `{}`",
                        tbl.name
                    )));
                }
                Some(oc) => match &oc.action {
                    ConflictAction::Nothing => {
                        return Ok(QueryResult::Rows {
                            columns: Vec::new(),
                            rows: Vec::new(),
                            next_cursor: None,
                            affected: 0,
                            last_insert_id: None,
                        });
                    }
                    ConflictAction::Update(updates) => {
                        let merged =
                            self.apply_conflict_updates(&session.database, &tbl, &old, updates, params)?;
                        (merged, Some(old), conflict_pk)
                    }
                },
            }
        } else {
            (row, None, pk_bytes)
        };

        self.write_row_with_indexes(
            &session.database,
            &tbl,
            &final_pk_bytes,
            &final_row,
            old_row.as_ref(),
            session.tx_undo.as_mut(),
        )?;

        let last_insert_id = match final_row.get(&pk_col.name) {
            Some(Value::I64(n)) => Some(*n),
            Some(Value::I32(n)) => Some(i64::from(*n)),
            _ => None,
        };

        if q.returning.is_empty() {
            Ok(QueryResult::Rows {
                columns: Vec::new(),
                rows: Vec::new(),
                next_cursor: None,
                affected: 1,
                last_insert_id,
            })
        } else {
            let (cols, projected) = self.project_rows(
                session,
                &tbl,
                None,
                &[],
                &[final_row],
                &q.returning,
                params,
            )?;
            Ok(QueryResult::Rows {
                columns: cols,
                rows: projected,
                next_cursor: None,
                affected: 1,
                last_insert_id,
            })
        }
    }

    fn apply_conflict_updates(
        &self,
        db: &str,
        tbl: &TableDef,
        old: &RowMap,
        updates: &[(String, Expr)],
        params: &Params,
    ) -> Result<RowMap, HpqlError> {
        let mut merged = old.clone();
        for (col_name, expr) in updates {
            let val = eval_expr(expr, Some(&merged), params)?;
            let col_def = tbl
                .columns
                .iter()
                .find(|c| &c.name == col_name)
                .ok_or_else(|| HpqlError::Storage(format!("unknown column `{col_name}`")))?;
            let coerced = coerce_value(val, &col_def.col_type, col_def.nullable, &col_def.name)?;
            merged.insert(col_name.clone(), coerced);
        }
        self.verify_foreign_keys(db, tbl, &merged)?;
        Ok(merged)
    }

    fn populate_auto_pk(
        &self,
        db: &str,
        tbl: &TableDef,
        pk_col: &ColumnDef,
        incoming: &mut RowMap,
    ) -> Result<(), HpqlError> {
        if !incoming.contains_key(&pk_col.name) {
            if pk_col.col_type == ColumnType::Uuid7 {
                incoming.insert(pk_col.name.clone(), Value::Uuid(Uuid::now_v7()));
            } else if pk_col.auto_increment {
                let next_id = self.next_sequence_val(db, &tbl.name, None)?;
                incoming.insert(pk_col.name.clone(), Value::I64(next_id));
            }
        } else if pk_col.auto_increment
            && let Some(Value::I64(explicit_id)) = incoming.get(&pk_col.name)
        {
            let _ = self.next_sequence_val(db, &tbl.name, Some(*explicit_id))?;
        }
        Ok(())
    }

    fn next_sequence_val(
        &self,
        db: &str,
        table: &str,
        advance_to: Option<i64>,
    ) -> Result<i64, HpqlError> {
        let mut cat = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
        let db_meta = cat
            .databases
            .get_mut(db)
            .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
        let entry = db_meta.sequences.entry(table.to_owned()).or_insert(0);
        let assigned = if let Some(explicit) = advance_to {
            if explicit > *entry {
                *entry = explicit;
            }
            explicit
        } else {
            *entry += 1;
            *entry
        };
        cat.save(self.storage.as_ref())?;
        Ok(assigned)
    }

    fn verify_foreign_keys(
        &self,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
    ) -> Result<(), HpqlError> {
        for col in &tbl.columns {
            if let Some(fk) = &col.foreign_key
                && let Some(val) = row.get(&col.name)
                && !matches!(val, Value::Null)
            {
                let parent_tbl = self.get_table(db, &fk.target_table)?;
                let parent_pk = Self::pk_col(&parent_tbl)?;
                let exists = if parent_pk.name == fk.target_column {
                    self.fetch_row_by_pk_bytes(db, &parent_tbl, &encode_key_value(val))?
                        .is_some()
                } else {
                    self.scan_table_rows(db, &parent_tbl)?
                        .iter()
                        .any(|r| r.get(&fk.target_column).is_some_and(|pv| values_equal(pv, val)))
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

    fn find_conflict_pk(
        &self,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
        pk_bytes: &[u8],
    ) -> Result<Option<(Vec<u8>, RowMap)>, HpqlError> {
        if let Some(existing) = self.fetch_row_by_pk_bytes(db, tbl, pk_bytes)? {
            return Ok(Some((pk_bytes.to_vec(), existing)));
        }
        for idx in Self::all_indexes(tbl).into_iter().filter(|i| i.unique) {
            if let Some((lead_col, _)) = idx.columns.first()
                && let Some(val) = row.get(lead_col)
                && !matches!(val, Value::Null)
            {
                let prefix = Self::encode_index_prefix_vals(std::slice::from_ref(val));
                let hits = self
                    .storage
                    .scan_prefix(&Self::idx_table_name(db, &tbl.name, &idx.name), &prefix)?;
                for (_, existing_pk) in hits {
                    if let Some(existing_row) = self.fetch_row_by_pk_bytes(db, tbl, &existing_pk)? {
                        let all_match = idx.columns.iter().all(|(c, _)| {
                            matches!(
                                (row.get(c), existing_row.get(c)),
                                (Some(a), Some(b)) if values_equal(a, b)
                            )
                        });
                        if all_match {
                            return Ok(Some((existing_pk, existing_row)));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    fn write_row_with_indexes(
        &self,
        db: &str,
        tbl: &TableDef,
        pk_bytes: &[u8],
        new_row: &RowMap,
        old_row: Option<&RowMap>,
        tx_undo: Option<&mut Vec<BatchOp>>,
    ) -> Result<(), HpqlError> {
        let mut ops = Vec::new();
        let indexes = Self::all_indexes(tbl);

        let payload = encode_row_for_table(tbl, new_row)?;
        ops.push(BatchOp::Put {
            table: Self::data_table_name(db, &tbl.name),
            key: pk_bytes.to_vec(),
            value: payload,
        });

        // Only mutate secondary indexes whose encoded key actually changed (cuts UPDATE
        // write amplification and encrypted page churn by 4-5x on multi-index tables).
        let mut changed_indexes: Vec<(String, Option<Vec<u8>>, Vec<u8>)> = Vec::new();
        for idx in &indexes {
            let new_key = Self::encode_index_key(idx, new_row, pk_bytes);
            let old_key = old_row.map(|old| Self::encode_index_key(idx, old, pk_bytes));
            if old_key.as_ref() == Some(&new_key) {
                continue;
            }
            let idx_tbl = Self::idx_table_name(db, &tbl.name, &idx.name);
            if let Some(ref ok) = old_key {
                ops.push(BatchOp::Delete {
                    table: idx_tbl.clone(),
                    key: ok.clone(),
                });
            }
            ops.push(BatchOp::Put {
                table: idx_tbl.clone(),
                key: new_key.clone(),
                value: pk_bytes.to_vec(),
            });
            changed_indexes.push((idx_tbl, old_key, new_key));
        }

        if let Some(undo) = tx_undo {
            // Record inverse operations (replayed in reverse order on ROLLBACK).
            for (idx_tbl, _, new_key) in &changed_indexes {
                undo.push(BatchOp::Delete {
                    table: idx_tbl.clone(),
                    key: new_key.clone(),
                });
            }
            if let Some(old) = old_row {
                let old_payload = encode_row_for_table(tbl, old)?;
                undo.push(BatchOp::Put {
                    table: Self::data_table_name(db, &tbl.name),
                    key: pk_bytes.to_vec(),
                    value: old_payload,
                });
                for (idx_tbl, old_key, _) in &changed_indexes {
                    if let Some(ok) = old_key {
                        undo.push(BatchOp::Put {
                            table: idx_tbl.clone(),
                            key: ok.clone(),
                            value: pk_bytes.to_vec(),
                        });
                    }
                }
            } else {
                undo.push(BatchOp::Delete {
                    table: Self::data_table_name(db, &tbl.name),
                    key: pk_bytes.to_vec(),
                });
            }
        }

        self.storage.apply_batch(&ops)?;

        // Sync native vector indexes.
        for vidx in &tbl.vector_indexes {
            if let Some(Value::VecF32(vec)) = new_row.get(&vidx.column) {
                let guard = self
                    .vectors
                    .read()
                    .map_err(|_| HpqlError::Storage("vector map lock poisoned".to_owned()))?;
                if let Some(index) =
                    guard.get(&(db.to_owned(), tbl.name.clone(), vidx.column.clone()))
                {
                    index.upsert(pk_bytes, vec)?;
                }
            }
        }
        Ok(())
    }

    // --- GET (CRUD, Joins, Nested FK, Vector NEAR, GROUP BY) ---

    fn exec_get(
        &self,
        session: &Session,
        q: &GetQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        self.exec_get_with_outer(session, q, None, params)
    }

    fn exec_get_with_outer(
        &self,
        session: &Session,
        q: &GetQuery,
        outer_row: Option<&RowMap>,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let tbl = self.get_table(&session.database, &q.table)?;
        let plan = Self::plan_access(
            &tbl,
            q.alias.as_deref(),
            q.filter.as_ref(),
            q.near.as_ref(),
            q.allow_scan || outer_row.is_some(),
            session.strict_indexes && outer_row.is_none(),
            params,
        )?;

        let full_scan_window =
            compute_full_scan_window(q, &tbl, &plan, outer_row.is_some());
        let mut rows = if let Some((off, lim)) = full_scan_window {
            self.scan_table_rows_window(&session.database, &tbl, off, lim)?
        } else {
            let index_limit = if outer_row.is_some() {
                None
            } else {
                compute_index_limit_pushdown(q, &tbl, &plan)
            };
            self.fetch_candidates(
                &session.database,
                &tbl,
                &plan,
                q.near.as_ref(),
                index_limit,
                params,
            )?
        };

        // Qualify base table columns when an alias, JOIN, or subquery is present.
        let need_table_qual = !q.joins.is_empty()
            || q.filter.as_ref().is_some_and(expr_has_subquery)
            || outer_row.is_some();
        if q.alias.is_some() || need_table_qual {
            qualify_base_rows(&mut rows, &tbl.name, q.alias.as_deref(), outer_row);
        }

        // Execute indexed INNER / LEFT JOINs (physical tables or derived subqueries).
        for join in &q.joins {
            rows = self.apply_join(session, &rows, join, params)?;
        }

        // Apply WHERE predicate (including EXISTS and IN (GET ...)).
        if let Some(filter) = &q.filter {
            let mut filtered = Vec::with_capacity(rows.len());
            for row in rows {
                if self.eval_filter(session, &tbl, filter, &row, params)? {
                    filtered.push(row);
                }
            }
            rows = filtered;
        }

        // Handle GROUP BY / aggregate-only SELECT.
        if !q.group_by.is_empty() || has_aggregates(&q.select) {
            return Self::exec_grouped(&rows, q, params);
        }

        // Sort ORDER BY (supports columns and arbitrary expressions like `CASE WHEN`).
        if !q.order_by.is_empty() {
            rows.sort_by(|a, b| {
                for item in &q.order_by {
                    let va = eval_expr(&item.expr, Some(a), params).unwrap_or(Value::Null);
                    let vb = eval_expr(&item.expr, Some(b), params).unwrap_or(Value::Null);
                    let ord = compare_values(&va, &vb);
                    let ord = match item.order {
                        SortOrder::Asc => ord,
                        SortOrder::Desc => ord.reverse(),
                    };
                    if ord != std::cmp::Ordering::Equal {
                        return ord;
                    }
                }
                std::cmp::Ordering::Equal
            });
        }

        // Acquire pessimistic exclusive row locks when `FOR UPDATE` is requested.
        let pk_name = &Self::pk_col(&tbl)?.name;
        if q.for_update {
            rows = self.acquire_for_update_locks(session, &tbl, pk_name, &rows)?;
        }

        let next_cursor =
            paginate_rows(&mut rows, pk_name, q, params, full_scan_window.is_some());

        let (columns, mut projected) = self.project_rows(
            session,
            &tbl,
            q.alias.as_deref(),
            &q.joins,
            &rows,
            &q.select,
            params,
        )?;
        if q.distinct {
            let mut deduped: Vec<Row> = Vec::with_capacity(projected.len());
            for row in projected {
                if !deduped.contains(&row) {
                    deduped.push(row);
                }
            }
            projected = deduped;
        }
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
    ) -> Result<Vec<RowMap>, HpqlError> {
        let mut locked_pks = Vec::with_capacity(rows.len());
        for r in rows {
            if let Some(pk_val) = r.get(pk_name) {
                let pk_bytes = encode_key_value(pk_val);
                self.locks
                    .lock_row(session.id, &session.database, &tbl.name, &pk_bytes)?;
                locked_pks.push(pk_bytes);
            }
        }
        let mut refreshed = Vec::with_capacity(locked_pks.len());
        for pk_bytes in &locked_pks {
            if let Some(fresh) = self.fetch_row_by_pk_bytes(&session.database, tbl, pk_bytes)? {
                refreshed.push(fresh);
            }
        }
        if session.tx_undo.is_none() {
            self.locks.release_all(session.id);
        }
        Ok(refreshed)
    }

    fn fetch_candidates(
        &self,
        db: &str,
        tbl: &TableDef,
        plan: &AccessPlan,
        near: Option<&hpql_lang::ast::NearClause>,
        index_limit: Option<usize>,
        params: &Params,
    ) -> Result<Vec<RowMap>, HpqlError> {
        match plan {
            AccessPlan::PkLookup { key_val } => {
                let pk_col = Self::pk_col(tbl)?;
                let coerced =
                    coerce_value(key_val.clone(), &pk_col.col_type, false, &pk_col.name)?;
                let pk_bytes = encode_key_value(&coerced);
                Ok(self
                    .fetch_row_by_pk_bytes(db, tbl, &pk_bytes)?
                    .into_iter()
                    .collect())
            }
            AccessPlan::PkMultiLookup { key_vals } => {
                let pk_col = Self::pk_col(tbl)?;
                let mut keys = Vec::with_capacity(key_vals.len());
                for kv in key_vals {
                    if let Ok(coerced) =
                        coerce_value(kv.clone(), &pk_col.col_type, false, &pk_col.name)
                    {
                        keys.push(encode_key_value(&coerced));
                    }
                }
                let raw_rows = self
                    .storage
                    .get_many(&Self::data_table_name(db, &tbl.name), &keys)?;
                decode_live_rows(tbl, &raw_rows)
            }
            AccessPlan::IndexScan {
                index_name,
                prefix_vals,
                ..
            } => {
                let prefix = Self::encode_index_prefix_vals(prefix_vals);
                let raw_rows = self.storage.scan_index_lookup(
                    &Self::idx_table_name(db, &tbl.name, index_name),
                    &Self::data_table_name(db, &tbl.name),
                    &prefix,
                    index_limit,
                )?;
                decode_live_rows(tbl, &raw_rows)
            }
            AccessPlan::IndexMultiScan {
                index_name,
                prefixes,
            } => {
                let encoded: Vec<Vec<u8>> = prefixes
                    .iter()
                    .map(|vals| Self::encode_index_prefix_vals(vals))
                    .collect();
                let raw_rows = self.storage.scan_index_multi_lookup(
                    &Self::idx_table_name(db, &tbl.name, index_name),
                    &Self::data_table_name(db, &tbl.name),
                    &encoded,
                )?;
                decode_live_rows(tbl, &raw_rows)
            }
            AccessPlan::VectorSearch { column, limit, .. } => {
                let near_clause = near.ok_or_else(|| {
                    HpqlError::Storage("missing NEAR clause for vector search".to_owned())
                })?;
                let Value::VecF32(qvec) = eval_expr(&near_clause.query_vec, None, params)? else {
                    return Err(HpqlError::TypeMismatch {
                        expected: "vec<f32, N>".to_owned(),
                        actual: "non-vector".to_owned(),
                    });
                };
                let index = {
                    let guard = self
                        .vectors
                        .read()
                        .map_err(|_| HpqlError::Storage("vector map lock poisoned".to_owned()))?;
                    guard
                        .get(&(db.to_owned(), tbl.name.clone(), column.clone()))
                        .cloned()
                        .ok_or_else(|| {
                            HpqlError::Storage(format!("vector index on `{column}` not loaded"))
                        })?
                };
                // Fetch extra candidates to allow hybrid relational WHERE filtering.
                let hits = index.search(&qvec, (*limit).saturating_mul(4).max(*limit))?;
                let mut rows = Vec::with_capacity(hits.len());
                for (pk_bytes, dist) in hits {
                    if let Some(mut row) = self.fetch_row_by_pk_bytes(db, tbl, &pk_bytes)? {
                        row.insert("_distance".to_owned(), Value::F64(f64::from(dist)));
                        rows.push(row);
                    }
                }
                Ok(rows)
            }
            AccessPlan::FullScan => self.scan_table_rows(db, tbl),
        }
    }

    fn load_join_right_rows(
        &self,
        session: &Session,
        join: &hpql_lang::ast::JoinClause,
        params: &Params,
    ) -> Result<(Vec<String>, Vec<RowMap>), HpqlError> {
        if let Some(sub) = &join.subquery {
            let QueryResult::Rows { columns, rows, .. } =
                self.exec_get_with_outer(session, sub, None, params)?
            else {
                return Ok((Vec::new(), Vec::new()));
            };
            let maps = rows
                .into_iter()
                .map(|r| {
                    let mut m = RowMap::new();
                    for (c, v) in columns.iter().zip(r.values) {
                        m.insert(c.clone(), v);
                    }
                    m
                })
                .collect();
            Ok((columns, maps))
        } else {
            let right_tbl = self.get_table(&session.database, &join.table)?;
            let cols = right_tbl.columns.iter().map(|c| c.name.clone()).collect();
            let r = self.scan_table_rows(&session.database, &right_tbl)?;
            Ok((cols, r))
        }
    }

    fn apply_join(
        &self,
        session: &Session,
        left_rows: &[RowMap],
        join: &hpql_lang::ast::JoinClause,
        params: &Params,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let (right_cols, right_rows) = self.load_join_right_rows(session, join, params)?;
        let right_prefix = join.alias.as_deref().unwrap_or(&join.table);

        // Fast O(N + M) hash join when `ON` contains an equijoin between a left and right column.
        if let Some((left_col, right_col)) = extract_equijoin_cols(&join.on, right_prefix, &join.table) {
            let mut hash_map: HashMap<Vec<u8>, Vec<&RowMap>> =
                HashMap::with_capacity(right_rows.len());
            for rrow in &right_rows {
                if let Some(rv) = rrow.get(&right_col.name)
                    && !matches!(rv, Value::Null)
                {
                    hash_map
                        .entry(encode_key_value(rv))
                        .or_default()
                        .push(rrow);
                }
            }

            let mut out = Vec::with_capacity(left_rows.len());
            for lrow in left_rows {
                let lv = resolve_col(&left_col, Some(lrow));
                let mut matched = false;
                if !matches!(lv, Value::Null)
                    && let Some(bucket) = hash_map.get(&encode_key_value(&lv))
                {
                    for rrow in bucket {
                        let mut combined = lrow.clone();
                        for (k, v) in *rrow {
                            combined.insert(format!("{right_prefix}.{k}"), v.clone());
                            combined.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                        if is_truthy(&eval_expr(&join.on, Some(&combined), params)?) {
                            matched = true;
                            out.push(combined);
                        }
                    }
                }
                if !matched && join.kind == JoinKind::Left {
                    let mut combined = lrow.clone();
                    for col_name in &right_cols {
                        combined.insert(format!("{right_prefix}.{col_name}"), Value::Null);
                    }
                    out.push(combined);
                }
            }
            return Ok(out);
        }

        let mut out = Vec::new();
        for lrow in left_rows {
            let mut matched = false;
            for rrow in &right_rows {
                let mut combined = lrow.clone();
                for (k, v) in rrow {
                    combined.insert(format!("{right_prefix}.{k}"), v.clone());
                    combined.entry(k.clone()).or_insert_with(|| v.clone());
                }
                if is_truthy(&eval_expr(&join.on, Some(&combined), params)?) {
                    matched = true;
                    out.push(combined);
                }
            }
            if !matched && join.kind == JoinKind::Left {
                let mut combined = lrow.clone();
                for col_name in &right_cols {
                    combined.insert(format!("{right_prefix}.{col_name}"), Value::Null);
                }
                out.push(combined);
            }
        }
        Ok(out)
    }

    fn eval_filter(
        &self,
        session: &Session,
        tbl: &TableDef,
        expr: &Expr,
        row: &RowMap,
        params: &Params,
    ) -> Result<bool, HpqlError> {
        let db = &session.database;
        match expr {
            Expr::Binary {
                left,
                op: BinOp::And,
                right,
            } => Ok(self.eval_filter(session, tbl, left, row, params)?
                && self.eval_filter(session, tbl, right, row, params)?),
            Expr::Binary {
                left,
                op: BinOp::Or,
                right,
            } => Ok(self.eval_filter(session, tbl, left, row, params)?
                || self.eval_filter(session, tbl, right, row, params)?),
            Expr::Not(inner) => Ok(!self.eval_filter(session, tbl, inner, row, params)?),
            Expr::Exists { relation, filter } => {
                let child_rows = self.resolve_fk_children(db, tbl, row, relation)?;
                for child in &child_rows {
                    let ok = match filter {
                        Some(f) => is_truthy(&eval_expr(f, Some(child), params)?),
                        None => true,
                    };
                    if ok {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Expr::InSubquery {
                expr: lhs_expr,
                subquery,
                negated,
            } => {
                let lhs = self.eval_expr_with_subquery(session, lhs_expr, row, params)?;
                let QueryResult::Rows { rows: sub_rows, .. } =
                    self.exec_get_with_outer(session, subquery, Some(row), params)?
                else {
                    return Ok(*negated);
                };
                let matched = sub_rows
                    .iter()
                    .any(|r| r.values.first().is_some_and(|v| values_equal(&lhs, v)));
                Ok(if *negated { !matched } else { matched })
            }
            Expr::ExistsSubquery { subquery, negated } => {
                let QueryResult::Rows { rows: sub_rows, .. } =
                    self.exec_get_with_outer(session, subquery, Some(row), params)?
                else {
                    return Ok(*negated);
                };
                let exists = !sub_rows.is_empty();
                Ok(if *negated { !exists } else { exists })
            }
            Expr::Binary { left, op, right }
                if expr_has_subquery(left) || expr_has_subquery(right) =>
            {
                let l = self.eval_expr_with_subquery(session, left, row, params)?;
                let r = self.eval_expr_with_subquery(session, right, row, params)?;
                Ok(match op {
                    BinOp::Eq => values_equal(&l, &r),
                    BinOp::NotEq => !values_equal(&l, &r),
                    BinOp::Lt => compare_values(&l, &r) == std::cmp::Ordering::Less,
                    BinOp::LtEq => compare_values(&l, &r) != std::cmp::Ordering::Greater,
                    BinOp::Gt => compare_values(&l, &r) == std::cmp::Ordering::Greater,
                    BinOp::GtEq => compare_values(&l, &r) != std::cmp::Ordering::Less,
                    _ => false,
                })
            }
            _ => Ok(is_truthy(&eval_expr(expr, Some(row), params)?)),
        }
    }

    fn eval_expr_with_subquery(
        &self,
        session: &Session,
        expr: &Expr,
        row: &RowMap,
        params: &Params,
    ) -> Result<Value, HpqlError> {
        if let Expr::ScalarSubquery(sub) = expr {
            let QueryResult::Rows { rows, .. } =
                self.exec_get_with_outer(session, sub, Some(row), params)?
            else {
                return Ok(Value::Null);
            };
            return Ok(rows
                .first()
                .and_then(|r| r.values.first())
                .cloned()
                .unwrap_or(Value::Null));
        }
        eval_expr(expr, Some(row), params)
    }

    fn resolve_fk_children(
        &self,
        db: &str,
        parent_tbl: &TableDef,
        parent_row: &RowMap,
        relation: &str,
    ) -> Result<Vec<RowMap>, HpqlError> {
        // Case 1: `relation` is a child table that has an FK pointing to `parent_tbl`.
        if let Ok(child_tbl) = self.get_table(db, relation) {
            if let Some(fk_col) = child_tbl.columns.iter().find(|c| {
                c.foreign_key
                    .as_ref()
                    .is_some_and(|fk| fk.target_table == parent_tbl.name)
            }) && let Some(fk) = &fk_col.foreign_key
                && let Some(parent_val) = parent_row.get(&fk.target_column)
            {
                let rows = self.scan_table_rows(db, &child_tbl)?;
                return Ok(rows
                    .into_iter()
                    .filter(|r| r.get(&fk_col.name).is_some_and(|v| values_equal(v, parent_val)))
                    .collect());
            }
        }

        // Case 2: `parent_tbl` has a column with FK pointing to `relation` (singular or table name).
        if let Some(fk_col) = parent_tbl.columns.iter().find(|c| {
            c.foreign_key.as_ref().is_some_and(|fk| {
                fk.target_table == relation
                    || c.name == format!("{relation}_id")
                    || fk.target_table == format!("{relation}s")
            })
        }) && let Some(fk) = &fk_col.foreign_key
            && let Some(fk_val) = parent_row.get(&fk_col.name)
            && !matches!(fk_val, Value::Null)
        {
            let target_tbl = self.get_table(db, &fk.target_table)?;
            let pk_bytes = encode_key_value(fk_val);
            return Ok(self
                .fetch_row_by_pk_bytes(db, &target_tbl, &pk_bytes)?
                .into_iter()
                .collect());
        }

        Err(HpqlError::Storage(format!(
            "cannot resolve foreign key relation `{relation}` from table `{}`",
            parent_tbl.name
        )))
    }

    fn resolve_nested_table(&self, db: &str, parent_tbl: &TableDef, relation: &str) -> Result<Arc<TableDef>, HpqlError> {
        if let Ok(t) = self.get_table(db, relation) {
            return Ok(t);
        }
        if let Some(fk_col) = parent_tbl.columns.iter().find(|c| {
            c.foreign_key.as_ref().is_some_and(|fk| {
                c.name == format!("{relation}_id") || fk.target_table == format!("{relation}s")
            })
        }) && let Some(fk) = &fk_col.foreign_key
        {
            return self.get_table(db, &fk.target_table);
        }
        Err(HpqlError::Storage(format!(
            "unknown nested relation `{relation}`"
        )))
    }

    #[allow(clippy::too_many_arguments)]
    fn project_rows(
        &self,
        session: &Session,
        tbl: &TableDef,
        alias: Option<&str>,
        joins: &[hpql_lang::ast::JoinClause],
        rows: &[RowMap],
        select: &[SelectItem],
        params: &Params,
    ) -> Result<(Vec<String>, Vec<Row>), HpqlError> {
        let mut joined_tables: Vec<(String, Arc<TableDef>)> = Vec::with_capacity(joins.len());
        for j in joins {
            if j.subquery.is_some() {
                continue;
            }
            let jt = self.get_table(&session.database, &j.table)?;
            let qual = j.alias.clone().unwrap_or_else(|| j.table.clone());
            joined_tables.push((qual, jt));
        }

        let base_qual = alias.unwrap_or(&tbl.name);
        let columns = select_column_names(tbl, base_qual, &joined_tables, select);
        let mut out_rows = Vec::with_capacity(rows.len());

        for r in rows {
            let mut vals = Vec::with_capacity(columns.len());
            for item in select {
                match item {
                    SelectItem::Star => {
                        for col in &tbl.columns {
                            let v = r
                                .get(&format!("{base_qual}.{}", col.name))
                                .or_else(|| r.get(&col.name))
                                .cloned()
                                .unwrap_or(Value::Null);
                            vals.push(v);
                        }
                        for (jqual, jtbl) in &joined_tables {
                            for col in &jtbl.columns {
                                let v = r
                                    .get(&format!("{jqual}.{}", col.name))
                                    .cloned()
                                    .unwrap_or(Value::Null);
                                vals.push(v);
                            }
                        }
                    }
                    SelectItem::TableStar(qual) => {
                        if let Some((_, jtbl)) = joined_tables
                            .iter()
                            .find(|(jq, jt)| jq == qual || jt.name == *qual)
                        {
                            for col in &jtbl.columns {
                                let v = r
                                    .get(&format!("{qual}.{}", col.name))
                                    .or_else(|| r.get(&format!("{}.{}", jtbl.name, col.name)))
                                    .cloned()
                                    .unwrap_or(Value::Null);
                                vals.push(v);
                            }
                        } else {
                            for col in &tbl.columns {
                                let v = r
                                    .get(&format!("{qual}.{}", col.name))
                                    .or_else(|| r.get(&col.name))
                                    .cloned()
                                    .unwrap_or(Value::Null);
                                vals.push(v);
                            }
                        }
                    }
                    SelectItem::Expr { expr, .. } => {
                        vals.push(eval_expr(expr, Some(r), params)?);
                    }
                    SelectItem::Nested(nested) => {
                        let nested_rows = self.exec_nested(session, tbl, r, nested, params)?;
                        vals.push(Value::NestedRows(nested_rows));
                    }
                }
            }
            out_rows.push(Row { values: vals });
        }

        Ok((columns, out_rows))
    }

    fn exec_nested(
        &self,
        session: &Session,
        parent_tbl: &TableDef,
        parent_row: &RowMap,
        nested: &NestedSelect,
        params: &Params,
    ) -> Result<Vec<Row>, HpqlError> {
        let child_tbl = self.resolve_nested_table(&session.database, parent_tbl, &nested.relation)?;
        let mut children =
            self.resolve_fk_children(&session.database, parent_tbl, parent_row, &nested.relation)?;

        if let Some(filter) = &nested.filter {
            children.retain(|c| {
                eval_expr(filter, Some(c), params).is_ok_and(|v| is_truthy(&v))
            });
        }
        if !nested.order_by.is_empty() {
            children.sort_by(|a, b| {
                for item in &nested.order_by {
                    let ord = compare_values(
                        &eval_expr(&item.expr, Some(a), params).unwrap_or(Value::Null),
                        &eval_expr(&item.expr, Some(b), params).unwrap_or(Value::Null),
                    );
                    let ord = match item.order {
                        SortOrder::Asc => ord,
                        SortOrder::Desc => ord.reverse(),
                    };
                    if ord != std::cmp::Ordering::Equal {
                        return ord;
                    }
                }
                std::cmp::Ordering::Equal
            });
        }
        if let Some(limit) = nested.limit {
            children.truncate(limit);
        }

        let (_, projected) =
            self.project_rows(session, &child_tbl, None, &[], &children, &nested.items, params)?;
        Ok(projected)
    }

    fn exec_grouped(
        rows: &[RowMap],
        q: &GetQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let mut groups: Vec<(Vec<Value>, Vec<&RowMap>)> = Vec::new();
        for r in rows {
            let key: Vec<Value> = q
                .group_by
                .iter()
                .map(|c| resolve_col(c, Some(r)))
                .collect();
            if let Some((_, bucket)) = groups.iter_mut().find(|(k, _)| k == &key) {
                bucket.push(r);
            } else {
                groups.push((key, vec![r]));
            }
        }
        if groups.is_empty() && q.group_by.is_empty() {
            groups.push((Vec::new(), Vec::new()));
        }

        let columns: Vec<String> = q
            .select
            .iter()
            .enumerate()
            .map(|(idx, item)| match item {
                SelectItem::Expr {
                    alias: Some(a), ..
                } => a.clone(),
                SelectItem::Expr {
                    expr: Expr::Col(c), ..
                } => c.name.clone(),
                SelectItem::Expr {
                    expr: Expr::FuncCall { name, .. },
                    ..
                } => name.to_ascii_lowercase(),
                _ => format!("col_{idx}"),
            })
            .collect();

        let mut out_rows = Vec::with_capacity(groups.len());
        for (_, bucket) in groups {
            if let Some(having_expr) = &q.having
                && !eval_having_expr(having_expr, &bucket, params)?
            {
                continue;
            }
            let mut vals = Vec::with_capacity(q.select.len());
            for item in &q.select {
                if let SelectItem::Expr { expr, .. } = item {
                    vals.push(eval_aggregate_expr(expr, &bucket, params)?);
                } else {
                    vals.push(Value::Null);
                }
            }
            out_rows.push(Row { values: vals });
        }
        if let Some(limit) = q.limit {
            out_rows.truncate(limit);
        }

        Ok(QueryResult::Rows {
            columns,
            rows: out_rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    // --- UPDATE ---

    fn exec_update(
        &self,
        session: &mut Session,
        q: &UpdateQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let tbl = self.get_table(&session.database, &q.table)?;
        let pk_col = Self::pk_col(&tbl)?;
        let plan = Self::plan_access(
            &tbl,
            None,
            Some(&q.filter),
            None,
            q.allow_scan,
            session.strict_indexes,
            params,
        )?;
        let candidates = self.fetch_candidates(&session.database, &tbl, &plan, None, None, params)?;

        let mut updated_rows = Vec::new();
        for old in candidates {
            if !self.eval_filter(session, &tbl, &q.filter, &old, params)? {
                continue;
            }
            let pk_bytes = encode_key_value(
                old.get(&pk_col.name)
                    .ok_or_else(|| HpqlError::Storage("missing primary key".to_owned()))?,
            );
            self.locks
                .lock_row(session.id, &session.database, &tbl.name, &pk_bytes)?;
            let fresh_old = self
                .fetch_row_by_pk_bytes(&session.database, &tbl, &pk_bytes)?
                .unwrap_or(old);
            let mut new_row = fresh_old.clone();
            for (col_name, expr) in &q.assignments {
                let col_def = tbl
                    .columns
                    .iter()
                    .find(|c| &c.name == col_name)
                    .ok_or_else(|| HpqlError::Storage(format!("unknown column `{col_name}`")))?;
                let val = eval_expr(expr, Some(&new_row), params)?;
                let coerced = coerce_value(val, &col_def.col_type, col_def.nullable, &col_def.name)?;
                new_row.insert(col_name.clone(), coerced);
            }
            self.verify_foreign_keys(&session.database, &tbl, &new_row)?;
            self.write_row_with_indexes(
                &session.database,
                &tbl,
                &pk_bytes,
                &new_row,
                Some(&fresh_old),
                session.tx_undo.as_mut(),
            )?;
            if session.tx_undo.is_none() {
                self.locks.release_all(session.id);
            }
            updated_rows.push(new_row);
        }

        let affected = u64::try_from(updated_rows.len()).unwrap_or(0);
        if q.returning.is_empty() {
            Ok(QueryResult::Rows {
                columns: Vec::new(),
                rows: Vec::new(),
                next_cursor: None,
                affected,
                last_insert_id: None,
            })
        } else {
            let (columns, projected) = self.project_rows(
                session,
                &tbl,
                None,
                &[],
                &updated_rows,
                &q.returning,
                params,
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

    // --- DELETE (with FK RESTRICT / CASCADE / SET NULL) ---

    fn exec_delete(
        &self,
        session: &mut Session,
        q: &DeleteQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let tbl = self.get_table(&session.database, &q.table)?;
        let plan = Self::plan_access(
            &tbl,
            None,
            Some(&q.filter),
            None,
            q.allow_scan,
            session.strict_indexes,
            params,
        )?;
        let candidates = self.fetch_candidates(&session.database, &tbl, &plan, None, None, params)?;

        let mut deleted = Vec::new();
        for row in candidates {
            if !self.eval_filter(session, &tbl, &q.filter, &row, params)? {
                continue;
            }
            self.delete_row_with_fk(&session.database, &tbl, &row, session.tx_undo.as_mut())?;
            deleted.push(row);
        }

        let affected = u64::try_from(deleted.len()).unwrap_or(0);
        if q.returning.is_empty() {
            Ok(QueryResult::Rows {
                columns: Vec::new(),
                rows: Vec::new(),
                next_cursor: None,
                affected,
                last_insert_id: None,
            })
        } else {
            let (columns, projected) =
                self.project_rows(session, &tbl, None, &[], &deleted, &q.returning, params)?;
            Ok(QueryResult::Rows {
                columns,
                rows: projected,
                next_cursor: None,
                affected,
                last_insert_id: None,
            })
        }
    }

    fn delete_row_with_fk(
        &self,
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
        mut tx_undo: Option<&mut Vec<BatchOp>>,
    ) -> Result<(), HpqlError> {
        // Inspect all tables in `db` for incoming FKs referencing `tbl`.
        let all_tables: Vec<TableDef> = {
            let cat = self
                .catalog
                .read()
                .map_err(|_| HpqlError::Storage("catalog lock poisoned".to_owned()))?;
            cat.databases
                .get(db)
                .map(|d| d.tables.values().cloned().collect())
                .unwrap_or_default()
        };

        for child_tbl in &all_tables {
            for col in &child_tbl.columns {
                let Some(fk) = &col.foreign_key else {
                    continue;
                };
                if fk.target_table != tbl.name {
                    continue;
                }
                let Some(parent_val) = row.get(&fk.target_column) else {
                    continue;
                };
                let matching_children: Vec<RowMap> = self
                    .scan_table_rows(db, child_tbl)?
                    .into_iter()
                    .filter(|r| r.get(&col.name).is_some_and(|v| values_equal(v, parent_val)))
                    .collect();
                if matching_children.is_empty() {
                    continue;
                }
                match fk.on_delete {
                    FkAction::Restrict => {
                        return Err(HpqlError::Storage(format!(
                            "foreign key RESTRICT violation: `{}.{}` references `{}`",
                            child_tbl.name, col.name, tbl.name
                        )));
                    }
                    FkAction::Cascade => {
                        for child in &matching_children {
                            self.delete_row_with_fk(db, child_tbl, child, tx_undo.as_deref_mut())?;
                        }
                    }
                    FkAction::SetNull => {
                        let child_pk = Self::pk_col(child_tbl)?;
                        for child in &matching_children {
                            let mut updated = child.clone();
                            updated.insert(col.name.clone(), Value::Null);
                            let child_pk_bytes = encode_key_value(
                                child.get(&child_pk.name).unwrap_or(&Value::Null),
                            );
                            self.write_row_with_indexes(
                                db,
                                child_tbl,
                                &child_pk_bytes,
                                &updated,
                                Some(child),
                                tx_undo.as_deref_mut(),
                            )?;
                        }
                    }
                    _ => {}
                }
            }
        }

        // Remove primary row + secondary indexes + vector indexes.
        let pk_col = Self::pk_col(tbl)?;
        let pk_bytes = encode_key_value(row.get(&pk_col.name).unwrap_or(&Value::Null));
        let mut ops = vec![BatchOp::Delete {
            table: Self::data_table_name(db, &tbl.name),
            key: pk_bytes.clone(),
        }];
        for idx in Self::all_indexes(tbl) {
            ops.push(BatchOp::Delete {
                table: Self::idx_table_name(db, &tbl.name, &idx.name),
                key: Self::encode_index_key(&idx, row, &pk_bytes),
            });
        }
        if let Some(undo) = tx_undo {
            Self::record_delete_undo(db, tbl, row, &pk_bytes, undo)?;
        }
        self.storage.apply_batch(&ops)?;

        for vidx in &tbl.vector_indexes {
            let guard = self
                .vectors
                .read()
                .map_err(|_| HpqlError::Storage("vector map lock poisoned".to_owned()))?;
            if let Some(index) = guard.get(&(db.to_owned(), tbl.name.clone(), vidx.column.clone()))
            {
                index.remove(&pk_bytes)?;
            }
        }
        Ok(())
    }

    fn record_delete_undo(
        db: &str,
        tbl: &TableDef,
        row: &RowMap,
        pk_bytes: &[u8],
        undo: &mut Vec<BatchOp>,
    ) -> Result<(), HpqlError> {
        let old_payload = encode_row_for_table(tbl, row)?;
        undo.push(BatchOp::Put {
            table: Self::data_table_name(db, &tbl.name),
            key: pk_bytes.to_vec(),
            value: old_payload,
        });
        for idx in Self::all_indexes(tbl) {
            undo.push(BatchOp::Put {
                table: Self::idx_table_name(db, &tbl.name, &idx.name),
                key: Self::encode_index_key(&idx, row, pk_bytes),
                value: pk_bytes.to_vec(),
            });
        }
        Ok(())
    }
}

const ROW_CODEC_RAW: u8 = 0x00;
const ROW_CODEC_LZ4: u8 = 0x01;
const ROW_CODEC_POS_RAW: u8 = 0x02;
const ROW_CODEC_POS_LZ4: u8 = 0x03;
const LZ4_MIN_ROW_BYTES: usize = 256;

/// Encodes a row positionally in `tbl.columns` order (omitting repeated column-name
/// strings from disk) and applies transparent pure-Rust LZ4 compression when `>= 256` bytes.
pub(crate) fn encode_row_for_table(tbl: &TableDef, row: &RowMap) -> Result<Vec<u8>, HpqlError> {
    let values: Vec<&Value> = tbl
        .columns
        .iter()
        .map(|col| row.get(&col.name).unwrap_or(&Value::Null))
        .collect();
    let raw = postcard::to_allocvec(&values)
        .map_err(|e| HpqlError::Storage(format!("positional row encoding failed: {e}")))?;
    if raw.len() >= LZ4_MIN_ROW_BYTES {
        let compressed = lz4_flex::compress_prepend_size(&raw);
        if compressed.len() < raw.len() {
            let mut out = Vec::with_capacity(1 + compressed.len());
            out.push(ROW_CODEC_POS_LZ4);
            out.extend_from_slice(&compressed);
            return Ok(out);
        }
    }
    let mut out = Vec::with_capacity(1 + raw.len());
    out.push(ROW_CODEC_POS_RAW);
    out.extend_from_slice(&raw);
    Ok(out)
}

/// Decodes a row stored with either the positional codec (`0x02`/`0x03`) or legacy
/// map codecs (`0x00`/`0x01`/untagged `postcard` `RowMap`).
pub(crate) fn decode_row_for_table(tbl: &TableDef, bytes: &[u8]) -> Result<RowMap, HpqlError> {
    if let Some((&tag, rest)) = bytes.split_first() {
        match tag {
            ROW_CODEC_POS_RAW => {
                let vals: Vec<Value> = postcard::from_bytes(rest).map_err(|e| {
                    HpqlError::Storage(format!("positional row decode failed: {e}"))
                })?;
                return Ok(hydrate_positional_row(tbl, vals));
            }
            ROW_CODEC_POS_LZ4 => {
                let plain = lz4_flex::decompress_size_prepended(rest).map_err(|e| {
                    HpqlError::Storage(format!("lz4 positional row decompression failed: {e}"))
                })?;
                let vals: Vec<Value> = postcard::from_bytes(&plain).map_err(|e| {
                    HpqlError::Storage(format!("lz4 positional row decode failed: {e}"))
                })?;
                return Ok(hydrate_positional_row(tbl, vals));
            }
            _ => {}
        }
    }
    decode_row_payload(bytes)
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
                let plain = lz4_flex::decompress_size_prepended(rest)
                    .map_err(|e| HpqlError::Storage(format!("lz4 row decompression failed: {e}")))?;
                return postcard::from_bytes(&plain)
                    .map_err(|e| HpqlError::Storage(format!("corrupt lz4 row payload: {e}")));
            }
            _ => {}
        }
    }
    postcard::from_bytes(bytes)
        .map_err(|e| HpqlError::Storage(format!("corrupt binary row payload: {e}")))
}

fn paginate_rows(
    rows: &mut Vec<RowMap>,
    pk_name: &str,
    q: &GetQuery,
    params: &Params,
    offset_applied: bool,
) -> Option<String> {
    if let Some(cursor_key) = &q.after {
        let cursor_val = params
            .get(cursor_key)
            .cloned()
            .unwrap_or_else(|| Value::Str(cursor_key.clone()));
        if let Some(pos) = rows
            .iter()
            .position(|r| r.get(pk_name).is_some_and(|v| values_equal(v, &cursor_val)))
        {
            *rows = rows.split_off(pos + 1);
        }
    }
    if !offset_applied
        && let Some(off) = q.offset
    {
        if off >= rows.len() {
            rows.clear();
        } else {
            *rows = rows.split_off(off);
        }
    }
    let effective_limit = q.limit.or_else(|| q.near.as_ref().map(|n| n.limit));
    if let Some(limit) = effective_limit
        && rows.len() > limit
    {
        rows.truncate(limit);
        return rows.last().and_then(|r| r.get(pk_name)).map(|last_pk| match last_pk {
            Value::Uuid(u) => u.to_string(),
            Value::Str(s) => s.clone(),
            Value::I64(n) => n.to_string(),
            other => format!("{other:?}"),
        });
    }
    None
}

fn host_matches(pattern: &str, client_host: &str) -> bool {
    if pattern == "%" || pattern == client_host {
        return true;
    }
    if pattern == "localhost" && matches!(client_host, "127.0.0.1" | "::1" | "unix") {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('%') {
        return client_host.starts_with(prefix);
    }
    false
}

fn qualifier_matches_table(qual: Option<&str>, table_name: &str, alias: Option<&str>) -> bool {
    match qual {
        None => true,
        Some(q) => q == table_name || alias == Some(q),
    }
}

fn collect_eq_predicates(
    expr: &Expr,
    table_name: &str,
    alias: Option<&str>,
    params: &Params,
) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            out.extend(collect_eq_predicates(left, table_name, alias, params));
            out.extend(collect_eq_predicates(right, table_name, alias, params));
        }
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => {
            if let Expr::Col(col) = left.as_ref()
                && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
                && let Ok(val) = eval_expr(right, None, params)
            {
                out.push((col.name.clone(), val));
            } else if let Expr::Col(col) = right.as_ref()
                && qualifier_matches_table(col.qualifier.as_deref(), table_name, alias)
                && let Ok(val) = eval_expr(left, None, params)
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
    base_qual: &str,
    joined_tables: &[(String, Arc<TableDef>)],
    select: &[SelectItem],
) -> Vec<String> {
    let mut cols = Vec::new();
    for (i, item) in select.iter().enumerate() {
        match item {
            SelectItem::Star => {
                for c in &tbl.columns {
                    cols.push(c.name.clone());
                }
                for (_, jtbl) in joined_tables {
                    for c in &jtbl.columns {
                        cols.push(c.name.clone());
                    }
                }
            }
            SelectItem::TableStar(qual) => {
                if let Some((_, jtbl)) = joined_tables
                    .iter()
                    .find(|(jq, jt)| jq == qual || jt.name == *qual)
                {
                    for c in &jtbl.columns {
                        cols.push(c.name.clone());
                    }
                } else {
                    let _ = base_qual;
                    for c in &tbl.columns {
                        cols.push(c.name.clone());
                    }
                }
            }
            SelectItem::Expr {
                alias: Some(a), ..
            } => cols.push(a.clone()),
            SelectItem::Expr {
                expr: Expr::Col(ColRef { name, .. }),
                ..
            } => cols.push(name.clone()),
            SelectItem::Expr { .. } => cols.push(format!("col_{i}")),
            SelectItem::Nested(n) => cols.push(n.relation.clone()),
        }
    }
    cols
}

fn has_aggregates(select: &[SelectItem]) -> bool {
    select.iter().any(|item| {
        matches!(
            item,
            SelectItem::Expr {
                expr: Expr::FuncCall { name, .. },
                ..
            } if matches!(
                name.to_ascii_uppercase().as_str(),
                "COUNT" | "SUM" | "AVG" | "MIN" | "MAX"
            )
        )
    })
}

fn eval_having_expr(
    expr: &Expr,
    bucket: &[&RowMap],
    params: &Params,
) -> Result<bool, HpqlError> {
    match expr {
        Expr::Binary { left, op, right } => {
            if *op == BinOp::And {
                return Ok(eval_having_expr(left, bucket, params)?
                    && eval_having_expr(right, bucket, params)?);
            }
            if *op == BinOp::Or {
                return Ok(eval_having_expr(left, bucket, params)?
                    || eval_having_expr(right, bucket, params)?);
            }
            let l = eval_aggregate_expr(left, bucket, params)?;
            let r = eval_aggregate_expr(right, bucket, params)?;
            Ok(match op {
                BinOp::Eq => values_equal(&l, &r),
                BinOp::NotEq => !values_equal(&l, &r),
                BinOp::Lt => compare_values(&l, &r) == std::cmp::Ordering::Less,
                BinOp::LtEq => compare_values(&l, &r) != std::cmp::Ordering::Greater,
                BinOp::Gt => compare_values(&l, &r) == std::cmp::Ordering::Greater,
                BinOp::GtEq => compare_values(&l, &r) != std::cmp::Ordering::Less,
                _ => false,
            })
        }
        _ => Ok(is_truthy(&eval_aggregate_expr(expr, bucket, params)?)),
    }
}

fn eval_aggregate_expr(
    expr: &Expr,
    bucket: &[&RowMap],
    params: &Params,
) -> Result<Value, HpqlError> {
    match expr {
        Expr::Col(c) => Ok(bucket
            .first()
            .map_or(Value::Null, |r| resolve_col(c, Some(r)))),
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => match name.to_ascii_uppercase().as_str() {
            "COUNT" => eval_count_aggregate(*distinct, args, bucket, params),
            "SUM" | "AVG" => eval_sum_avg_aggregate(name, *distinct, args, bucket, params),
            "MIN" | "MAX" => {
                let arg = args.first().ok_or_else(|| HpqlError::Syntax {
                    offset: 0,
                    message: format!("{name}() expects 1 argument"),
                })?;
                let mut best: Option<Value> = None;
                for r in bucket {
                    let v = eval_expr(arg, Some(r), params)?;
                    if matches!(v, Value::Null) {
                        continue;
                    }
                    best = Some(match best {
                        None => v,
                        Some(curr) => {
                            let ord = compare_values(&v, &curr);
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
            _ => {
                let first = bucket.first().copied();
                eval_expr(expr, first, params)
            }
        },
        _ => {
            let first = bucket.first().copied();
            eval_expr(expr, first, params)
        }
    }
}

fn eval_count_aggregate(
    distinct: bool,
    args: &[Expr],
    bucket: &[&RowMap],
    params: &Params,
) -> Result<Value, HpqlError> {
    let Some(arg) = args.first() else {
        return Ok(Value::I64(i64::try_from(bucket.len()).unwrap_or(0)));
    };
    if !distinct && matches!(arg, Expr::Str(s) if s == "*") {
        return Ok(Value::I64(i64::try_from(bucket.len()).unwrap_or(0)));
    }
    if distinct {
        let mut seen = std::collections::HashSet::with_capacity(bucket.len());
        for r in bucket {
            let v = eval_expr(arg, Some(r), params)?;
            if !matches!(v, Value::Null) {
                seen.insert(encode_key_value(&v));
            }
        }
        return Ok(Value::I64(i64::try_from(seen.len()).unwrap_or(0)));
    }
    let mut count = 0_i64;
    for r in bucket {
        if !matches!(eval_expr(arg, Some(r), params)?, Value::Null) {
            count += 1;
        }
    }
    Ok(Value::I64(count))
}

fn eval_sum_avg_aggregate(
    name: &str,
    distinct: bool,
    args: &[Expr],
    bucket: &[&RowMap],
    params: &Params,
) -> Result<Value, HpqlError> {
    let arg = args.first().ok_or_else(|| HpqlError::Syntax {
        offset: 0,
        message: format!("{name}() expects 1 argument"),
    })?;
    let mut seen = distinct.then(|| std::collections::HashSet::with_capacity(bucket.len()));
    let mut sum = 0.0_f64;
    let mut count = 0_u64;
    for r in bucket {
        let val = eval_expr(arg, Some(r), params)?;
        if matches!(val, Value::Null) {
            continue;
        }
        if let Some(ref mut set) = seen
            && !set.insert(encode_key_value(&val))
        {
            continue;
        }
        match val {
            Value::I32(v) => {
                sum += f64::from(v);
                count += 1;
            }
            #[allow(clippy::cast_precision_loss)]
            Value::I64(v) => {
                sum += v as f64;
                count += 1;
            }
            Value::F64(v) => {
                sum += v;
                count += 1;
            }
            _ => {}
        }
    }
    if name.eq_ignore_ascii_case("AVG") {
        if count == 0 {
            Ok(Value::Null)
        } else {
            #[allow(clippy::cast_precision_loss)]
            let avg = sum / (count as f64);
            Ok(Value::F64(avg))
        }
    } else {
        Ok(Value::F64(sum))
    }
}

/// Returns `(offset, limit + 1)` when a plain full-table scan can push `LIMIT`/`OFFSET`
/// directly into `RedbStorage::scan_window` without decoding skipped rows.
fn compute_full_scan_window(
    q: &GetQuery,
    tbl: &TableDef,
    plan: &AccessPlan,
    has_outer: bool,
) -> Option<(usize, usize)> {
    if has_outer
        || !matches!(plan, AccessPlan::FullScan)
        || q.filter.is_some()
        || !q.joins.is_empty()
        || !q.order_by.is_empty()
        || !q.group_by.is_empty()
        || has_aggregates(&q.select)
        || q.distinct
        || q.after.is_some()
        || tbl.ttl_column.is_some()
    {
        return None;
    }
    q.limit
        .map(|lim| (q.offset.unwrap_or(0), lim.saturating_add(1)))
}

/// Returns a safe early-stop row limit to push into `scan_index_lookup` when the
/// query is a single-table equality lookup on the leading indexed column with no
/// post-scan reordering, deduplication, joins, TTL filtering, or extra predicates.
fn compute_index_limit_pushdown(q: &GetQuery, tbl: &TableDef, plan: &AccessPlan) -> Option<usize> {
    let AccessPlan::IndexScan { index_col, .. } = plan else {
        return None;
    };
    let limit = q.limit?;
    if !q.joins.is_empty()
        || !q.order_by.is_empty()
        || !q.group_by.is_empty()
        || has_aggregates(&q.select)
        || q.distinct
        || q.after.is_some()
        || tbl.ttl_column.is_some()
    {
        return None;
    }
    let filter = q.filter.as_ref()?;
    if is_single_eq_on_col(filter, index_col) {
        Some(q.offset.unwrap_or(0).saturating_add(limit).saturating_add(1))
    } else {
        None
    }
}

fn is_single_eq_on_col(expr: &Expr, col_name: &str) -> bool {
    let Expr::Binary {
        left,
        op: BinOp::Eq,
        right,
    } = expr
    else {
        return false;
    };
    matches!(left.as_ref(), Expr::Col(c) if c.name == col_name)
        || matches!(right.as_ref(), Expr::Col(c) if c.name == col_name)
}

fn format_col_type(ty: &ColumnType) -> String {
    match ty {
        ColumnType::Bool => "bool".to_owned(),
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

fn qualify_base_rows(
    rows: &mut [RowMap],
    table_name: &str,
    alias: Option<&str>,
    outer_row: Option<&RowMap>,
) {
    for r in rows {
        let base_entries: Vec<(String, Value)> = r
            .iter()
            .filter(|(k, _)| !k.contains('.'))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (k, v) in &base_entries {
            r.entry(format!("{table_name}.{k}"))
                .or_insert_with(|| v.clone());
            if let Some(a) = alias {
                r.entry(format!("{a}.{k}")).or_insert_with(|| v.clone());
            }
        }
        if let Some(outer) = outer_row {
            for (ok, ov) in outer {
                if ok.contains('.') {
                    r.entry(ok.clone()).or_insert_with(|| ov.clone());
                }
            }
        }
    }
}

fn expr_has_subquery(expr: &Expr) -> bool {
    match expr {
        Expr::ScalarSubquery(_) | Expr::ExistsSubquery { .. } | Expr::InSubquery { .. } => true,
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } => expr_has_subquery(inner),
        Expr::Binary { left, right, .. } => expr_has_subquery(left) || expr_has_subquery(right),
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
    let now = now_micros();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        let map = decode_row_for_table(tbl, raw)?;
        if !Engine::is_expired(tbl, &map, now) {
            rows.push(map);
        }
    }
    Ok(rows)
}

fn collect_in_predicates(
    expr: &Expr,
    table_name: &str,
    alias: Option<&str>,
    params: &Params,
) -> Vec<(String, Vec<Value>)> {
    let mut out = Vec::new();
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            out.extend(collect_in_predicates(left, table_name, alias, params));
            out.extend(collect_in_predicates(right, table_name, alias, params));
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
                    if let Ok(v) = eval_expr(item, None, params) {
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

fn coerce_for_table_col(table: &TableDef, col_name: &str, val: &Value) -> Value {
    if let Some(col) = table.columns.iter().find(|c| c.name == col_name)
        && let Ok(coerced) = coerce_value(val.clone(), &col.col_type, col.nullable, &col.name)
    {
        return coerced;
    }
    val.clone()
}

fn select_best_index_plan(
    table: &TableDef,
    eq_preds: &[(String, Value)],
    in_preds: &[(String, Vec<Value>)],
) -> Option<AccessPlan> {
    let mut best: Option<(i32, AccessPlan)> = None;

    for idx in Engine::all_indexes(table) {
        let mut eq_prefix: Vec<Value> = Vec::new();
        let mut matched_cols: Vec<&str> = Vec::new();
        let mut trailing_in: Option<(&str, &Vec<Value>)> = None;

        for (col_name, _) in &idx.columns {
            if let Some((_, val)) = eq_preds.iter().find(|(c, _)| c == col_name) {
                eq_prefix.push(coerce_for_table_col(table, col_name, val));
                matched_cols.push(col_name.as_str());
            } else if let Some((_, vals)) = in_preds.iter().find(|(c, _)| c == col_name) {
                trailing_in = Some((col_name.as_str(), vals));
                matched_cols.push(col_name.as_str());
                break;
            } else {
                break;
            }
        }

        if matched_cols.is_empty() {
            continue;
        }

        let col_count = i32::try_from(matched_cols.len()).unwrap_or(1);
        let mut score = col_count * 100;
        if idx.unique && matched_cols.len() == idx.columns.len() {
            score += 50;
        }
        for col_name in &matched_cols {
            score += column_selectivity_bonus(col_name);
        }
        if trailing_in.is_some() {
            score -= 10;
        }

        let plan = if let Some((in_col, vals)) = trailing_in {
            let prefixes = vals
                .iter()
                .map(|v| {
                    let mut p = eq_prefix.clone();
                    p.push(coerce_for_table_col(table, in_col, v));
                    p
                })
                .collect();
            AccessPlan::IndexMultiScan {
                index_name: idx.name,
                prefixes,
            }
        } else {
            AccessPlan::IndexScan {
                index_name: idx.name,
                index_col: idx.columns[0].0.clone(),
                prefix_vals: eq_prefix,
            }
        };

        if best.as_ref().is_none_or(|(best_score, _)| score > *best_score) {
            best = Some((score, plan));
        }
    }

    best.map(|(_, plan)| plan)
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

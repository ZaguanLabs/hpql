//! `SQLite`-SQL compatibility execution layer for [`Database`], [`EmbeddedTx`], and
//! [`OwnedEmbeddedTx`].
//!
//! Translates `SQLite` DDL, DML, `SELECT`, `PRAGMA`, `VACUUM`, `sqlite_schema` /
//! `sqlite_master`, and `FTS5` virtual table queries once at [`Database::prepare_sql`] time
//! and reuses HPQL's native [`PreparedStatement`] + `CompiledGet` fast paths.

use std::fmt::Write as _;
use std::sync::atomic::Ordering;

use hpql_core::{
    ColumnType, FulltextTokenizer, HpqlError, Row, SortOrder, TableDef, TriggerEvent, Value,
};
use hpql_engine::{FtsSearchOptions, Session};
use hpql_lang::sqlite::{
    Fts5Command, PragmaTableSpec, SessionScalarKind, SqlitePlan, split_sqlite_statements,
    translate_sqlite_with_schema,
};

use crate::{
    Database, EmbeddedTx, ExecOutcome, OwnedEmbeddedTx, Params, PreparedStatement, Rows,
    StorageDurability, map_query_result,
};

/// Pre-translated and pre-compiled `SQLite`-SQL statement created by [`Database::prepare_sql`].
///
/// Reuses HPQL's [`PreparedStatement`] and zero-`RowMap` `CompiledGet` fast paths so repeated
/// executions pay zero SQL translation or parsing overhead.
#[derive(Debug)]
pub struct PreparedSql {
    plan: SqlitePlan,
    prepared: Option<PreparedStatement>,
}

impl PreparedSql {
    /// Returns `true` when this prepared `SQLite` query executes on HPQL's covering-index fast path.
    #[must_use]
    pub fn uses_covering_index(&self) -> bool {
        self.prepared
            .as_ref()
            .is_some_and(PreparedStatement::uses_covering_index)
    }

    /// Returns `true` when this prepared `SQLite` query executes on HPQL's index-count fast path.
    #[must_use]
    pub fn uses_index_count(&self) -> bool {
        self.prepared
            .as_ref()
            .is_some_and(PreparedStatement::uses_index_count)
    }

    /// Returns the underlying translated [`SqlitePlan`].
    #[must_use]
    pub const fn plan(&self) -> &SqlitePlan {
        &self.plan
    }
}

fn single_row_outcome(col: &str, val: Value) -> ExecOutcome {
    ExecOutcome::Rows(Rows::new(
        vec![col.to_owned()],
        vec![Row { values: vec![val] }],
        None,
        0,
        None,
    ))
}

fn empty_rows_outcome() -> ExecOutcome {
    ExecOutcome::Rows(Rows::new(Vec::new(), Vec::new(), None, 0, None))
}

fn explain_plan_to_sqlite_rows(plan: &str) -> ExecOutcome {
    let cols = vec![
        "id".to_owned(),
        "parent".to_owned(),
        "notused".to_owned(),
        "detail".to_owned(),
    ];
    let mut rows: Vec<Row> = plan
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .enumerate()
        .map(|(idx, line)| Row {
            values: vec![
                Value::I64(i64::try_from(idx + 1).unwrap_or(1)),
                Value::I64(0),
                Value::I64(0),
                Value::Str(line.to_owned()),
            ],
        })
        .collect();
    if rows.is_empty() {
        rows.push(Row {
            values: vec![
                Value::I64(1),
                Value::I64(0),
                Value::I64(0),
                Value::Str(plan.trim().to_owned()),
            ],
        });
    }
    ExecOutcome::Rows(Rows::new(cols, rows, None, 0, None))
}

/// Normalizes an [`ExecOutcome`] for `SQLite`-SQL callers:
/// - converts `Value::Bool` to integer `0` / `1` and `Value::Json` to `Value::Str`
/// - converts `ExecOutcome::Explain` into `SQLite`-shaped `{ id, parent, notused, detail }` rows
fn normalize_sqlite_outcome(outcome: ExecOutcome) -> ExecOutcome {
    match outcome {
        ExecOutcome::Rows(mut rows) => {
            rows.normalize_sqlite_values();
            ExecOutcome::Rows(rows)
        }
        ExecOutcome::Explain(plan) => explain_plan_to_sqlite_rows(&plan),
        other @ ExecOutcome::Message(_) => other,
    }
}

fn sqlite_type_name(ct: &ColumnType) -> &'static str {
    match ct {
        ColumnType::I16
        | ColumnType::U32
        | ColumnType::I32
        | ColumnType::I64
        | ColumnType::Bool => "INTEGER",
        ColumnType::F64 | ColumnType::Decimal { .. } => "REAL",
        ColumnType::Bytes | ColumnType::Blob | ColumnType::VarBinary(_) => "BLOB",
        _ => "TEXT",
    }
}

fn format_sqlite_table_sql(tbl: &TableDef) -> String {
    if tbl.fulltext_indexes.len() == 1 && tbl.fulltext_indexes[0].name == "idx_fts5" {
        let fidx = &tbl.fulltext_indexes[0];
        let cols: Vec<&str> = fidx.columns.iter().map(|(c, _)| c.as_str()).collect();
        let tok = match fidx.tokenizer {
            FulltextTokenizer::Trigram => ", tokenize='trigram'",
            FulltextTokenizer::UnicodeCjk => ", tokenize='unicode61'",
            _ => "",
        };
        return format!(
            "CREATE VIRTUAL TABLE {} USING fts5({}{tok})",
            tbl.name,
            cols.join(", ")
        );
    }
    let cols: Vec<String> = tbl
        .columns
        .iter()
        .filter(|c| !c.hidden)
        .map(|c| {
            let mut s = format!("{} {}", c.name, sqlite_type_name(&c.col_type));
            if c.primary_key && !tbl.is_composite_pk() {
                s.push_str(" PRIMARY KEY");
            }
            if !c.nullable && !c.primary_key {
                s.push_str(" NOT NULL");
            }
            if let Some(def) = &c.default_value {
                let _ = write!(s, " DEFAULT {}", def.literal());
            }
            s
        })
        .collect();
    format!("CREATE TABLE {} ({})", tbl.name, cols.join(", "))
}

fn format_sqlite_index_sql(tbl: &TableDef, idx: &hpql_core::IndexDef) -> String {
    let uq = if idx.unique { "UNIQUE " } else { "" };
    let cols: Vec<String> = idx
        .columns
        .iter()
        .enumerate()
        .map(|(i, (c, ord))| {
            let key = idx.key_expr_at(i).unwrap_or(c.as_str());
            match ord {
                SortOrder::Asc => key.to_owned(),
                SortOrder::Desc => format!("{key} DESC"),
            }
        })
        .collect();
    let where_part = idx
        .where_sql
        .as_deref()
        .map(|w| format!(" WHERE {w}"))
        .unwrap_or_default();
    format!(
        "CREATE {uq}INDEX {} ON {} ({}){where_part}",
        idx.name,
        tbl.name,
        cols.join(", ")
    )
}

fn format_sqlite_trigger_sql(tbl: &TableDef, tr: &hpql_core::TriggerDef) -> String {
    let ev = match &tr.event {
        TriggerEvent::Delete => "DELETE".to_owned(),
        TriggerEvent::Update { columns: None } => "UPDATE".to_owned(),
        TriggerEvent::Update {
            columns: Some(cols),
        } => format!("UPDATE OF {}", cols.join(", ")),
        _ => "INSERT".to_owned(),
    };
    let when_part = tr
        .when_expr
        .as_deref()
        .map(|w| format!(" WHEN {w}"))
        .unwrap_or_default();
    let timing = match tr.timing {
        hpql_core::TriggerTiming::Before => "BEFORE",
        _ => "AFTER",
    };
    format!(
        "CREATE TRIGGER {} {timing} {ev} ON {} FOR EACH ROW{when_part} BEGIN {}; END",
        tr.name,
        tbl.name,
        tr.body_statements.join("; ")
    )
}

fn eval_fts_query_expr(expr: &str, params: &Params) -> Result<String, HpqlError> {
    let trimmed = expr.trim();
    if let Some(pname) = trimmed.strip_prefix('$') {
        let val = params.get(pname).ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: format!("unbound FTS MATCH parameter `${pname}`"),
        })?;
        match val {
            Value::Str(s) => Ok(s.clone()),
            other => Err(HpqlError::TypeMismatch {
                expected: "str".to_owned(),
                actual: format!("{other:?}"),
            }),
        }
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        if let Ok(hpql_lang::ast::Expr::Str(s)) = hpql_lang::parse_expr(trimmed) {
            Ok(s)
        } else {
            Ok(trimmed[1..trimmed.len() - 1].replace("''", "'"))
        }
    } else {
        Ok(trimmed.to_owned())
    }
}

impl Database {
    fn table_column_names(&self, table: &str) -> Option<Vec<String>> {
        let cat = self.engine().ok()?.catalog_snapshot().ok()?;
        let db = cat.databases.get(&self.default_db)?;
        let tbl = db.tables.get(table)?;
        Some(
            tbl.columns
                .iter()
                .filter(|c| !c.hidden && !c.is_generated())
                .map(|c| c.name.clone())
                .collect(),
        )
    }

    fn new_sqlite_session(&self) -> Session {
        let mut session = self.new_session();
        session.strict_indexes = false;
        session.sqlite_mode = true;
        session
    }

    pub(crate) fn sync_sqlite_session(&self, session: &Session) {
        self.last_changes
            .store(session.last_changes, Ordering::Relaxed);
        self.total_changes
            .store(session.total_changes, Ordering::Relaxed);
        if let Some(id) = session.last_insert_rowid {
            self.last_insert_rowid.store(id, Ordering::Relaxed);
        }
    }

    /// Translates and pre-compiles a `SQLite` SQL statement into a reusable [`PreparedSql`].
    ///
    /// Translation and parsing occur once; repeated executions reuse HPQL's `CompiledGet`
    /// fast paths when applicable.
    pub fn prepare_sql(&self, sql: &str) -> Result<PreparedSql, HpqlError> {
        let plan = translate_sqlite_with_schema(sql, |tbl| self.table_column_names(tbl))?;
        let prepared = match &plan {
            SqlitePlan::Hpql(hpql) => Some(self.prepare(hpql)?),
            _ => None,
        };
        Ok(PreparedSql { plan, prepared })
    }

    /// Executes a single `SQLite` SQL statement with bound `$params` (using `"1"`, `"2"`, ... for `?`).
    pub fn execute_sql(&self, sql: &str, params: &Params) -> Result<ExecOutcome, HpqlError> {
        let prep = self.prepare_sql(sql)?;
        self.execute_prepared_sql(&prep, params)
    }

    /// Executes a `SQLite` SQL query and returns its [`Rows`].
    pub fn query_sql(&self, sql: &str, params: &Params) -> Result<Rows, HpqlError> {
        self.execute_sql(sql, params)?.into_rows()
    }

    /// Executes a multi-statement `SQLite` SQL script (DDL migrations, triggers, seed data) in order.
    ///
    /// Statements share a single session so `BEGIN` / `SAVEPOINT` / `ROLLBACK TO` / `COMMIT`
    /// and `PRAGMA` settings work transactionally across the script. If any statement fails,
    /// any open transaction is rolled back automatically.
    pub fn execute_sql_batch(&self, script: &str) -> Result<usize, HpqlError> {
        let stmts = split_sqlite_statements(script)?;
        let empty = Params::new();
        let engine = self.engine()?;
        let mut sess = self.new_sqlite_session();
        let mut executed = 0usize;
        for raw in stmts {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let cat = engine.session_catalog_snapshot(&sess)?;
            let db_name = sess.database.clone();
            let plan = translate_sqlite_with_schema(trimmed, |tbl| {
                cat.databases
                    .get(&db_name)
                    .and_then(|d| d.tables.get(tbl))
                    .map(|t| {
                        t.columns
                            .iter()
                            .filter(|c| !c.hidden && !c.is_generated())
                            .map(|c| c.name.clone())
                            .collect()
                    })
            })?;
            let _ = self.exec_sqlite_plan(&plan, &empty, Some(&mut sess))?;
            executed += 1;
        }
        if sess.in_transaction() {
            let _ = engine.rollback_tx_session(&mut sess);
            return Err(HpqlError::TransactionState(
                "execute_sql_batch ended with an uncommitted transaction",
            ));
        }
        self.sync_sqlite_session(&sess);
        Ok(executed)
    }

    /// Executes a pre-translated [`PreparedSql`] statement with bound parameters.
    pub fn execute_prepared_sql(
        &self,
        prepared: &PreparedSql,
        params: &Params,
    ) -> Result<ExecOutcome, HpqlError> {
        if let Some(ps) = &prepared.prepared {
            let engine = self.engine()?;
            if let Some(compiled) = &ps.compiled
                && compiled.database() == self.default_db
                && let Some((columns, rows, next_cursor)) =
                    engine.execute_compiled_get_fast_sqlite(compiled, params)?
            {
                let mut out_rows = Rows::new_shared(columns, rows, next_cursor, 0, None);
                out_rows.normalize_sqlite_values();
                return Ok(ExecOutcome::Rows(out_rows));
            }
            let mut session = self.new_sqlite_session();
            let res = engine.execute(&mut session, &ps.stmt, params)?;
            self.sync_sqlite_session(&session);
            return Ok(normalize_sqlite_outcome(map_query_result(res)));
        }
        self.exec_sqlite_plan(&prepared.plan, params, None)
            .map(normalize_sqlite_outcome)
    }

    /// Executes a pre-translated [`PreparedSql`] query and returns its [`Rows`].
    pub fn query_prepared_sql(
        &self,
        prepared: &PreparedSql,
        params: &Params,
    ) -> Result<Rows, HpqlError> {
        self.execute_prepared_sql(prepared, params)?.into_rows()
    }

    /// Executes a pre-translated [`PreparedSql`] query using a borrowed `(name, value)` slice,
    /// avoiding `HashMap` allocation on hot compiled `SELECT` queries.
    pub fn query_prepared_sql_args(
        &self,
        prepared: &PreparedSql,
        args: &[(&str, Value)],
    ) -> Result<Rows, HpqlError> {
        if let Some(ps) = &prepared.prepared
            && let Some(compiled) = &ps.compiled
            && compiled.database() == self.default_db
            && let Some((columns, rows, next_cursor)) = self
                .engine()?
                .execute_compiled_get_fast_sqlite(compiled, args)?
        {
            let mut out_rows = Rows::new_shared(columns, rows, next_cursor, 0, None);
            out_rows.normalize_sqlite_values();
            return Ok(out_rows);
        }
        let mut map = Params::with_capacity(args.len());
        for (k, v) in args {
            map.insert((*k).to_owned(), v.clone());
        }
        self.query_prepared_sql(prepared, &map)
    }

    /// Executes a pre-translated [`PreparedSql`] query with a single borrowed parameter.
    pub fn query_prepared_sql_1(
        &self,
        prepared: &PreparedSql,
        name: &str,
        value: &Value,
    ) -> Result<Rows, HpqlError> {
        if let Some(ps) = &prepared.prepared
            && let Some(compiled) = &ps.compiled
            && compiled.database() == self.default_db
        {
            let slice: [(&str, &Value); 1] = [(name, value)];
            if let Some((columns, rows, next_cursor)) = self
                .engine()?
                .execute_compiled_get_fast_sqlite(compiled, slice.as_slice())?
            {
                let mut out_rows = Rows::new_shared(columns, rows, next_cursor, 0, None);
                out_rows.normalize_sqlite_values();
                return Ok(out_rows);
            }
        }
        let mut map = Params::with_capacity(1);
        map.insert(name.to_owned(), value.clone());
        self.query_prepared_sql(prepared, &map)
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn exec_sqlite_plan(
        &self,
        plan: &SqlitePlan,
        params: &Params,
        tx_session: Option<&mut Session>,
    ) -> Result<ExecOutcome, HpqlError> {
        match plan {
            SqlitePlan::NoOp => Ok(empty_rows_outcome()),
            SqlitePlan::Hpql(hpql) => {
                let engine = self.engine()?;
                let outcome = if let Some(sess) = tx_session {
                    let prev = sess.strict_indexes;
                    let prev_sqlite = sess.sqlite_mode;
                    sess.strict_indexes = false;
                    sess.sqlite_mode = true;
                    let res = engine.execute_str(sess, hpql, params);
                    sess.strict_indexes = prev;
                    sess.sqlite_mode = prev_sqlite;
                    if !sess.in_transaction() {
                        self.sync_sqlite_session(sess);
                    }
                    map_query_result(res?)
                } else {
                    let mut sess = self.new_sqlite_session();
                    let res = engine.execute_str(&mut sess, hpql, params)?;
                    self.sync_sqlite_session(&sess);
                    map_query_result(res)
                };
                Ok(normalize_sqlite_outcome(outcome))
            }
            SqlitePlan::HpqlMany(stmts) => {
                let engine = self.engine()?;
                let mut last = empty_rows_outcome();
                if let Some(sess) = tx_session {
                    let prev = sess.strict_indexes;
                    let prev_sqlite = sess.sqlite_mode;
                    sess.strict_indexes = false;
                    sess.sqlite_mode = true;
                    let started_tx = if sess.in_transaction() {
                        let sp = sess.next_internal_savepoint_name("__hpql_many_");
                        engine.savepoint_internal_tx_session(sess, &sp)?;
                        Some(sp)
                    } else {
                        engine.begin_tx_session(sess)?;
                        None
                    };
                    let mut run_res: Result<(), HpqlError> = Ok(());
                    for s in stmts {
                        match engine.execute_str(sess, s, params) {
                            Ok(r) => {
                                last = normalize_sqlite_outcome(map_query_result(r));
                            }
                            Err(e) => {
                                run_res = Err(e);
                                break;
                            }
                        }
                    }
                    match (run_res, started_tx) {
                        (Ok(()), Some(sp)) => {
                            engine.release_savepoint_tx_session(sess, &sp)?;
                        }
                        (Ok(()), None) => {
                            engine.commit_tx_session(sess)?;
                        }
                        (Err(e), Some(sp)) => {
                            let _ = engine.rollback_to_savepoint_tx_session(sess, &sp);
                            let _ = engine.release_savepoint_tx_session(sess, &sp);
                            sess.strict_indexes = prev;
                            sess.sqlite_mode = prev_sqlite;
                            return Err(e);
                        }
                        (Err(e), None) => {
                            let _ = engine.rollback_tx_session(sess);
                            sess.strict_indexes = prev;
                            sess.sqlite_mode = prev_sqlite;
                            return Err(e);
                        }
                    }
                    sess.strict_indexes = prev;
                    sess.sqlite_mode = prev_sqlite;
                    if !sess.in_transaction() {
                        self.sync_sqlite_session(sess);
                    }
                } else {
                    let mut sess = self.new_sqlite_session();
                    engine.begin_tx_session(&mut sess)?;
                    for s in stmts {
                        match engine.execute_str(&mut sess, s, params) {
                            Ok(r) => {
                                last = normalize_sqlite_outcome(map_query_result(r));
                            }
                            Err(e) => {
                                let _ = engine.rollback_tx_session(&mut sess);
                                return Err(e);
                            }
                        }
                    }
                    engine.commit_tx_session(&mut sess)?;
                    self.sync_sqlite_session(&sess);
                }
                Ok(last)
            }
            SqlitePlan::CreateIndex {
                table,
                index_name,
                if_not_exists,
                hpql,
            } => {
                let cat = match tx_session.as_deref() {
                    Some(sess) => self.engine()?.session_catalog_snapshot(sess)?,
                    None => self.engine()?.catalog_snapshot()?,
                };
                if *if_not_exists
                    && let Some(tbl) = cat
                        .databases
                        .get(&self.default_db)
                        .and_then(|d| d.tables.get(table))
                    && tbl.indexes.iter().any(|i| i.name == *index_name)
                {
                    return Ok(ExecOutcome::Message(format!(
                        "INDEX `{index_name}` already exists"
                    )));
                }
                if let Some(sess) = tx_session {
                    let prev = sess.strict_indexes;
                    let prev_sqlite = sess.sqlite_mode;
                    sess.strict_indexes = false;
                    sess.sqlite_mode = true;
                    let res = self.engine()?.execute_str(sess, hpql, params);
                    sess.strict_indexes = prev;
                    sess.sqlite_mode = prev_sqlite;
                    return Ok(map_query_result(res?));
                }
                let mut sess = self.new_sqlite_session();
                Ok(map_query_result(
                    self.engine()?.execute_str(&mut sess, hpql, params)?,
                ))
            }
            SqlitePlan::DropIndex { name, if_exists } => {
                let cat = match tx_session.as_deref() {
                    Some(sess) => self.engine()?.session_catalog_snapshot(sess)?,
                    None => self.engine()?.catalog_snapshot()?,
                };
                let owner = cat.databases.get(&self.default_db).and_then(|db| {
                    db.tables
                        .values()
                        .find(|t| t.indexes.iter().any(|i| i.name == *name))
                        .map(|t| t.name.clone())
                });
                let Some(tbl_name) = owner else {
                    if *if_exists {
                        return Ok(ExecOutcome::Message(format!(
                            "INDEX `{name}` did not exist"
                        )));
                    }
                    return Err(HpqlError::Storage(format!("index `{name}` does not exist")));
                };
                let ddl = format!("ALTER TABLE `{tbl_name}` DROP INDEX `{name}`;");
                if let Some(sess) = tx_session {
                    let prev = sess.strict_indexes;
                    let prev_sqlite = sess.sqlite_mode;
                    sess.strict_indexes = false;
                    sess.sqlite_mode = true;
                    let res = self.engine()?.execute_str(sess, &ddl, params);
                    sess.strict_indexes = prev;
                    sess.sqlite_mode = prev_sqlite;
                    return Ok(map_query_result(res?));
                }
                let mut sess = self.new_sqlite_session();
                Ok(map_query_result(
                    self.engine()?.execute_str(&mut sess, &ddl, params)?,
                ))
            }
            SqlitePlan::Pragma { name, arg, is_set } => {
                let cat = match tx_session.as_deref() {
                    Some(sess) => Some(self.engine()?.session_catalog_snapshot(sess)?),
                    None => None,
                };
                self.exec_sqlite_pragma(name, arg.as_deref(), *is_set, cat.as_ref(), tx_session)
            }
            SqlitePlan::Vacuum => {
                let _ = self.compact()?;
                Ok(ExecOutcome::Message("VACUUM OK".to_owned()))
            }
            SqlitePlan::Begin => {
                let sess = tx_session.ok_or(HpqlError::TransactionState(
                    "BEGIN requires execute_sql_batch or an explicit transaction handle",
                ))?;
                self.engine()?.begin_tx_session(sess)?;
                Ok(ExecOutcome::Message("TX BEGIN".to_owned()))
            }
            SqlitePlan::Commit => {
                let sess = tx_session.ok_or(HpqlError::TransactionState(
                    "COMMIT requires an active transaction",
                ))?;
                self.engine()?.commit_tx_session(sess)?;
                Ok(ExecOutcome::Message("TX COMMIT".to_owned()))
            }
            SqlitePlan::Rollback => {
                let sess = tx_session.ok_or(HpqlError::TransactionState(
                    "ROLLBACK requires an active transaction",
                ))?;
                self.engine()?.rollback_tx_session(sess)?;
                Ok(ExecOutcome::Message("TX ROLLBACK".to_owned()))
            }
            SqlitePlan::Savepoint(name) => {
                let sess = tx_session.ok_or(HpqlError::TransactionState(
                    "SAVEPOINT requires an active transaction",
                ))?;
                self.engine()?.savepoint_tx_session(sess, name)?;
                Ok(ExecOutcome::Message(format!("SAVEPOINT {name}")))
            }
            SqlitePlan::ReleaseSavepoint(name) => {
                let sess = tx_session.ok_or(HpqlError::TransactionState(
                    "RELEASE SAVEPOINT requires an active transaction",
                ))?;
                self.engine()?.release_savepoint_tx_session(sess, name)?;
                Ok(ExecOutcome::Message(format!("RELEASE SAVEPOINT {name}")))
            }
            SqlitePlan::RollbackToSavepoint(name) => {
                let sess = tx_session.ok_or(HpqlError::TransactionState(
                    "ROLLBACK TO SAVEPOINT requires an active transaction",
                ))?;
                self.engine()?
                    .rollback_to_savepoint_tx_session(sess, name)?;
                Ok(ExecOutcome::Message(format!(
                    "ROLLBACK TO SAVEPOINT {name}"
                )))
            }
            SqlitePlan::SessionScalar { kind, alias } => {
                let val = match kind {
                    SessionScalarKind::Changes => {
                        let c = tx_session.as_deref().map_or_else(
                            || self.last_changes.load(Ordering::Relaxed),
                            |s| s.last_changes,
                        );
                        Value::I64(i64::try_from(c).unwrap_or(i64::MAX))
                    }
                    SessionScalarKind::TotalChanges => {
                        let tc = tx_session.as_deref().map_or_else(
                            || self.total_changes.load(Ordering::Relaxed),
                            |s| s.total_changes,
                        );
                        Value::I64(i64::try_from(tc).unwrap_or(i64::MAX))
                    }
                    SessionScalarKind::LastInsertRowid => {
                        let id = tx_session
                            .as_deref()
                            .and_then(|s| s.last_insert_rowid)
                            .unwrap_or_else(|| self.last_insert_rowid.load(Ordering::Relaxed));
                        Value::I64(id)
                    }
                };
                Ok(single_row_outcome(alias, val))
            }
            SqlitePlan::SqliteSchemaQuery { hpql } => {
                let cat = match tx_session.as_deref() {
                    Some(sess) => self.engine()?.session_catalog_snapshot(sess)?,
                    None => self.engine()?.catalog_snapshot()?,
                };
                self.exec_virtual_meta_query(hpql, true, &[], params, &cat, tx_session.as_deref())
            }
            SqlitePlan::VirtualMetaQuery {
                hpql,
                include_sqlite_schema,
                pragmas,
            } => {
                let cat = match tx_session.as_deref() {
                    Some(sess) => self.engine()?.session_catalog_snapshot(sess)?,
                    None => self.engine()?.catalog_snapshot()?,
                };
                self.exec_virtual_meta_query(
                    hpql,
                    *include_sqlite_schema,
                    pragmas,
                    params,
                    &cat,
                    tx_session.as_deref(),
                )
            }
            SqlitePlan::Fts5Command { table, command } => {
                let engine = self.engine()?;
                if let Some(sess) = tx_session {
                    match command {
                        Fts5Command::DeleteAll => engine.fts_delete_all(sess, table)?,
                        Fts5Command::Rebuild => engine.fts_rebuild(sess, table)?,
                    }
                } else {
                    let mut sess = self.new_sqlite_session();
                    match command {
                        Fts5Command::DeleteAll => engine.fts_delete_all(&mut sess, table)?,
                        Fts5Command::Rebuild => engine.fts_rebuild(&mut sess, table)?,
                    }
                }
                Ok(empty_rows_outcome())
            }
            SqlitePlan::CreateFts5 {
                table,
                if_not_exists,
                columns,
                tokenizer,
                ..
            } => {
                let ine = if *if_not_exists { "IF NOT EXISTS " } else { "" };
                let tok = match tokenizer {
                    FulltextTokenizer::Trigram => " TOKENIZER trigram",
                    FulltextTokenizer::UnicodeCjk => " TOKENIZER unicode_cjk",
                    _ => "",
                };
                let mut defs = vec!["rowid i64 PRIMARY KEY AUTO_INCREMENT HIDDEN".to_owned()];
                let mut fts_cols = Vec::with_capacity(columns.len());
                for c in columns {
                    defs.push(format!("`{c}` str?"));
                    fts_cols.push(format!("`{c}`"));
                }
                defs.push(format!(
                    "FULLTEXT INDEX idx_fts5 ({}){tok}",
                    fts_cols.join(", ")
                ));
                let ddl = format!("CREATE TABLE {ine}`{table}` {{ {} }};", defs.join(", "));
                if let Some(sess) = tx_session {
                    let prev = sess.strict_indexes;
                    let prev_sqlite = sess.sqlite_mode;
                    sess.strict_indexes = false;
                    sess.sqlite_mode = true;
                    let res = self.engine()?.execute_str(sess, &ddl, &Params::new());
                    sess.strict_indexes = prev;
                    sess.sqlite_mode = prev_sqlite;
                    return Ok(map_query_result(res?));
                }
                let mut sess = self.new_sqlite_session();
                Ok(map_query_result(self.engine()?.execute_str(
                    &mut sess,
                    &ddl,
                    &Params::new(),
                )?))
            }
            SqlitePlan::Fts5MatchQuery {
                table,
                query_expr,
                select_cols,
                extra_filter_sql,
                limit,
                limit_expr,
            } => {
                let resolved_limit = if let Some(lexpr) = limit_expr {
                    let trimmed = lexpr.trim();
                    if let Some(pname) = trimmed.strip_prefix('$') {
                        match params.get(pname) {
                            Some(Value::I64(n)) if *n >= 0 => usize::try_from(*n).unwrap_or(*limit),
                            Some(Value::I32(n)) if *n >= 0 => usize::try_from(*n).unwrap_or(*limit),
                            Some(Value::I64(_) | Value::I32(_)) => usize::MAX,
                            _ => {
                                return Err(HpqlError::TypeMismatch {
                                    expected: "integer".to_owned(),
                                    actual: format!("invalid FTS5 LIMIT parameter `${pname}`"),
                                });
                            }
                        }
                    } else {
                        trimmed.parse::<usize>().unwrap_or(*limit)
                    }
                } else {
                    *limit
                };
                self.exec_fts5_match_query(
                    table,
                    query_expr,
                    select_cols,
                    extra_filter_sql.as_deref(),
                    resolved_limit,
                    params,
                    tx_session.as_deref(),
                )
            }
            _ => Err(HpqlError::Storage("unsupported SQLite plan".into())),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn exec_sqlite_pragma(
        &self,
        name: &str,
        arg: Option<&str>,
        is_set: bool,
        cat_override: Option<&hpql_engine::Catalog>,
        mut tx_session: Option<&mut Session>,
    ) -> Result<ExecOutcome, HpqlError> {
        match name {
            "table_info" | "table_xinfo" => {
                let tbl_name = arg.ok_or_else(|| HpqlError::Syntax {
                    offset: 0,
                    message: format!("PRAGMA {name} requires a table name"),
                })?;
                let owned_cat;
                let cat = if let Some(c) = cat_override {
                    c
                } else {
                    owned_cat = self.engine()?.catalog_snapshot()?;
                    &owned_cat
                };
                let is_xinfo = name == "table_xinfo";
                let Some(tbl) = cat
                    .databases
                    .get(&self.default_db)
                    .and_then(|d| d.tables.get(tbl_name))
                else {
                    let mut cols = vec![
                        "cid".into(),
                        "name".into(),
                        "type".into(),
                        "notnull".into(),
                        "dflt_value".into(),
                        "pk".into(),
                    ];
                    if is_xinfo {
                        cols.push("hidden".into());
                    }
                    return Ok(ExecOutcome::Rows(Rows::new(
                        cols,
                        Vec::new(),
                        None,
                        0,
                        None,
                    )));
                };
                let pk_names = tbl.pk_column_names();
                let mut rows = Vec::with_capacity(tbl.columns.len());
                for (cid, col) in tbl
                    .columns
                    .iter()
                    .filter(|c| !c.hidden && (is_xinfo || !c.is_generated()))
                    .enumerate()
                {
                    let pk_pos = pk_names
                        .iter()
                        .position(|&p| p == col.name)
                        .map_or(0_i64, |p| i64::try_from(p + 1).unwrap_or(1));
                    let dflt = col
                        .default_value
                        .as_ref()
                        .map_or(Value::Null, |d| Value::Str(d.literal()));
                    let mut values = vec![
                        Value::I64(i64::try_from(cid).unwrap_or(0)),
                        Value::Str(col.name.clone()),
                        Value::Str(sqlite_type_name(&col.col_type).to_owned()),
                        Value::I64(i64::from(!col.nullable)),
                        dflt,
                        Value::I64(pk_pos),
                    ];
                    if is_xinfo {
                        let hidden_code = if col.is_virtual_generated() {
                            2_i64
                        } else if col.is_stored_generated() {
                            3_i64
                        } else {
                            0_i64
                        };
                        values.push(Value::I64(hidden_code));
                    }
                    rows.push(Row { values });
                }
                let mut cols = vec![
                    "cid".into(),
                    "name".into(),
                    "type".into(),
                    "notnull".into(),
                    "dflt_value".into(),
                    "pk".into(),
                ];
                if is_xinfo {
                    cols.push("hidden".into());
                }
                Ok(ExecOutcome::Rows(Rows::new(cols, rows, None, 0, None)))
            }
            "database_list" => {
                let file = self
                    .path()
                    .map_or_else(String::new, |p| p.display().to_string());
                Ok(ExecOutcome::Rows(Rows::new(
                    vec!["seq".into(), "name".into(), "file".into()],
                    vec![Row {
                        values: vec![Value::I64(0), Value::Str("main".into()), Value::Str(file)],
                    }],
                    None,
                    0,
                    None,
                )))
            }
            "page_size" => Ok(single_row_outcome("page_size", Value::I64(4096))),
            "page_count" => {
                let pages = self
                    .path()
                    .and_then(|p| std::fs::metadata(p).ok())
                    .map_or(1_i64, |m| {
                        i64::try_from(m.len().div_ceil(4096).max(1)).unwrap_or(1)
                    });
                Ok(single_row_outcome("page_count", Value::I64(pages)))
            }
            "freelist_count" => Ok(single_row_outcome("freelist_count", Value::I64(0))),
            "data_version" => {
                let rev = self.engine()?.storage_revision()?;
                let ver = i64::try_from(rev.saturating_add(1)).unwrap_or(i64::MAX);
                Ok(single_row_outcome("data_version", Value::I64(ver)))
            }
            "auto_vacuum" => {
                if is_set && let Some(v) = arg {
                    let n = match v.to_ascii_uppercase().as_str() {
                        "NONE" | "0" => 0,
                        "FULL" | "1" => 1,
                        "INCREMENTAL" | "2" => 2,
                        _ => v.parse::<u64>().unwrap_or(0),
                    };
                    self.sqlite_auto_vacuum.store(n, Ordering::Relaxed);
                }
                Ok(single_row_outcome(
                    "auto_vacuum",
                    Value::I64(
                        i64::try_from(self.sqlite_auto_vacuum.load(Ordering::Relaxed)).unwrap_or(0),
                    ),
                ))
            }
            "journal_mode" => Ok(single_row_outcome(
                "journal_mode",
                Value::Str("wal".to_owned()),
            )),
            "synchronous" => {
                if is_set && let Some(v) = arg {
                    let dur = match v.to_ascii_uppercase().as_str() {
                        "OFF" | "0" => StorageDurability::None,
                        "NORMAL" | "1" => StorageDurability::Normal,
                        _ => StorageDurability::Full,
                    };
                    self.set_durability(dur)?;
                }
                let code = match self.durability()? {
                    StorageDurability::None => 0,
                    StorageDurability::Normal => 1,
                    StorageDurability::Full => 2,
                };
                Ok(single_row_outcome("synchronous", Value::I64(code)))
            }
            "busy_timeout" => {
                if is_set
                    && let Some(v) = arg
                    && let Ok(ms) = v.parse::<u64>()
                {
                    self.sqlite_busy_timeout_ms.store(ms, Ordering::Relaxed);
                }
                Ok(single_row_outcome(
                    "busy_timeout",
                    Value::I64(
                        i64::try_from(self.sqlite_busy_timeout_ms.load(Ordering::Relaxed))
                            .unwrap_or(5000),
                    ),
                ))
            }
            "foreign_keys" => {
                if is_set && let Some(v) = arg {
                    let enabled = match v.to_ascii_uppercase().as_str() {
                        "ON" | "TRUE" | "YES" | "1" => true,
                        "OFF" | "FALSE" | "NO" | "0" => false,
                        _ => v.parse::<i64>().is_ok_and(|n| n != 0),
                    };
                    self.sqlite_foreign_keys.store(enabled, Ordering::Relaxed);
                    if let Some(sess) = tx_session.as_deref_mut() {
                        sess.foreign_keys = enabled;
                    }
                }
                let enabled = tx_session.as_deref().map_or_else(
                    || self.sqlite_foreign_keys.load(Ordering::Relaxed),
                    |s| s.foreign_keys,
                );
                Ok(single_row_outcome(
                    "foreign_keys",
                    Value::I64(i64::from(enabled)),
                ))
            }
            "user_version" | "application_id" => {
                if is_set
                    && let Some(v) = arg
                    && let Ok(parsed) = v.parse::<i64>()
                {
                    self.engine()?.set_db_pragma_i64(
                        &self.default_db,
                        name,
                        parsed,
                        tx_session.as_deref_mut(),
                    )?;
                }
                let current = self.engine()?.get_db_pragma_i64(
                    &self.default_db,
                    name,
                    tx_session.as_deref(),
                )?;
                Ok(single_row_outcome(name, Value::I64(current)))
            }
            "index_list" => {
                let tbl_name = arg.ok_or_else(|| HpqlError::Syntax {
                    offset: 0,
                    message: "PRAGMA index_list requires a table name".to_owned(),
                })?;
                let owned_cat;
                let cat = if let Some(c) = cat_override {
                    c
                } else {
                    owned_cat = self.engine()?.catalog_snapshot()?;
                    &owned_cat
                };
                let cols = vec![
                    "seq".into(),
                    "name".into(),
                    "unique".into(),
                    "origin".into(),
                    "partial".into(),
                ];
                let Some(tbl) = cat
                    .databases
                    .get(&self.default_db)
                    .and_then(|d| d.tables.get(tbl_name))
                else {
                    return Ok(ExecOutcome::Rows(Rows::new(cols, Vec::new(), None, 0, None)));
                };
                let mut rows = Vec::new();
                let mut seq = 0_i64;
                for idx in &tbl.indexes {
                    rows.push(Row {
                        values: vec![
                            Value::I64(seq),
                            Value::Str(idx.name.clone()),
                            Value::I64(i64::from(idx.unique)),
                            Value::Str("c".into()),
                            Value::I64(i64::from(idx.where_sql.is_some())),
                        ],
                    });
                    seq += 1;
                }
                let is_comp = tbl.is_composite_pk();
                for col in &tbl.columns {
                    if !col.hidden && col.unique && (!col.primary_key || is_comp) {
                        rows.push(Row {
                            values: vec![
                                Value::I64(seq),
                                Value::Str(format!("__uq_{}", col.name)),
                                Value::I64(1),
                                Value::Str("u".into()),
                                Value::I64(0),
                            ],
                        });
                        seq += 1;
                    }
                }
                Ok(ExecOutcome::Rows(Rows::new(cols, rows, None, 0, None)))
            }
            "index_info" => {
                let idx_name = arg.ok_or_else(|| HpqlError::Syntax {
                    offset: 0,
                    message: "PRAGMA index_info requires an index name".to_owned(),
                })?;
                let owned_cat;
                let cat = if let Some(c) = cat_override {
                    c
                } else {
                    owned_cat = self.engine()?.catalog_snapshot()?;
                    &owned_cat
                };
                let cols = vec!["seqno".into(), "cid".into(), "name".into()];
                let mut rows = Vec::new();
                if let Some(db) = cat.databases.get(&self.default_db) {
                    'outer: for tbl in db.tables.values() {
                        if let Some(idx) = tbl.indexes.iter().find(|i| i.name == idx_name) {
                            for (seqno, (cname, _)) in idx.columns.iter().enumerate() {
                                let is_expr = idx.key_expr_at(seqno).is_some();
                                let cid = if is_expr {
                                    -2_i64
                                } else {
                                    tbl.columns
                                        .iter()
                                        .filter(|c| !c.hidden)
                                        .position(|c| c.name == *cname)
                                        .map_or(-1_i64, |p| i64::try_from(p).unwrap_or(-1))
                                };
                                let col_out = if is_expr {
                                    Value::Null
                                } else {
                                    Value::Str(cname.clone())
                                };
                                rows.push(Row {
                                    values: vec![
                                        Value::I64(i64::try_from(seqno).unwrap_or(0)),
                                        Value::I64(cid),
                                        col_out,
                                    ],
                                });
                            }
                            break 'outer;
                        }
                        if let Some(uq_col) = idx_name.strip_prefix("__uq_")
                            && let Some((cid, col)) = tbl
                                .columns
                                .iter()
                                .filter(|c| !c.hidden)
                                .enumerate()
                                .find(|(_, c)| c.name == uq_col && c.unique)
                        {
                            rows.push(Row {
                                values: vec![
                                    Value::I64(0),
                                    Value::I64(i64::try_from(cid).unwrap_or(0)),
                                    Value::Str(col.name.clone()),
                                ],
                            });
                            break 'outer;
                        }
                    }
                }
                Ok(ExecOutcome::Rows(Rows::new(cols, rows, None, 0, None)))
            }
            "foreign_key_list" => {
                let tbl_name = arg.ok_or_else(|| HpqlError::Syntax {
                    offset: 0,
                    message: "PRAGMA foreign_key_list requires a table name".to_owned(),
                })?;
                let owned_cat;
                let cat = if let Some(c) = cat_override {
                    c
                } else {
                    owned_cat = self.engine()?.catalog_snapshot()?;
                    &owned_cat
                };
                let cols = vec![
                    "id".into(),
                    "seq".into(),
                    "table".into(),
                    "from".into(),
                    "to".into(),
                    "on_update".into(),
                    "on_delete".into(),
                    "match".into(),
                ];
                let Some(tbl) = cat
                    .databases
                    .get(&self.default_db)
                    .and_then(|d| d.tables.get(tbl_name))
                else {
                    return Ok(ExecOutcome::Rows(Rows::new(cols, Vec::new(), None, 0, None)));
                };
                let fmt_action = |a: hpql_core::FkAction| -> &'static str {
                    match a {
                        hpql_core::FkAction::Cascade => "CASCADE",
                        hpql_core::FkAction::SetNull => "SET NULL",
                        hpql_core::FkAction::Restrict => "RESTRICT",
                        _ => "NO ACTION",
                    }
                };
                let mut rows = Vec::new();
                let mut id = 0_i64;
                for col in &tbl.columns {
                    if let Some(fk) = &col.foreign_key {
                        rows.push(Row {
                            values: vec![
                                Value::I64(id),
                                Value::I64(0),
                                Value::Str(fk.target_table.clone()),
                                Value::Str(col.name.clone()),
                                Value::Str(fk.target_column.clone()),
                                Value::Str(fmt_action(fk.on_update).into()),
                                Value::Str(fmt_action(fk.on_delete).into()),
                                Value::Str("NONE".into()),
                            ],
                        });
                        id += 1;
                    }
                }
                Ok(ExecOutcome::Rows(Rows::new(cols, rows, None, 0, None)))
            }
            "integrity_check" | "quick_check" => Ok(single_row_outcome(name, Value::Str("ok".into()))),
            "recursive_triggers" => {
                if is_set && let Some(v) = arg {
                    let enabled = match v.to_ascii_uppercase().as_str() {
                        "ON" | "TRUE" | "YES" | "1" => true,
                        "OFF" | "FALSE" | "NO" | "0" => false,
                        _ => v.parse::<i64>().is_ok_and(|n| n != 0),
                    };
                    self.sqlite_recursive_triggers
                        .store(enabled, Ordering::Relaxed);
                    if let Some(sess) = tx_session.as_deref_mut() {
                        sess.recursive_triggers = enabled;
                    }
                }
                let enabled = tx_session.as_deref().map_or_else(
                    || self.sqlite_recursive_triggers.load(Ordering::Relaxed),
                    |s| s.recursive_triggers,
                );
                Ok(single_row_outcome(
                    "recursive_triggers",
                    Value::I64(i64::from(enabled)),
                ))
            }
            "cache_size" => {
                let kib = i64::try_from((self.cache_bytes / 1024).max(1)).unwrap_or(8192);
                Ok(single_row_outcome("cache_size", Value::I64(-kib)))
            }
            "temp_store" => Ok(single_row_outcome("temp_store", Value::I64(0))),
            "wal_checkpoint" => {
                self.checkpoint()?;
                Ok(ExecOutcome::Rows(Rows::new(
                    vec!["busy".into(), "log".into(), "checkpointed".into()],
                    vec![Row {
                        values: vec![Value::I64(0), Value::I64(0), Value::I64(0)],
                    }],
                    None,
                    0,
                    None,
                )))
            }
            "incremental_vacuum" => {
                let _ = self.compact_minor()?;
                Ok(empty_rows_outcome())
            }
            _ => Ok(empty_rows_outcome()),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn exec_virtual_meta_query(
        &self,
        hpql: &str,
        include_sqlite_schema: bool,
        pragmas: &[PragmaTableSpec],
        params: &Params,
        cat: &hpql_engine::Catalog,
        tx_session: Option<&Session>,
    ) -> Result<ExecOutcome, HpqlError> {
        let mem = crate::OpenOptions::new()
            .strict_indexes(false)
            .open_in_memory()?;

        if include_sqlite_schema {
            mem.execute(
                "CREATE TABLE sqlite_schema {
                    id i64 PRIMARY KEY AUTO_INCREMENT HIDDEN,
                    type str,
                    name str,
                    tbl_name str,
                    rootpage i64,
                    sql str?
                };",
                &Params::new(),
            )?;
            let mut rootpage = 2_i64;
            if let Some(db_meta) = cat.databases.get(&self.default_db) {
                let mut rows = Vec::new();
                let mut next_id = 1_i64;
                for tbl in db_meta.tables.values() {
                    rows.push(vec![
                        Value::I64(next_id),
                        Value::Str("table".into()),
                        Value::Str(tbl.name.clone()),
                        Value::Str(tbl.name.clone()),
                        Value::I64(rootpage),
                        Value::Str(format_sqlite_table_sql(tbl)),
                    ]);
                    next_id += 1;
                    rootpage += 1;

                    for idx in &tbl.indexes {
                        rows.push(vec![
                            Value::I64(next_id),
                            Value::Str("index".into()),
                            Value::Str(idx.name.clone()),
                            Value::Str(tbl.name.clone()),
                            Value::I64(rootpage),
                            Value::Str(format_sqlite_index_sql(tbl, idx)),
                        ]);
                        next_id += 1;
                        rootpage += 1;
                    }
                    for tr in &tbl.triggers {
                        rows.push(vec![
                            Value::I64(next_id),
                            Value::Str("trigger".into()),
                            Value::Str(tr.name.clone()),
                            Value::Str(tbl.name.clone()),
                            Value::I64(0),
                            Value::Str(format_sqlite_trigger_sql(tbl, tr)),
                        ]);
                        next_id += 1;
                    }
                }
                if !rows.is_empty() {
                    mem.bulk_load_sorted(vec![("sqlite_schema".to_owned(), rows)])?;
                }
            }
        }

        for spec in pragmas {
            let arg_val = match &spec.arg_expr {
                Some(expr) => Some(eval_fts_query_expr(expr, params)?),
                None => None,
            };
            let outcome = self.exec_sqlite_pragma(
                &spec.pragma,
                arg_val.as_deref(),
                false,
                Some(cat),
                None,
            )?;
            let pragma_rows = outcome.into_rows()?;
            let ddl = match spec.pragma.as_str() {
                "table_info" => format!(
                    "CREATE TABLE `{}` {{ cid i64 PRIMARY KEY, name str, type str, notnull i64, dflt_value str?, pk i64 }};",
                    spec.virtual_table
                ),
                "table_xinfo" => format!(
                    "CREATE TABLE `{}` {{ cid i64 PRIMARY KEY, name str, type str, notnull i64, dflt_value str?, pk i64, hidden i64 }};",
                    spec.virtual_table
                ),
                "index_list" => format!(
                    "CREATE TABLE `{}` {{ seq i64 PRIMARY KEY, name str, `unique` i64, origin str, partial i64 }};",
                    spec.virtual_table
                ),
                "index_info" => format!(
                    "CREATE TABLE `{}` {{ seqno i64 PRIMARY KEY, cid i64, name str? }};",
                    spec.virtual_table
                ),
                "foreign_key_list" => format!(
                    "CREATE TABLE `{}` {{ id i64 PRIMARY KEY, seq i64, `table` str, `from` str, `to` str, on_update str, on_delete str, `match` str }};",
                    spec.virtual_table
                ),
                "database_list" => format!(
                    "CREATE TABLE `{}` {{ seq i64 PRIMARY KEY, name str, file str }};",
                    spec.virtual_table
                ),
                "page_size" => format!(
                    "CREATE TABLE `{}` {{ page_size i64 PRIMARY KEY }};",
                    spec.virtual_table
                ),
                "page_count" => format!(
                    "CREATE TABLE `{}` {{ page_count i64 PRIMARY KEY }};",
                    spec.virtual_table
                ),
                "freelist_count" => format!(
                    "CREATE TABLE `{}` {{ freelist_count i64 PRIMARY KEY }};",
                    spec.virtual_table
                ),
                "data_version" => format!(
                    "CREATE TABLE `{}` {{ data_version i64 PRIMARY KEY }};",
                    spec.virtual_table
                ),
                "user_version" => format!(
                    "CREATE TABLE `{}` {{ user_version i64 PRIMARY KEY }};",
                    spec.virtual_table
                ),
                "application_id" => format!(
                    "CREATE TABLE `{}` {{ application_id i64 PRIMARY KEY }};",
                    spec.virtual_table
                ),
                "foreign_keys" => format!(
                    "CREATE TABLE `{}` {{ foreign_keys i64 PRIMARY KEY }};",
                    spec.virtual_table
                ),
                "synchronous" => format!(
                    "CREATE TABLE `{}` {{ synchronous i64 PRIMARY KEY }};",
                    spec.virtual_table
                ),
                "journal_mode" => format!(
                    "CREATE TABLE `{}` {{ journal_mode str PRIMARY KEY }};",
                    spec.virtual_table
                ),
                _ => continue,
            };
            mem.execute(&ddl, &Params::new())?;
            let mut bulk_rows = Vec::new();
            for row in pragma_rows.iter() {
                bulk_rows.push(row.values().to_vec());
            }
            if !bulk_rows.is_empty() {
                mem.bulk_load_sorted(vec![(spec.virtual_table.clone(), bulk_rows)])?;
            }
        }

        // Rewrite `SELECT *` on pure `sqlite_schema` queries to omit internal synthetic `id` column.
        let adjusted = if include_sqlite_schema
            && pragmas.is_empty()
            && let Some(prefix) = hpql.strip_suffix("SELECT *;")
        {
            format!("{prefix}SELECT type, name, tbl_name, rootpage, sql;")
        } else {
            hpql.to_owned()
        };
        // Propagate live session/connection DML counters so queries like
        // `SELECT data_version, total_changes() FROM pragma_data_version` reflect this handle.
        let lc = tx_session.map_or_else(
            || self.last_changes.load(Ordering::Relaxed),
            |s| s.last_changes,
        );
        let tc = tx_session.map_or_else(
            || self.total_changes.load(Ordering::Relaxed),
            |s| s.total_changes,
        );
        let lid = tx_session
            .and_then(|s| s.last_insert_rowid)
            .unwrap_or_else(|| self.last_insert_rowid.load(Ordering::Relaxed));
        mem.last_changes.store(lc, Ordering::Relaxed);
        mem.total_changes.store(tc, Ordering::Relaxed);
        mem.last_insert_rowid.store(lid, Ordering::Relaxed);
        let mut mem_sess = mem.new_sqlite_session();
        mem.engine()?
            .execute_str(&mut mem_sess, &adjusted, params)
            .map(map_query_result)
            .map(normalize_sqlite_outcome)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn exec_fts5_match_query(
        &self,
        table: &str,
        query_expr: &str,
        select_cols: &[String],
        extra_filter_sql: Option<&str>,
        limit: usize,
        params: &Params,
        tx_session: Option<&Session>,
    ) -> Result<ExecOutcome, HpqlError> {
        enum Proj {
            Rowid,
            Rank,
            Col(usize),
        }

        let query_str = eval_fts_query_expr(query_expr, params)?;
        let engine = self.engine()?;
        let cat = match tx_session {
            Some(sess) => engine.session_catalog_snapshot(sess)?,
            None => engine.catalog_snapshot()?,
        };
        let tbl = cat
            .databases
            .get(&self.default_db)
            .and_then(|d| d.tables.get(table))
            .ok_or_else(|| HpqlError::Storage(format!("FTS table `{table}` does not exist")))?;
        let fidx = tbl.fulltext_indexes.first().ok_or_else(|| {
            HpqlError::Storage(format!("table `{table}` has no FULLTEXT INDEX for MATCH"))
        })?;

        let (hits, full_rows) = if let Some(sess) = tx_session {
            let (cols, pairs) = engine.fts_search_rows_in_session_filtered(
                sess,
                table,
                &fidx.name,
                &query_str,
                FtsSearchOptions::new(limit),
                extra_filter_sql,
                params,
                &[],
            )?;
            let mut hits = Vec::with_capacity(pairs.len());
            let mut rows = Vec::with_capacity(pairs.len());
            for (h, r) in pairs {
                hits.push(h);
                rows.push(r);
            }
            (hits, Rows::new(cols, rows, None, 0, None))
        } else {
            self.fts_search_rows(
                table,
                &fidx.name,
                &query_str,
                FtsSearchOptions::new(limit),
                extra_filter_sql,
                params,
                &[],
            )?
        };

        if select_cols.is_empty() {
            return Ok(ExecOutcome::Rows(full_rows));
        }

        let src_cols = full_rows.columns();
        let mut out_cols = Vec::with_capacity(select_cols.len());
        let mut projs = Vec::with_capacity(select_cols.len());
        for raw in select_cols {
            let trimmed = raw.trim();
            let (expr_part, alias) = if let Some(pos) = trimmed.to_ascii_uppercase().rfind(" AS ") {
                (
                    trimmed[..pos].trim(),
                    Some(
                        trimmed[pos + 4..]
                            .trim()
                            .trim_matches('`')
                            .trim_matches('"')
                            .to_owned(),
                    ),
                )
            } else {
                (trimmed, None)
            };
            let clean = expr_part
                .trim_matches('`')
                .trim_matches('"')
                .to_ascii_lowercase();
            if clean == "rank" || clean.starts_with("bm25(") {
                out_cols.push(alias.unwrap_or_else(|| expr_part.to_owned()));
                projs.push(Proj::Rank);
            } else if clean == "rowid" {
                out_cols.push(alias.unwrap_or_else(|| "rowid".to_owned()));
                projs.push(Proj::Rowid);
            } else {
                let col_name = expr_part
                    .rsplit('.')
                    .next()
                    .unwrap_or(expr_part)
                    .trim_matches('`')
                    .trim_matches('"');
                let idx = src_cols
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(col_name))
                    .ok_or_else(|| {
                        HpqlError::Storage(format!("unknown FTS5 column `{col_name}` on `{table}`"))
                    })?;
                out_cols.push(alias.unwrap_or_else(|| col_name.to_owned()));
                projs.push(Proj::Col(idx));
            }
        }

        let mut out_rows = Vec::with_capacity(hits.len());
        for (hit, row_ref) in hits.iter().zip(full_rows.iter()) {
            let mut vals = Vec::with_capacity(projs.len());
            for p in &projs {
                match p {
                    Proj::Rowid => vals.push(hit.pk.clone()),
                    Proj::Rank => vals.push(Value::F64(-hit.score)),
                    Proj::Col(idx) => {
                        vals.push(row_ref.values().get(*idx).cloned().unwrap_or(Value::Null));
                    }
                }
            }
            out_rows.push(Row { values: vals });
        }
        Ok(ExecOutcome::Rows(Rows::new(
            out_cols, out_rows, None, 0, None,
        )))
    }
}

impl EmbeddedTx<'_> {
    /// Executes a single `SQLite` SQL statement inside this transaction.
    pub fn execute_sql(&mut self, sql: &str, params: &Params) -> Result<ExecOutcome, HpqlError> {
        let cat = self.engine.session_catalog_snapshot(&self.session)?;
        let db_name = self.session.database.clone();
        let plan = translate_sqlite_with_schema(sql, |tbl| {
            cat.databases
                .get(&db_name)
                .and_then(|d| d.tables.get(tbl))
                .map(|t| {
                    t.columns
                        .iter()
                        .filter(|c| !c.hidden && !c.is_generated())
                        .map(|c| c.name.clone())
                        .collect()
                })
        })?;
        if matches!(
            plan,
            SqlitePlan::Begin | SqlitePlan::Commit | SqlitePlan::Rollback
        ) {
            return Err(HpqlError::TransactionState(
                "BEGIN/COMMIT/ROLLBACK is managed by the enclosing EmbeddedTx closure",
            ));
        }
        self.db
            .exec_sqlite_plan(&plan, params, Some(&mut self.session))
    }

    /// Executes a `SQLite` SQL query inside this transaction and returns its [`Rows`].
    pub fn query_sql(&mut self, sql: &str, params: &Params) -> Result<Rows, HpqlError> {
        self.execute_sql(sql, params)?.into_rows()
    }
}

impl OwnedEmbeddedTx {
    /// Executes a single `SQLite` SQL statement inside this owned transaction.
    pub fn execute_sql(&mut self, sql: &str, params: &Params) -> Result<ExecOutcome, HpqlError> {
        let engine = self.db.engine()?;
        let cat = engine.session_catalog_snapshot(&self.session)?;
        let db_name = self.session.database.clone();
        let plan = translate_sqlite_with_schema(sql, |tbl| {
            cat.databases
                .get(&db_name)
                .and_then(|d| d.tables.get(tbl))
                .map(|t| {
                    t.columns
                        .iter()
                        .filter(|c| !c.hidden && !c.is_generated())
                        .map(|c| c.name.clone())
                        .collect()
                })
        })?;
        self.db
            .exec_sqlite_plan(&plan, params, Some(&mut self.session))
    }

    /// Executes a `SQLite` SQL query inside this owned transaction and returns its [`Rows`].
    pub fn query_sql(&mut self, sql: &str, params: &Params) -> Result<Rows, HpqlError> {
        self.execute_sql(sql, params)?.into_rows()
    }

    /// Executes a pre-translated [`PreparedSql`] inside this owned transaction.
    pub fn execute_prepared_sql(
        &mut self,
        prepared: &PreparedSql,
        params: &Params,
    ) -> Result<ExecOutcome, HpqlError> {
        if let Some(ps) = &prepared.prepared {
            let engine = self.db.engine()?;
            let prev = self.session.strict_indexes;
            let prev_sqlite = self.session.sqlite_mode;
            self.session.strict_indexes = false;
            self.session.sqlite_mode = true;
            let res = if let Some(compiled) = &ps.compiled
                && compiled.database() == self.session.database
                && let Some((columns, rows, next_cursor)) =
                    engine.execute_compiled_get_in_session(&self.session, compiled, params)?
            {
                Ok(ExecOutcome::Rows(Rows::new_shared(
                    columns,
                    rows,
                    next_cursor,
                    0,
                    None,
                )))
            } else {
                engine
                    .execute(&mut self.session, &ps.stmt, params)
                    .map(map_query_result)
            };
            self.session.strict_indexes = prev;
            self.session.sqlite_mode = prev_sqlite;
            let out = normalize_sqlite_outcome(res?);
            if !self.session.in_transaction() {
                self.db.sync_sqlite_session(&self.session);
            }
            return Ok(out);
        }
        self.db
            .exec_sqlite_plan(&prepared.plan, params, Some(&mut self.session))
            .map(normalize_sqlite_outcome)
    }

    /// Executes a pre-translated [`PreparedSql`] query inside this owned transaction.
    pub fn query_prepared_sql(
        &mut self,
        prepared: &PreparedSql,
        params: &Params,
    ) -> Result<Rows, HpqlError> {
        self.execute_prepared_sql(prepared, params)?.into_rows()
    }
}

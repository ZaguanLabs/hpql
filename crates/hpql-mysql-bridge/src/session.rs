#![forbid(unsafe_code)]

//! Per-connection `MySQL` wire session bridged 1:1 to an authenticated `hpqld` `HPQL/1` session.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use hpql_client::{Client, ClientConfig, Endpoint};
use hpql_core::{HpqlError, Row, Value};
use hpql_wire::QueryResponse;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, warn};

use crate::protocol::{
    COM_INIT_DB, COM_PING, COM_QUERY, COM_QUIT, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE,
    COM_STMT_RESET, decode_stmt_execute_params, generate_salt, parse_client_handshake, read_packet,
    verify_native_password, write_binary_resultset, write_err, write_initial_handshake, write_ok,
    write_stmt_prepare_ok, write_text_resultset,
};
use crate::translate::{SqlPlan, SystemValue, count_placeholders, plan_sql};

static NEXT_CONN_ID: AtomicU32 = AtomicU32::new(1);

/// Bridge runtime configuration shared across all incoming `MySQL` connections.
#[derive(Debug, Clone)]
pub(crate) struct BridgeConfig {
    pub hpql_endpoint: Endpoint,
    pub default_database: Option<String>,
    pub legacy_hpql_config: Option<ClientConfig>,
    pub mysql_user: Option<String>,
    pub mysql_password: Option<String>,
}

struct PreparedStmt {
    sql: String,
    num_params: usize,
    param_types: Vec<(u8, bool)>,
}

struct BridgeSession {
    conn_id: u32,
    hpql: Client,
    database: String,
    last_insert_id: u64,
    next_stmt_id: u32,
    stmts: HashMap<u32, PreparedStmt>,
}

enum ExecOutcome {
    Ok { affected: u64, last_insert_id: u64 },
    ResultSet { columns: Vec<String>, rows: Vec<Row> },
}

/// Runs a complete `MySQL` protocol connection from handshake through `COM_QUIT` or EOF.
pub(crate) async fn handle_mysql_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    cfg: Arc<BridgeConfig>,
) -> io::Result<()> {
    let Some(mut session) = handshake_and_connect(&mut stream, &cfg).await? else {
        return Ok(());
    };

    // Command loop
    while let Some((cmd_seq, payload)) = read_packet(&mut stream).await? {
        if payload.is_empty() {
            continue;
        }
        let cmd = payload[0];
        let body = &payload[1..];
        let reply_seq = cmd_seq.wrapping_add(1);
        if !dispatch_command(&mut stream, &mut session, cmd, body, reply_seq).await? {
            break;
        }
    }

    let _ = session.hpql.close().await;
    Ok(())
}

async fn handshake_and_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cfg: &BridgeConfig,
) -> io::Result<Option<BridgeSession>> {
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let salt = generate_salt(conn_id);

    write_initial_handshake(stream, conn_id, &salt).await?;

    let Some((seq, payload)) = read_packet(stream).await? else {
        return Ok(None);
    };
    let hs = match parse_client_handshake(&payload) {
        Ok(h) => h,
        Err(e) => {
            let _ = write_err(stream, seq.wrapping_add(1), 1043, "08S01", &e.to_string()).await;
            return Ok(None);
        }
    };

    let target_db = hs.database.clone().or_else(|| cfg.default_database.clone());
    let Some(mut hpql) = connect_backend_client(
        stream,
        seq,
        conn_id,
        cfg,
        &hs.username,
        &salt,
        &hs.auth_response,
        target_db.as_deref(),
    )
    .await?
    else {
        return Ok(None);
    };

    if let Err(e) = hpql.query("SET strict_indexes = false;", HashMap::new()).await {
        warn!(conn_id, error = %e, "failed to disable strict_indexes on bridged session");
    }

    let initial_db = target_db.unwrap_or_else(|| "default".to_owned());

    write_ok(stream, seq.wrapping_add(1), 0, 0).await?;
    debug!(conn_id, user = %hs.username, db = %initial_db, "MySQL bridge session authenticated");

    Ok(Some(BridgeSession {
        conn_id,
        hpql,
        database: initial_db,
        last_insert_id: 0,
        next_stmt_id: 1,
        stmts: HashMap::new(),
    }))
}

#[allow(clippy::too_many_arguments)]
async fn connect_backend_client<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    seq: u8,
    conn_id: u32,
    cfg: &BridgeConfig,
    username: &str,
    salt: &[u8; 20],
    auth_response: &[u8],
    target_db: Option<&str>,
) -> io::Result<Option<Client>> {
    let use_legacy = cfg.legacy_hpql_config.is_some()
        && cfg.mysql_user.as_deref() == Some(username)
        && cfg.mysql_password.is_some();

    let res = if use_legacy {
        if let Some(ref expected_pw) = cfg.mysql_password
            && !verify_native_password(expected_pw, salt, auth_response)
        {
            let _ = write_err(
                stream,
                seq.wrapping_add(1),
                1045,
                "28000",
                &format!("Access denied for user '{username}' (using password: YES)"),
            )
            .await;
            return Ok(None);
        }
        let mut hpql_cfg = cfg
            .legacy_hpql_config
            .clone()
            .expect("checked legacy_hpql_config.is_some()");
        if let Some(db) = target_db {
            hpql_cfg.database = Some(db.to_owned());
        }
        Client::connect(&hpql_cfg).await
    } else {
        // Default MariaDB-style stateless multi-user auth: forward the client's
        // `mysql_native_password` scramble directly to `hpqld` for per-user RBAC.
        Client::connect_mysql_native(
            &cfg.hpql_endpoint,
            username,
            salt,
            auth_response,
            target_db.map(ToOwned::to_owned),
        )
        .await
    };

    match res {
        Ok(c) => Ok(Some(c)),
        Err(HpqlError::AuthFailed) => {
            let _ = write_err(
                stream,
                seq.wrapping_add(1),
                1045,
                "28000",
                &format!("Access denied for user '{username}' (using password: YES)"),
            )
            .await;
            Ok(None)
        }
        Err(HpqlError::PermissionDenied(msg)) => {
            let _ = write_err(stream, seq.wrapping_add(1), 1044, "42000", &msg).await;
            Ok(None)
        }
        Err(e) => {
            warn!(conn_id, error = %e, "backend hpqld connection failed");
            let _ = write_err(
                stream,
                seq.wrapping_add(1),
                2002,
                "HY000",
                &format!("hpqld backend unavailable: {e}"),
            )
            .await;
            Ok(None)
        }
    }
}

async fn dispatch_command<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    session: &mut BridgeSession,
    cmd: u8,
    body: &[u8],
    reply_seq: u8,
) -> io::Result<bool> {
    match cmd {
        COM_QUIT => return Ok(false),
        COM_PING | COM_STMT_RESET => {
            write_ok(stream, reply_seq, 0, 0).await?;
        }
        COM_INIT_DB => {
            let db = String::from_utf8_lossy(body).trim().to_owned();
            match session
                .hpql
                .query(&format!("USE `{db}`;"), HashMap::new())
                .await
            {
                Ok(_) => {
                    session.database = db;
                    write_ok(stream, reply_seq, 0, 0).await?;
                }
                Err(e) => {
                    warn!(db = %db, error = %e, "COM_INIT_DB failed");
                    send_hpql_err(stream, reply_seq, &e).await?;
                }
            }
        }
        COM_QUERY => {
            let sql = String::from_utf8_lossy(body);
            match execute_sql(session, &sql, &[]).await {
                Ok(ExecOutcome::Ok {
                    affected,
                    last_insert_id,
                }) => write_ok(stream, reply_seq, affected, last_insert_id).await?,
                Ok(ExecOutcome::ResultSet { columns, rows }) => {
                    write_text_resultset(stream, reply_seq, &session.database, &columns, &rows)
                        .await?;
                }
                Err(e) => {
                    warn!(sql = %sql, error = %e, "COM_QUERY failed");
                    send_hpql_err(stream, reply_seq, &e).await?;
                }
            }
        }
        COM_STMT_PREPARE => {
            let sql = String::from_utf8_lossy(body).into_owned();
            let num_params = count_placeholders(&sql);
            let stmt_id = session.next_stmt_id;
            session.next_stmt_id = session.next_stmt_id.wrapping_add(1).max(1);
            session.stmts.insert(
                stmt_id,
                PreparedStmt {
                    sql,
                    num_params: usize::from(num_params),
                    param_types: Vec::new(),
                },
            );
            write_stmt_prepare_ok(stream, reply_seq, stmt_id, num_params).await?;
        }
        COM_STMT_EXECUTE => handle_stmt_execute(stream, session, body, reply_seq).await?,
        COM_STMT_CLOSE => {
            if body.len() >= 4 {
                let stmt_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                session.stmts.remove(&stmt_id);
            }
        }
        other => {
            write_err(
                stream,
                reply_seq,
                1047,
                "08S01",
                &format!("unsupported MySQL command 0x{other:02X}"),
            )
            .await?;
        }
    }
    Ok(true)
}

async fn handle_stmt_execute<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    session: &mut BridgeSession,
    body: &[u8],
    reply_seq: u8,
) -> io::Result<()> {
    if body.len() < 4 {
        return write_err(stream, reply_seq, 1243, "HY000", "truncated stmt_id").await;
    }
    let stmt_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let (sql, bound_values) = {
        let Some(stmt) = session.stmts.get_mut(&stmt_id) else {
            return write_err(
                stream,
                reply_seq,
                1243,
                "HY000",
                "Unknown prepared statement handler",
            )
            .await;
        };
        match decode_stmt_execute_params(body, stmt.num_params, &mut stmt.param_types) {
            Ok(vals) => (stmt.sql.clone(), vals),
            Err(e) => return write_err(stream, reply_seq, 1210, "HY000", &e.to_string()).await,
        }
    };

    match execute_sql(session, &sql, &bound_values).await {
        Ok(ExecOutcome::Ok {
            affected,
            last_insert_id,
        }) => write_ok(stream, reply_seq, affected, last_insert_id).await,
        Ok(ExecOutcome::ResultSet { columns, rows }) => {
            write_binary_resultset(stream, reply_seq, &session.database, &columns, &rows).await
        }
        Err(e) => {
            warn!(sql = %sql, error = %e, "COM_STMT_EXECUTE failed");
            send_hpql_err(stream, reply_seq, &e).await
        }
    }
}

async fn execute_sql(
    session: &mut BridgeSession,
    sql: &str,
    bound: &[Value],
) -> Result<ExecOutcome, HpqlError> {
    let started = Instant::now();
    let res = execute_sql_inner(session, sql, bound).await;
    let elapsed = started.elapsed();
    if elapsed >= Duration::from_millis(20) {
        warn!(elapsed_ms = elapsed.as_millis(), sql = %sql, "SLOW SQL");
    }
    res
}

async fn execute_sql_inner(
    session: &mut BridgeSession,
    sql: &str,
    bound: &[Value],
) -> Result<ExecOutcome, HpqlError> {
    match plan_sql(sql) {
        SqlPlan::OkNoOp => Ok(ExecOutcome::Ok {
            affected: 0,
            last_insert_id: 0,
        }),
        SqlPlan::UseDatabase(db) => {
            session
                .hpql
                .query(&format!("USE `{db}`;"), HashMap::new())
                .await?;
            session.database = db;
            Ok(ExecOutcome::Ok {
                affected: 0,
                last_insert_id: 0,
            })
        }
        SqlPlan::SystemSelect { columns, values } => {
            let row_vals = values
                .into_iter()
                .map(|v| match v {
                    SystemValue::Literal(s) => Value::Str(s),
                    SystemValue::CurrentDatabase => Value::Str(session.database.clone()),
                    SystemValue::LastInsertId => {
                        Value::I64(i64::try_from(session.last_insert_id).unwrap_or(0))
                    }
                    SystemValue::ConnectionId => Value::I64(i64::from(session.conn_id)),
                })
                .collect();
            Ok(ExecOutcome::ResultSet {
                columns,
                rows: vec![Row { values: row_vals }],
            })
        }
        SqlPlan::ShowVariables(like) => Ok(build_show_variables(like.as_deref())),
        SqlPlan::ShowCollation => Ok(build_show_collation()),
        SqlPlan::ShowTables { full, like_pattern } => {
            build_show_tables(session, full, like_pattern.as_deref()).await
        }
        SqlPlan::ShowColumns { table, full } => build_show_columns(session, &table, full).await,
        SqlPlan::ShowIndexes { table } => build_show_indexes(session, &table).await,
        SqlPlan::InfoSchemata => Ok(ExecOutcome::ResultSet {
            columns: vec!["DEFAULT_COLLATION_NAME".to_owned()],
            rows: vec![Row {
                values: vec![Value::Str("utf8mb4_bin".to_owned())],
            }],
        }),
        SqlPlan::InfoTables {
            select_cols,
            table_filter,
        } => {
            let filter = resolve_table_filter(table_filter, bound);
            build_info_tables(session, &select_cols, filter.as_deref()).await
        }
        SqlPlan::InfoColumns {
            select_cols,
            table_filter,
        } => {
            let filter = resolve_table_filter(table_filter, bound);
            build_info_columns(session, &select_cols, filter.as_deref()).await
        }
        SqlPlan::InfoStatistics {
            select_cols,
            table_filter,
            index_filter,
        } => {
            let filter = resolve_table_filter(table_filter, bound);
            let idx_filter = resolve_index_filter(index_filter, bound);
            build_info_statistics(
                session,
                &select_cols,
                filter.as_deref(),
                idx_filter.as_deref(),
            )
            .await
        }
        SqlPlan::Hpql(stmts) => execute_hpql_statements(session, &stmts, bound).await,
    }
}

async fn execute_hpql_statements(
    session: &mut BridgeSession,
    stmts: &[String],
    bound: &[Value],
) -> Result<ExecOutcome, HpqlError> {
    let mut params = HashMap::with_capacity(bound.len());
    for (i, val) in bound.iter().enumerate() {
        params.insert(format!("p{}", i + 1), val.clone());
    }

    let mut total_affected = 0u64;
    let mut first_lid: Option<u64> = None;

    for stmt in stmts {
        let resp = session.hpql.query(stmt, params.clone()).await?;
        if let QueryResponse::Rows {
            columns,
            rows,
            affected,
            last_insert_id,
            ..
        } = resp
        {
            if !columns.is_empty() && stmts.len() == 1 {
                return Ok(ExecOutcome::ResultSet { columns, rows });
            }
            total_affected = total_affected.saturating_add(affected);
            if let Some(lid) = last_insert_id
                && let Ok(u) = u64::try_from(lid)
            {
                if first_lid.is_none() {
                    first_lid = Some(u);
                }
                session.last_insert_id = u;
            }
        }
    }

    Ok(ExecOutcome::Ok {
        affected: total_affected,
        last_insert_id: first_lid.unwrap_or(0),
    })
}

fn resolve_table_filter(literal: Option<String>, bound: &[Value]) -> Option<String> {
    if literal.is_some() {
        return literal;
    }
    // XORM typically passes `[schema_name, table_name]` for INFORMATION_SCHEMA queries.
    if bound.len() >= 2
        && let Value::Str(ref s) = bound[1]
    {
        return Some(s.clone());
    }
    None
}

fn resolve_index_filter(literal: Option<String>, bound: &[Value]) -> Option<String> {
    if literal.is_some() {
        return literal;
    }
    if bound.len() >= 3
        && let Value::Str(ref s) = bound[2]
    {
        return Some(s.clone());
    }
    None
}

fn project_info_row(select_cols: &[String], lookup: &dyn Fn(&str) -> Value) -> Row {
    Row {
        values: select_cols
            .iter()
            .map(|c| lookup(&c.to_ascii_uppercase()))
            .collect(),
    }
}

async fn list_hpql_tables(session: &mut BridgeSession) -> Result<Vec<String>, HpqlError> {
    let resp = session.hpql.query("SHOW TABLES;", HashMap::new()).await?;
    let mut tables = Vec::new();
    if let QueryResponse::Rows { rows, .. } = resp {
        for r in rows {
            if let Some(Value::Str(name)) = r.values.into_iter().next() {
                tables.push(name);
            }
        }
    }
    Ok(tables)
}

async fn build_show_tables(
    session: &mut BridgeSession,
    full: bool,
    like: Option<&str>,
) -> Result<ExecOutcome, HpqlError> {
    let tables = list_hpql_tables(session).await?;
    let col0 = format!("Tables_in_{}", session.database);
    let columns = if full {
        vec![col0, "Table_type".to_owned()]
    } else {
        vec![col0]
    };
    let rows = tables
        .into_iter()
        .filter(|t| like.is_none_or(|pat| simple_like_match(t, pat)))
        .map(|t| {
            let mut vals = vec![Value::Str(t)];
            if full {
                vals.push(Value::Str("BASE TABLE".to_owned()));
            }
            Row { values: vals }
        })
        .collect();
    Ok(ExecOutcome::ResultSet { columns, rows })
}

async fn build_show_columns(
    session: &mut BridgeSession,
    table: &str,
    full: bool,
) -> Result<ExecOutcome, HpqlError> {
    let resp = session
        .hpql
        .query(&format!("SHOW COLUMNS FROM `{table}`;"), HashMap::new())
        .await?;
    let mut columns = vec![
        "Field".to_owned(),
        "Type".to_owned(),
        "Null".to_owned(),
        "Key".to_owned(),
        "Default".to_owned(),
        "Extra".to_owned(),
    ];
    if full {
        columns.insert(2, "Collation".to_owned());
        columns.push("Privileges".to_owned());
        columns.push("Comment".to_owned());
    }
    let mut rows = Vec::new();
    if let QueryResponse::Rows { rows: src_rows, .. } = resp {
        for r in src_rows {
            let name = cell_str(&r, 0);
            let hpql_ty = cell_str(&r, 1);
            let nullable = cell_bool(&r, 2);
            let is_pk = cell_bool(&r, 3);
            let auto_inc = cell_bool(&r, 4);
            let is_uq = cell_bool(&r, 5);
            let mysql_ty = hpql_to_mysql_type(&hpql_ty);
            let key_str = if is_pk {
                "PRI"
            } else if is_uq {
                "UNI"
            } else {
                ""
            };
            let extra = if auto_inc { "auto_increment" } else { "" };
            let mut vals = vec![
                Value::Str(name),
                Value::Str(mysql_ty.to_owned()),
                Value::Str(if nullable { "YES" } else { "NO" }.to_owned()),
                Value::Str(key_str.to_owned()),
                Value::Null,
                Value::Str(extra.to_owned()),
            ];
            if full {
                vals.insert(2, Value::Str("utf8mb4_bin".to_owned()));
                vals.push(Value::Str("select,insert,update,references".to_owned()));
                vals.push(Value::Str(String::new()));
            }
            rows.push(Row { values: vals });
        }
    }
    Ok(ExecOutcome::ResultSet { columns, rows })
}

async fn build_show_indexes(
    session: &mut BridgeSession,
    table: &str,
) -> Result<ExecOutcome, HpqlError> {
    let resp = session
        .hpql
        .query(&format!("SHOW INDEXES ON `{table}`;"), HashMap::new())
        .await?;
    let columns = vec![
        "Table".to_owned(),
        "Non_unique".to_owned(),
        "Key_name".to_owned(),
        "Seq_in_index".to_owned(),
        "Column_name".to_owned(),
        "Collation".to_owned(),
        "Cardinality".to_owned(),
        "Index_type".to_owned(),
    ];
    let mut rows = Vec::new();
    if let QueryResponse::Rows { rows: src_rows, .. } = resp {
        for r in src_rows {
            let idx_name = cell_str(&r, 0);
            let kind = cell_str(&r, 1);
            let cols_str = cell_str(&r, 2);
            let non_unique = i64::from(kind != "UNIQUE");
            for (seq, col) in cols_str.split(',').enumerate() {
                let col_name = col.split_whitespace().next().unwrap_or("").trim();
                if col_name.is_empty() {
                    continue;
                }
                rows.push(Row {
                    values: vec![
                        Value::Str(table.to_owned()),
                        Value::I64(non_unique),
                        Value::Str(idx_name.clone()),
                        Value::I64(i64::try_from(seq + 1).unwrap_or(1)),
                        Value::Str(col_name.to_owned()),
                        Value::Str("A".to_owned()),
                        Value::I64(0),
                        Value::Str("BTREE".to_owned()),
                    ],
                });
            }
        }
    }
    Ok(ExecOutcome::ResultSet { columns, rows })
}

async fn build_info_tables(
    session: &mut BridgeSession,
    select_cols: &[String],
    table_filter: Option<&str>,
) -> Result<ExecOutcome, HpqlError> {
    let tables = list_hpql_tables(session).await?;
    let default_cols = [
        "TABLE_NAME".to_owned(),
        "ENGINE".to_owned(),
        "TABLE_COMMENT".to_owned(),
    ];
    let cols: Vec<String> = if select_cols.is_empty() || select_cols == ["*"] {
        default_cols.to_vec()
    } else {
        select_cols.to_vec()
    };
    let db_name = session.database.clone();
    let rows = tables
        .into_iter()
        .filter(|t| table_filter.is_none_or(|f| t.eq_ignore_ascii_case(f)))
        .map(|t| {
            project_info_row(&cols, &|col| match col {
                "TABLE_SCHEMA" => Value::Str(db_name.clone()),
                "TABLE_NAME" => Value::Str(t.clone()),
                "ENGINE" => Value::Str("InnoDB".to_owned()),
                "TABLE_TYPE" => Value::Str("BASE TABLE".to_owned()),
                "AUTO_INCREMENT" => Value::Null,
                "TABLE_COLLATION" => Value::Str("utf8mb4_bin".to_owned()),
                _ => Value::Str(String::new()),
            })
        })
        .collect();
    Ok(ExecOutcome::ResultSet {
        columns: cols,
        rows,
    })
}

async fn build_info_columns(
    session: &mut BridgeSession,
    select_cols: &[String],
    table_filter: Option<&str>,
) -> Result<ExecOutcome, HpqlError> {
    let tables = if let Some(t) = table_filter {
        vec![t.to_owned()]
    } else {
        list_hpql_tables(session).await?
    };
    let default_cols = [
        "COLUMN_NAME".to_owned(),
        "IS_NULLABLE".to_owned(),
        "COLUMN_DEFAULT".to_owned(),
        "COLUMN_TYPE".to_owned(),
        "COLUMN_KEY".to_owned(),
        "EXTRA".to_owned(),
        "COLUMN_COMMENT".to_owned(),
        "TABLE_NAME".to_owned(),
    ];
    let cols: Vec<String> = if select_cols.is_empty() || select_cols == ["*"] {
        default_cols.to_vec()
    } else {
        select_cols.to_vec()
    };
    let mut rows = Vec::new();
    for tbl in tables {
        let Ok(QueryResponse::Rows { rows: src_rows, .. }) = session
            .hpql
            .query(&format!("SHOW COLUMNS FROM `{tbl}`;"), HashMap::new())
            .await
        else {
            continue;
        };
        for (ord, r) in src_rows.iter().enumerate() {
            let name = cell_str(r, 0);
            if name == "_hpql_id" {
                continue;
            }
            let hpql_ty = cell_str(r, 1);
            let nullable = cell_bool(r, 2);
            let is_pk = cell_bool(r, 3);
            let auto_inc = cell_bool(r, 4);
            let is_uq = cell_bool(r, 5);
            let key_str = if is_pk {
                "PRI"
            } else if is_uq {
                "UNI"
            } else {
                ""
            };
            let mysql_ty = hpql_to_mysql_type(&hpql_ty);
            let max_len = if hpql_ty.starts_with("str") {
                Value::Str("255".to_owned())
            } else {
                Value::Null
            };
            let collation = if hpql_ty.starts_with("str") {
                Value::Str("utf8mb4_bin".to_owned())
            } else {
                Value::Null
            };
            rows.push(project_info_row(&cols, &|col| match col {
                "COLUMN_NAME" => Value::Str(name.clone()),
                "IS_NULLABLE" => Value::Str(if nullable { "YES" } else { "NO" }.to_owned()),
                "COLUMN_DEFAULT" => Value::Null,
                "COLUMN_TYPE" | "DATA_TYPE" => Value::Str(mysql_ty.to_owned()),
                "COLUMN_KEY" => Value::Str(key_str.to_owned()),
                "EXTRA" => Value::Str(if auto_inc { "auto_increment" } else { "" }.to_owned()),
                "CHARACTER_MAXIMUM_LENGTH" => max_len.clone(),
                "NEEDS_QUOTE" => Value::Bool(true),
                "COLLATION_NAME" => collation.clone(),
                "TABLE_NAME" => Value::Str(tbl.clone()),
                "ORDINAL_POSITION" => Value::I64(i64::try_from(ord + 1).unwrap_or(1)),
                _ => Value::Str(String::new()),
            }));
        }
    }
    Ok(ExecOutcome::ResultSet {
        columns: cols,
        rows,
    })
}

async fn build_info_statistics(
    session: &mut BridgeSession,
    select_cols: &[String],
    table_filter: Option<&str>,
    index_filter: Option<&str>,
) -> Result<ExecOutcome, HpqlError> {
    let tables = if let Some(t) = table_filter {
        vec![t.to_owned()]
    } else {
        list_hpql_tables(session).await?
    };
    let default_cols = [
        "INDEX_NAME".to_owned(),
        "NON_UNIQUE".to_owned(),
        "COLUMN_NAME".to_owned(),
        "TABLE_NAME".to_owned(),
    ];
    let cols: Vec<String> = if select_cols.is_empty() || select_cols == ["*"] {
        default_cols.to_vec()
    } else {
        select_cols.to_vec()
    };
    let mut rows = Vec::new();
    for tbl in tables {
        let Ok(QueryResponse::Rows { rows: src_rows, .. }) = session
            .hpql
            .query(&format!("SHOW INDEXES ON `{tbl}`;"), HashMap::new())
            .await
        else {
            continue;
        };
        for r in src_rows {
            let raw_idx_name = cell_str(&r, 0);
            let idx_name = if raw_idx_name == "pk_composite" {
                "PRIMARY".to_owned()
            } else {
                raw_idx_name
            };
            if let Some(f) = index_filter
                && !idx_name.eq_ignore_ascii_case(f)
            {
                continue;
            }
            let kind = cell_str(&r, 1);
            let cols_str = cell_str(&r, 2);
            let non_unique = i64::from(kind != "UNIQUE");
            for (seq, col) in cols_str.split(',').enumerate() {
                let col_name = col.split_whitespace().next().unwrap_or("").trim();
                if col_name.is_empty() {
                    continue;
                }
                rows.push(project_info_row(&cols, &|c| match c {
                    "INDEX_NAME" => Value::Str(idx_name.clone()),
                    "NON_UNIQUE" => Value::I64(non_unique),
                    "COLUMN_NAME" => Value::Str(col_name.to_owned()),
                    "SEQ_IN_INDEX" => Value::I64(i64::try_from(seq + 1).unwrap_or(1)),
                    "TABLE_NAME" => Value::Str(tbl.clone()),
                    _ => Value::Str(String::new()),
                }));
            }
        }
    }
    Ok(ExecOutcome::ResultSet {
        columns: cols,
        rows,
    })
}

fn build_show_variables(like: Option<&str>) -> ExecOutcome {
    let all = [
        ("character_set_server", "utf8mb4"),
        ("collation_server", "utf8mb4_bin"),
        ("innodb_file_per_table", "ON"),
        ("lower_case_table_names", "0"),
        ("max_allowed_packet", "67108864"),
        ("sql_mode", "STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION"),
        ("version", crate::protocol::SERVER_VERSION),
    ];
    let rows = all
        .iter()
        .filter(|(k, _)| like.is_none_or(|p| simple_like_match(k, p)))
        .map(|(k, v)| Row {
            values: vec![Value::Str((*k).to_owned()), Value::Str((*v).to_owned())],
        })
        .collect();
    ExecOutcome::ResultSet {
        columns: vec!["Variable_name".to_owned(), "Value".to_owned()],
        rows,
    }
}

fn build_show_collation() -> ExecOutcome {
    ExecOutcome::ResultSet {
        columns: vec![
            "Collation".to_owned(),
            "Charset".to_owned(),
            "Id".to_owned(),
            "Default".to_owned(),
            "Compiled".to_owned(),
            "Sortlen".to_owned(),
        ],
        rows: vec![Row {
            values: vec![
                Value::Str("utf8mb4_bin".to_owned()),
                Value::Str("utf8mb4".to_owned()),
                Value::I64(46),
                Value::Str(String::new()),
                Value::Str("Yes".to_owned()),
                Value::I64(1),
            ],
        }],
    }
}

fn hpql_to_mysql_type(hpql_ty: &str) -> &'static str {
    match hpql_ty {
        "bool" => "tinyint(1)",
        "i32" => "int(11)",
        "i64" => "bigint(20)",
        "f64" => "double",
        "bytes" => "longblob",
        "timestamp" => "datetime",
        "date" => "date",
        _ => "varchar(255)",
    }
}

fn cell_str(row: &Row, idx: usize) -> String {
    match row.values.get(idx) {
        Some(Value::Str(s)) => s.clone(),
        Some(other) => format!("{other:?}"),
        None => String::new(),
    }
}

fn cell_bool(row: &Row, idx: usize) -> bool {
    matches!(row.values.get(idx), Some(Value::Bool(true)))
}

fn simple_like_match(text: &str, pattern: &str) -> bool {
    let t = text.to_ascii_lowercase();
    let p = pattern.to_ascii_lowercase();
    if p == "%" {
        return true;
    }
    if let Some(sub) = p.strip_prefix('%').and_then(|s| s.strip_suffix('%')) {
        return t.contains(sub);
    }
    if let Some(suffix) = p.strip_prefix('%') {
        return t.ends_with(suffix);
    }
    if let Some(prefix) = p.strip_suffix('%') {
        return t.starts_with(prefix);
    }
    t == p
}

async fn send_hpql_err<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    err: &HpqlError,
) -> io::Result<()> {
    let msg = err.to_string();
    let (code, state) = match err {
        HpqlError::AuthFailed | HpqlError::PermissionDenied(_) => (1045, "28000"),
        HpqlError::Syntax { .. } => (1064, "42000"),
        HpqlError::Storage(s) if s.contains("conflict") => (1062, "23000"),
        HpqlError::Storage(s) if s.contains("does not exist") => (1146, "42S02"),
        _ => (1105, "HY000"),
    };
    write_err(writer, seq, code, state, &msg).await
}

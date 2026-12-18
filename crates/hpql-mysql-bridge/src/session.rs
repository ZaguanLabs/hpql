#![forbid(unsafe_code)]

//! Per-connection `MySQL` wire session bridged 1:1 to an authenticated `hpqld` `HPQL/1` session.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use hpql_client::{Client, Endpoint};
use hpql_core::{HpqlError, Row, Value};
use hpql_wire::QueryResponse;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, warn};

use crate::protocol::{
    COM_INIT_DB, COM_PING, COM_QUERY, COM_QUIT, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE,
    COM_STMT_RESET, decode_stmt_execute_params, parse_client_handshake, read_body,
    read_handshake_packet, read_packet_header, write_binary_resultset, write_err,
    write_initial_handshake, write_ok, write_stmt_prepare_ok, write_text_resultset,
};
use crate::translate::{SqlPlan, SystemValue, count_placeholders, plan_sql};

static NEXT_CONN_ID: AtomicU32 = AtomicU32::new(1);

/// Bridge runtime configuration shared across all incoming `MySQL` connections.
#[derive(Debug)]
pub(crate) struct BridgeConfig {
    pub connections: hpql_wire::listener::Connections,
    pub slow_threshold: Duration,
    pub slow_logs: hpql_wire::listener::LogLimiter,
    pub requests: tokio::sync::Semaphore,
    pub idle: Duration,
    pub hpql_endpoint: Endpoint,
    pub default_database: Option<String>,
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
    Ok {
        affected: u64,
        last_insert_id: u64,
    },
    ResultSet {
        columns: Vec<String>,
        rows: Vec<Row>,
    },
}

/// Runs a complete `MySQL` protocol connection from handshake through `COM_QUIT` or EOF.
pub(crate) async fn handle_mysql_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    cfg: Arc<BridgeConfig>,
) -> io::Result<()> {
    let mut stop = std::pin::pin!(cfg.connections.stopping());
    let handshake = tokio::select! {
        biased;
        () = &mut stop => return Ok(()),
        result = tokio::time::timeout(Duration::from_secs(15), handshake_and_connect(&mut stream, &cfg)) => result,
    };
    let Ok(result) = handshake else { return Ok(()) };
    let Some(mut session) = result? else {
        return Ok(());
    };

    loop {
        let request = tokio::select! {
            biased;
            () = &mut stop => return Ok(()),
            result = read_command(&mut stream, &cfg) => result?,
        };
        let Some((cmd_seq, payload, _slot)) = request else {
            break;
        };
        if payload.is_empty() {
            continue;
        }
        let cmd = payload[0];
        let body = &payload[1..];
        let reply_seq = cmd_seq.wrapping_add(1);
        let started = (!cfg.slow_threshold.is_zero()
            && matches!(cmd, COM_QUERY | COM_STMT_EXECUTE))
        .then(Instant::now);
        let command = dispatch_command(&mut stream, &mut session, cmd, body, reply_seq);
        // A timed-out backend exchange must never be reused for a different command.
        let Ok(result) = tokio::time::timeout(Duration::from_secs(120), command).await else {
            if cfg.slow_logs.allow() {
                warn!(cmd, "bridge command timed out, closing backend connection");
            }
            return Ok(());
        };
        if let Some(started) = started
            && started.elapsed() >= cfg.slow_threshold
            && cfg.slow_logs.allow()
        {
            warn!(
                cmd,
                elapsed_ms = started.elapsed().as_millis(),
                "slow bridge command"
            );
        }
        if !result? {
            break;
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(1), session.hpql.close()).await;
    Ok(())
}

async fn read_command<'a, S: AsyncRead + Unpin>(
    stream: &mut S,
    cfg: &'a BridgeConfig,
) -> io::Result<Option<(u8, Vec<u8>, tokio::sync::SemaphorePermit<'a>)>> {
    let Ok(header) = tokio::time::timeout(cfg.idle, read_packet_header(stream, 8 << 20)).await
    else {
        return Ok(None);
    };
    let Some((seq, len)) = header? else {
        return Ok(None);
    };
    let Ok(Ok(slot)) = tokio::time::timeout(Duration::from_secs(5), cfg.requests.acquire()).await
    else {
        if cfg.slow_logs.allow() {
            warn!("bridge command queue timed out, check concurrency and backend latency");
        }
        return Ok(None);
    };
    let Ok(payload) = tokio::time::timeout(Duration::from_secs(30), read_body(stream, len)).await
    else {
        return Ok(None);
    };
    Ok(Some((seq, payload?, slot)))
}

async fn handshake_and_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cfg: &BridgeConfig,
) -> io::Result<Option<BridgeSession>> {
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let pending = Client::begin_mysql_native(&cfg.hpql_endpoint)
        .await
        .map_err(io::Error::other)?;

    write_initial_handshake(stream, conn_id, pending.challenge()).await?;

    let Some((seq, payload)) = read_handshake_packet(stream).await? else {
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
    let mut hpql = match pending
        .finish(&hs.username, &hs.auth_response, target_db.clone())
        .await
    {
        Ok(client) => client,
        Err(e) => {
            let (code, state, message) = match e {
                HpqlError::AuthFailed => (1045, "28000", "Access denied"),
                HpqlError::PermissionDenied(_) => (1044, "42000", "Database access denied"),
                _ => (2002, "HY000", "HPQL backend unavailable"),
            };
            write_err(stream, seq.wrapping_add(1), code, state, message).await?;
            return Ok(None);
        }
    };

    if hpql
        .query("SET strict_indexes = false;", HashMap::new())
        .await
        .is_err()
    {
        write_err(
            stream,
            seq.wrapping_add(1),
            2002,
            "HY000",
            "HPQL session setup failed",
        )
        .await?;
        return Ok(None);
    }

    let initial_db = target_db.unwrap_or_else(|| "default".to_owned());

    write_ok(stream, seq.wrapping_add(1), 0, 0).await?;
    debug!(conn_id, "MySQL bridge session authenticated");

    Ok(Some(BridgeSession {
        conn_id,
        hpql,
        database: initial_db,
        last_insert_id: 0,
        next_stmt_id: 1,
        stmts: HashMap::new(),
    }))
}

async fn dispatch_command<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    session: &mut BridgeSession,
    cmd: u8,
    body: &[u8],
    reply_seq: u8,
) -> io::Result<bool> {
    if matches!(cmd, COM_QUERY | COM_STMT_PREPARE) && body.len() > crate::translate::MAX_SQL_BYTES {
        write_err(stream, reply_seq, 1153, "08S01", "SQL exceeds 1 MiB").await?;
        return Ok(true);
    }
    match cmd {
        COM_QUIT => return Ok(false),
        COM_PING => {
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), session.hpql.ping()).await,
                Ok(Ok(()))
            ) {
                write_err(stream, reply_seq, 2013, "HY000", "HPQL backend unavailable").await?;
                return Ok(false);
            }
            write_ok(stream, reply_seq, 0, 0).await?;
        }
        COM_STMT_RESET => {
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
                    debug!(conn_id = session.conn_id, "COM_INIT_DB failed");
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
                    debug!(conn_id = session.conn_id, "COM_QUERY failed");
                    send_hpql_err(stream, reply_seq, &e).await?;
                }
            }
        }
        COM_STMT_PREPARE => {
            let sql = String::from_utf8_lossy(body).into_owned();
            let num_params = count_placeholders(&sql);
            if !can_prepare(&session.stmts, sql.len(), num_params) {
                write_err(
                    stream,
                    reply_seq,
                    1461,
                    "42000",
                    "prepared statement limit exceeded",
                )
                .await?;
                return Ok(true);
            }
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

fn can_prepare(stmts: &HashMap<u32, PreparedStmt>, bytes: usize, params: u16) -> bool {
    if stmts.len() >= 256 || params > 4096 {
        return false;
    }
    let retained = stmts
        .values()
        .map(|stmt| stmt.sql.len() + 2 * stmt.num_params)
        .sum::<usize>();
    retained + bytes + 2 * usize::from(params) <= 1024 * 1024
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
            debug!(conn_id = session.conn_id, "COM_STMT_EXECUTE failed");
            send_hpql_err(stream, reply_seq, &e).await
        }
    }
}

async fn execute_sql(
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
        SqlPlan::Hpql(stmt) => execute_hpql_statement(session, &stmt, bound).await,
        SqlPlan::TooComplex => Err(HpqlError::ResourceLimit(
            "SQL translation limit exceeded".into(),
        )),
        SqlPlan::UnsupportedTransaction => {
            Err(HpqlError::Wire("unsupported transaction control".into()))
        }
    }
}

async fn execute_hpql_statement(
    session: &mut BridgeSession,
    stmt: &str,
    bound: &[Value],
) -> Result<ExecOutcome, HpqlError> {
    let mut params = HashMap::with_capacity(bound.len());
    for (i, val) in bound.iter().enumerate() {
        params.insert(format!("p{}", i + 1), val.clone());
    }

    let resp = session.hpql.query(stmt, params).await?;
    if let QueryResponse::Rows {
        columns,
        rows,
        affected,
        last_insert_id,
        ..
    } = resp
    {
        if !columns.is_empty() {
            return Ok(ExecOutcome::ResultSet { columns, rows });
        }
        let id = last_insert_id.and_then(|id| u64::try_from(id).ok());
        if let Some(id) = id {
            session.last_insert_id = id;
        }
        return Ok(ExecOutcome::Ok {
            affected,
            last_insert_id: id.unwrap_or(0),
        });
    }
    Ok(ExecOutcome::Ok {
        affected: 0,
        last_insert_id: 0,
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

fn project_info_row(
    remaining: &mut usize,
    select_cols: &[String],
    lookup: &dyn Fn(&str) -> Value,
) -> Result<Row, HpqlError> {
    let mut values = Vec::new();
    for column in select_cols {
        let v = lookup(&column.to_ascii_uppercase());
        let bytes = 96 + if let Value::Str(s) = &v { s.len() } else { 0 };
        *remaining = remaining
            .checked_sub(bytes)
            .ok_or_else(|| HpqlError::ResourceLimit("metadata result too large".into()))?;
        values.push(v);
    }
    Ok(Row { values })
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
                column_default(&r),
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
    let mut remaining = hpql_wire::MAX_PAYLOAD_LEN;
    let rows = tables
        .into_iter()
        .filter(|t| table_filter.is_none_or(|f| t.eq_ignore_ascii_case(f)))
        .map(|t| {
            project_info_row(&mut remaining, &cols, &|col| match col {
                "TABLE_SCHEMA" => Value::Str(db_name.clone()),
                "TABLE_NAME" => Value::Str(t.clone()),
                "ENGINE" => Value::Str("InnoDB".to_owned()),
                "TABLE_TYPE" => Value::Str("BASE TABLE".to_owned()),
                "AUTO_INCREMENT" => Value::Null,
                "TABLE_COLLATION" => Value::Str("utf8mb4_bin".to_owned()),
                _ => Value::Str(String::new()),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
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
    let mut remaining = hpql_wire::MAX_PAYLOAD_LEN;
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
            let max_len = match mysql_ty {
                "mediumtext" => Some("16777215"),
                "longtext" | "longblob" => Some("4294967295"),
                "blob" => Some("65535"),
                _ if mysql_ty.starts_with("varchar(")
                    || mysql_ty.starts_with("char(")
                    || mysql_ty.starts_with("varbinary(") =>
                {
                    mysql_ty
                        .split_once('(')
                        .and_then(|(_, n)| n.strip_suffix(')'))
                }
                _ => None,
            }
            .map_or(Value::Null, |v| Value::Str(v.into()));
            let collation = if hpql_ty.starts_with("str")
                || hpql_ty.starts_with("char(")
                || matches!(mysql_ty, "mediumtext" | "longtext")
            {
                Value::Str("utf8mb4_bin".to_owned())
            } else {
                Value::Null
            };
            rows.push(project_info_row(&mut remaining, &cols, &|col| match col {
                "COLUMN_NAME" => Value::Str(name.clone()),
                "IS_NULLABLE" => Value::Str(if nullable { "YES" } else { "NO" }.to_owned()),
                "COLUMN_DEFAULT" => r.values.get(7).cloned().unwrap_or(Value::Null),
                "COLUMN_TYPE" => Value::Str(mysql_ty.to_owned()),
                "DATA_TYPE" => Value::Str(
                    mysql_ty
                        .split_once('(')
                        .map_or(mysql_ty, |(base, _)| base)
                        .to_owned(),
                ),
                "COLUMN_KEY" => Value::Str(key_str.to_owned()),
                "EXTRA" => Value::Str(if auto_inc { "auto_increment" } else { "" }.to_owned()),
                "CHARACTER_MAXIMUM_LENGTH" => max_len.clone(),
                "NEEDS_QUOTE" => Value::Bool(true),
                "COLLATION_NAME" => collation.clone(),
                "TABLE_NAME" => Value::Str(tbl.clone()),
                "ORDINAL_POSITION" => Value::I64(i64::try_from(ord + 1).unwrap_or(1)),
                _ => Value::Str(String::new()),
            })?);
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
    let mut remaining = hpql_wire::MAX_PAYLOAD_LEN;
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
                rows.push(project_info_row(&mut remaining, &cols, &|c| match c {
                    "INDEX_NAME" => Value::Str(idx_name.clone()),
                    "NON_UNIQUE" => Value::I64(non_unique),
                    "COLUMN_NAME" => Value::Str(col_name.to_owned()),
                    "SEQ_IN_INDEX" => Value::I64(i64::try_from(seq + 1).unwrap_or(1)),
                    "TABLE_NAME" => Value::Str(tbl.clone()),
                    _ => Value::Str(String::new()),
                })?);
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

fn hpql_to_mysql_type(hpql_ty: &str) -> &str {
    match hpql_ty {
        "bool" => "tinyint(1)",
        "i16" => "smallint(6)",
        "u32" => "int(10) unsigned",
        "blob" | "mediumtext" | "longtext" => hpql_ty,
        _ if hpql_ty.starts_with("char(") || hpql_ty.starts_with("varbinary(") => hpql_ty,
        "i32" => "int(11)",
        "i64" => "bigint(20)",
        "f64" => "double",
        "bytes" => "longblob",
        "timestamp" => "datetime",
        "date" => "date",
        _ => "varchar(255)",
    }
}

fn column_default(row: &Row) -> Value {
    match row.values.get(6) {
        Some(Value::Bool(b)) => Value::Str(if *b { "TRUE" } else { "FALSE" }.into()),
        Some(Value::I64(n)) => Value::Str(n.to_string()),
        Some(Value::Str(s)) => Value::Str(s.clone()),
        _ => Value::Null,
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
        HpqlError::TransactionConflict => (1213, "40001"),
        HpqlError::ResourceLimit(_) => (1226, "42000"),
        HpqlError::Storage(s) if s.contains("conflict") => (1062, "23000"),
        HpqlError::Storage(s) if s.contains("does not exist") => (1146, "42S02"),
        _ => (1105, "HY000"),
    };
    write_err(writer, seq, code, state, &msg).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ping_checks_the_backend_and_closes_on_loss() -> anyhow::Result<()> {
        use hpql_wire::{AuthOk, Frame, Opcode, read_frame, read_handshake, write_frame};
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = backend.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = backend.accept().await.unwrap();
            read_handshake(&mut stream).await.unwrap();
            let auth = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(auth.opcode, Opcode::AuthRequest);
            let accepted = Frame::from_json(
                0,
                Opcode::AuthOk,
                &AuthOk {
                    server_version: "test".into(),
                    session_id: 1,
                    database: "default".into(),
                },
            )
            .unwrap();
            write_frame(&mut stream, &accepted).await.unwrap();
            let mut ping = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(ping.opcode, Opcode::Ping);
            ping.opcode = Opcode::Pong;
            write_frame(&mut stream, &ping).await.unwrap();
        });
        let hpql = Client::connect(&hpql_client::ClientConfig {
            endpoint: Endpoint::InsecureTcp {
                host: "127.0.0.1".into(),
                port,
            },
            username: "test".into(),
            password: "test".into(),
            database: None,
        })
        .await?;
        let mut session = BridgeSession {
            conn_id: 1,
            hpql,
            database: "default".into(),
            last_insert_id: 0,
            next_stmt_id: 1,
            stmts: HashMap::new(),
        };
        let (mut stream, mut client) = tokio::io::duplex(1024);
        for expected in [true, false] {
            let keep = dispatch_command(&mut stream, &mut session, COM_PING, &[], 1).await?;
            assert_eq!(keep, expected);
            let (seq, len) = read_packet_header(&mut client, 1024).await?.unwrap();
            assert_eq!(seq, 1);
            let reply = read_body(&mut client, len).await?;
            if expected {
                assert_eq!(reply[0], 0);
            } else {
                assert_eq!(reply[0], 0xff);
                assert_eq!(u16::from_le_bytes([reply[1], reply[2]]), 2013);
            }
        }
        server.await?;
        Ok(())
    }

    #[test]
    fn closing_a_prepared_statement_restores_capacity() {
        let mut statements = HashMap::new();
        assert!(!can_prepare(&statements, 1, 4097));
        assert!(!can_prepare(&statements, 1024 * 1024, 1));
        for id in 0..256 {
            statements.insert(
                id,
                PreparedStmt {
                    sql: "SELECT ?".into(),
                    num_params: 1,
                    param_types: Vec::new(),
                },
            );
        }
        assert!(!can_prepare(&statements, 8, 1));
        statements.remove(&3);
        assert!(can_prepare(&statements, 8, 1));
    }
}

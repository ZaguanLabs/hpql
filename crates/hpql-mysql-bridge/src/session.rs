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
use tokio::io::{AsyncRead, AsyncWrite, BufWriter};
use tracing::{debug, warn};

use crate::protocol::{
    COM_INIT_DB, COM_PING, COM_QUERY, COM_QUIT, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE,
    COM_STMT_RESET, COM_STMT_SEND_LONG_DATA, SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_IN_TRANS,
    decode_stmt_execute_params, parse_client_handshake, read_body, read_handshake_packet,
    read_packet_header, write_binary_resultset, write_err, write_initial_handshake, write_ok,
    write_stmt_prepare_ok, write_text_resultset,
};
use crate::translate::{
    MAX_ALLOWED_PACKET_STR, SqlPlan, SystemValue, count_placeholders, plan_sql, validate_ident,
};

static NEXT_CONN_ID: AtomicU32 = AtomicU32::new(1);
const MAX_STMT_LONG_DATA_BYTES: usize = 8 << 20;
const MAX_CONN_LONG_DATA_BYTES: usize = 16 << 20;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const BACKEND_IO_TIMEOUT: Duration = Duration::from_secs(115);

/// Bridge runtime configuration shared across all incoming `MySQL` connections.
#[derive(Debug)]
pub(crate) struct BridgeConfig {
    pub connections: hpql_wire::listener::Connections,
    pub slow_threshold: Duration,
    pub slow_logs: hpql_wire::listener::LogLimiter,
    pub requests: tokio::sync::Semaphore,
    /// Reserved admission lane for `COMMIT`/`ROLLBACK` so row-lock waiters filling
    /// `requests` can never starve a lock holder from ending its transaction.
    pub tx_finish: tokio::sync::Semaphore,
    pub idle: Duration,
    pub hpql_endpoint: Endpoint,
    pub default_database: Option<String>,
}

struct PreparedStmt {
    sql_len: usize,
    plan: Arc<SqlPlan>,
    num_params: usize,
    param_types: Vec<(u8, bool)>,
    long_data: HashMap<u16, Vec<u8>>,
    long_data_bytes: usize,
    long_data_overflow: bool,
}

impl PreparedStmt {
    fn clear_long_data(&mut self) {
        self.long_data.clear();
        self.long_data_bytes = 0;
        self.long_data_overflow = false;
    }
}

struct BridgeSession {
    locks: crate::named_locks::NamedLocks,
    conn_id: u32,
    hpql: Client,
    database: String,
    last_insert_id: u64,
    in_transaction: bool,
    next_stmt_id: u32,
    stmts: HashMap<u32, PreparedStmt>,
}

impl BridgeSession {
    const fn status_flags(&self) -> u16 {
        if self.in_transaction {
            SERVER_STATUS_IN_TRANS | SERVER_STATUS_AUTOCOMMIT
        } else {
            SERVER_STATUS_AUTOCOMMIT
        }
    }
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

enum BridgeError {
    Hpql(HpqlError),
    MySql {
        code: u16,
        state: &'static str,
        message: String,
    },
}

impl From<HpqlError> for BridgeError {
    fn from(err: HpqlError) -> Self {
        Self::Hpql(err)
    }
}

enum CommandReply {
    None,
    Quit,
    Ok {
        affected: u64,
        last_insert_id: u64,
    },
    Err {
        code: u16,
        state: &'static str,
        message: String,
        close: bool,
    },
    HpqlErr(HpqlError),
    TextResultSet {
        columns: Vec<String>,
        rows: Vec<Row>,
    },
    BinaryResultSet {
        columns: Vec<String>,
        rows: Vec<Row>,
    },
    StmtPrepareOk {
        stmt_id: u32,
        num_params: u16,
    },
}

/// Runs a complete `MySQL` protocol connection from handshake through `COM_QUIT` or EOF.
pub(crate) async fn handle_mysql_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    cfg: Arc<BridgeConfig>,
) -> io::Result<()> {
    let mut stream = BufWriter::with_capacity(16 * 1024, stream);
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
            () = &mut stop => break,
            result = read_command(&mut stream, &cfg) => result?,
        };
        let Some((cmd_seq, payload)) = request else {
            break;
        };
        if payload.is_empty() {
            continue;
        }
        if !handle_command_packet(&mut stream, &mut session, &cfg, cmd_seq, &payload).await? {
            break;
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(1), session.hpql.close()).await;
    Ok(())
}

fn is_tx_end_command(session: &BridgeSession, cmd: u8, body: &[u8]) -> bool {
    match cmd {
        COM_QUERY => {
            if body.len() > 64 {
                return false;
            }
            let Ok(sql) = std::str::from_utf8(body) else {
                return false;
            };
            let trimmed = sql.trim().trim_end_matches(';').trim();
            trimmed.eq_ignore_ascii_case("COMMIT")
                || trimmed.eq_ignore_ascii_case("COMMIT WORK")
                || trimmed.eq_ignore_ascii_case("ROLLBACK")
                || trimmed.eq_ignore_ascii_case("ROLLBACK WORK")
        }
        COM_STMT_EXECUTE if body.len() >= 4 => {
            let stmt_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
            session.stmts.get(&stmt_id).is_some_and(|stmt| {
                matches!(
                    stmt.plan.as_ref(),
                    SqlPlan::Hpql(s)
                        if s.eq_ignore_ascii_case("COMMIT;") || s.eq_ignore_ascii_case("ROLLBACK;")
                )
            })
        }
        _ => false,
    }
}

async fn acquire_command_slot(
    cfg: &BridgeConfig,
    tx_end: bool,
) -> Option<tokio::sync::SemaphorePermit<'_>> {
    if let Ok(permit) = cfg.requests.try_acquire() {
        return Some(permit);
    }
    if tx_end {
        if let Ok(permit) = cfg.tx_finish.try_acquire() {
            return Some(permit);
        }
        return tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                biased;
                p = cfg.tx_finish.acquire() => p,
                p = cfg.requests.acquire() => p,
            }
        })
        .await
        .ok()?
        .ok();
    }
    tokio::time::timeout(Duration::from_secs(5), cfg.requests.acquire())
        .await
        .ok()?
        .ok()
}

fn reply_for_hpql_error(session: &BridgeSession, err: HpqlError) -> CommandReply {
    if session.hpql.is_poisoned() {
        if matches!(err, HpqlError::CommitOutcomeUnknown(_)) {
            return CommandReply::Err {
                code: 1180,
                state: "HY000",
                message: err.to_string(),
                close: true,
            };
        }
        return CommandReply::Err {
            code: 2013,
            state: "HY000",
            message: "Lost connection to HPQL backend during query".to_owned(),
            close: true,
        };
    }
    CommandReply::HpqlErr(err)
}

async fn handle_command_packet<W: AsyncWrite + Unpin>(
    stream: &mut W,
    session: &mut BridgeSession,
    cfg: &BridgeConfig,
    cmd_seq: u8,
    payload: &[u8],
) -> io::Result<bool> {
    let cmd = payload[0];
    let body = &payload[1..];
    let reply_seq = cmd_seq.wrapping_add(1);

    // Local-only, reply-free commands never need a backend execution slot.
    match cmd {
        COM_QUIT => return Ok(false),
        COM_STMT_CLOSE => {
            handle_stmt_close(session, body);
            return Ok(true);
        }
        COM_STMT_SEND_LONG_DATA => {
            handle_stmt_send_long_data(session, body);
            return Ok(true);
        }
        _ => {}
    }

    let tx_end = is_tx_end_command(session, cmd, body);
    let Some(slot) = acquire_command_slot(cfg, tx_end).await else {
        if cfg.slow_logs.allow() {
            warn!("bridge command queue timed out, check concurrency and backend latency");
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            write_err(
                stream,
                reply_seq,
                1205,
                "HY000",
                "bridge busy: concurrency limit reached",
            ),
        )
        .await;
        return Ok(true);
    };

    let started = (!cfg.slow_threshold.is_zero() && matches!(cmd, COM_QUERY | COM_STMT_EXECUTE))
        .then(Instant::now);
    let command = execute_command(session, cmd, body, Some(slot));
    // A timed-out backend exchange must never be reused for a different command.
    let Ok(reply) = tokio::time::timeout(COMMAND_TIMEOUT, command).await else {
        if cfg.slow_logs.allow() {
            warn!(cmd, "bridge command timed out, closing backend connection");
        }
        return Ok(false);
    };
    // Release the concurrency slot before writing to a potentially slow client.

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
    let Ok(keep_res) = tokio::time::timeout(
        WRITE_TIMEOUT,
        write_command_reply(
            stream,
            &session.database,
            session.status_flags(),
            reply_seq,
            reply,
        ),
    )
    .await
    else {
        return Ok(false);
    };
    keep_res
}

async fn read_command<S: AsyncRead + Unpin>(
    stream: &mut S,
    cfg: &BridgeConfig,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let Ok(header) = tokio::time::timeout(cfg.idle, read_packet_header(stream, 8 << 20)).await
    else {
        return Ok(None);
    };
    let Some((seq, len)) = header? else {
        return Ok(None);
    };
    let Ok(payload) = tokio::time::timeout(Duration::from_secs(30), read_body(stream, len)).await
    else {
        return Ok(None);
    };
    Ok(Some((seq, payload?)))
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
        Ok(client) => client.with_io_timeout(BACKEND_IO_TIMEOUT),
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

    write_ok(stream, seq.wrapping_add(1), 0, 0, SERVER_STATUS_AUTOCOMMIT).await?;
    debug!(conn_id, "MySQL bridge session authenticated");

    Ok(Some(BridgeSession {
        conn_id,
        hpql,
        database: initial_db,
        last_insert_id: 0,
        in_transaction: false,
        next_stmt_id: 1,
        stmts: HashMap::new(),
        locks: crate::named_locks::NamedLocks::default(),
    }))
}

fn handle_stmt_close(session: &mut BridgeSession, body: &[u8]) {
    if body.len() >= 4 {
        let stmt_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        session.stmts.remove(&stmt_id);
    }
}

fn handle_stmt_send_long_data(session: &mut BridgeSession, body: &[u8]) {
    if body.len() < 6 {
        return;
    }
    let stmt_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let param_id = u16::from_le_bytes([body[4], body[5]]);
    let data = &body[6..];
    let conn_bytes: usize = session.stmts.values().map(|s| s.long_data_bytes).sum();
    let Some(stmt) = session.stmts.get_mut(&stmt_id) else {
        return;
    };
    if usize::from(param_id) >= stmt.num_params {
        stmt.long_data_overflow = true;
        return;
    }
    if stmt.long_data_overflow {
        return;
    }
    let new_stmt_bytes = stmt.long_data_bytes.saturating_add(data.len());
    let new_conn_bytes = conn_bytes.saturating_add(data.len());
    if new_stmt_bytes > MAX_STMT_LONG_DATA_BYTES || new_conn_bytes > MAX_CONN_LONG_DATA_BYTES {
        stmt.long_data.clear();
        stmt.long_data_bytes = 0;
        stmt.long_data_overflow = true;
        return;
    }
    stmt.long_data
        .entry(param_id)
        .or_default()
        .extend_from_slice(data);
    stmt.long_data_bytes = new_stmt_bytes;
}

async fn execute_command(
    session: &mut BridgeSession,
    cmd: u8,
    body: &[u8],
    slot: Option<tokio::sync::SemaphorePermit<'_>>,
) -> CommandReply {
    if matches!(cmd, COM_QUERY | COM_STMT_PREPARE) && body.len() > crate::translate::MAX_SQL_BYTES {
        return CommandReply::Err {
            code: 1153,
            state: "08S01",
            message: "SQL exceeds 1 MiB".to_owned(),
            close: false,
        };
    }
    match cmd {
        COM_QUIT => CommandReply::Quit,
        COM_PING => execute_ping_cmd(session).await,
        COM_STMT_RESET => execute_stmt_reset_cmd(session, body),
        COM_INIT_DB => execute_init_db_cmd(session, body).await,
        COM_QUERY => execute_query_cmd(session, body, slot).await,
        COM_STMT_PREPARE => execute_prepare_cmd(session, body),
        COM_STMT_EXECUTE => execute_stmt(session, body, slot).await,
        COM_STMT_CLOSE => {
            handle_stmt_close(session, body);
            CommandReply::None
        }
        COM_STMT_SEND_LONG_DATA => {
            handle_stmt_send_long_data(session, body);
            CommandReply::None
        }
        other => CommandReply::Err {
            code: 1047,
            state: "08S01",
            message: format!("unsupported MySQL command 0x{other:02X}"),
            close: false,
        },
    }
}

async fn execute_ping_cmd(session: &mut BridgeSession) -> CommandReply {
    if !matches!(
        tokio::time::timeout(Duration::from_secs(5), session.hpql.ping()).await,
        Ok(Ok(()))
    ) {
        return CommandReply::Err {
            code: 2013,
            state: "HY000",
            message: "HPQL backend unavailable".to_owned(),
            close: true,
        };
    }
    CommandReply::Ok {
        affected: 0,
        last_insert_id: 0,
    }
}

fn execute_stmt_reset_cmd(session: &mut BridgeSession, body: &[u8]) -> CommandReply {
    if body.len() >= 4 {
        let stmt_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let Some(stmt) = session.stmts.get_mut(&stmt_id) else {
            return CommandReply::Err {
                code: 1243,
                state: "HY000",
                message: "Unknown prepared statement handler".to_owned(),
                close: false,
            };
        };
        stmt.clear_long_data();
    }
    CommandReply::Ok {
        affected: 0,
        last_insert_id: 0,
    }
}

async fn execute_init_db_cmd(session: &mut BridgeSession, body: &[u8]) -> CommandReply {
    let db = String::from_utf8_lossy(body).trim().to_owned();
    if validate_ident(&db).is_none() {
        return CommandReply::Err {
            code: 1102,
            state: "42000",
            message: "Incorrect database name".to_owned(),
            close: false,
        };
    }
    match session
        .hpql
        .query(&format!("USE `{db}`;"), HashMap::new())
        .await
    {
        Ok(_) => {
            session.database = db;
            CommandReply::Ok {
                affected: 0,
                last_insert_id: 0,
            }
        }
        Err(e) => {
            debug!(conn_id = session.conn_id, "COM_INIT_DB failed");
            reply_for_hpql_error(session, e)
        }
    }
}

async fn execute_query_cmd(
    session: &mut BridgeSession,
    body: &[u8],
    slot: Option<tokio::sync::SemaphorePermit<'_>>,
) -> CommandReply {
    let Some((sql, values)) = crate::text::bind_literals(body) else {
        return CommandReply::Err {
            code: 1064,
            state: "42000",
            message: "Invalid SQL encoding or quoted literal".into(),
            close: false,
        };
    };
    let plan = plan_sql(&sql);
    match execute_plan(session, &plan, values, true, slot).await {
        Ok(ExecOutcome::Ok {
            affected,
            last_insert_id,
        }) => CommandReply::Ok {
            affected,
            last_insert_id,
        },
        Ok(ExecOutcome::ResultSet { columns, rows }) => {
            CommandReply::TextResultSet { columns, rows }
        }
        Err(BridgeError::Hpql(e)) => {
            debug!(conn_id = session.conn_id, "COM_QUERY failed");
            reply_for_hpql_error(session, e)
        }
        Err(BridgeError::MySql {
            code,
            state,
            message,
        }) => CommandReply::Err {
            code,
            state,
            message,
            close: false,
        },
    }
}

fn execute_prepare_cmd(session: &mut BridgeSession, body: &[u8]) -> CommandReply {
    let sql = String::from_utf8_lossy(body);
    let num_params = count_placeholders(&sql);
    if !can_prepare(&session.stmts, sql.len(), num_params) {
        return CommandReply::Err {
            code: 1461,
            state: "42000",
            message: "prepared statement limit exceeded".to_owned(),
            close: false,
        };
    }
    let stmt_id = session.next_stmt_id;
    session.next_stmt_id = session.next_stmt_id.wrapping_add(1).max(1);
    let plan = Arc::new(plan_sql(&sql));
    session.stmts.insert(
        stmt_id,
        PreparedStmt {
            sql_len: sql.len(),
            plan,
            num_params: usize::from(num_params),
            param_types: Vec::new(),
            long_data: HashMap::new(),
            long_data_bytes: 0,
            long_data_overflow: false,
        },
    );
    CommandReply::StmtPrepareOk {
        stmt_id,
        num_params,
    }
}

async fn write_command_reply<W: AsyncWrite + Unpin>(
    stream: &mut W,
    database: &str,
    status_flags: u16,
    reply_seq: u8,
    reply: CommandReply,
) -> io::Result<bool> {
    match reply {
        CommandReply::None => Ok(true),
        CommandReply::Quit => Ok(false),
        CommandReply::Ok {
            affected,
            last_insert_id,
        } => {
            write_ok(stream, reply_seq, affected, last_insert_id, status_flags).await?;
            Ok(true)
        }
        CommandReply::Err {
            code,
            state,
            message,
            close,
        } => {
            write_err(stream, reply_seq, code, state, &message).await?;
            Ok(!close)
        }
        CommandReply::HpqlErr(e) => {
            send_hpql_err(stream, reply_seq, &e).await?;
            Ok(true)
        }
        CommandReply::TextResultSet { columns, rows } => {
            write_text_resultset(stream, reply_seq, database, &columns, &rows, status_flags)
                .await?;
            Ok(true)
        }
        CommandReply::BinaryResultSet { columns, rows } => {
            write_binary_resultset(stream, reply_seq, database, &columns, &rows, status_flags)
                .await?;
            Ok(true)
        }
        CommandReply::StmtPrepareOk {
            stmt_id,
            num_params,
        } => {
            write_stmt_prepare_ok(stream, reply_seq, stmt_id, num_params, status_flags).await?;
            Ok(true)
        }
    }
}

#[cfg(test)]
async fn dispatch_command<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    session: &mut BridgeSession,
    cmd: u8,
    body: &[u8],
    reply_seq: u8,
) -> io::Result<bool> {
    let reply = execute_command(session, cmd, body, None).await;
    write_command_reply(
        stream,
        &session.database,
        session.status_flags(),
        reply_seq,
        reply,
    )
    .await
}

fn can_prepare(stmts: &HashMap<u32, PreparedStmt>, bytes: usize, params: u16) -> bool {
    if stmts.len() >= 256 || params > 4096 {
        return false;
    }
    let retained = stmts
        .values()
        .map(|stmt| stmt.sql_len + 2 * stmt.num_params)
        .sum::<usize>();
    retained + bytes + 2 * usize::from(params) <= 1024 * 1024
}

async fn execute_stmt(
    session: &mut BridgeSession,
    body: &[u8],
    slot: Option<tokio::sync::SemaphorePermit<'_>>,
) -> CommandReply {
    if body.len() < 4 {
        return CommandReply::Err {
            code: 1243,
            state: "HY000",
            message: "truncated stmt_id".to_owned(),
            close: false,
        };
    }
    let stmt_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let (plan, bound_values) = {
        let Some(stmt) = session.stmts.get_mut(&stmt_id) else {
            return CommandReply::Err {
                code: 1243,
                state: "HY000",
                message: "Unknown prepared statement handler".to_owned(),
                close: false,
            };
        };
        if stmt.long_data_overflow {
            stmt.clear_long_data();
            return CommandReply::Err {
                code: 1153,
                state: "08S01",
                message: "long data parameter exceeded limit or invalid parameter id".to_owned(),
                close: false,
            };
        }
        let decoded = decode_stmt_execute_params(
            body,
            stmt.num_params,
            &mut stmt.param_types,
            &stmt.long_data,
        );
        stmt.clear_long_data();
        match decoded {
            Ok(vals) => (Arc::clone(&stmt.plan), vals),
            Err(e) => {
                return CommandReply::Err {
                    code: 1210,
                    state: "HY000",
                    message: e.to_string(),
                    close: false,
                };
            }
        }
    };

    match execute_plan(session, &plan, bound_values, false, slot).await {
        Ok(ExecOutcome::Ok {
            affected,
            last_insert_id,
        }) => CommandReply::Ok {
            affected,
            last_insert_id,
        },
        Ok(ExecOutcome::ResultSet { columns, rows }) => {
            CommandReply::BinaryResultSet { columns, rows }
        }
        Err(BridgeError::Hpql(e)) => {
            debug!(conn_id = session.conn_id, "COM_STMT_EXECUTE failed");
            reply_for_hpql_error(session, e)
        }
        Err(BridgeError::MySql {
            code,
            state,
            message,
        }) => CommandReply::Err {
            code,
            state,
            message,
            close: false,
        },
    }
}

fn scalar_result(column: &str, value: Value) -> ExecOutcome {
    ExecOutcome::ResultSet {
        columns: vec![column.into()],
        rows: vec![Row {
            values: vec![value],
        }],
    }
}

async fn execute_plan(
    session: &mut BridgeSession,
    plan: &SqlPlan,
    bound: Vec<Value>,
    text_protocol: bool,
    slot: Option<tokio::sync::SemaphorePermit<'_>>,
) -> Result<ExecOutcome, BridgeError> {
    match plan {
        SqlPlan::NamedLock(calls) => {
            // A waiter must not occupy the backend slot its owner may need to finish.
            drop(slot);
            let (columns, values) = session
                .locks
                .execute_all(&session.database, session.conn_id, calls, &bound)
                .await;
            Ok(ExecOutcome::ResultSet {
                columns,
                rows: vec![Row { values }],
            })
        }
        SqlPlan::OkNoOp => Ok(ExecOutcome::Ok {
            affected: 0,
            last_insert_id: 0,
        }),
        SqlPlan::UseDatabase(db) => {
            if validate_ident(db).is_none() {
                return Err(BridgeError::MySql {
                    code: 1102,
                    state: "42000",
                    message: "Incorrect database name".to_owned(),
                });
            }
            session
                .hpql
                .query(&format!("USE `{db}`;"), HashMap::new())
                .await?;
            session.database.clone_from(db);
            Ok(ExecOutcome::Ok {
                affected: 0,
                last_insert_id: 0,
            })
        }
        SqlPlan::SystemSelect { columns, values } => {
            Ok(build_system_select(session, columns.clone(), values.clone()))
        }
        SqlPlan::ShowVariables(like) => Ok(build_show_variables(like.as_deref())),
        SqlPlan::ShowCollation => Ok(build_show_collation()),
        SqlPlan::ShowTables { full, like_pattern } => {
            Ok(build_show_tables(session, *full, like_pattern.as_deref()).await?)
        }
        SqlPlan::ShowColumns { table, full } => {
            Ok(build_show_columns(session, table, *full).await?)
        }
        SqlPlan::ShowIndexes { table } => Ok(build_show_indexes(session, table).await?),
        SqlPlan::InfoSchemata => Ok(scalar_result(
            "DEFAULT_COLLATION_NAME",
            Value::Str("utf8mb4_bin".into()),
        )),
        SqlPlan::InfoTables {
            select_cols,
            table_filter,
        } => {
            let filter = resolve_table_filter(table_filter.clone(), &bound);
            Ok(build_info_tables(session, select_cols, filter.as_deref()).await?)
        }
        SqlPlan::InfoColumns {
            select_cols,
            table_filter,
        } => {
            let filter = resolve_table_filter(table_filter.clone(), &bound);
            Ok(build_info_columns(session, select_cols, filter.as_deref()).await?)
        }
        SqlPlan::InfoStatistics {
            select_cols,
            table_filter,
            index_filter,
        } => {
            let filter = resolve_table_filter(table_filter.clone(), &bound);
            let idx_filter = resolve_index_filter(index_filter.clone(), &bound);
            Ok(build_info_statistics(
                session,
                select_cols,
                filter.as_deref(),
                idx_filter.as_deref(),
            )
            .await?)
        }
        SqlPlan::Hpql(stmt) => {
            Ok(execute_hpql_statement(session, stmt, bound, text_protocol).await?)
        }
        SqlPlan::TooComplex => Err(BridgeError::MySql {
            code: 1226,
            state: "42000",
            message: "SQL translation limit exceeded".to_owned(),
        }),
        SqlPlan::UnsupportedTransaction => Err(BridgeError::MySql {
            code: 1235,
            state: "42000",
            message: "unsupported transaction control".to_owned(),
        }),
        SqlPlan::Unsupported(message) => Err(BridgeError::MySql {
            code: 1235,
            state: "42000",
            message: message.clone(),
        }),
    }
}

fn is_admission_busy(err: &HpqlError) -> bool {
    matches!(err, HpqlError::ResourceLimit(msg) if msg.contains("server busy"))
}

async fn execute_hpql_statement(
    session: &mut BridgeSession,
    stmt: &str,
    bound: Vec<Value>,
    text_protocol: bool,
) -> Result<ExecOutcome, HpqlError> {
    let is_begin = stmt.eq_ignore_ascii_case("BEGIN;");
    let is_commit = stmt.eq_ignore_ascii_case("COMMIT;");
    let is_rollback = stmt.eq_ignore_ascii_case("ROLLBACK;");

    // In MySQL/MariaDB, ROLLBACK outside an active transaction is a benign OK no-op.
    // This ensures standard clients that defensively send ROLLBACK after a failed COMMIT
    // or auto-rolled-back 1213 deadlock do not fail with a spurious error.
    if is_rollback && !session.in_transaction {
        return Ok(ExecOutcome::Ok {
            affected: 0,
            last_insert_id: 0,
        });
    }

    let mut params = HashMap::with_capacity(bound.len());
    for (i, val) in bound.into_iter().enumerate() {
        params.insert(format!("p{}", i + 1), val);
    }

    if text_protocol && !params.is_empty() {
        crate::text::apply_column_types(&mut session.hpql, stmt, &mut params).await?;
    }
    let resp = match session.hpql.query(stmt, params).await {
        Ok(resp) => resp,
        Err(err) => {
            if is_commit || is_rollback {
                if is_commit && session.hpql.is_poisoned() {
                    session.in_transaction = false;
                    return Err(HpqlError::CommitOutcomeUnknown(format!(
                        "backend connection interrupted during COMMIT: {err}"
                    )));
                }
                // `hpqld` pops `session.tx` before attempting commit/rollback; only an
                // admission-queue 503 leaves the transaction open on the server.
                if !is_admission_busy(&err) {
                    session.in_transaction = false;
                }
            } else if session.in_transaction
                && matches!(err, HpqlError::TransactionConflict)
                && !session.hpql.is_poisoned()
            {
                // Match InnoDB `1213` (`ER_LOCK_DEADLOCK`) semantics: roll back the
                // failed transaction immediately so a retry starting with `BEGIN` succeeds.
                match session.hpql.query("ROLLBACK;", HashMap::new()).await {
                    Ok(_) | Err(HpqlError::TransactionState(_)) => {
                        session.in_transaction = false;
                    }
                    Err(_) => {}
                }
            }
            return Err(err);
        }
    };
    if is_begin {
        session.in_transaction = true;
    } else if is_commit || is_rollback {
        session.in_transaction = false;
    }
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
    if validate_ident(table).is_none() {
        return Err(HpqlError::InvalidIdentifier(table.to_owned()));
    }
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
    if validate_ident(table).is_none() {
        return Err(HpqlError::InvalidIdentifier(table.to_owned()));
    }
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
        if validate_ident(&tbl).is_none() {
            continue;
        }
        let src_rows = match session
            .hpql
            .query(&format!("SHOW COLUMNS FROM `{tbl}`;"), HashMap::new())
            .await
        {
            Ok(QueryResponse::Rows { rows, .. }) => rows,
            Err(e) if session.hpql.is_poisoned() => return Err(e),
            Ok(_) | Err(_) => continue,
        };
        for (ord, r) in src_rows.iter().enumerate() {
            if let Some(row) = build_info_column_row(&mut remaining, &cols, &tbl, ord, r)? {
                rows.push(row);
            }
        }
    }
    Ok(ExecOutcome::ResultSet {
        columns: cols,
        rows,
    })
}

fn build_system_select(
    session: &BridgeSession,
    columns: Vec<String>,
    values: Vec<SystemValue>,
) -> ExecOutcome {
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
    ExecOutcome::ResultSet {
        columns,
        rows: vec![Row { values: row_vals }],
    }
}

fn build_info_column_row(
    remaining: &mut usize,
    cols: &[String],
    tbl: &str,
    ord: usize,
    r: &Row,
) -> Result<Option<Row>, HpqlError> {
    let name = cell_str(r, 0);
    if name == "_hpql_id" {
        return Ok(None);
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
    Ok(Some(project_info_row(remaining, cols, &|col| match col {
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
        "TABLE_NAME" => Value::Str(tbl.to_owned()),
        "ORDINAL_POSITION" => Value::I64(i64::try_from(ord + 1).unwrap_or(1)),
        _ => Value::Str(String::new()),
    })?))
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
        if validate_ident(&tbl).is_none() {
            continue;
        }
        let src_rows = match session
            .hpql
            .query(&format!("SHOW INDEXES ON `{tbl}`;"), HashMap::new())
            .await
        {
            Ok(QueryResponse::Rows { rows, .. }) => rows,
            Err(e) if session.hpql.is_poisoned() => return Err(e),
            Ok(_) | Err(_) => continue,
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
        ("max_allowed_packet", MAX_ALLOWED_PACKET_STR),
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

fn hpql_err_code_and_state(err: &HpqlError) -> (u16, &'static str) {
    match err {
        HpqlError::AuthFailed | HpqlError::PermissionDenied(_) => (1045, "28000"),
        HpqlError::Syntax { .. } => (1064, "42000"),
        HpqlError::InvalidIdentifier(_) => (1103, "42000"),
        HpqlError::TypeMismatch { .. } => (1366, "HY000"),
        HpqlError::TransactionConflict => (1213, "40001"),
        HpqlError::CommitOutcomeUnknown(_) => (1180, "HY000"),
        HpqlError::ResourceLimit(_) => (1226, "42000"),
        HpqlError::Storage(s) if s.contains("lock wait timeout") => (1205, "HY000"),
        HpqlError::Storage(s) if s.contains("conflict") => (1062, "23000"),
        HpqlError::Storage(s) if s.contains("does not exist") => (1146, "42S02"),
        HpqlError::Storage(s) if s.contains("table") && s.contains("already exists") => {
            (1050, "42S01")
        }
        _ => (1105, "HY000"),
    }
}

async fn send_hpql_err<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    err: &HpqlError,
) -> io::Result<()> {
    let msg = err.to_string();
    let (code, state) = hpql_err_code_and_state(err);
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
            in_transaction: false,
            next_stmt_id: 1,
            stmts: HashMap::new(),
            locks: crate::named_locks::NamedLocks::default(),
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

    async fn read_reply_packet<R: AsyncRead + Unpin>(client: &mut R) -> anyhow::Result<Vec<u8>> {
        let (_, len) = read_packet_header(client, 1024).await?.unwrap();
        Ok(read_body(client, len).await?)
    }

    async fn spawn_mock_hpql_backend() -> anyhow::Result<(u16, tokio::task::JoinHandle<()>)> {
        use hpql_wire::{
            AuthOk, Frame, Opcode, QueryRequest, QueryResponse, read_frame, read_handshake,
            write_frame,
        };
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = backend.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = backend.accept().await.unwrap();
            read_handshake(&mut stream).await.unwrap();
            let _ = read_frame(&mut stream).await.unwrap().unwrap();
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

            for expected_idx in 0..3 {
                let req_frame = read_frame(&mut stream).await.unwrap().unwrap();
                let req: QueryRequest = req_frame.decode_json().unwrap();
                if expected_idx == 1 {
                    assert_eq!(
                        req.params.get("p1"),
                        Some(&Value::Str("hello world".into()))
                    );
                }
                let ok = Frame::from_json(
                    req_frame.stream_id,
                    Opcode::ResultSet,
                    &QueryResponse::Rows {
                        columns: Vec::new(),
                        rows: Vec::new(),
                        next_cursor: None,
                        affected: 1,
                        last_insert_id: None,
                    },
                )
                .unwrap();
                write_frame(&mut stream, &ok).await.unwrap();
            }
        });
        Ok((port, server))
    }

    #[tokio::test]
    async fn long_data_status_flags_and_init_db_validation() -> anyhow::Result<()> {
        let (port, server) = spawn_mock_hpql_backend().await?;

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
            in_transaction: false,
            next_stmt_id: 1,
            stmts: HashMap::new(),
            locks: crate::named_locks::NamedLocks::default(),
        };
        let (mut stream, mut client) = tokio::io::duplex(4096);

        assert!(
            dispatch_command(
                &mut stream,
                &mut session,
                COM_INIT_DB,
                b"db`; DROP DATABASE prod",
                1
            )
            .await?
        );
        let reply = read_reply_packet(&mut client).await?;
        assert_eq!(reply[0], 0xFF);
        assert_eq!(u16::from_le_bytes([reply[1], reply[2]]), 1102);

        assert!(dispatch_command(&mut stream, &mut session, COM_QUERY, b"BEGIN", 1).await?);
        let reply = read_reply_packet(&mut client).await?;
        assert_ne!(
            u16::from_le_bytes([reply[3], reply[4]]) & SERVER_STATUS_IN_TRANS,
            0
        );

        assert!(
            dispatch_command(
                &mut stream,
                &mut session,
                COM_STMT_PREPARE,
                b"INSERT INTO notes (body) VALUES (?)",
                1,
            )
            .await?
        );
        for _ in 0..3 {
            let _ = read_reply_packet(&mut client).await?;
        }
        for chunk in [b"hello ".as_slice(), b"world".as_slice()] {
            let mut ld = [1u32.to_le_bytes().as_slice(), &0u16.to_le_bytes(), chunk].concat();
            assert!(
                dispatch_command(&mut stream, &mut session, COM_STMT_SEND_LONG_DATA, &ld, 1)
                    .await?
            );
            ld.clear();
        }
        let exec = [
            1u32.to_le_bytes().as_slice(),
            &[0],
            &1u32.to_le_bytes(),
            &[0, 1, crate::protocol::MYSQL_TYPE_VAR_STRING, 0],
        ]
        .concat();
        assert!(dispatch_command(&mut stream, &mut session, COM_STMT_EXECUTE, &exec, 1).await?);
        assert_eq!(read_reply_packet(&mut client).await?[0], 0x00);

        assert!(dispatch_command(&mut stream, &mut session, COM_QUERY, b"COMMIT", 1).await?);
        let reply = read_reply_packet(&mut client).await?;
        assert_eq!(
            u16::from_le_bytes([reply[3], reply[4]]) & SERVER_STATUS_IN_TRANS,
            0
        );
        server.await?;
        Ok(())
    }

    #[test]
    fn hpql_errors_map_to_expected_mysql_codes() {
        assert_eq!(
            hpql_err_code_and_state(&HpqlError::TransactionConflict),
            (1213, "40001")
        );
        assert_eq!(
            hpql_err_code_and_state(&HpqlError::CommitOutcomeUnknown("sync eio".into())),
            (1180, "HY000")
        );
        assert_eq!(
            hpql_err_code_and_state(&HpqlError::Storage(
                "lock wait timeout exceeded on `db.t`".into()
            )),
            (1205, "HY000")
        );
        assert_eq!(
            hpql_err_code_and_state(&HpqlError::Storage(
                "storage error: unique or primary key conflict on table `t`".into()
            )),
            (1062, "23000")
        );
        assert_eq!(
            hpql_err_code_and_state(&HpqlError::Storage(
                "storage error: table `db.missing` does not exist".into()
            )),
            (1146, "42S02")
        );
        assert_eq!(
            hpql_err_code_and_state(&HpqlError::PermissionDenied("denied".into())),
            (1045, "28000")
        );
        assert_eq!(
            hpql_err_code_and_state(&HpqlError::Syntax {
                offset: 0,
                message: "bad".into()
            }),
            (1064, "42000")
        );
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
                    sql_len: "SELECT ?".len(),
                    plan: Arc::new(plan_sql("SELECT ?")),
                    num_params: 1,
                    param_types: Vec::new(),
                    long_data: HashMap::new(),
                    long_data_bytes: 0,
                    long_data_overflow: false,
                },
            );
        }
        assert!(!can_prepare(&statements, 8, 1));
        statements.remove(&3);
        assert!(can_prepare(&statements, 8, 1));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn bridge_clears_tx_on_commit_504_auto_rollbacks_1213_and_closes_poisoned_backend()
    -> anyhow::Result<()> {
        use hpql_wire::{
            AuthOk, ErrorResponse, Frame, Opcode, QueryRequest, QueryResponse, read_frame,
            read_handshake, write_frame,
        };
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = backend.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = backend.accept().await.unwrap();
            read_handshake(&mut stream).await.unwrap();
            let _ = read_frame(&mut stream).await.unwrap().unwrap();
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

            let send_ok = |stream_id: u32| {
                Frame::from_json(
                    stream_id,
                    Opcode::ResultSet,
                    &QueryResponse::Message("OK".into()),
                )
                .unwrap()
            };
            let send_err = |stream_id: u32, code: u16, message: &str| {
                Frame::from_json(
                    stream_id,
                    Opcode::Error,
                    &ErrorResponse {
                        code,
                        limit_kind: None,
                        message: message.into(),
                    },
                )
                .unwrap()
            };

            // 1. BEGIN -> OK
            let f = read_frame(&mut stream).await.unwrap().unwrap();
            let q: QueryRequest = f.decode_json().unwrap();
            assert_eq!(q.statement, "BEGIN;");
            write_frame(&mut stream, &send_ok(f.stream_id))
                .await
                .unwrap();

            // 2. COMMIT -> 504 CommitOutcomeUnknown
            let f = read_frame(&mut stream).await.unwrap().unwrap();
            let q: QueryRequest = f.decode_json().unwrap();
            assert_eq!(q.statement, "COMMIT;");
            write_frame(
                &mut stream,
                &send_err(f.stream_id, 504, "commit outcome unknown: sync failed"),
            )
            .await
            .unwrap();

            // 3. BEGIN -> OK
            let f = read_frame(&mut stream).await.unwrap().unwrap();
            let q: QueryRequest = f.decode_json().unwrap();
            assert_eq!(q.statement, "BEGIN;");
            write_frame(&mut stream, &send_ok(f.stream_id))
                .await
                .unwrap();

            // 4. UPDATE -> 409 conflict; bridge MUST auto-send ROLLBACK;
            let f = read_frame(&mut stream).await.unwrap().unwrap();
            write_frame(
                &mut stream,
                &send_err(
                    f.stream_id,
                    409,
                    "transaction conflict, retry the transaction",
                ),
            )
            .await
            .unwrap();

            let rb = read_frame(&mut stream).await.unwrap().unwrap();
            let rb_q: QueryRequest = rb.decode_json().unwrap();
            assert_eq!(rb_q.statement, "ROLLBACK;");
            write_frame(&mut stream, &send_ok(rb.stream_id))
                .await
                .unwrap();

            // 5. BEGIN -> OK, then COMMIT -> backend drops socket mid-commit!
            let f = read_frame(&mut stream).await.unwrap().unwrap();
            let q: QueryRequest = f.decode_json().unwrap();
            assert_eq!(q.statement, "BEGIN;");
            write_frame(&mut stream, &send_ok(f.stream_id))
                .await
                .unwrap();

            let f = read_frame(&mut stream).await.unwrap().unwrap();
            let q: QueryRequest = f.decode_json().unwrap();
            assert_eq!(q.statement, "COMMIT;");
            drop(stream);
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
            in_transaction: false,
            next_stmt_id: 1,
            stmts: HashMap::new(),
            locks: crate::named_locks::NamedLocks::default(),
        };
        let (mut stream, mut client) = tokio::io::duplex(4096);

        // 1 & 2: BEGIN then COMMIT returning 504 -> MySQL 1180 and in_transaction cleared.
        assert!(dispatch_command(&mut stream, &mut session, COM_QUERY, b"BEGIN", 1).await?);
        let _ = read_reply_packet(&mut client).await?;
        assert!(session.in_transaction);
        assert!(dispatch_command(&mut stream, &mut session, COM_QUERY, b"COMMIT", 1).await?);
        let reply = read_reply_packet(&mut client).await?;
        assert_eq!(reply[0], 0xFF);
        assert_eq!(u16::from_le_bytes([reply[1], reply[2]]), 1180);
        assert!(!session.in_transaction);

        // 3 & 4: Mid-tx 409 conflict -> MySQL 1213, bridge auto-rolled back, defensive ROLLBACK is OK no-op.
        assert!(dispatch_command(&mut stream, &mut session, COM_QUERY, b"BEGIN", 1).await?);
        let _ = read_reply_packet(&mut client).await?;
        assert!(
            dispatch_command(
                &mut stream,
                &mut session,
                COM_QUERY,
                b"UPDATE items SET n = 1 WHERE id = 1",
                1
            )
            .await?
        );
        let reply = read_reply_packet(&mut client).await?;
        assert_eq!(reply[0], 0xFF);
        assert_eq!(u16::from_le_bytes([reply[1], reply[2]]), 1213);
        assert!(!session.in_transaction);
        // Defensive ROLLBACK outside active tx succeeds as MySQL no-op OK without hitting backend.
        assert!(dispatch_command(&mut stream, &mut session, COM_QUERY, b"ROLLBACK", 1).await?);
        let reply = read_reply_packet(&mut client).await?;
        assert_eq!(reply[0], 0x00);

        // 5: Backend drops connection mid-COMMIT -> MySQL 1180 AND bridge closes client (`keep == false`).
        assert!(dispatch_command(&mut stream, &mut session, COM_QUERY, b"BEGIN", 1).await?);
        let _ = read_reply_packet(&mut client).await?;
        let keep = dispatch_command(&mut stream, &mut session, COM_QUERY, b"COMMIT", 1).await?;
        assert!(!keep, "poisoned backend must close the MySQL connection");
        let reply = read_reply_packet(&mut client).await?;
        assert_eq!(reply[0], 0xFF);
        assert_eq!(u16::from_le_bytes([reply[1], reply[2]]), 1180);

        server.await?;
        Ok(())
    }

    #[tokio::test]
    async fn bridge_tx_finish_lane_prevents_commit_starvation() {
        let cfg = BridgeConfig {
            connections: hpql_wire::listener::Connections::new(8),
            slow_threshold: Duration::ZERO,
            slow_logs: hpql_wire::listener::LogLimiter::default(),
            requests: tokio::sync::Semaphore::new(2),
            tx_finish: tokio::sync::Semaphore::new(1),
            idle: Duration::from_secs(30),
            hpql_endpoint: Endpoint::InsecureTcp {
                host: "127.0.0.1".into(),
                port: 1,
            },
            default_database: None,
        };
        // Saturate all normal request slots (e.g., row-lock waiters).
        let p1 = acquire_command_slot(&cfg, false).await.unwrap();
        let p2 = acquire_command_slot(&cfg, false).await.unwrap();
        // Normal command cannot acquire immediately while `COMMIT`/`ROLLBACK` succeeds via `tx_finish`.
        let commit_slot = acquire_command_slot(&cfg, true).await;
        assert!(commit_slot.is_some());
        drop((commit_slot, p1, p2));
    }
}

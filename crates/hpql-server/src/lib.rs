#![forbid(unsafe_code)]

//! `hpqld` server runtime supporting Unix domain sockets, TLS 1.3 (`rustls`),
//! and opt-in plaintext TCP with MariaDB-style `Argon2id` auth and RBAC.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use hpql_core::HpqlError;
use hpql_crypto::AuthTokenHasher;
use hpql_engine::{Engine, Privilege, QueryResult, Session, UserRecord};
use hpql_lang::{Statement, parse_statement};
use hpql_wire::{
    AuthOk, AuthRequest, BulkInsertRequest, ErrorResponse, Frame, Opcode, QueryRequest,
    QueryResponse, read_frame, read_handshake, write_frame,
};
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_TX_ID: AtomicU64 = AtomicU64::new(1);
static AUTH_WORKER: OnceLock<mpsc::Sender<AuthJob>> = OnceLock::new();
static AUTH_CACHE: OnceLock<AuthCache> = OnceLock::new();
static PLAN_CACHE: OnceLock<RwLock<HashMap<String, Arc<Statement>>>> = OnceLock::new();
const MAX_CACHED_PLANS: usize = 4096;
const MAX_AUTH_CACHE_ENTRIES: usize = 4096;
const AUTH_CACHE_TTL: Duration = Duration::from_secs(60);

/// Short-TTL verified-credential cache modeled on `MySQL`'s `caching_sha2_password`:
/// repeat short-lived connections verify in `<50µs` via keyed `BLAKE2b-256` without
/// storing plaintext passwords, while wrong passwords and cold logins still serialize
/// through full `Argon2id` verification.
struct AuthCache {
    hasher: AuthTokenHasher,
    entries: RwLock<HashMap<[u8; 32], Instant>>,
}

impl AuthCache {
    fn global() -> &'static Self {
        AUTH_CACHE.get_or_init(|| Self {
            hasher: AuthTokenHasher::new_ephemeral(),
            entries: RwLock::new(HashMap::new()),
        })
    }

    fn try_fast_auth(
        &self,
        engine: &Engine,
        username: &str,
        password: &str,
        client_host: &str,
    ) -> Option<UserRecord> {
        let candidates = engine.find_matching_users(username, client_host).ok()?;
        let now = Instant::now();
        let guard = self.entries.read().ok()?;
        for user in candidates {
            let token = self
                .hasher
                .derive_token(&user.username, &user.host, &user.password_hash, password);
            if guard.get(&token).is_some_and(|exp| *exp > now) {
                return Some(user);
            }
        }
        None
    }

    fn record_verified(&self, user: &UserRecord, password: &str) {
        let token = self
            .hasher
            .derive_token(&user.username, &user.host, &user.password_hash, password);
        let exp = Instant::now() + AUTH_CACHE_TTL;
        if let Ok(mut guard) = self.entries.write() {
            if guard.len() >= MAX_AUTH_CACHE_ENTRIES {
                let now = Instant::now();
                guard.retain(|_, v| *v > now);
                if guard.len() >= MAX_AUTH_CACHE_ENTRIES {
                    guard.clear();
                }
            }
            guard.insert(token, exp);
        }
    }
}

struct AuthJob {
    engine: Arc<Engine>,
    username: String,
    password: String,
    client_host: String,
    reply: oneshot::Sender<Result<UserRecord, HpqlError>>,
}

/// Dedicated single-thread `Argon2id` auth worker preventing per-thread glibc arena
/// proliferation (keeps peak auth scratch memory bounded to ~20 MiB regardless of CPU count).
fn auth_worker() -> &'static mpsc::Sender<AuthJob> {
    AUTH_WORKER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<AuthJob>();
        let _ = thread::Builder::new()
            .name("hpql-auth".to_owned())
            .spawn(move || {
                let cache = AuthCache::global();
                while let Ok(job) = rx.recv() {
                    // Re-check the verified-credential cache inside the worker to coalesce
                    // simultaneous cold reconnect storms into a single Argon2id evaluation.
                    let res = if let Some(cached) = cache.try_fast_auth(
                        &job.engine,
                        &job.username,
                        &job.password,
                        &job.client_host,
                    ) {
                        Ok(cached)
                    } else {
                        let verified = job.engine.authenticate(
                            &job.username,
                            &job.password,
                            &job.client_host,
                        );
                        if let Ok(ref user) = verified {
                            cache.record_verified(user, &job.password);
                        }
                        verified
                    };
                    let _ = job.reply.send(res);
                }
            });
        tx
    })
}

fn parse_cached(statement: &str) -> Result<Arc<Statement>, HpqlError> {
    let cache = PLAN_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read()
        && let Some(stmt) = guard.get(statement)
    {
        return Ok(Arc::clone(stmt));
    }
    let parsed = Arc::new(parse_statement(statement)?);
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= MAX_CACHED_PLANS {
            guard.clear();
        }
        guard.insert(statement.to_owned(), Arc::clone(&parsed));
    }
    Ok(parsed)
}

/// Loads PEM certificate chain and private key into a pure-Rust `rustls` [`TlsAcceptor`].
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
    let cert_file = File::open(cert_path)
        .with_context(|| format!("failed to open TLS cert `{}`", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<_, _>>()
        .context("failed to parse PEM certificates")?;
    if certs.is_empty() {
        bail!("no certificates found in `{}`", cert_path.display());
    }

    let key_file = File::open(key_path)
        .with_context(|| format!("failed to open TLS private key `{}`", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("failed to parse PEM private key")?
        .ok_or_else(|| anyhow::anyhow!("no private key found in `{}`", key_path.display()))?;

    #[allow(deprecated)] // `ring` avoids CMake/C++ build deps; upgrade to `aws-lc-rs` for PQ TLS when desired.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = RustlsServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])
    .context("failed to configure TLS 1.3")?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .context("invalid TLS certificate or private key")?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Binds a Unix domain socket listener with `0600` permissions (cleaning any stale socket).
#[cfg(unix)]
pub fn bind_unix(socket_path: &Path) -> Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;

    if socket_path.exists() {
        fs::remove_file(socket_path).with_context(|| {
            format!(
                "failed to remove stale unix socket `{}`",
                socket_path.display()
            )
        })?;
    }
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind unix socket `{}`", socket_path.display()))?;

    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    info!(socket = %socket_path.display(), "listening on unix socket (mode 0600)");

    Ok(listener)
}

/// Spawns an accept loop for an already-bound Unix domain socket listener.
#[cfg(unix)]
pub fn spawn_unix_accept_loop(
    engine: Arc<Engine>,
    listener: UnixListener,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let eng = Arc::clone(&engine);
                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(eng, stream, "unix").await {
                            debug!(error = %e, "unix client session closed");
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "unix accept error");
                    break;
                }
            }
        }
    })
}

/// Spawns an accept loop for a secure TLS 1.3 TCP listener.
pub fn spawn_tls_accept_loop(
    engine: Arc<Engine>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((tcp, peer)) => {
                    let eng = Arc::clone(&engine);
                    let acc = acceptor.clone();
                    let peer_ip = peer.ip().to_string();
                    tokio::spawn(async move {
                        match acc.accept(tcp).await {
                            Ok(tls_stream) => {
                                if let Err(e) = handle_connection(eng, tls_stream, &peer_ip).await {
                                    debug!(peer = %peer_ip, error = %e, "tls client session closed");
                                }
                            }
                            Err(e) => {
                                debug!(peer = %peer_ip, error = %e, "tls handshake failed");
                            }
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "tls tcp accept error");
                    break;
                }
            }
        }
    })
}

/// Spawns an accept loop for an opt-in plaintext TCP listener.
pub fn spawn_insecure_tcp_accept_loop(
    engine: Arc<Engine>,
    listener: TcpListener,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((tcp, peer)) => {
                    let eng = Arc::clone(&engine);
                    let peer_ip = peer.ip().to_string();
                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(eng, tcp, &peer_ip).await {
                            debug!(peer = %peer_ip, error = %e, "tcp client session closed");
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "tcp accept error");
                    break;
                }
            }
        }
    })
}

/// Handles a single `HPQL/1` binary protocol connection from handshake through close.
pub async fn handle_connection<S>(
    engine: Arc<Engine>,
    mut stream: S,
    client_host: &str,
) -> Result<(), HpqlError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    read_handshake(&mut stream).await?;

    // Require authentication as the first frame.
    let Some(auth_frame) = read_frame(&mut stream).await? else {
        return Ok(());
    };
    if auth_frame.opcode != Opcode::AuthRequest {
        send_error(&mut stream, auth_frame.stream_id, 401, "authentication required").await?;
        return Ok(());
    }
    let auth_req: AuthRequest = auth_frame.decode_json()?;
    let user = if let Some(ref native) = auth_req.mysql_native {
        if let Ok(u) = engine.authenticate_mysql_native(
            &auth_req.username,
            client_host,
            &native.salt,
            &native.scramble,
        ) {
            u
        } else {
            send_error(&mut stream, auth_frame.stream_id, 401, "authentication failed").await?;
            return Ok(());
        }
    } else {
        let auth_cache = AuthCache::global();
        if let Some(cached_user) =
            auth_cache.try_fast_auth(&engine, &auth_req.username, &auth_req.password, client_host)
        {
            cached_user
        } else {
            let (reply_tx, reply_rx) = oneshot::channel();
            auth_worker()
                .send(AuthJob {
                    engine: Arc::clone(&engine),
                    username: auth_req.username.clone(),
                    password: auth_req.password.clone(),
                    client_host: client_host.to_owned(),
                    reply: reply_tx,
                })
                .map_err(|_| HpqlError::AuthFailed)?;
            let verified = reply_rx.await.map_err(|_| HpqlError::AuthFailed)?;
            let Ok(user) = verified else {
                send_error(&mut stream, auth_frame.stream_id, 401, "authentication failed").await?;
                return Ok(());
            };
            auth_cache.record_verified(&user, &auth_req.password);
            user
        }
    };

    let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    let mut session = Session::default();
    session.id = session_id;
    if let Some(db) = auth_req.database {
        if let Err(e) = Engine::authorize_db_access(&user, &db) {
            send_error(&mut stream, auth_frame.stream_id, 403, &e.to_string()).await?;
            return Ok(());
        }
        session.database = db;
    }
    let auth_ok = Frame::from_json(
        auth_frame.stream_id,
        Opcode::AuthOk,
        &AuthOk {
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            session_id,
            database: session.database.clone(),
        },
    )?;
    write_frame(&mut stream, &auth_ok).await?;

    let loop_result: Result<(), HpqlError> = async {
        while let Some(frame) = read_frame(&mut stream).await? {
            if frame.opcode == Opcode::Close {
                break;
            }
            dispatch_frame(&engine, &user, &mut session, &mut stream, frame).await?;
        }
        Ok(())
    }
    .await;

    // Always release any row locks held by this session upon disconnect or error.
    engine.release_session_locks(session.id);
    loop_result
}

async fn dispatch_frame<S: AsyncRead + AsyncWrite + Unpin>(
    engine: &Engine,
    user: &UserRecord,
    session: &mut Session,
    stream: &mut S,
    frame: Frame,
) -> Result<(), HpqlError> {
    match frame.opcode {
        Opcode::Ping => {
            let pong = Frame {
                stream_id: frame.stream_id,
                opcode: Opcode::Pong,
                flags: 0,
                payload: frame.payload,
            };
            write_frame(stream, &pong).await
        }
        Opcode::Query => {
            let req: QueryRequest = match frame.decode_json() {
                Ok(r) => r,
                Err(e) => return send_error(stream, frame.stream_id, 400, &e.to_string()).await,
            };
            match execute_authorized(engine, user, session, &req) {
                Ok(resp) => {
                    let out = Frame::from_json(frame.stream_id, Opcode::ResultSet, &resp)?;
                    write_frame(stream, &out).await
                }
                Err(e) => {
                    let code = error_code(&e);
                    send_error(stream, frame.stream_id, code, &e.to_string()).await
                }
            }
        }
        Opcode::BulkInsert => {
            let req: BulkInsertRequest = match frame.decode_json() {
                Ok(r) => r,
                Err(e) => return send_error(stream, frame.stream_id, 400, &e.to_string()).await,
            };
            if let Err(e) =
                Engine::authorize_table_privilege(user, &session.database, &req.table, Privilege::Write)
            {
                return send_error(stream, frame.stream_id, 403, &e.to_string()).await;
            }
            let row_maps: Vec<hpql_engine::RowMap> = req
                .rows
                .into_iter()
                .map(|m| m.into_iter().collect())
                .collect();
            match engine.bulk_insert_rows(&session.database, &req.table, row_maps) {
                Ok(count) => {
                    let resp = QueryResponse::Rows {
                        columns: Vec::new(),
                        rows: Vec::new(),
                        next_cursor: None,
                        affected: u64::try_from(count).unwrap_or(0),
                        last_insert_id: None,
                    };
                    let out = Frame::from_json(frame.stream_id, Opcode::ResultSet, &resp)?;
                    write_frame(stream, &out).await
                }
                Err(e) => {
                    let code = error_code(&e);
                    send_error(stream, frame.stream_id, code, &e.to_string()).await
                }
            }
        }
        Opcode::TxBegin => {
            let tx_id = NEXT_TX_ID.fetch_add(1, Ordering::Relaxed);
            let _ = engine.execute(session, &Statement::Begin, &HashMap::new());
            let out = Frame {
                stream_id: frame.stream_id,
                opcode: Opcode::TxStarted,
                flags: 0,
                payload: bytes::Bytes::copy_from_slice(&tx_id.to_le_bytes()),
            };
            write_frame(stream, &out).await
        }
        Opcode::TxCommit => {
            let _ = engine.execute(session, &Statement::Commit, &HashMap::new());
            let out = Frame {
                stream_id: frame.stream_id,
                opcode: Opcode::TxOk,
                flags: 0,
                payload: frame.payload,
            };
            write_frame(stream, &out).await
        }
        Opcode::TxRollback => {
            let _ = engine.execute(session, &Statement::Rollback, &HashMap::new());
            let out = Frame {
                stream_id: frame.stream_id,
                opcode: Opcode::TxOk,
                flags: 0,
                payload: frame.payload,
            };
            write_frame(stream, &out).await
        }
        _ => send_error(stream, frame.stream_id, 400, "unsupported opcode").await,
    }
}

fn execute_authorized(
    engine: &Engine,
    user: &hpql_engine::UserRecord,
    session: &mut Session,
    req: &QueryRequest,
) -> Result<QueryResponse, HpqlError> {
    let stmt = parse_cached(&req.statement)?;
    Engine::authorize(user, &session.database, &stmt)?;
    let res = engine.execute(session, &stmt, &req.params)?;
    Ok(match res {
        QueryResult::Message(m) => QueryResponse::Message(m),
        QueryResult::Explain(e) => QueryResponse::Explain(e),
        QueryResult::Rows {
            columns,
            rows,
            next_cursor,
            affected,
            last_insert_id,
        } => QueryResponse::Rows {
            columns,
            rows,
            next_cursor,
            affected,
            last_insert_id,
        },
    })
}

const fn error_code(err: &HpqlError) -> u16 {
    match err {
        HpqlError::Syntax { .. } | HpqlError::InvalidIdentifier(_) | HpqlError::TypeMismatch { .. } => 400,
        HpqlError::AuthFailed => 401,
        HpqlError::PermissionDenied(_) => 403,
        HpqlError::UnindexedQuery { .. } => 422,
        _ => 500,
    }
}

async fn send_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream_id: u32,
    code: u16,
    message: &str,
) -> Result<(), HpqlError> {
    let frame = Frame::from_json(
        stream_id,
        Opcode::Error,
        &ErrorResponse {
            code,
            message: message.to_owned(),
        },
    )?;
    write_frame(writer, &frame).await
}

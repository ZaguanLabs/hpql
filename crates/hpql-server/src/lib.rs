#![forbid(unsafe_code)]

//! `hpqld` server runtime supporting Unix domain sockets, TLS 1.3 (`rustls`),
//! and opt-in plaintext TCP with MariaDB-style `Argon2id` auth and RBAC.

mod limits;
mod metrics;
pub use limits::ServerLimits;
use metrics::Measurement;

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use hpql_core::HpqlError;
use hpql_core::budget::QueryLimits;
use hpql_crypto::AuthTokenHasher;
use hpql_engine::{Engine, QueryResult, Session, UserRecord, statement_has_for_update};
use hpql_lang::{Statement, parse_statement};
use hpql_wire::{
    AuthOk, AuthRequest, BulkInsertRequest, ErrorResponse, Frame, Opcode, QueryRequest,
    QueryResponse, read_handshake, read_header,
};
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

static NEXT_TX_ID: AtomicU64 = AtomicU64::new(1);
static AUTH_WORKER: OnceLock<mpsc::SyncSender<AuthJob>> = OnceLock::new();
static AUTH_CACHE: OnceLock<AuthCache> = OnceLock::new();
static AUTH_RATE_LIMITER: OnceLock<AuthRateLimiter> = OnceLock::new();
type PlanCacheMap = HashMap<String, (Arc<Statement>, u64)>;
static PLAN_CACHE: OnceLock<RwLock<PlanCacheMap>> = OnceLock::new();
static PLAN_CACHE_TICK: AtomicU64 = AtomicU64::new(1);
const AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_AUTH_FRAME: usize = 64 * 1024;
const MAX_CACHED_PLANS: usize = 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_AUTH_CACHE_ENTRIES: usize = 4096;
const AUTH_CACHE_TTL: Duration = Duration::from_secs(60);
const AUTH_RATE_WINDOW: Duration = Duration::from_secs(10);
const AUTH_RATE_MAX_PER_HOST: usize = 30;
const AUTH_RATE_MAX_HOSTS: usize = 4096;
const AUTH_WORKER_THREADS: usize = 2;

struct AuthRateLimiter {
    windows: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl AuthRateLimiter {
    fn global() -> &'static Self {
        AUTH_RATE_LIMITER.get_or_init(|| Self {
            windows: Mutex::new(HashMap::new()),
        })
    }

    /// Limits cold Argon2id authentication attempts per remote host so an
    /// attacker cannot saturate the auth worker pool for legitimate clients.
    fn check(&self, client_host: &str) -> Result<(), HpqlError> {
        if client_host == "unix" {
            return Ok(());
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(AUTH_RATE_WINDOW).unwrap_or(now);
        let mut guard = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= AUTH_RATE_MAX_HOSTS && !guard.contains_key(client_host) {
            guard.retain(|_, q| q.back().is_some_and(|t| *t > cutoff));
            if guard.len() >= AUTH_RATE_MAX_HOSTS {
                return Err(HpqlError::ResourceLimit(
                    "authentication rate limit exceeded; retry later".into(),
                ));
            }
        }
        let q = guard.entry(client_host.to_owned()).or_default();
        while q.front().is_some_and(|t| *t <= cutoff) {
            let _ = q.pop_front();
        }
        if q.len() >= AUTH_RATE_MAX_PER_HOST {
            return Err(HpqlError::ResourceLimit(
                "too many authentication attempts from this host; retry later".into(),
            ));
        }
        q.push_back(now);
        Ok(())
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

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
        let user = engine.matching_user(username, client_host).ok()?;
        let token =
            self.hasher
                .derive_token(&user.username, &user.host, &user.password_hash, password);
        let guard = self.entries.read().ok()?;
        guard
            .get(&token)
            .is_some_and(|exp| *exp > Instant::now())
            .then_some(user)
    }

    fn record_verified(&self, user: &UserRecord, password: &str) {
        let token =
            self.hasher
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
    password: Zeroizing<String>,
    client_host: String,
    reply: oneshot::Sender<Result<UserRecord, HpqlError>>,
}

/// Bounded `Argon2id` auth worker pool preventing per-thread arena proliferation
/// while avoiding single-thread head-of-line saturation.
fn auth_worker() -> &'static mpsc::SyncSender<AuthJob> {
    AUTH_WORKER.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<AuthJob>(128);
        let shared_rx = Arc::new(Mutex::new(rx));
        for idx in 0..AUTH_WORKER_THREADS {
            let rx = Arc::clone(&shared_rx);
            let _ = thread::Builder::new()
                .name(format!("hpql-auth-{idx}"))
                .spawn(move || {
                    let cache = AuthCache::global();
                    loop {
                        let job = {
                            let Ok(guard) = rx.lock() else { break };
                            match guard.recv() {
                                Ok(job) => job,
                                Err(_) => break,
                            }
                        };
                        if job.reply.is_closed() {
                            continue;
                        }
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
        }
        tx
    })
}

fn parse_cached(statement: &str) -> Result<Arc<Statement>, HpqlError> {
    // Large, usually unique multi-row statements can evict the entire hot set.
    if statement.len() > 1024 {
        return parse_statement(statement).map(Arc::new);
    }
    let cache = PLAN_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read()
        && let Some((stmt, _)) = guard.get(statement)
    {
        return Ok(Arc::clone(stmt));
    }
    let parsed = Arc::new(parse_statement(statement)?);
    // Administrative statements may contain credentials, including inside EXPLAIN.
    if !matches!(
        parsed.as_ref(),
        Statement::Get(_) | Statement::Put(_) | Statement::Update(_) | Statement::Delete(_)
    ) {
        return Ok(parsed);
    }
    let tick = PLAN_CACHE_TICK.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= MAX_CACHED_PLANS {
            // Evict the oldest 25% of entries rather than flushing hot statements for all users.
            let mut ages: Vec<u64> = guard.values().map(|(_, t)| *t).collect();
            ages.sort_unstable();
            let evict_idx = ages.len() / 4;
            if let Some(&cutoff) = ages.get(evict_idx) {
                guard.retain(|_, (_, t)| *t > cutoff);
            }
            if guard.len() >= MAX_CACHED_PLANS {
                guard.clear();
            }
        }
        guard.insert(statement.to_owned(), (Arc::clone(&parsed), tick));
    }
    Ok(parsed)
}

/// Loads PEM certificate chain and private key into a pure-Rust `rustls` [`TlsAcceptor`].
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
    let cert_file = File::open(cert_path)
        .with_context(|| format!("failed to open TLS cert `{}`", cert_path.display()))?;
    let certs: Vec<_> = CertificateDer::pem_reader_iter(cert_file)
        .collect::<std::result::Result<_, _>>()
        .context("failed to parse PEM certificates")?;
    if certs.is_empty() {
        bail!("no certificates found in `{}`", cert_path.display());
    }

    let key_file = File::open(key_path)
        .with_context(|| format!("failed to open TLS private key `{}`", key_path.display()))?;
    let key = PrivateKeyDer::from_pem_reader(key_file).context("failed to read PEM private key")?;

    #[allow(deprecated)]
    // `ring` avoids CMake/C++ build deps; upgrade to `aws-lc-rs` for PQ TLS when desired.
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
    bind_unix_with_mode(socket_path, 0o600)
}

/// Binds a private Unix socket with explicit owner/group permissions (`0600` or `0660`).
#[cfg(unix)]
pub fn bind_unix_with_mode(socket_path: &Path, mode: u32) -> Result<UnixListener> {
    if !matches!(mode, 0o600 | 0o660) {
        bail!("unix socket mode must be 0600 or 0660");
    }
    let listener = hpql_wire::bind_private_socket(socket_path, mode)
        .with_context(|| format!("failed to bind unix socket `{}`", socket_path.display()))?;
    info!(
        socket = %socket_path.display(),
        mode = format_args!("0o{mode:o}"),
        "listening on unix socket"
    );

    Ok(listener)
}

/// Spawns an accept loop for an already-bound Unix domain socket listener.
#[cfg(unix)]
pub fn spawn_unix_accept_loop(
    engine: Arc<Engine>,
    listener: UnixListener,
) -> tokio::task::JoinHandle<()> {
    spawn_unix_accept_loop_with_limits(engine, listener, ServerLimits::shared())
}

#[cfg(unix)]
pub fn spawn_unix_accept_loop_with_limits(
    engine: Arc<Engine>,
    listener: UnixListener,
    limits: Arc<ServerLimits>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let Some(permit) = limits.connection() else {
                        continue;
                    };
                    let policy = Arc::clone(&limits);
                    let eng = Arc::clone(&engine);
                    tokio::spawn(async move {
                        let _connection = permit;
                        if serve(eng, stream, "unix", &policy).await.is_err() {
                            debug!("unix client session closed");
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "unix accept error");
                    tokio::time::sleep(Duration::from_millis(100)).await;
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
    spawn_tls_accept_loop_with_limits(engine, listener, acceptor, ServerLimits::shared())
}

pub fn spawn_tls_accept_loop_with_limits(
    engine: Arc<Engine>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    limits: Arc<ServerLimits>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((tcp, peer)) => {
                    let _ = tcp.set_nodelay(true);
                    let peer_addr = canonical_ip(peer.ip());
                    let Some(permit) = limits.network_connection(peer_addr) else {
                        continue;
                    };
                    let peer_ip = peer_addr.to_string();
                    let policy = Arc::clone(&limits);
                    let eng = Arc::clone(&engine);
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        let _connection = permit;
                        let handshake = tokio::select! {
                            biased;
                            () = policy.connections.stopping() => return,
                            res = tokio::time::timeout(AUTH_TIMEOUT, acc.accept(tcp)) => res,
                        };
                        let Ok(handshake) = handshake else {
                            policy
                                .counters
                                .session_timeouts
                                .fetch_add(1, Ordering::Relaxed);
                            return;
                        };
                        match handshake {
                            Ok(tls_stream) => {
                                if serve(eng, tls_stream, &peer_ip, &policy).await.is_err() {
                                    debug!("tls client session closed");
                                }
                            }
                            Err(_) => {
                                debug!("tls handshake failed");
                            }
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "tls tcp accept error");
                    tokio::time::sleep(Duration::from_millis(100)).await;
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
    spawn_insecure_tcp_accept_loop_with_limits(engine, listener, ServerLimits::shared())
}

pub fn spawn_insecure_tcp_accept_loop_with_limits(
    engine: Arc<Engine>,
    listener: TcpListener,
    limits: Arc<ServerLimits>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((tcp, peer)) => {
                    let _ = tcp.set_nodelay(true);
                    let peer_addr = canonical_ip(peer.ip());
                    let Some(permit) = limits.network_connection(peer_addr) else {
                        continue;
                    };
                    let peer_ip = peer_addr.to_string();
                    let policy = Arc::clone(&limits);
                    let eng = Arc::clone(&engine);
                    tokio::spawn(async move {
                        let _connection = permit;
                        if serve(eng, tcp, &peer_ip, &policy).await.is_err() {
                            debug!("tcp client session closed");
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "tcp accept error");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    })
}

async fn verify_login(
    engine: &Arc<Engine>,
    client_host: &str,
    req: AuthRequest,
    challenge: Option<[u8; 20]>,
) -> Result<Session, HpqlError> {
    let eng = Arc::clone(engine);
    let host = client_host.to_owned();
    let database = req.database.clone();
    match (challenge, req.mysql_native.as_ref()) {
        (Some(salt), Some(proof)) if proof.salt == salt && req.password.is_empty() => {
            let username = req.username.clone();
            let scramble = proof.scramble.clone();
            tokio::task::spawn_blocking(move || {
                let user = eng.authenticate_mysql_native(&username, &host, &salt, &scramble)?;
                eng.authenticated_session(user, true, database)
            })
            .await
            .map_err(|e| HpqlError::Storage(e.to_string()))?
        }
        (None, None) if !req.password.is_empty() => {
            let username = req.username.clone();
            let password = Zeroizing::new(req.password.clone());
            // Offload fast-auth catalog lookup + session creation onto `spawn_blocking` so
            // `Engine::catalog.read()` never blocks Tokio async worker threads during DDL/fsync.
            let eng_fast = Arc::clone(&eng);
            let host_fast = host.clone();
            let user_fast = username.clone();
            let pass_fast = password.clone();
            let db_fast = database.clone();
            let fast =
                tokio::task::spawn_blocking(move || -> Result<Option<Session>, HpqlError> {
                    if let Some(user) = AuthCache::global()
                        .try_fast_auth(&eng_fast, &user_fast, &pass_fast, &host_fast)
                    {
                        return Ok(Some(eng_fast.authenticated_session(user, false, db_fast)?));
                    }
                    Ok(None)
                })
                .await
                .map_err(|e| HpqlError::Storage(e.to_string()))??;
            if let Some(session) = fast {
                return Ok(session);
            }
            AuthRateLimiter::global().check(&host)?;
            let (reply, result) = oneshot::channel();
            auth_worker()
                .try_send(AuthJob {
                    engine: Arc::clone(&eng),
                    username,
                    password,
                    client_host: host,
                    reply,
                })
                .map_err(|_| {
                    HpqlError::ResourceLimit("authentication queue busy; retry shortly".into())
                })?;
            let user = result.await.map_err(|_| HpqlError::AuthFailed)??;
            tokio::task::spawn_blocking(move || eng.authenticated_session(user, false, database))
                .await
                .map_err(|e| HpqlError::Storage(e.to_string()))?
        }
        _ => Err(HpqlError::AuthFailed),
    }
}

async fn login<S: AsyncRead + AsyncWrite + Unpin>(
    engine: &Arc<Engine>,
    stream: &mut S,
    client_host: &str,
    limits: &ServerLimits,
) -> Result<Option<Session>, HpqlError> {
    read_handshake(stream).await?;
    let Some(mut frame) = hpql_wire::read_frame_limited(stream, MAX_AUTH_FRAME).await? else {
        return Ok(None);
    };
    // Only the Unix socket may initiate a MySQL handshake. Accept exactly
    // one proof, tied to this connection's server-generated challenge.
    let mut challenge = None;
    if frame.opcode == Opcode::MysqlChallenge
        && client_host == "unix"
        && frame.stream_id == 0
        && frame.flags == 0
        && frame.payload.is_empty()
    {
        let salt = hpql_crypto::mysql_challenge()?;
        frame.payload = bytes::Bytes::copy_from_slice(&salt);
        write_frame(stream, &frame).await?;
        challenge = Some(salt);
        let Some(reply) = hpql_wire::read_frame_limited(stream, MAX_AUTH_FRAME).await? else {
            return Ok(None);
        };
        frame = reply;
    }
    if frame.opcode != Opcode::AuthRequest {
        send_error(stream, frame.stream_id, 401, "authentication required").await?;
        return Ok(None);
    }
    let req: AuthRequest = frame.decode_json()?;
    let session = match verify_login(engine, client_host, req, challenge).await {
        Ok(session) => session,
        Err(e) => {
            limits
                .counters
                .auth_failures
                .fetch_add(1, Ordering::Relaxed);
            send_error(stream, frame.stream_id, error_code(&e), &e.to_string()).await?;
            return Ok(None);
        }
    };
    let auth_ok = Frame::from_json(
        frame.stream_id,
        Opcode::AuthOk,
        &AuthOk {
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            session_id: session.id,
            database: session.database.clone(),
        },
    )?;
    write_frame(stream, &auth_ok).await?;
    Ok(Some(session))
}

/// Handles a single `HPQL/1` binary protocol connection from handshake through close.
pub async fn handle_connection<S>(
    engine: Arc<Engine>,
    stream: S,
    client_host: &str,
) -> Result<(), HpqlError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limits = ServerLimits::shared();
    let Some(_connection) = limits.connection() else {
        return Ok(());
    };
    serve(engine, stream, client_host, &limits).await
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), HpqlError> {
    tokio::time::timeout(IO_TIMEOUT, hpql_wire::write_frame(writer, frame))
        .await
        .map_err(|_| HpqlError::Wire("response write timed out".into()))?
}

async fn authenticate_connection<S, F>(
    engine: &Arc<Engine>,
    stream: &mut S,
    client_host: &str,
    limits: &ServerLimits,
    stop: &mut std::pin::Pin<&mut F>,
) -> Result<Option<Session>, HpqlError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: std::future::Future<Output = ()>,
{
    let login = login(engine, stream, client_host, limits);
    let result = tokio::select! {
        biased;
        () = stop.as_mut() => return Ok(None),
        result = tokio::time::timeout(AUTH_TIMEOUT, login) => result,
    };
    let Ok(result) = result else {
        limits
            .counters
            .session_timeouts
            .fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    };
    result
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    engine: Arc<Engine>,
    mut stream: S,
    client_host: &str,
    limits: &ServerLimits,
) -> Result<(), HpqlError> {
    let mut stop = std::pin::pin!(limits.connections.stopping());
    let Some(session) =
        authenticate_connection(&engine, &mut stream, client_host, limits, &mut stop).await?
    else {
        return Ok(());
    };
    let _session_guard = engine.register_active_session(
        session.id,
        session.username().unwrap_or("unknown").to_owned(),
        client_host.to_owned(),
        session.database.clone(),
    );
    let mut session = Some(session);
    // Most queries fit in one socket read, including the frame header.
    let mut stream = tokio::io::BufReader::with_capacity(1024, stream);
    let mut wire_tx = None;
    let mut watch: Option<limits::TransactionWatch<'_>> = None;
    loop {
        let in_tx = watch.is_some();
        let idle = if in_tx {
            limits.transaction_idle
        } else {
            limits.idle
        };
        let request = tokio::select! {
            biased;
            () = &mut stop => break,
            () = transaction_deadline(watch.as_ref()) => {
                record_timeout(limits, true);
                break;
            }
            result = read_request(&mut stream, idle, in_tx, limits) => result?,
        };
        let Some(frame) = request else { break };
        // Include queueing and the entire body, even when both branches
        // became ready in the same scheduler turn.
        if watch
            .as_ref()
            .is_some_and(|tx| tokio::time::Instant::now() >= tx.deadline)
        {
            record_timeout(limits, true);
            break;
        }
        if frame.opcode == Opcode::Close {
            break;
        }
        if !session.as_ref().is_some_and(Session::is_authenticated) {
            return Err(HpqlError::AuthFailed);
        }
        let stream_id = frame.stream_id;
        let response = match execute_or_ping(
            &engine,
            &mut session,
            &mut wire_tx,
            frame,
            in_tx,
            client_host,
            limits,
            &mut stop,
            watch.as_ref(),
        )
        .await
        {
            ExecuteOutcome::Stop => break,
            ExecuteOutcome::Busy => {
                let _ = send_error(
                    &mut stream,
                    stream_id,
                    503,
                    "server busy: request queue timed out",
                )
                .await;
                continue;
            }
            ExecuteOutcome::Response(res) => res,
        };
        if !session.as_ref().is_some_and(Session::in_transaction) {
            watch = None;
        } else if watch.is_none()
            && let Some(ref s) = session
        {
            watch = Some(limits.track_transaction(s.id));
        }
        let written = tokio::select! {
            biased;
            () = transaction_deadline(watch.as_ref()) => {
                record_timeout(limits, true);
                break;
            }
            result = write_response(&mut stream, stream_id, response) => result,
        };
        if let Err(e) = written {
            limits
                .counters
                .response_write_errors
                .fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
    }
    // Dropping the session rolls back private writes and releases its locks immediately.
    Ok(())
}

async fn write_response<W: AsyncWrite + Unpin>(
    stream: &mut W,
    stream_id: u32,
    response: Result<Frame, HpqlError>,
) -> Result<(), HpqlError> {
    match response {
        Ok(out) => write_frame(stream, &out).await,
        Err(e) => send_error(stream, stream_id, error_code(&e), &e.to_string()).await,
    }
}

enum ExecuteOutcome {
    Stop,
    Busy,
    Response(Result<Frame, HpqlError>),
}

fn is_tx_end_query_frame(frame: &Frame) -> bool {
    // Fast bounded check for SQL `COMMIT` / `ROLLBACK` sent via `Opcode::Query` inside a tx
    // so text-protocol transaction completion uses the dedicated `TxEndOrHealth` lane.
    if frame.payload.len() > 256 {
        return false;
    }
    let Some(statement) = frame.peek_query_statement() else {
        return false;
    };
    let trimmed = statement.trim().trim_end_matches(';').trim();
    trimmed.eq_ignore_ascii_case("COMMIT")
        || trimmed.eq_ignore_ascii_case("ROLLBACK")
        || trimmed.eq_ignore_ascii_case("END")
        || trimmed.eq_ignore_ascii_case("END TRANSACTION")
}

#[allow(clippy::too_many_arguments)]
async fn execute_or_ping<F>(
    engine: &Arc<Engine>,
    session: &mut Option<Session>,
    wire_tx: &mut Option<WireTransaction>,
    frame: Frame,
    in_tx: bool,
    client_host: &str,
    limits: &ServerLimits,
    stop: &mut std::pin::Pin<&mut F>,
    watch: Option<&limits::TransactionWatch<'_>>,
) -> ExecuteOutcome
where
    F: std::future::Future<Output = ()>,
{
    let stream_id = frame.stream_id;
    if frame.opcode == Opcode::Ping {
        return ExecuteOutcome::Response(Ok(Frame {
            stream_id,
            opcode: Opcode::Pong,
            flags: 0,
            payload: frame.payload,
        }));
    }
    let class = if matches!(frame.opcode, Opcode::TxCommit | Opcode::TxRollback)
        || (client_host == "unix" && frame.opcode == Opcode::Health)
        || (in_tx && frame.opcode == Opcode::Query && is_tx_end_query_frame(&frame))
    {
        limits::AdmitClass::TxEndOrHealth
    } else if in_tx {
        limits::AdmitClass::InTransaction
    } else {
        limits::AdmitClass::Normal
    };
    let slot = tokio::select! {
        biased;
        () = stop.as_mut() => return ExecuteOutcome::Stop,
        () = transaction_deadline(watch) => {
            record_timeout(limits, true);
            return ExecuteOutcome::Stop;
        }
        permit = limits.admit_class(class) => permit,
    };
    let Some(_slot) = slot else {
        let n = limits
            .counters
            .admission_timeouts
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        if n.is_power_of_two() {
            warn!(
                admission_timeouts = n,
                "request queue timed out, check busy slots and slow statements"
            );
        }
        return ExecuteOutcome::Busy;
    };
    let mut measurement = Measurement::start(frame.opcode, limits.slow_threshold);
    let response = dispatch_frame(
        engine,
        session,
        wire_tx,
        frame,
        limits,
        measurement.as_mut(),
    )
    .await;
    if let Some(measurement) = measurement {
        measurement.finish(&limits.counters, limits.slow_threshold, &response);
    }
    // `_slot` drops here BEFORE the caller writes the response over the socket.
    ExecuteOutcome::Response(response)
}

fn record_timeout(limits: &ServerLimits, in_tx: bool) {
    limits
        .counters
        .session_timeouts
        .fetch_add(1, Ordering::Relaxed);
    if in_tx {
        limits
            .counters
            .transaction_timeouts
            .fetch_add(1, Ordering::Relaxed);
    }
}

async fn transaction_deadline(watch: Option<&limits::TransactionWatch<'_>>) {
    if let Some(tx) = watch {
        tokio::time::sleep_until(tx.deadline).await;
    } else {
        std::future::pending::<()>().await;
    }
}

// Read the header and body BEFORE acquiring a query execution slot so slow
// clients sending partial headers/bodies cannot hold execution slots.
async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut tokio::io::BufReader<S>,
    idle: Duration,
    in_tx: bool,
    limits: &ServerLimits,
) -> Result<Option<Frame>, HpqlError> {
    let Ok(header) =
        tokio::time::timeout(idle, read_header(stream, hpql_wire::MAX_PAYLOAD_LEN)).await
    else {
        record_timeout(limits, in_tx);
        return Ok(None);
    };
    let Some(header) = header? else {
        return Ok(None);
    };
    let frame = if header.payload_len() <= stream.buffer().len() {
        header.read_body(stream).await?
    } else {
        let Ok(frame) = tokio::time::timeout(IO_TIMEOUT, header.read_body(stream)).await else {
            record_timeout(limits, in_tx);
            return Ok(None);
        };
        frame?
    };
    Ok(Some(frame))
}

#[derive(Clone, Copy)]
struct WireTransaction {
    id: u64,
    read_only: bool,
}

async fn handle_health_frame(
    engine: &Arc<Engine>,
    session: &mut Option<Session>,
    frame: Frame,
    policy: &ServerLimits,
) -> Result<Frame, HpqlError> {
    if frame.stream_id != 0 || frame.flags != 0 || !matches!(frame.payload.as_ref(), [] | [1]) {
        return Err(HpqlError::Wire("invalid health request".into()));
    }
    let metrics = !frame.payload.is_empty();
    let owned = session.take().ok_or(HpqlError::AuthFailed)?;
    if !owned.is_authenticated() {
        return Err(HpqlError::AuthFailed);
    }
    let eng = Arc::clone(engine);
    let (returned, health_res, degraded_databases) = tokio::task::spawn_blocking(move || {
        let res = eng.check_health(&owned, metrics);
        let degraded = match res {
            Ok(_) => eng.degraded_databases_for_session(&owned, metrics),
            Err(_) => Ok(Vec::new()),
        };
        (owned, res, degraded)
    })
    .await
    .map_err(|e| HpqlError::Storage(e.to_string()))?;
    *session = Some(returned);
    let ready = health_res? && !policy.connections.is_stopping();
    let degraded_databases = degraded_databases?;
    Frame::from_json(
        frame.stream_id,
        Opcode::HealthStatus,
        &hpql_wire::HealthStatus {
            ready,
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            degraded_databases,
            metrics: metrics.then(|| policy.metrics()),
        },
    )
}

async fn dispatch_frame(
    engine: &Arc<Engine>,
    session: &mut Option<Session>,
    wire_tx: &mut Option<WireTransaction>,
    frame: Frame,
    policy: &ServerLimits,
    measurement: Option<&mut Measurement>,
) -> Result<Frame, HpqlError> {
    let limits = &policy.queries;
    let stream_id = frame.stream_id;
    match frame.opcode {
        Opcode::Ping => Ok(Frame {
            stream_id,
            opcode: Opcode::Pong,
            flags: 0,
            payload: frame.payload,
        }),
        Opcode::Health => handle_health_frame(engine, session, frame, policy).await,
        Opcode::Query => {
            limits::check_json(&frame.payload)?;
            let req = frame.decode_json()?;
            let resp =
                execute_authorized(engine, session, *wire_tx, req, limits, measurement).await?;
            Frame::from_json(stream_id, Opcode::ResultSet, &resp)
        }
        Opcode::BulkInsert => {
            limits::check_json(&frame.payload)?;
            dispatch_bulk(engine, session, frame, limits).await
        }
        Opcode::TxBegin => {
            static STMT_BEGIN: OnceLock<Arc<Statement>> = OnceLock::new();
            let read_only = match frame.payload.as_ref() {
                [] | [0] => false,
                [1] => true,
                _ => return Err(HpqlError::Wire("invalid transaction flags".into())),
            };
            let session_id = session.as_ref().map(|s| s.id);
            let qguard = session.as_ref().map(|s| {
                engine.begin_session_query(s.id, &s.database, s.in_transaction(), "BEGIN")
            });
            run_statement(
                engine,
                session,
                Arc::clone(STMT_BEGIN.get_or_init(|| Arc::new(Statement::Begin))),
                HashMap::new(),
                limits,
            )
            .await?;
            if let (Some(g), Some(s)) = (qguard, session.as_ref()) {
                g.finish(&s.database, s.in_transaction());
            } else if let (Some(sid), Some(s)) = (session_id, session.as_ref()) {
                engine.update_session_state(sid, &s.database, s.in_transaction());
            }
            let tx_id = NEXT_TX_ID.fetch_add(1, Ordering::Relaxed);
            *wire_tx = Some(WireTransaction {
                id: tx_id,
                read_only,
            });
            Ok(Frame {
                stream_id,
                opcode: Opcode::TxStarted,
                flags: 0,
                payload: bytes::Bytes::copy_from_slice(&tx_id.to_le_bytes()),
            })
        }
        Opcode::TxCommit | Opcode::TxRollback => {
            static STMT_COMMIT: OnceLock<Arc<Statement>> = OnceLock::new();
            static STMT_ROLLBACK: OnceLock<Arc<Statement>> = OnceLock::new();
            if !wire_tx.is_some_and(|tx| frame.payload.as_ref() == tx.id.to_le_bytes()) {
                return Err(HpqlError::TransactionState("invalid transaction ID"));
            }
            let (stmt, label) = if frame.opcode == Opcode::TxCommit {
                (
                    Arc::clone(STMT_COMMIT.get_or_init(|| Arc::new(Statement::Commit))),
                    "COMMIT",
                )
            } else {
                (
                    Arc::clone(STMT_ROLLBACK.get_or_init(|| Arc::new(Statement::Rollback))),
                    "ROLLBACK",
                )
            };
            let qguard = session
                .as_ref()
                .map(|s| engine.begin_session_query(s.id, &s.database, s.in_transaction(), label));
            let result = run_statement(engine, session, stmt, HashMap::new(), limits).await;
            if let (Some(g), Some(s)) = (qguard, session.as_ref()) {
                g.finish(&s.database, s.in_transaction());
            }
            if !session.as_ref().is_some_and(Session::in_transaction) {
                *wire_tx = None;
            }
            result?;
            Ok(Frame {
                stream_id,
                opcode: Opcode::TxOk,
                flags: 0,
                payload: frame.payload,
            })
        }
        _ => Err(HpqlError::Wire("unsupported opcode".into())),
    }
}

async fn dispatch_bulk(
    engine: &Arc<Engine>,
    session: &mut Option<Session>,
    frame: Frame,
    limits: &QueryLimits,
) -> Result<Frame, HpqlError> {
    if session.as_ref().is_some_and(Session::in_transaction) {
        return Err(HpqlError::TransactionState(
            "bulk insert requires autocommit",
        ));
    }
    let req: BulkInsertRequest = frame.decode_json()?;
    if req.rows.len() > 10_000 {
        return Err(HpqlError::ResourceLimit(
            "bulk insert exceeds 10000 rows".into(),
        ));
    }
    let budget = limits.start();
    let row_maps: Vec<hpql_engine::RowMap> = req
        .rows
        .into_iter()
        .map(|m| m.into_iter().collect())
        .collect();
    let engine = Arc::clone(engine);
    let owned = session.take().ok_or(HpqlError::AuthFailed)?;
    if !owned.is_authenticated() {
        return Err(HpqlError::AuthFailed);
    }
    let qguard = Some(engine.begin_session_query(
        owned.id,
        &owned.database,
        owned.in_transaction(),
        &format!("BULK_INSERT `{}`", req.table),
    ));
    let (returned, result) = tokio::task::spawn_blocking(move || {
        let (_, result) =
            budget.run(|| engine.bulk_insert_for_session(&owned, &req.table, row_maps));
        (owned, result)
    })
    .await
    .map_err(|e| HpqlError::Storage(e.to_string()))?;
    if let Some(g) = qguard {
        g.finish(&returned.database, returned.in_transaction());
    }
    *session = Some(returned);
    let resp = QueryResponse::Rows {
        columns: Vec::new(),
        rows: Vec::new(),
        next_cursor: None,
        affected: u64::try_from(result?).unwrap_or(0),
        last_insert_id: None,
    };
    Frame::from_json(frame.stream_id, Opcode::ResultSet, &resp)
}

// Always execute engine work on Tokio's blocking pool so storage I/O and row
// locks can never block async workers or starve the lock owner's COMMIT.
async fn run_statement(
    engine: &Arc<Engine>,
    session: &mut Option<Session>,
    stmt: Arc<Statement>,
    params: hpql_engine::Params,
    limits: &QueryLimits,
) -> Result<QueryResult, HpqlError> {
    let engine = Arc::clone(engine);
    let limits = limits.clone();
    let mut owned = session.take().ok_or(HpqlError::AuthFailed)?;
    if !owned.is_authenticated() {
        return Err(HpqlError::AuthFailed);
    }
    let (returned, result) = tokio::task::spawn_blocking(move || {
        let result = engine.execute_limited(&mut owned, &stmt, &params, &limits);
        (owned, result)
    })
    .await
    .map_err(|e| HpqlError::Storage(e.to_string()))?;
    *session = Some(returned);
    result
}

async fn execute_authorized(
    engine: &Arc<Engine>,
    session: &mut Option<Session>,
    wire_tx: Option<WireTransaction>,
    req: QueryRequest,
    limits: &QueryLimits,
    measurement: Option<&mut Measurement>,
) -> Result<QueryResponse, HpqlError> {
    if req.tx_id != wire_tx.map_or(0, |tx| tx.id) {
        return Err(HpqlError::TransactionState("invalid transaction ID"));
    }
    if req.params.len() > 4096 {
        return Err(HpqlError::ResourceLimit("too many query parameters".into()));
    }
    let stmt = parse_cached(&req.statement)?;
    if let Some(measurement) = measurement {
        measurement.operation = metrics::operation(&stmt);
    }
    if let Some(tx) = wire_tx {
        match stmt.as_ref() {
            Statement::Begin | Statement::Commit | Statement::Rollback => {
                return Err(HpqlError::TransactionState(
                    "use transaction frames to end this transaction",
                ));
            }
            Statement::Get(_) if !statement_has_for_update(&stmt) => (),
            Statement::Explain(_)
            | Statement::Search { .. }
            | Statement::Analyze(_)
            | Statement::History { .. }
            | Statement::Changes { .. }
            | Statement::Traverse { .. }
            | Statement::ShowDatabases
            | Statement::ShowTables
            | Statement::ShowIndexes { .. }
            | Statement::ShowColumns { .. }
            | Statement::ShowTriggers { .. }
            | Statement::ShowCreateTable { .. }
            | Statement::ShowUsers
            | Statement::ShowGrants { .. }
            | Statement::Savepoint { .. }
            | Statement::ReleaseSavepoint { .. }
            | Statement::RollbackToSavepoint { .. } => (),
            _ if tx.read_only => return Err(HpqlError::TransactionState("read-only transaction")),
            _ => (),
        }
    }
    let qguard = session
        .as_ref()
        .map(|s| engine.begin_session_query(s.id, &s.database, s.in_transaction(), &req.statement));
    let res = run_statement(engine, session, stmt, req.params, limits).await;
    if let (Some(g), Some(s)) = (qguard, session.as_ref()) {
        g.finish(&s.database, s.in_transaction());
    }
    let res = res?;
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
        HpqlError::Wire(_)
        | HpqlError::Syntax { .. }
        | HpqlError::InvalidIdentifier(_)
        | HpqlError::TypeMismatch { .. } => 400,
        HpqlError::AuthFailed => 401,
        HpqlError::PermissionDenied(_) => 403,
        HpqlError::TransactionConflict | HpqlError::TransactionState(_) => 409,
        HpqlError::Resnapshot => 410,
        HpqlError::ResourceLimit(_) => 413,
        HpqlError::UnindexedQuery { .. } => 422,
        HpqlError::CommitOutcomeUnknown(_) => 504,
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
            limit_kind: (code == 413).then(|| hpql_core::budget::limit_kind(message).into()),
            message: message.to_owned(),
        },
    )?;
    write_frame(writer, &frame).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_hits_io_deadline() {
        let (mut server, _client) = tokio::io::duplex(1);
        let frame = Frame {
            stream_id: 0,
            opcode: Opcode::Pong,
            flags: 0,
            payload: bytes::Bytes::new(),
        };
        let start = tokio::time::Instant::now();
        let err = write_frame(&mut server, &frame).await.unwrap_err();
        assert!(matches!(err, HpqlError::Wire(_)));
        assert!(start.elapsed() >= IO_TIMEOUT);
    }
}

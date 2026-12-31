#![forbid(unsafe_code)]

//! `hpqld` — High Performance Query Language database server daemon.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use hpql_crypto::MasterKey;
use hpql_engine::Engine;
use hpql_server::{
    ServerLimits, bind_unix_with_mode, load_tls_acceptor,
    spawn_insecure_tcp_accept_loop_with_limits, spawn_tls_accept_loop_with_limits,
    spawn_unix_accept_loop_with_limits,
};
use hpql_storage::MultiDbStorage;
use mimalloc::MiMalloc;
use tokio::net::TcpListener;
use tracing::{info, warn};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// `hpqld` — lean, secure, Rust-native relational + vector database server.
#[derive(Parser)]
#[command(name = "hpqld", version, about)]
struct ServerArgs {
    /// Directory where encrypted database files are stored.
    #[arg(long, env = "HPQL_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,

    /// Path to the 256-bit master encryption key file (required for encryption at rest).
    #[arg(long, env = "HPQL_KEY_FILE")]
    key_file: Option<PathBuf>,

    /// Initial admin username created on first boot if no users exist yet.
    #[arg(long, env = "HPQL_ROOT_USER", default_value = "root")]
    root_user: String,

    /// Initial admin password created on first boot if no users exist yet.
    #[arg(long, env = "HPQL_ROOT_PASSWORD", hide_env_values = true)]
    root_password: Option<String>,

    /// Unix domain socket path for local zero-TCP-overhead connections.
    #[arg(long, env = "HPQL_UNIX_SOCKET")]
    unix_socket: Option<PathBuf>,

    /// Unix socket permissions (`0600` owner-only default, or `0660` for dedicated bridge group).
    #[arg(
        long,
        env = "HPQL_UNIX_SOCKET_MODE",
        default_value = "0600",
        value_parser = parse_socket_mode
    )]
    unix_socket_mode: u32,

    /// Secure TLS 1.3 TCP listen address (e.g., 0.0.0.0:7432).
    #[arg(long, env = "HPQL_LISTEN_TLS")]
    listen_tls: Option<String>,

    /// Path to PEM-encoded TLS certificate chain.
    #[arg(long, env = "HPQL_TLS_CERT")]
    tls_cert: Option<PathBuf>,

    /// Path to PEM-encoded TLS private key.
    #[arg(long, env = "HPQL_TLS_KEY")]
    tls_key: Option<PathBuf>,

    /// Plaintext TCP listen address (requires `--allow-insecure-tcp`).
    #[arg(long, env = "HPQL_LISTEN_INSECURE")]
    listen_insecure: Option<String>,

    /// Explicitly opt into plaintext TCP connections (trusted private networks only).
    #[arg(long, env = "HPQL_ALLOW_INSECURE_TCP", default_value_t = false)]
    allow_insecure_tcp: bool,

    /// Maximum accepted sessions across all transports, including handshakes.
    #[arg(long, env = "HPQL_MAX_CONNECTIONS", default_value_t = 256, value_parser = clap::value_parser!(u16).range(1..))]
    max_connections: u16,

    /// Concurrent requests, including frame reads and response writes.
    #[arg(long, env = "HPQL_MAX_CONCURRENT_QUERIES", default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..))]
    max_concurrent_queries: u16,

    /// Log slow operations after this many milliseconds. Zero disables timing.
    #[arg(long, env = "HPQL_SLOW_QUERY_MS", default_value_t = 250)]
    slow_query_ms: u32,

    /// Allow in-flight operations this many seconds to complete on shutdown.
    #[arg(long, env = "HPQL_SHUTDOWN_GRACE_SECS", default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..))]
    shutdown_grace_secs: u32,

    /// Inactive session timeout in seconds (at most 300 in a transaction).
    #[arg(long, env = "HPQL_IDLE_TIMEOUT_SECS", default_value_t = 900, value_parser = clap::value_parser!(u32).range(1..))]
    idle_timeout_secs: u32,

    /// Estimated statement allocations plus retained transaction state, in MiB.
    #[arg(long, env = "HPQL_MAX_QUERY_MEMORY_MB", default_value = "64")]
    max_query_memory_mb: std::num::NonZeroUsize,

    /// Shared query and transaction memory allowance, in MiB.
    #[arg(long, env = "HPQL_QUERY_POOL_MB", default_value = "256")]
    query_pool_mb: std::num::NonZeroUsize,

    /// Shared SEARCH eligibility and positional posting cache in MiB. Zero disables it.
    #[arg(long, env = "HPQL_SEARCH_CACHE_MB", default_value_t = 64)]
    search_cache_mb: usize,

    /// Work units per statement.
    #[arg(long, env = "HPQL_MAX_QUERY_WORK", default_value = "10000000")]
    max_query_work: std::num::NonZeroUsize,

    /// Absolute lifetime of an explicit transaction, including keepalives.
    #[arg(long, env = "HPQL_MAX_TRANSACTION_SECS", default_value_t = 900, value_parser = clap::value_parser!(u32).range(1..))]
    max_transaction_secs: u32,

    /// Maximum idle time waiting for the next header of an open transaction.
    #[arg(long, env = "HPQL_TRANSACTION_IDLE_SECS", default_value_t = 300, value_parser = clap::value_parser!(u32).range(1..))]
    transaction_idle_secs: u32,

    /// Reject new commit groups when fewer MiB are available.
    #[arg(long, env = "HPQL_MIN_FREE_DISK_MB", default_value_t = 256, value_parser = clap::value_parser!(u32).range(1..))]
    min_free_disk_mb: u32,

    /// redb cache size in MiB. Other allocations are separate.
    #[arg(long, env = "HPQL_MAX_MEMORY_MB", default_value = "256")]
    max_memory_mb: std::num::NonZeroUsize,
}

fn load_key(path: &PathBuf) -> Result<MasterKey> {
    let file = fs::File::open(path)
        .with_context(|| format!("failed to open master key `{}`", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "master key `{}` has overly permissive mode {mode:04o} (expected 0600); run `chmod 600`",
                path.display()
            );
        }
    }
    MasterKey::read_from(file)
        .with_context(|| format!("failed to read 32-byte master key `{}`", path.display()))
}

#[cfg(unix)]
fn check_tls_key_permissions(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)
        .with_context(|| format!("failed to stat TLS private key `{}`", path.display()))?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o007 != 0 {
        bail!(
            "TLS private key `{}` is world-accessible (mode {mode:04o}); restrict to 0600 or 0640",
            path.display()
        );
    }
    if mode & 0o070 != 0 {
        warn!(
            path = %path.display(),
            mode = format_args!("{mode:04o}"),
            "TLS private key is group-accessible; 0600 is recommended"
        );
    }
    Ok(())
}

#[cfg(unix)]
struct SocketCleanupGuard<'a>(Option<hpql_wire::listener::SocketPath<'a>>);

#[cfg(unix)]
impl<'a> SocketCleanupGuard<'a> {
    fn disarm(&mut self) -> Option<hpql_wire::listener::SocketPath<'a>> {
        self.0.take()
    }
}

#[cfg(unix)]
impl Drop for SocketCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = path.remove();
        }
    }
}

fn validate_args(args: &ServerArgs) -> Result<(usize, usize, ServerLimits)> {
    let bytes = |mb: std::num::NonZeroUsize| {
        mb.get()
            .checked_mul(1024 * 1024)
            .context("memory setting exceeds address space")
    };
    let cache_bytes = bytes(args.max_memory_mb)?;
    let limits = ServerLimits::new(
        args.max_connections,
        args.max_concurrent_queries,
        std::time::Duration::from_secs(args.idle_timeout_secs.into()),
        hpql_core::budget::QueryLimits::new(
            bytes(args.query_pool_mb)?,
            bytes(args.max_query_memory_mb)?,
            args.max_query_work.get(),
        ),
    )
    .with_slow_query_ms(args.slow_query_ms)
    .with_transaction_limits(args.transaction_idle_secs, args.max_transaction_secs);

    if args.listen_insecure.is_some() && !args.allow_insecure_tcp {
        bail!(
            "--listen-insecure requires --allow-insecure-tcp to explicitly opt into plaintext TCP"
        );
    }
    if args.listen_tls.is_some() && (args.tls_cert.is_none() || args.tls_key.is_none()) {
        bail!("--listen-tls requires both --tls-cert and --tls-key");
    }
    if args.unix_socket.is_none() && args.listen_tls.is_none() && args.listen_insecure.is_none() {
        bail!("specify at least one listener: --unix-socket, --listen-tls, or --listen-insecure");
    }

    let search_cache = args
        .search_cache_mb
        .checked_mul(1 << 20)
        .context("search cache setting exceeds address space")?;
    Ok((cache_bytes, search_cache, limits))
}

fn parse_socket_mode(value: &str) -> Result<u32, String> {
    match u32::from_str_radix(value.strip_prefix("0o").unwrap_or(value), 8) {
        Ok(mode @ (0o600 | 0o660)) => Ok(mode),
        _ => Err("expected 0600 or 0660".to_owned()),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = ServerArgs::parse();
    let (cache_bytes, search_cache, limits) = validate_args(&args)?;
    let key_path = args.key_file.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "--key-file is required for encryption at rest (generate one with `hpql keygen <path>`)"
        )
    })?;
    let master_key = load_key(key_path)?;

    let storage = Arc::new(MultiDbStorage::open_encrypted_guarded(
        &args.data_dir,
        &master_key,
        cache_bytes,
        u64::from(args.min_free_disk_mb) << 20,
    )?);
    let limits = Arc::new(limits.with_disk_reserve(storage.disk_reserve()));
    let mut engine = Engine::open(Arc::clone(&storage) as Arc<dyn hpql_storage::StorageEngine>)?;
    engine.set_search_cache_bytes(search_cache);
    let engine = Arc::new(engine);

    if let Some(pw) = &args.root_password
        && engine.ensure_bootstrap_admin(&args.root_user, pw)?
    {
        info!("created bootstrap admin user");
    }

    let mut handles = Vec::new();
    #[cfg(unix)]
    let mut socket = SocketCleanupGuard(None);

    #[cfg(unix)]
    if let Some(sock_path) = &args.unix_socket {
        let listener = bind_unix_with_mode(sock_path, args.unix_socket_mode)?;
        socket = SocketCleanupGuard(Some(hpql_wire::listener::SocketPath::capture(sock_path)?));
        handles.push(spawn_unix_accept_loop_with_limits(
            Arc::clone(&engine),
            listener,
            Arc::clone(&limits),
        ));
    }

    if let Some(addr) = &args.listen_tls {
        let cert = args.tls_cert.as_ref().expect("validated above");
        let key = args.tls_key.as_ref().expect("validated above");
        #[cfg(unix)]
        check_tls_key_permissions(key)?;
        let acceptor = load_tls_acceptor(cert, key)?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind TLS listener `{addr}`"))?;
        info!(addr = %addr, "listening on TLS 1.3 TCP");
        handles.push(spawn_tls_accept_loop_with_limits(
            Arc::clone(&engine),
            listener,
            acceptor,
            Arc::clone(&limits),
        ));
    }

    if let Some(addr) = &args.listen_insecure {
        warn!(addr = %addr, "listening on PLAINTEXT TCP (--allow-insecure-tcp enabled)");
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind insecure TCP listener `{addr}`"))?;
        handles.push(spawn_insecure_tcp_accept_loop_with_limits(
            Arc::clone(&engine),
            listener,
            Arc::clone(&limits),
        ));
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        layout = "multi-db",
        data_dir = %args.data_dir.display(),
        databases = storage.open_database_count(),
        degraded_databases = engine.degraded_databases().len(),
        max_memory_mb = args.max_memory_mb.get(),
        min_free_disk_mb = args.min_free_disk_mb,
        max_transaction_secs = args.max_transaction_secs,
        transaction_idle_secs = args.transaction_idle_secs,
        max_connections = args.max_connections,
        slow_query_ms = args.slow_query_ms,
        shutdown_grace_secs = args.shutdown_grace_secs,
        max_concurrent_queries = args.max_concurrent_queries,
        "hpqld ready"
    );
    // Drop the local `Arc<MultiDbStorage>` handle so `engine` is the sole storage owner
    // once sessions drain; otherwise `Engine::drop` sees `strong_count == 2` and skips
    // clean-shutdown `AUTO_INCREMENT` sequence headroom trimming.
    drop(storage);

    hpql_wire::listener::shutdown_signal().await?;
    info!(
        grace_secs = args.shutdown_grace_secs,
        "stopping listeners and draining sessions"
    );
    hpql_wire::listener::stop_listeners(handles).await;
    #[cfg(unix)]
    if let Some(path) = socket.disarm()
        && let Err(e) = path.remove()
    {
        warn!(error = %e, "could not remove listener socket");
    }

    drain_sessions(&engine, &limits, args.shutdown_grace_secs).await
}

async fn drain_sessions(
    engine: &Arc<Engine>,
    limits: &ServerLimits,
    grace_secs: u32,
) -> Result<()> {
    let grace = std::time::Duration::from_secs(grace_secs.into());
    let drain = async {
        limits.drain().await;
        // A cancelled cold login can still be finishing on the dedicated
        // authentication worker. Let it release its engine before redb closes.
        while Arc::strong_count(engine) > 1 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    if tokio::time::timeout(grace, drain).await.is_err() {
        bail!(
            "shutdown grace expired with {} active connections. Check outstanding write outcomes before retrying",
            limits.metrics().active_connections
        );
    }
    let stats = limits.metrics();
    info!(
        accepted = stats.accepted_connections,
        rejected = stats.rejected_connections,
        statements = stats.statements,
        statement_errors = stats.statement_errors,
        slow_statements = stats.slow_statements,
        "hpqld drained"
    );
    Ok(())
}

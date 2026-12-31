#![forbid(unsafe_code)]

//! `hpql-mysql-bridge` — lean, safe-Rust local `MySQL`/`MariaDB` wire-protocol sidecar
//! that lets unmodified SQL applications (e.g., Gitea, `mysql` CLI, PHP PDO) connect
//! over a Unix socket or TCP and run directly on `hpqld`.

mod named_locks;
mod protocol;
mod session;
mod text;
mod translate;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use hpql_client::Endpoint;
use mimalloc::MiMalloc;
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::session::{BridgeConfig, handle_mysql_connection};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// Lean `MySQL`/`MariaDB` wire-protocol bridge to `hpqld` over Unix sockets.
#[derive(Debug, Parser)]
#[command(name = "hpql-mysql-bridge", version, about)]
struct BridgeArgs {
    /// Unix socket path where `MySQL` clients (e.g., Gitea, `mysql` CLI) connect.
    #[arg(long, env = "HPQL_MYSQL_SOCKET")]
    mysql_socket: Option<PathBuf>,

    /// Socket permissions. Use 0600 for owner access or 0660 for a dedicated client group.
    #[arg(long, alias = "mysql-socket-mode", default_value = "0600", value_parser = socket_mode)]
    socket_mode: u32,

    /// Optional local TCP bind address (e.g., `127.0.0.1:3307`).
    #[arg(long, env = "HPQL_MYSQL_LISTEN")]
    listen_tcp: Option<String>,

    /// Maximum combined `MySQL` connections across all listeners.
    #[arg(long, env = "HPQL_MYSQL_MAX_CONNECTIONS", default_value_t = 128, value_parser = clap::value_parser!(u16).range(1..))]
    max_connections: u16,

    /// Maximum concurrent commands across all listeners.
    #[arg(long, env = "HPQL_MYSQL_MAX_CONCURRENT_QUERIES", default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..))]
    max_concurrent_queries: u16,

    /// Log slow operations after this many milliseconds. Zero disables timing.
    #[arg(long, env = "HPQL_MYSQL_SLOW_QUERY_MS", default_value_t = 20)]
    slow_query_ms: u32,

    /// Allow in-flight operations this many seconds to complete on shutdown.
    #[arg(long, env = "HPQL_MYSQL_SHUTDOWN_GRACE_SECS", default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..))]
    shutdown_grace_secs: u32,

    /// Time to wait for the next command in seconds.
    #[arg(long, env = "HPQL_MYSQL_IDLE_TIMEOUT_SECS", default_value_t = 900, value_parser = clap::value_parser!(u32).range(1..))]
    idle_timeout_secs: u32,

    /// Target `hpqld` Unix socket path.
    #[arg(long, env = "HPQL_SOCKET")]
    hpql_socket: PathBuf,

    /// Optional default `hpqld` database name (overridden by client handshake or `USE`).
    #[arg(long, env = "HPQL_DATABASE")]
    hpql_database: Option<String>,
}

fn socket_mode(value: &str) -> Result<u32, String> {
    match u32::from_str_radix(value.strip_prefix("0o").unwrap_or(value), 8) {
        Ok(mode @ (0o600 | 0o660)) => Ok(mode),
        _ => Err("expected 0600 or 0660".into()),
    }
}

fn spawn_connection<S>(stream: S, cfg: &Arc<BridgeConfig>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let permit = match cfg.connections.admit() {
        Ok(permit) => permit,
        Err(n) => {
            if n.is_power_of_two() {
                warn!(
                    rejected_connections = n,
                    max_connections = cfg.connections.capacity(),
                    "bridge connection capacity reached"
                );
            }
            return;
        }
    };
    let config = Arc::clone(cfg);
    tokio::spawn(async move {
        let _connection = permit;
        if let Err(e) = handle_mysql_connection(stream, config).await {
            debug!(error_kind = ?e.kind(), "MySQL client disconnected");
        }
    });
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = BridgeArgs::parse();
    if args.mysql_socket.is_none() && args.listen_tcp.is_none() {
        bail!("specify at least one of `--mysql-socket` or `--listen-tcp`");
    }

    if std::env::var_os("HPQL_MYSQL_USER").is_some()
        || std::env::var_os("HPQL_MYSQL_PASSWORD").is_some()
    {
        bail!(
            "legacy bridge accounts are unsupported. Provision a scoped HPQL user and remove the legacy bridge credentials"
        );
    }
    let tcp = if let Some(addr) = &args.listen_tcp {
        let address = tokio::net::lookup_host(addr)
            .await?
            .find(|a| a.ip().is_loopback())
            .context("the MySQL bridge only accepts loopback TCP listeners")?;
        Some(TcpListener::bind(address).await?)
    } else {
        None
    };
    let max_concurrent = usize::from(args.max_concurrent_queries);
    let tx_finish_slots = (max_concurrent / 4).clamp(1, 4);
    let cfg = Arc::new(BridgeConfig {
        connections: hpql_wire::listener::Connections::new(args.max_connections),
        slow_threshold: std::time::Duration::from_millis(args.slow_query_ms.into()),
        slow_logs: hpql_wire::listener::LogLimiter::default(),
        requests: tokio::sync::Semaphore::new(max_concurrent),
        tx_finish: tokio::sync::Semaphore::new(tx_finish_slots),
        idle: std::time::Duration::from_secs(args.idle_timeout_secs.into()),
        hpql_endpoint: Endpoint::UnixSocket(args.hpql_socket.clone()),
        default_database: args.hpql_database.clone(),
    });

    let mut handles = Vec::new();
    #[cfg(unix)]
    let mut socket = None;

    #[cfg(unix)]
    if let Some(sock_path) = &args.mysql_socket {
        let mode = args.socket_mode;
        let listener = hpql_wire::bind_private_socket(sock_path, mode)
            .with_context(|| format!("failed to bind MySQL socket `{}`", sock_path.display()))?;
        socket = Some(hpql_wire::listener::SocketPath::capture(sock_path)?);
        info!(version = env!("CARGO_PKG_VERSION"), socket = %sock_path.display(), mode = format_args!("0o{mode:o}"), hpql = %args.hpql_socket.display(), "hpql-mysql-bridge listening on Unix socket");

        let cfg_clone = Arc::clone(&cfg);
        handles.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        spawn_connection(stream, &cfg_clone);
                    }
                    Err(e) => {
                        warn!(error = %e, "MySQL unix accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        }));
    }

    if let Some(listener) = tcp {
        let addr = listener.local_addr()?;
        info!(version = env!("CARGO_PKG_VERSION"), listen = %addr, hpql = %args.hpql_socket.display(), "hpql-mysql-bridge listening on TCP");

        let cfg_clone = Arc::clone(&cfg);
        handles.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let _ = stream.set_nodelay(true);
                        spawn_connection(stream, &cfg_clone);
                    }
                    Err(e) => {
                        warn!(error = %e, "MySQL tcp accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        }));
    }

    hpql_wire::listener::shutdown_signal().await?;
    info!(
        grace_secs = args.shutdown_grace_secs,
        "stopping listeners and draining sessions"
    );
    hpql_wire::listener::stop_listeners(handles).await;
    #[cfg(unix)]
    if let Some(path) = socket
        && let Err(e) = path.remove()
    {
        warn!(error = %e, "could not remove listener socket");
    }

    drain_sessions(&cfg, args.shutdown_grace_secs).await
}

async fn drain_sessions(cfg: &BridgeConfig, grace_secs: u32) -> Result<()> {
    let grace = std::time::Duration::from_secs(grace_secs.into());
    let drain = cfg.connections.drain();
    if tokio::time::timeout(grace, drain).await.is_err() {
        bail!(
            "shutdown grace expired with {} active connections. Check outstanding write outcomes before retrying",
            cfg.connections.active()
        );
    }
    info!(
        accepted = cfg.connections.accepted(),
        rejected = cfg.connections.rejected(),
        "hpql-mysql-bridge drained"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_modes_are_explicit_and_never_world_accessible() {
        for mode in ["0777", "0666", "invalid", "0640", ""] {
            assert!(socket_mode(mode).is_err());
        }
        assert_eq!(socket_mode("0600").unwrap(), 0o600);
        assert_eq!(socket_mode("0o660").unwrap(), 0o660);
    }
}

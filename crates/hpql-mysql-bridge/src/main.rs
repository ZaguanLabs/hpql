#![forbid(unsafe_code)]

//! `hpql-mysql-bridge` — lean, safe-Rust local `MySQL`/`MariaDB` wire-protocol sidecar
//! that lets unmodified SQL applications (e.g., Gitea, `mysql` CLI, PHP PDO) connect
//! over a Unix socket or TCP and run directly on `hpqld`.

mod protocol;
mod session;
mod translate;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use hpql_client::{ClientConfig, Endpoint};
use mimalloc::MiMalloc;
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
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

    /// Octal permissions for `--mysql-socket` (e.g., `0600`, `0660`, or `0777` like `MariaDB`).
    #[arg(long, alias = "mysql-socket-mode", default_value = "0600")]
    socket_mode: String,

    /// Optional local TCP bind address (e.g., `127.0.0.1:3307`).
    #[arg(long, env = "HPQL_MYSQL_LISTEN")]
    listen_tcp: Option<String>,

    /// Target `hpqld` Unix socket path.
    #[arg(long, env = "HPQL_SOCKET")]
    hpql_socket: PathBuf,

    /// Optional legacy single-user `hpqld` username (omit for stateless multi-user `MariaDB`-style auth).
    #[arg(long, env = "HPQL_USER", default_value = "root")]
    hpql_user: String,

    /// Optional legacy single-user `hpqld` password (omit for stateless multi-user `MariaDB`-style auth).
    #[arg(long, env = "HPQL_PASSWORD")]
    hpql_password: Option<String>,

    /// Optional default `hpqld` database name (overridden by client handshake or `USE`).
    #[arg(long, env = "HPQL_DATABASE")]
    hpql_database: Option<String>,

    /// Optional legacy static `MySQL` username override (omit for native `hpqld` multi-user auth).
    #[arg(long, env = "HPQL_MYSQL_USER")]
    mysql_user: Option<String>,

    /// Optional legacy static `MySQL` password override (omit for native `hpqld` multi-user auth).
    #[arg(long, env = "HPQL_MYSQL_PASSWORD")]
    mysql_password: Option<String>,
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

    let legacy_hpql_config = args.hpql_password.as_ref().map(|pw| ClientConfig {
        endpoint: Endpoint::UnixSocket(args.hpql_socket.clone()),
        username: args.hpql_user.clone(),
        password: pw.clone(),
        database: args.hpql_database.clone(),
    });

    let cfg = Arc::new(BridgeConfig {
        hpql_endpoint: Endpoint::UnixSocket(args.hpql_socket.clone()),
        default_database: args.hpql_database.clone(),
        legacy_hpql_config,
        mysql_user: args.mysql_user.clone(),
        mysql_password: args.mysql_password.clone(),
    });

    let mut handles = Vec::new();

    #[cfg(unix)]
    if let Some(sock_path) = &args.mysql_socket {
        use std::os::unix::fs::PermissionsExt;

        if sock_path.exists() {
            fs::remove_file(sock_path)
                .with_context(|| format!("failed to remove stale socket `{}`", sock_path.display()))?;
        }
        if let Some(parent) = sock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(sock_path)
            .with_context(|| format!("failed to bind MySQL socket `{}`", sock_path.display()))?;
        let mode = u32::from_str_radix(args.socket_mode.trim_start_matches("0o"), 8)
            .unwrap_or(0o600);
        fs::set_permissions(sock_path, fs::Permissions::from_mode(mode))?;
        info!(socket = %sock_path.display(), mode = format_args!("0o{mode:o}"), hpql = %args.hpql_socket.display(), "hpql-mysql-bridge listening on Unix socket");

        let cfg_clone = Arc::clone(&cfg);
        handles.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let c = Arc::clone(&cfg_clone);
                        tokio::spawn(async move {
                            if let Err(e) = handle_mysql_connection(stream, c).await {
                                debug!(error = %e, "MySQL unix client disconnected");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "MySQL unix accept error");
                        break;
                    }
                }
            }
        }));
    }

    if let Some(addr) = &args.listen_tcp {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind MySQL TCP `{addr}`"))?;
        info!(listen = %addr, hpql = %args.hpql_socket.display(), "hpql-mysql-bridge listening on TCP");

        let cfg_clone = Arc::clone(&cfg);
        handles.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let _ = stream.set_nodelay(true);
                        let c = Arc::clone(&cfg_clone);
                        tokio::spawn(async move {
                            if let Err(e) = handle_mysql_connection(stream, c).await {
                                debug!(error = %e, "MySQL tcp client disconnected");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "MySQL tcp accept error");
                        break;
                    }
                }
            }
        }));
    }

    tokio::signal::ctrl_c().await?;
    info!("shutting down hpql-mysql-bridge");
    for h in handles {
        h.abort();
    }
    if let Some(sock_path) = &args.mysql_socket {
        let _ = fs::remove_file(sock_path);
    }
    Ok(())
}

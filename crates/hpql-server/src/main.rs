#![forbid(unsafe_code)]

//! `hpqld` — High Performance Query Language database server daemon.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use hpql_crypto::{MASTER_KEY_LEN, MasterKey};
use hpql_engine::Engine;
use hpql_server::{
    bind_unix, load_tls_acceptor, spawn_insecure_tcp_accept_loop, spawn_tls_accept_loop,
    spawn_unix_accept_loop,
};
use hpql_storage::RedbStorage;
use mimalloc::MiMalloc;
use tokio::net::TcpListener;
use tracing::{info, warn};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// `hpqld` — lean, secure, Rust-native relational + vector database server.
#[derive(Debug, Parser)]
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
    #[arg(long, env = "HPQL_ROOT_PASSWORD")]
    root_password: Option<String>,

    /// Unix domain socket path for local zero-TCP-overhead connections.
    #[arg(long, env = "HPQL_UNIX_SOCKET")]
    unix_socket: Option<PathBuf>,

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

    /// Hard memory budget for the buffer pool in MiB.
    #[arg(long, env = "HPQL_MAX_MEMORY_MB", default_value_t = 256)]
    max_memory_mb: usize,
}

fn load_key(path: &PathBuf) -> Result<MasterKey> {
    let bytes = fs::read(path)
        .with_context(|| format!("failed to read master key file `{}`", path.display()))?;
    if bytes.len() != MASTER_KEY_LEN {
        bail!(
            "master key `{}` must be exactly {MASTER_KEY_LEN} bytes (got {})",
            path.display(),
            bytes.len()
        );
    }
    let mut raw = [0u8; MASTER_KEY_LEN];
    raw.copy_from_slice(&bytes);
    Ok(MasterKey::from_bytes(raw))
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

    if args.listen_insecure.is_some() && !args.allow_insecure_tcp {
        bail!("--listen-insecure requires --allow-insecure-tcp to explicitly opt into plaintext TCP");
    }
    if args.listen_tls.is_some() && (args.tls_cert.is_none() || args.tls_key.is_none()) {
        bail!("--listen-tls requires both --tls-cert and --tls-key");
    }
    if args.unix_socket.is_none() && args.listen_tls.is_none() && args.listen_insecure.is_none() {
        bail!("specify at least one listener: --unix-socket, --listen-tls, or --listen-insecure");
    }

    let key_path = args.key_file.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "--key-file is required for encryption at rest (generate one with `hpql keygen <path>`)"
        )
    })?;
    let master_key = load_key(key_path)?;

    fs::create_dir_all(&args.data_dir)?;
    let db_path = args.data_dir.join("hpql.hpqldb");
    let cache_bytes = args.max_memory_mb.saturating_mul(1024 * 1024);
    let storage = Arc::new(RedbStorage::open_encrypted_with_cache(
        &db_path,
        &master_key,
        cache_bytes,
    )?);
    let engine = Arc::new(Engine::open(storage)?);

    if let Some(pw) = &args.root_password {
        if engine.ensure_bootstrap_admin(&args.root_user, pw)? {
            info!(user = %args.root_user, "created bootstrap admin user");
        }
    }

    let mut handles = Vec::new();

    #[cfg(unix)]
    if let Some(sock_path) = &args.unix_socket {
        let listener = bind_unix(sock_path)?;
        handles.push(spawn_unix_accept_loop(Arc::clone(&engine), listener));
    }

    if let Some(addr) = &args.listen_tls {
        let cert = args.tls_cert.as_ref().expect("validated above");
        let key = args.tls_key.as_ref().expect("validated above");
        let acceptor = load_tls_acceptor(cert, key)?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind TLS listener `{addr}`"))?;
        info!(addr = %addr, "listening on TLS 1.3 TCP");
        handles.push(spawn_tls_accept_loop(Arc::clone(&engine), listener, acceptor));
    }

    if let Some(addr) = &args.listen_insecure {
        warn!(addr = %addr, "listening on PLAINTEXT TCP (--allow-insecure-tcp enabled)");
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind insecure TCP listener `{addr}`"))?;
        handles.push(spawn_insecure_tcp_accept_loop(Arc::clone(&engine), listener));
    }

    info!(
        db = %db_path.display(),
        max_memory_mb = args.max_memory_mb,
        "hpqld ready"
    );

    tokio::signal::ctrl_c().await?;
    info!("received shutdown signal, stopping hpqld");
    for h in handles {
        h.abort();
    }
    #[cfg(unix)]
    if let Some(sock_path) = &args.unix_socket {
        let _ = fs::remove_file(sock_path);
    }

    Ok(())
}

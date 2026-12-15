#![forbid(unsafe_code)]

//! `hpqld` — High Performance Query Language database server daemon.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Parser;
use tracing::info;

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

    info!(
        data_dir = %args.data_dir.display(),
        max_memory_mb = args.max_memory_mb,
        unix_socket = ?args.unix_socket,
        listen_tls = ?args.listen_tls,
        listen_insecure = ?args.listen_insecure,
        "hpqld initialized (Phase 0 skeleton)"
    );

    Ok(())
}

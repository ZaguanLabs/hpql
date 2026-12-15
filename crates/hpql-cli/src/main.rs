#![forbid(unsafe_code)]

//! `hpql` — CLI client, REPL, migration tool, MariaDB/Prisma importer, and benchmarker.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use hpql_lang::tokenize;

/// `hpql` — command-line client and administration tool for `hpqld`.
#[derive(Debug, Parser)]
#[command(name = "hpql", version, about)]
struct CliArgs {
    /// Connect via Unix domain socket.
    #[arg(short = 'S', long, env = "HPQL_SOCKET")]
    socket: Option<PathBuf>,

    /// Server hostname for TCP connections.
    #[arg(short = 'H', long, env = "HPQL_HOST", default_value = "127.0.0.1")]
    host: String,

    /// Server port for TCP connections.
    #[arg(short = 'P', long, env = "HPQL_PORT", default_value_t = 7432)]
    port: u16,

    /// Allow plaintext TCP connection instead of TLS 1.3.
    #[arg(long, default_value_t = false)]
    insecure: bool,

    /// Database user name.
    #[arg(short = 'u', long, env = "HPQL_USER")]
    user: Option<String>,

    /// Target database name.
    #[arg(short = 'd', long, env = "HPQL_DATABASE")]
    database: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Launch an interactive HPQL REPL session.
    Repl,
    /// Execute a single HPQL query string.
    Query {
        /// HPQL statement to execute.
        statement: String,
    },
    /// Inspect the deterministic execution plan of a query.
    Explain {
        /// HPQL statement to explain.
        statement: String,
    },
    /// Tokenize a query locally (Phase 0 lexer check).
    Lex {
        /// HPQL statement to tokenize.
        statement: String,
    },
    /// Import schema and data from `MariaDB` or Prisma.
    Import {
        #[command(subcommand)]
        source: ImportSource,
    },
    /// Apply declarative schema migrations.
    Migrate {
        /// Path to the `.hpql` schema file.
        schema: PathBuf,
    },
    /// Create an encrypted online backup snapshot.
    Backup {
        /// Destination path for the backup archive.
        output: PathBuf,
    },
    /// Generate typed client bindings (TypeScript, PHP, Python).
    Codegen {
        /// Target language (`ts`, `php`, `python`).
        target: String,
        /// Path to the `.hpql` schema file.
        schema: PathBuf,
    },
    /// Run built-in latency and throughput benchmarks against `hpqld`.
    Bench {
        /// Number of concurrent worker tasks.
        #[arg(short = 'c', long, default_value_t = 32)]
        concurrency: usize,
        /// Total requests to issue.
        #[arg(short = 'n', long, default_value_t = 10_000)]
        requests: usize,
    },
}

#[derive(Debug, Subcommand)]
enum ImportSource {
    /// Import schema and data from a live `MariaDB` instance or dump.
    Mariadb {
        /// `MariaDB` connection URL (e.g., `mysql://user:pass@127.0.0.1:3306/db`).
        #[arg(long, env = "DATABASE_URL")]
        url: String,
        /// Verify row counts and checksums after import.
        #[arg(long, default_value_t = false)]
        verify: bool,
    },
    /// Translate a Prisma `schema.prisma` file into `.hpql` DDL.
    Prisma {
        /// Path to `schema.prisma`.
        schema: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = CliArgs::parse();

    match args.command {
        Command::Lex { statement } => {
            let tokens = tokenize(&statement)?;
            for tok in tokens {
                println!("{:?} @ {}..{}", tok.kind, tok.span.start, tok.span.end);
            }
        }
        other => {
            println!("hpql CLI ready (Phase 0 skeleton): {other:?}");
        }
    }

    Ok(())
}

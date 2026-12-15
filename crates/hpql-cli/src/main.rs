#![forbid(unsafe_code)]

//! `hpql` — CLI client, REPL, migration tool, `MariaDB`/Prisma importer, and benchmarker.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use hpql_crypto::{MASTER_KEY_LEN, MasterKey};
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_lang::{parse_program, tokenize};
use hpql_storage::RedbStorage;

/// `hpql` — command-line client and administration tool for `hpqld`.
#[derive(Debug, Parser)]
#[command(name = "hpql", version, about)]
struct CliArgs {
    /// Open a local encrypted `.hpqldb` database file directly (embedded mode).
    #[arg(long, env = "HPQL_LOCAL_DB")]
    local: Option<PathBuf>,

    /// Path to the 256-bit master encryption key file (for `--local` embedded mode).
    #[arg(long, env = "HPQL_KEY_FILE")]
    key_file: Option<PathBuf>,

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
    /// Generate a fresh 256-bit master encryption key file.
    Keygen {
        /// Output file path for the 32-byte key.
        output: PathBuf,
    },
    /// Launch an interactive HPQL REPL session.
    Repl,
    /// Execute one or more HPQL statements.
    Query {
        /// HPQL statement(s) to execute.
        statement: String,
    },
    /// Inspect the deterministic execution plan of a query.
    Explain {
        /// HPQL statement to explain.
        statement: String,
    },
    /// Tokenize a query locally.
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

fn load_or_create_key(key_file: Option<&Path>) -> Result<MasterKey> {
    let Some(path) = key_file else {
        bail!("--key-file is required when opening an encrypted --local database (generate one with `hpql keygen <path>`)");
    };
    let bytes = fs::read(path)
        .with_context(|| format!("failed to read master key file `{}`", path.display()))?;
    if bytes.len() != MASTER_KEY_LEN {
        bail!(
            "master key file `{}` must be exactly {MASTER_KEY_LEN} bytes (got {})",
            path.display(),
            bytes.len()
        );
    }
    let mut raw = [0u8; MASTER_KEY_LEN];
    raw.copy_from_slice(&bytes);
    Ok(MasterKey::from_bytes(raw))
}

fn open_local_engine(args: &CliArgs) -> Result<(Engine, Session)> {
    let db_path = args
        .local
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("specify `--local <path.hpqldb> --key-file <key>` for Phase 1 embedded execution"))?;
    let key = load_or_create_key(args.key_file.as_deref())?;
    let storage = Arc::new(RedbStorage::open_encrypted(db_path, &key)?);
    let engine = Engine::open(storage)?;
    let mut session = Session::default();
    if let Some(db) = &args.database {
        session.database.clone_from(db);
    }
    Ok((engine, session))
}

fn print_result(res: &QueryResult) {
    match res {
        QueryResult::Message(msg) => println!("{msg}"),
        QueryResult::Explain(plan) => println!("{plan}"),
        QueryResult::Rows {
            columns,
            rows,
            next_cursor,
            affected,
        } => {
            if columns.is_empty() {
                println!("OK ({affected} rows affected)");
                return;
            }
            println!("{}", columns.join(" | "));
            println!("{}", "-".repeat(columns.len() * 12));
            for row in rows {
                let cells: Vec<String> = row
                    .values
                    .iter()
                    .map(|v| serde_json::to_string(v).unwrap_or_else(|_| format!("{v:?}")))
                    .collect();
                println!("{}", cells.join(" | "));
            }
            if let Some(cur) = next_cursor {
                println!("(next_cursor: {cur})");
            }
        }
    }
}

fn run_repl(engine: &Engine, session: &mut Session) -> Result<()> {
    println!("hpql embedded REPL (type `.exit` to quit)");
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let params = Params::new();

    loop {
        print!("hpql[{}]> ", session.database);
        stdout.flush()?;
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, ".exit" | ".quit" | "exit" | "quit") {
            break;
        }
        match parse_program(trimmed) {
            Ok(stmts) => {
                for stmt in stmts {
                    match engine.execute(session, &stmt, &params) {
                        Ok(res) => print_result(&res),
                        Err(e) => eprintln!("ERROR: {e}"),
                    }
                }
            }
            Err(e) => eprintln!("SYNTAX ERROR: {e}"),
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = CliArgs::parse();

    match &args.command {
        Command::Keygen { output } => {
            let key = MasterKey::generate();
            // Write a fresh random 32-byte key via OsRng-backed page cipher seed.
            let mut raw = [0u8; MASTER_KEY_LEN];
            let sample = hpql_crypto::PageCipher::new(&key).encrypt_page(0, &[0u8; 32])?;
            raw.copy_from_slice(&sample[..MASTER_KEY_LEN]);
            fs::write(output, raw)
                .with_context(|| format!("failed to write key file `{}`", output.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(output, fs::Permissions::from_mode(0o600))?;
            }
            println!("Generated 256-bit master key at `{}` (mode 0600)", output.display());
        }
        Command::Lex { statement } => {
            let tokens = tokenize(statement)?;
            for tok in tokens {
                println!("{:?} @ {}..{}", tok.kind, tok.span.start, tok.span.end);
            }
        }
        Command::Query { statement } => {
            let (engine, mut session) = open_local_engine(&args)?;
            let params = Params::new();
            for stmt in parse_program(statement)? {
                let res = engine.execute(&mut session, &stmt, &params)?;
                print_result(&res);
            }
        }
        Command::Explain { statement } => {
            let (engine, mut session) = open_local_engine(&args)?;
            let res = engine.execute_str(&mut session, &format!("EXPLAIN {statement}"), &Params::new())?;
            print_result(&res);
        }
        Command::Repl => {
            let (engine, mut session) = open_local_engine(&args)?;
            run_repl(&engine, &mut session)?;
        }
        other => {
            println!("Command `{other:?}` will be enabled in Phase 2/3");
        }
    }

    Ok(())
}

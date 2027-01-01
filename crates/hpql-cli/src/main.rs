#![forbid(unsafe_code)]

//! `hpql` — CLI client, REPL, migration tool, `MariaDB`/Prisma importer, and benchmarker.

mod backup;
mod codegen_ts;
mod dump;
mod mariadb_import;
mod output;
mod prisma_import;

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use hpql_client::{Client, ClientConfig, Endpoint};
use hpql_crypto::MasterKey;
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_lang::{parse_program, split_statements, tokenize};
use hpql_storage::{MultiDbStorage, RedbStorage, StorageEngine};
use hpql_wire::QueryResponse;

use crate::backup::{
    create_backup_with_options, create_diff_backup, merge_backups, migrate_single_to_multi_db,
    restore_backup_chain, restore_backup_multi_db_chain,
};
use crate::codegen_ts::generate_typescript;
use crate::dump::{
    DumpOptions, dump_table_ndjson, dump_to_hpql, dump_to_mariadb_local, dump_to_mariadb_remote,
};
use crate::mariadb_import::translate_mariadb_dump;
use crate::output::{Output, write_new};
use crate::prisma_import::translate_prisma_schema;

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

    /// Path to CA certificate PEM for TLS 1.3 verification.
    #[arg(long, env = "HPQL_CA_CERT")]
    ca_cert: Option<PathBuf>,

    /// Allow plaintext TCP connection instead of TLS 1.3.
    #[arg(long, default_value_t = false)]
    insecure: bool,

    /// Database user name.
    #[arg(short = 'u', long, env = "HPQL_USER", default_value = "root")]
    user: String,

    /// Database password.
    #[arg(
        short = 'p',
        long,
        env = "HPQL_PASSWORD",
        hide_env_values = true,
        default_value = ""
    )]
    password: String,

    /// Target database name.
    #[arg(short = 'd', long, env = "HPQL_DATABASE")]
    database: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check authenticated server readiness. Prints JSON and fails if unavailable.
    Health {
        /// Include server-wide counters (requires global ADMIN).
        #[arg(long)]
        metrics: bool,
        /// Deadline for connection, login and readiness response.
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u32).range(1..))]
        timeout_secs: u32,
    },
    /// Generate a fresh 256-bit master encryption key file.
    Keygen {
        /// Output file path for the 32-byte key.
        output: PathBuf,
    },
    /// Launch an interactive HPQL REPL session.
    Repl,
    /// Execute one or more HPQL statements.
    Query {
        /// HPQL statement(s) to execute. Use - to read from stdin.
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
    /// Export schema and/or data to a portable `.hpql` dump or NDJSON.
    #[command(visible_alias = "export")]
    Dump {
        /// Optional single table name to dump (required for `--format ndjson`).
        #[arg(long)]
        table: Option<String>,
        /// Output format: `hpql` (portable DDL + PUT script), `ndjson`, or `mariadb` (streaming SQL sync).
        #[arg(short = 'f', long, default_value = "hpql")]
        format: String,
        /// Emit table DDL only (omit rows).
        #[arg(long, default_value_t = false)]
        schema_only: bool,
        /// Emit row `PUT` statements only (omit DDL).
        #[arg(long, default_value_t = false)]
        data_only: bool,
        /// Write dump to file instead of stdout.
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Import schema and/or data from `.hpql`, NDJSON, `MariaDB`, or Prisma.
    Import {
        #[command(subcommand)]
        source: ImportSource,
    },
    /// Apply a `.hpql` schema file to the target database.
    Migrate {
        /// Path to the `.hpql` schema file.
        schema: PathBuf,
    },
    /// Create an offline streaming encrypted backup (full master or diff against `--base`), or an explicit plaintext archive.
    Backup(BackupArgs),
    /// Consolidate a master backup plus diff archive(s) into a standalone `HPQLBAK5` master without opening a database.
    BackupMerge(BackupMergeArgs),
    /// Restore a verified HPQLBAK5, HPQLBAK4, HPQLBAK3, HPQLBAK2 or legacy HPQLBAK1 archive (with optional `--apply` diffs) to an offline database.
    Restore(RestoreArgs),
    /// Split a legacy single-file `.hpqldb` into an isolated multi-database data directory.
    MigrateLayout {
        /// Path to the legacy single-file `.hpqldb` source database (never modified).
        #[arg(long)]
        from: PathBuf,
        /// Path to the new multi-database data directory (must not exist yet).
        #[arg(long)]
        to: PathBuf,
    },
    /// Compact an offline `--local` encrypted database (or multi-DB directory) in place.
    Compact,
    /// Generate typed client bindings (`ts`).
    Codegen {
        /// Target language (`ts`).
        target: String,
        /// Path to the `.hpql` schema file.
        schema: PathBuf,
        /// Optional output file path.
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Run built-in latency and throughput benchmarks against `hpqld`.
    Bench {
        /// HPQL read query to benchmark (defaults to `SHOW TABLES;`).
        #[arg(short = 'q', long, default_value = "SHOW TABLES;")]
        query: String,
        /// Optional HPQL write query (`PUT` / `UPDATE`) for mixed or write-only benchmarks.
        #[arg(short = 'w', long)]
        write_query: Option<String>,
        /// Percentage of requests that execute `--write-query` (`0..=100`, default `0`).
        #[arg(long, default_value_t = 0)]
        write_ratio: u8,
        /// Number of concurrent worker tasks.
        #[arg(short = 'c', long, default_value_t = 16)]
        concurrency: usize,
        /// Total requests to issue across all workers.
        #[arg(short = 'n', long, default_value_t = 5_000)]
        requests: usize,
    },
}

#[derive(Debug, Subcommand)]
enum ImportSource {
    /// Import a portable `.hpql` logical dump (schema + data) into `--local` or remote `hpqld`.
    Hpql {
        /// Path to the `.hpql` dump file.
        input: PathBuf,
    },
    /// Translate a `MariaDB` SQL schema dump into HPQL DDL.
    Mariadb {
        /// Path to a `MariaDB` `.sql` dump file (e.g., from `mysqldump --no-data`).
        #[arg(long)]
        dump: PathBuf,
        /// Optional output path for the generated `.hpql` schema.
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Translate a Prisma `schema.prisma` file into `.hpql` DDL.
    Prisma {
        /// Path to `schema.prisma`.
        schema: PathBuf,
        /// Optional output path for the generated `.hpql` schema.
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// High-speed bulk load rows from NDJSON into `--local` or a live `hpqld` server (`--socket`/TCP).
    Ndjson {
        /// Target table name (must already exist in the database).
        #[arg(long)]
        table: String,
        /// Path to the `.ndjson` file.
        #[arg(long)]
        input: PathBuf,
        /// Rows committed per atomic batch.
        #[arg(long, default_value_t = 5_000)]
        chunk_size: usize,
        /// Verify total row count after bulk load.
        #[arg(long, default_value_t = false)]
        verify: bool,
    },
}

fn load_key(key_file: Option<&Path>) -> Result<MasterKey> {
    let Some(path) = key_file else {
        bail!(
            "--key-file is required for --local encrypted mode (generate with `hpql keygen <path>`)"
        );
    };
    fs::File::open(path)
        .and_then(MasterKey::read_from)
        .with_context(|| format!("failed to read 32-byte master key `{}`", path.display()))
}

fn open_local_storage(
    db_path: &Path,
    key: &MasterKey,
    existing_only: bool,
) -> Result<Arc<dyn StorageEngine>> {
    if MultiDbStorage::is_multi_db_dir(db_path) {
        return Ok(Arc::new(MultiDbStorage::open_existing(db_path, key)?));
    }
    if db_path.is_dir() {
        if existing_only {
            bail!(
                "directory `{}` does not contain a `system.hpqldb` database",
                db_path.display()
            );
        }
        return Ok(Arc::new(MultiDbStorage::open_encrypted(
            db_path,
            key,
            64 << 20,
        )?));
    }
    let store = if existing_only {
        RedbStorage::open_existing(db_path, key)?
    } else {
        RedbStorage::open_encrypted(db_path, key)?
    };
    Ok(Arc::new(store))
}

fn open_local_engine(args: &CliArgs) -> Result<(Engine, Session)> {
    let db_path = args
        .local
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--local path not provided"))?;
    let key = load_key(args.key_file.as_deref())?;
    let existing_only = matches!(args.command, Command::Dump { .. } | Command::Backup { .. });
    let storage = open_local_storage(db_path, &key, existing_only)?;
    let engine = Engine::open(storage)?;
    let mut session = Session::default();
    if let Some(db) = &args.database {
        session.database.clone_from(db);
    }
    Ok((engine, session))
}

fn build_client_config(args: &CliArgs) -> ClientConfig {
    let endpoint = if let Some(sock) = &args.socket {
        Endpoint::UnixSocket(sock.clone())
    } else if args.insecure {
        Endpoint::InsecureTcp {
            host: args.host.clone(),
            port: args.port,
        }
    } else {
        Endpoint::Tls {
            host: args.host.clone(),
            port: args.port,
            ca_cert_pem: args.ca_cert.clone(),
        }
    };
    ClientConfig {
        endpoint,
        username: args.user.clone(),
        password: args.password.clone(),
        database: args.database.clone(),
    }
}

fn write_stdout_line(line: &str) {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let _ = ignore_broken_pipe(writeln!(out, "{line}").and_then(|()| out.flush()));
}

fn ignore_broken_pipe(res: io::Result<()>) -> io::Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e),
    }
}

fn print_query_result(res: &QueryResult) {
    match res {
        QueryResult::Message(msg) => write_stdout_line(msg),
        QueryResult::Explain(plan) => write_stdout_line(plan),
        QueryResult::Rows {
            columns,
            rows,
            next_cursor,
            affected,
            ..
        } => print_rows(columns, rows, next_cursor.as_deref(), *affected),
    }
}

fn print_wire_response(res: &QueryResponse) {
    match res {
        QueryResponse::Message(msg) => write_stdout_line(msg),
        QueryResponse::Explain(plan) => write_stdout_line(plan),
        QueryResponse::Rows {
            columns,
            rows,
            next_cursor,
            affected,
            ..
        } => print_rows(columns, rows, next_cursor.as_deref(), *affected),
        _ => write_stdout_line(&format!("{res:?}")),
    }
}

fn write_rows_to(
    out: &mut impl Write,
    columns: &[String],
    rows: &[hpql_core::Row],
    next_cursor: Option<&str>,
    affected: u64,
) -> io::Result<()> {
    if columns.is_empty() {
        writeln!(out, "OK ({affected} rows affected)")?;
        return out.flush();
    }
    writeln!(out, "{}", columns.join(" | "))?;
    writeln!(out, "{}", "-".repeat(columns.len() * 12))?;
    for row in rows {
        let cells: Vec<String> = row
            .values
            .iter()
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| format!("{v:?}")))
            .collect();
        writeln!(out, "{}", cells.join(" | "))?;
    }
    if let Some(cur) = next_cursor {
        writeln!(out, "(next_cursor: {cur})")?;
    }
    out.flush()
}

fn print_rows(
    columns: &[String],
    rows: &[hpql_core::Row],
    next_cursor: Option<&str>,
    affected: u64,
) {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let _ = ignore_broken_pipe(write_rows_to(&mut out, columns, rows, next_cursor, affected));
}

fn run_local_repl(engine: &Engine, session: &mut Session) -> Result<()> {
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
                        Ok(res) => print_query_result(&res),
                        Err(e) => eprintln!("ERROR: {e}"),
                    }
                }
            }
            Err(e) => eprintln!("SYNTAX ERROR: {e}"),
        }
    }
    Ok(())
}

async fn run_remote_repl(cfg: &ClientConfig) -> Result<()> {
    let mut client = Client::connect(cfg).await?;
    println!(
        "Connected to hpqld v{} (session #{}; type `.exit` to quit)",
        client.server_version(),
        client.session_id()
    );
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        print!("hpql> ");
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
        match client.query(trimmed, HashMap::new()).await {
            Ok(res) => print_wire_response(&res),
            Err(e) => eprintln!("ERROR: {e}"),
        }
    }
    client.close().await?;
    Ok(())
}

async fn run_bench(
    cfg: &ClientConfig,
    read_query: &str,
    write_query: Option<&str>,
    write_ratio: u8,
    concurrency: usize,
    requests: usize,
) -> Result<()> {
    let workers = concurrency.max(1);
    let per_worker = (requests / workers).max(1);
    let ratio = usize::from(write_ratio.min(100));
    if ratio > 0 && write_query.is_none() {
        bail!("--write-ratio > 0 requires --write-query");
    }

    // Connect and authenticate all workers first (matching mysqlslap / pgbench methodology).
    let connect_start = Instant::now();
    let mut clients = Vec::with_capacity(workers);
    for _ in 0..workers {
        clients.push(Client::connect(cfg).await?);
    }
    let connect_ms = connect_start.elapsed().as_millis();

    let barrier = Arc::new(tokio::sync::Barrier::new(workers + 1));
    let mut handles = Vec::with_capacity(workers);
    for (wid, mut client) in clients.into_iter().enumerate() {
        let r_query = read_query.to_owned();
        let w_query = write_query.map(ToOwned::to_owned);
        let w_barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let mut read_lat = Vec::new();
            let mut write_lat = Vec::new();
            w_barrier.wait().await;
            for step in 0..per_worker {
                let is_write = ratio > 0 && ((step + wid) % 100) < ratio;
                let stmt = if is_write {
                    w_query.as_deref().unwrap_or(&r_query)
                } else {
                    &r_query
                };
                let t0 = Instant::now();
                let _ = client.query(stmt, HashMap::new()).await?;
                let us = t0.elapsed().as_micros();
                if is_write {
                    write_lat.push(us);
                } else {
                    read_lat.push(us);
                }
            }
            client.close().await?;
            Ok::<(Vec<u128>, Vec<u128>), anyhow::Error>((read_lat, write_lat))
        }));
    }

    barrier.wait().await;
    let started = Instant::now();
    let mut read_lat = Vec::new();
    let mut write_lat = Vec::new();
    for h in handles {
        let (r, w) = h.await??;
        read_lat.extend(r);
        write_lat.extend(w);
    }
    let elapsed = started.elapsed();
    let total = read_lat.len() + write_lat.len();
    #[allow(clippy::cast_precision_loss)]
    let rps = (total as f64) / elapsed.as_secs_f64();

    println!(
        "hpql bench: {total} reqs ({} reads, {} writes) across {workers} workers in {:.4}s (connect/auth={connect_ms}ms) -> {rps:.0} req/s",
        read_lat.len(),
        write_lat.len(),
        elapsed.as_secs_f64(),
    );
    if !read_lat.is_empty() {
        read_lat.sort_unstable();
        println!(
            "  reads : p50={}µs p95={}µs p99={}µs",
            read_lat[read_lat.len() / 2],
            read_lat[(read_lat.len() * 95) / 100],
            read_lat[(read_lat.len() * 99) / 100],
        );
    }
    if !write_lat.is_empty() {
        write_lat.sort_unstable();
        println!(
            "  writes: p50={}µs p95={}µs p99={}µs",
            write_lat[write_lat.len() / 2],
            write_lat[(write_lat.len() * 95) / 100],
            write_lat[(write_lat.len() * 99) / 100],
        );
    }
    Ok(())
}

fn json_to_hpql_value(v: serde_json::Value) -> hpql_core::Value {
    match v {
        serde_json::Value::Null => hpql_core::Value::Null,
        serde_json::Value::Bool(b) => hpql_core::Value::Bool(b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                hpql_core::Value::I64(i)
            } else if let Some(f) = n.as_f64() {
                hpql_core::Value::F64(f)
            } else {
                hpql_core::Value::Str(n.to_string())
            }
        }
        serde_json::Value::String(s) => hpql_core::Value::Str(s),
        serde_json::Value::Array(arr) => {
            let mut floats = Vec::with_capacity(arr.len());
            let mut all_nums = !arr.is_empty();
            for item in &arr {
                if let Some(f) = item.as_f64() {
                    #[allow(clippy::cast_possible_truncation)]
                    floats.push(f as f32);
                } else {
                    all_nums = false;
                    break;
                }
            }
            if all_nums {
                hpql_core::Value::VecF32(floats)
            } else {
                hpql_core::Value::Json(serde_json::Value::Array(arr).to_string())
            }
        }
        serde_json::Value::Object(map) => {
            if map.len() == 1
                && let Some(serde_json::Value::String(hex)) = map.get("$hex")
                && let Some(raw) = decode_hex_str(hex)
            {
                return hpql_core::Value::Bytes(raw);
            }
            hpql_core::Value::Json(serde_json::Value::Object(map).to_string())
        }
    }
}

fn decode_hex_str(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn handle_import_ndjson(
    args: &CliArgs,
    table: &str,
    input: &Path,
    chunk_size: usize,
    verify: bool,
) -> Result<()> {
    if verify {
        crate::dump::validate_dump_ident(table)?;
    }
    let file =
        fs::File::open(input).with_context(|| format!("failed to open `{}`", input.display()))?;
    let reader = io::BufReader::new(file);
    let started = Instant::now();
    let batch_cap = chunk_size.max(1);
    let mut total = 0usize;

    if args.local.is_some() {
        let (engine, mut session) = open_local_engine(args)?;
        let mut batch = Vec::with_capacity(batch_cap);
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let obj: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(trimmed).context("each NDJSON line must be a JSON object")?;
            let mut row = hpql_engine::RowMap::new();
            for (k, v) in obj {
                row.insert(k, json_to_hpql_value(v));
            }
            batch.push(row);
            if batch.len() >= batch_cap {
                total += engine.bulk_insert_rows(
                    &session.database,
                    table,
                    std::mem::take(&mut batch),
                )?;
            }
        }
        if !batch.is_empty() {
            total += engine.bulk_insert_rows(&session.database, table, batch)?;
        }
        print_bulk_summary(&session.database, table, total, started);
        if verify {
            let res = engine.execute_str(
                &mut session,
                &format!("GET `{table}` SCAN SELECT COUNT(*);"),
                &Params::new(),
            )?;
            print_query_result(&res);
        }
    } else {
        const MAX_REMOTE_BATCH_BYTES: usize = 4 * 1024 * 1024;
        let mut client = Client::connect(&build_client_config(args)).await?;
        let db_name = args.database.as_deref().unwrap_or("default");
        let mut batch: Vec<HashMap<String, hpql_core::Value>> = Vec::with_capacity(batch_cap);
        let mut batch_bytes = 0usize;
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let obj: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(trimmed).context("each NDJSON line must be a JSON object")?;
            let mut row = HashMap::with_capacity(obj.len());
            for (k, v) in obj {
                row.insert(k, json_to_hpql_value(v));
            }
            batch_bytes += trimmed.len();
            batch.push(row);
            if batch.len() >= batch_cap || batch_bytes >= MAX_REMOTE_BATCH_BYTES {
                let n = client
                    .bulk_insert(table, std::mem::take(&mut batch))
                    .await?;
                total += usize::try_from(n).unwrap_or(0);
                batch_bytes = 0;
            }
        }
        if !batch.is_empty() {
            let n = client.bulk_insert(table, batch).await?;
            total += usize::try_from(n).unwrap_or(0);
        }
        print_bulk_summary(db_name, table, total, started);
        if verify {
            let res = client
                .query(
                    &format!("GET `{table}` SCAN SELECT COUNT(*);"),
                    HashMap::new(),
                )
                .await?;
            print_wire_response(&res);
        }
        client.close().await?;
    }
    Ok(())
}

fn print_bulk_summary(db: &str, table: &str, total: usize, started: Instant) {
    let elapsed = started.elapsed();
    #[allow(clippy::cast_precision_loss)]
    let rate = (total as f64) / elapsed.as_secs_f64().max(0.000_001);
    println!(
        "Bulk-loaded {total} rows into `{db}.{table}` in {:.3}s ({:.0} rows/s)",
        elapsed.as_secs_f64(),
        rate
    );
}

async fn handle_import(args: &CliArgs, source: &ImportSource) -> Result<()> {
    match source {
        ImportSource::Hpql { input } => {
            let script = fs::read_to_string(input)
                .with_context(|| format!("failed to read `{}`", input.display()))?;
            let stmts = parse_program(&script)?;
            let started = Instant::now();
            if args.local.is_some() {
                let (engine, mut session) = open_local_engine(args)?;
                let params = Params::new();
                for stmt in &stmts {
                    let _ = engine.execute(&mut session, stmt, &params)?;
                }
                println!(
                    "Imported {} HPQL statements locally from `{}` in {:.3}s",
                    stmts.len(),
                    input.display(),
                    started.elapsed().as_secs_f64()
                );
            } else {
                let stmt_slices = split_statements(&script)?;
                if stmt_slices.len() != stmts.len() {
                    bail!(
                        "script statement count mismatch (parsed {}, split {})",
                        stmts.len(),
                        stmt_slices.len()
                    );
                }
                let mut client = Client::connect(&build_client_config(args)).await?;
                for stmt_src in &stmt_slices {
                    let _ = client.query(stmt_src, HashMap::new()).await?;
                }
                client.close().await?;
                println!(
                    "Imported {} HPQL statements to server from `{}` in {:.3}s",
                    stmt_slices.len(),
                    input.display(),
                    started.elapsed().as_secs_f64()
                );
            }
        }
        ImportSource::Ndjson {
            table,
            input,
            chunk_size,
            verify,
        } => handle_import_ndjson(args, table, input, *chunk_size, *verify).await?,
        ImportSource::Prisma { schema, output } => {
            let src = fs::read_to_string(schema)
                .with_context(|| format!("failed to read `{}`", schema.display()))?;
            let report = translate_prisma_schema(&src);
            // Validate every generated statement parses cleanly.
            let parsed = parse_program(&report.ddl)
                .context("generated HPQL DDL failed parser verification")?;
            if let Some(out_path) = output {
                write_new(out_path, report.ddl.as_bytes())?;
                println!(
                    "Translated Prisma schema ({} models, {} enums, {} indexes, {} FKs -> {} HPQL statements) to `{}`",
                    report.models,
                    report.enums,
                    report.indexes,
                    report.foreign_keys,
                    parsed.len(),
                    out_path.display()
                );
            } else {
                println!("{}", report.ddl);
            }
        }
        ImportSource::Mariadb { dump, output } => {
            let src = fs::read_to_string(dump)
                .with_context(|| format!("failed to read `{}`", dump.display()))?;
            let report = translate_mariadb_dump(&src);
            let parsed = parse_program(&report.ddl)
                .context("generated HPQL DDL failed parser verification")?;
            for w in &report.warnings {
                eprintln!("WARN: {w}");
            }
            if let Some(out_path) = output {
                write_new(out_path, report.ddl.as_bytes())?;
                println!(
                    "Translated MariaDB dump ({} tables, {} indexes, {} FKs -> {} HPQL statements) to `{}`",
                    report.tables,
                    report.indexes,
                    report.foreign_keys,
                    parsed.len(),
                    out_path.display()
                );
            } else {
                println!("{}", report.ddl);
            }
        }
    }
    Ok(())
}

async fn handle_dump(
    args: &CliArgs,
    table: Option<&str>,
    format: &str,
    schema_only: bool,
    data_only: bool,
    output: Option<&Path>,
) -> Result<()> {
    if format.eq_ignore_ascii_case("mariadb") {
        return handle_dump_mariadb(args, table, output).await;
    }

    let (engine, session) = open_local_engine(args)?;
    let (summary, content) = match format.to_ascii_lowercase().as_str() {
        "hpql" => {
            let (tables, rows, script) = dump_to_hpql(
                &engine,
                &DumpOptions {
                    database: args.database.clone(),
                    table: table.map(ToOwned::to_owned),
                    schema_only,
                    data_only,
                },
            )?;
            (
                format!("Dumped {tables} tables, {rows} rows (HPQL)"),
                script,
            )
        }
        "ndjson" => {
            let tbl = table.ok_or_else(|| {
                anyhow::anyhow!("`--table <name>` is required when using `--format ndjson`")
            })?;
            let (rows, ndjson) = dump_table_ndjson(&engine, &session.database, tbl)?;
            (
                format!(
                    "Exported {rows} rows from `{}.{tbl}` (NDJSON)",
                    session.database
                ),
                ndjson,
            )
        }
        other => bail!("unsupported dump format `{other}` (use `hpql`, `ndjson`, or `mariadb`)"),
    };

    if let Some(out_path) = output {
        write_new(out_path, content.as_bytes())?;
        write_stdout_line(&format!("{summary} -> `{}`", out_path.display()));
    } else {
        let mut out = io::BufWriter::new(io::stdout().lock());
        ignore_broken_pipe(out.write_all(content.as_bytes()).and_then(|()| out.flush()))?;
    }
    Ok(())
}

async fn handle_dump_mariadb(
    args: &CliArgs,
    table: Option<&str>,
    output: Option<&Path>,
) -> Result<()> {
    let db = args.database.as_deref().unwrap_or("default");
    let started = Instant::now();
    let mut staged = output.map(Output::new).transpose()?;
    let mut writer: Box<dyn Write + '_> = if let Some(out) = &mut staged {
        Box::new(io::BufWriter::new(out.file.as_file_mut()))
    } else {
        Box::new(io::BufWriter::new(io::stdout().lock()))
    };

    let (tables, rows) = if args.local.is_some() {
        let (engine, session) = open_local_engine(args)?;
        dump_to_mariadb_local(&engine, &session.database, table, &mut writer)?
    } else {
        let mut client = Client::connect(&build_client_config(args)).await?;
        let res = dump_to_mariadb_remote(&mut client, db, table, &mut writer).await?;
        client.close().await?;
        res
    };
    writer.flush()?;
    drop(writer);
    if let Some(out) = staged {
        out.publish()?;
    }

    if let Some(out_path) = output {
        println!(
            "Exported {tables} tables, {rows} rows (MariaDB SQL) in {:.2}s -> `{}`",
            started.elapsed().as_secs_f64(),
            out_path.display()
        );
    } else {
        eprintln!(
            "Exported {tables} tables, {rows} rows (MariaDB SQL) in {:.2}s",
            started.elapsed().as_secs_f64()
        );
    }
    Ok(())
}

#[derive(Debug, clap::Args)]
struct BackupArgs {
    /// Destination path for the `.hpqlbak` (master) or `.hpqldiff` (diff) archive.
    output: PathBuf,
    /// Write an unencrypted (checksummed) backup archive instead of `XChaCha20-Poly1305`.
    #[arg(long, default_value_t = false, conflicts_with_all = ["base", "write_index"])]
    no_encrypt: bool,
    /// Optional separate 256-bit key file used to encrypt the backup (defaults to `--key-file`).
    #[arg(long, env = "HPQL_BACKUP_KEY_FILE")]
    backup_key_file: Option<PathBuf>,
    /// Base archive (`.hpqlbak` master or `.hpqlidx` index) to diff against, creating an `HPQLDIF1` diff archive.
    #[arg(long)]
    base: Option<PathBuf>,
    /// Prior `HPQLDIF1` diff archive(s) applied on top of `--base` when creating an incremental diff without an index.
    #[arg(long = "base-apply", requires = "base")]
    base_apply: Vec<PathBuf>,
    /// Write a compact encrypted snapshot index (`.hpqlidx`) for future offsite-master diffs.
    #[arg(long)]
    write_index: Option<PathBuf>,
    /// Disable LZ4 frame compression inside the encrypted archive (still uses positional row encoding).
    #[arg(long, default_value_t = false)]
    no_compress: bool,
}

#[derive(Debug, clap::Args)]
struct BackupMergeArgs {
    /// Path to the master backup archive (`HPQLBAK5`, `HPQLBAK4`, `HPQLBAK3`, or `HPQLBAK2`).
    master: PathBuf,
    /// `HPQLDIF1` diff archive(s) to apply in chronological order.
    #[arg(long = "apply", required = true)]
    apply: Vec<PathBuf>,
    /// Destination path for the consolidated standalone `HPQLBAK5` master archive.
    #[arg(short = 'o', long)]
    output: PathBuf,
    /// Key file used to decrypt input archives (defaults to `--key-file`).
    #[arg(long, env = "HPQL_BACKUP_KEY_FILE")]
    backup_key_file: Option<PathBuf>,
    /// Optional separate key file used to encrypt the output master archive (defaults to the input backup key).
    #[arg(long)]
    output_key_file: Option<PathBuf>,
    /// Optionally write a compact encrypted snapshot index (`.hpqlidx`) for the consolidated master.
    #[arg(long)]
    write_index: Option<PathBuf>,
    /// Disable LZ4 frame compression on the output master archive.
    #[arg(long, default_value_t = false)]
    no_compress: bool,
}

fn handle_backup(args: &CliArgs, backup: &BackupArgs) -> Result<()> {
    let (engine, _) = open_local_engine(args)?;
    let compress = !backup.no_compress;

    if let Some(base_path) = backup.base.as_deref() {
        let enc_key_path = backup
            .backup_key_file
            .as_deref()
            .or(args.key_file.as_deref());
        let enc_key = load_key(enc_key_path)?;
        let summary = create_diff_backup(
            &engine,
            &backup.output,
            base_path,
            &backup.base_apply,
            &enc_key,
            backup.write_index.as_deref(),
            compress,
        )?;
        let idx_note = summary
            .index_bytes
            .map_or_else(String::new, |b| format!(", index {b} bytes"));
        println!(
            "Created encrypted diff backup `{}` ({} bytes{idx_note}: {} databases, {} tables [{} unchanged, {} patched, {} replaced], {} upserts, {} deletes, {} live rows)",
            backup.output.display(),
            summary.bytes,
            summary.databases,
            summary.tables,
            summary.unchanged_tables,
            summary.patched_tables,
            summary.replaced_tables,
            summary.upserts,
            summary.deletes,
            summary.total_rows
        );
        return Ok(());
    }

    let enc_key = if backup.no_encrypt {
        None
    } else {
        let path = backup
            .backup_key_file
            .as_deref()
            .or(args.key_file.as_deref());
        Some(load_key(path)?)
    };
    let summary = create_backup_with_options(
        &engine,
        &backup.output,
        enc_key.as_ref(),
        backup.write_index.as_deref(),
        compress,
    )?;
    let mode = if summary.encrypted {
        "encrypted (XChaCha20-Poly1305)"
    } else {
        "unencrypted (checksummed)"
    };
    let idx_note = summary
        .index_bytes
        .map_or_else(String::new, |b| format!(", index {b} bytes"));
    println!(
        "Created {mode} backup `{}` ({} bytes{idx_note}: {} databases, {} tables, {} rows)",
        backup.output.display(),
        summary.bytes,
        summary.databases,
        summary.tables,
        summary.rows
    );
    Ok(())
}

fn handle_backup_merge(args: &CliArgs, merge: &BackupMergeArgs) -> Result<()> {
    let input_key_path = merge
        .backup_key_file
        .as_deref()
        .or(args.key_file.as_deref());
    let input_key = load_key(input_key_path)?;
    let output_key = if let Some(path) = merge.output_key_file.as_deref() {
        load_key(Some(path))?
    } else {
        input_key.duplicate()
    };
    let summary = merge_backups(
        &merge.master,
        &merge.apply,
        &merge.output,
        &input_key,
        &output_key,
        merge.write_index.as_deref(),
        !merge.no_compress,
    )?;
    let idx_note = summary
        .index_bytes
        .map_or_else(String::new, |b| format!(", index {b} bytes"));
    println!(
        "Merged {} diff(s) into standalone backup `{}` ({} bytes{idx_note}: {} databases, {} tables, {} rows)",
        summary.diffs_applied,
        merge.output.display(),
        summary.bytes,
        summary.databases,
        summary.tables,
        summary.rows
    );
    Ok(())
}

#[derive(Debug, clap::Args)]
struct RestoreArgs {
    /// Path to the `.hpqlbak` master backup archive.
    backup: PathBuf,
    /// `HPQLDIF1` diff archive(s) to apply in chronological order on top of the master backup.
    #[arg(long = "apply", conflicts_with = "allow_plaintext")]
    apply: Vec<PathBuf>,
    /// Optional key file used to decrypt encrypted backup/diff archives (defaults to `--key-file`).
    #[arg(long, env = "HPQL_BACKUP_KEY_FILE")]
    backup_key_file: Option<PathBuf>,
    /// Accept a trusted plaintext HPQLBAK1 archive without cryptographic authentication.
    #[arg(long, default_value_t = false)]
    allow_plaintext: bool,
    /// Adapt columns in --database to a trusted offline reference DB during restore.
    #[arg(long, conflicts_with_all = ["force", "allow_plaintext"])]
    schema_from: Option<PathBuf>,
    /// Reference database key (defaults to --key-file).
    #[arg(long, requires = "schema_from")]
    schema_key_file: Option<PathBuf>,
    /// Replace an existing offline HPQL database after verification.
    #[arg(long, default_value_t = false)]
    force: bool,
    /// Restore into a fresh multi-database data directory (`system.hpqldb` + `databases/*.hpqldb`).
    #[arg(long, default_value_t = false, conflicts_with = "force")]
    multi_db: bool,
}

fn handle_restore(args: &CliArgs, restore: &RestoreArgs) -> Result<()> {
    let backup_path = &restore.backup;
    let backup_key_file = restore.backup_key_file.as_deref();
    let schema_from = restore.schema_from.as_deref();
    let schema_key_file = restore.schema_key_file.as_deref();
    let target_db = args.local.as_deref().ok_or_else(|| {
        anyhow::anyhow!("specify `--local <target> --key-file <key>` to restore a backup")
    })?;
    let target_key = load_key(args.key_file.as_deref())?;
    let bak_key = backup_key_file.map(|p| load_key(Some(p))).transpose()?;
    let reference = if let Some(path) = schema_from {
        let db = args
            .database
            .as_deref()
            .context("schema migration requires --database")?;
        let key = load_key(schema_key_file.or(args.key_file.as_deref()))?;
        let source = Engine::open(open_local_storage(path, &key, true)?)?;
        Some(
            source
                .snapshot()?
                .catalog()
                .databases
                .get(db)
                .context("selected database absent from schema reference")?
                .clone(),
        )
    } else {
        None
    };
    let summary = if restore.multi_db {
        restore_backup_multi_db_chain(
            target_db,
            &target_key,
            backup_path,
            &restore.apply,
            Some(bak_key.as_ref().unwrap_or(&target_key)),
            restore.allow_plaintext,
            reference.as_ref(),
        )?
    } else {
        restore_backup_chain(
            target_db,
            &target_key,
            backup_path,
            &restore.apply,
            Some(bak_key.as_ref().unwrap_or(&target_key)),
            restore.force,
            restore.allow_plaintext,
            reference.as_ref(),
        )?
    };
    if let Some(changes) = summary.changes {
        println!(
            "Updated {} defaults, {} types and {} nullability declarations",
            changes.defaults, changes.types, changes.nullability
        );
    }
    let src_mode = if summary.was_encrypted {
        "encrypted"
    } else {
        "unencrypted"
    };
    let diff_note = if restore.apply.is_empty() {
        String::new()
    } else {
        format!(" + {} diff(s)", restore.apply.len())
    };
    println!(
        "Restored {src_mode} backup `{}`{diff_note} -> `{}` ({} databases, {} tables, {} rows)",
        backup_path.display(),
        target_db.display(),
        summary.databases,
        summary.tables,
        summary.rows
    );
    Ok(())
}

fn handle_codegen(target: &str, schema: &Path, output: Option<&Path>) -> Result<()> {
    if !target.eq_ignore_ascii_case("ts") && !target.eq_ignore_ascii_case("typescript") {
        bail!("unsupported codegen target `{target}` (currently supported: `ts`)");
    }
    let ddl = fs::read_to_string(schema)
        .with_context(|| format!("failed to read `{}`", schema.display()))?;
    let (count, code) = generate_typescript(&ddl)?;
    if let Some(out_path) = output {
        write_new(out_path, code.as_bytes())?;
        println!(
            "Generated TypeScript types for {count} tables at `{}`",
            out_path.display()
        );
    } else {
        println!("{code}");
    }
    Ok(())
}

fn handle_keygen(output: &Path) -> Result<()> {
    let mut staged = Output::new(output)?;
    MasterKey::generate().write_to(staged.file.as_file_mut())?;
    staged.publish()?;
    println!(
        "Generated 256-bit master key at `{}` (mode 0600)",
        output.display()
    );
    Ok(())
}

async fn handle_migrate(args: &CliArgs, schema: &Path) -> Result<()> {
    let ddl = fs::read_to_string(schema)
        .with_context(|| format!("failed to read `{}`", schema.display()))?;
    let stmts = parse_program(&ddl)?;
    if args.local.is_some() {
        let (engine, mut session) = open_local_engine(args)?;
        let params = Params::new();
        for stmt in &stmts {
            let _ = engine.execute(&mut session, stmt, &params)?;
        }
        println!("Applied {} statements locally", stmts.len());
    } else {
        let stmt_slices = split_statements(&ddl)?;
        if stmt_slices.len() != stmts.len() {
            bail!(
                "migration statement count mismatch (parsed {}, split {})",
                stmts.len(),
                stmt_slices.len()
            );
        }
        let mut client = Client::connect(&build_client_config(args)).await?;
        for stmt_src in &stmt_slices {
            let _ = client.query(stmt_src, HashMap::new()).await?;
        }
        client.close().await?;
        println!("Applied {} statements to server", stmt_slices.len());
    }
    Ok(())
}

async fn handle_query(args: &CliArgs, statement: &str) -> Result<()> {
    let mut input = String::new();
    let statement = if statement == "-" {
        io::stdin().read_to_string(&mut input)?;
        input.as_str()
    } else {
        statement
    };
    if args.local.is_some() {
        let (engine, mut session) = open_local_engine(args)?;
        let params = Params::new();
        for stmt in parse_program(statement)? {
            let res = engine.execute(&mut session, &stmt, &params)?;
            print_query_result(&res);
        }
    } else {
        let mut client = Client::connect(&build_client_config(args)).await?;
        let res = client.query(statement, HashMap::new()).await?;
        print_wire_response(&res);
        client.close().await?;
    }
    Ok(())
}

async fn handle_health(args: &CliArgs, metrics: bool, timeout_secs: u32) -> Result<()> {
    if args.local.is_some() {
        bail!("health requires a server connection, remove --local or HPQL_LOCAL_DB");
    }
    let deadline = std::time::Duration::from_secs((timeout_secs).into());
    let status = tokio::time::timeout(deadline, async {
        let mut client = Client::connect(&build_client_config(args)).await?;
        client.health(metrics).await
    })
    .await
    .context("health check timed out")??;
    write_stdout_line(&serde_json::to_string(&status)?);
    if !status.ready {
        bail!("server not ready, check storage and shutdown logs");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = CliArgs::parse();

    match &args.command {
        Command::Health {
            metrics,
            timeout_secs,
        } => {
            handle_health(&args, *metrics, *timeout_secs).await?;
        }
        Command::Keygen { output } => handle_keygen(output)?,
        Command::Lex { statement } => {
            let tokens = tokenize(statement)?;
            let mut out = io::BufWriter::new(io::stdout().lock());
            ignore_broken_pipe((|| {
                for tok in tokens {
                    writeln!(out, "{:?} @ {}..{}", tok.kind, tok.span.start, tok.span.end)?;
                }
                out.flush()
            })())?;
        }
        Command::Dump {
            table,
            format,
            schema_only,
            data_only,
            output,
        } => {
            handle_dump(
                &args,
                table.as_deref(),
                format,
                *schema_only,
                *data_only,
                output.as_deref(),
            )
            .await?;
        }
        Command::Import { source } => handle_import(&args, source).await?,
        Command::Query { statement } => handle_query(&args, statement).await?,
        Command::Explain { statement } => {
            let explain_q = format!("EXPLAIN {statement}");
            if args.local.is_some() {
                let (engine, mut session) = open_local_engine(&args)?;
                let res = engine.execute_str(&mut session, &explain_q, &Params::new())?;
                print_query_result(&res);
            } else {
                let mut client = Client::connect(&build_client_config(&args)).await?;
                let res = client.query(&explain_q, HashMap::new()).await?;
                print_wire_response(&res);
                client.close().await?;
            }
        }
        Command::Migrate { schema } => handle_migrate(&args, schema).await?,
        Command::Repl => {
            if args.local.is_some() {
                let (engine, mut session) = open_local_engine(&args)?;
                run_local_repl(&engine, &mut session)?;
            } else {
                run_remote_repl(&build_client_config(&args)).await?;
            }
        }
        Command::Backup(backup) => handle_backup(&args, backup)?,
        Command::BackupMerge(merge) => handle_backup_merge(&args, merge)?,
        Command::Restore(restore) => handle_restore(&args, restore)?,
        Command::MigrateLayout { from, to } => handle_migrate_layout(&args, from, to)?,
        Command::Compact => handle_compact(&args)?,
        Command::Codegen {
            target,
            schema,
            output,
        } => handle_codegen(target, schema, output.as_deref())?,
        Command::Bench {
            query,
            write_query,
            write_ratio,
            concurrency,
            requests,
        } => {
            run_bench(
                &build_client_config(&args),
                query,
                write_query.as_deref(),
                *write_ratio,
                *concurrency,
                *requests,
            )
            .await?;
        }
    }

    Ok(())
}

fn handle_migrate_layout(args: &CliArgs, from: &Path, to: &Path) -> Result<()> {
    let key = load_key(args.key_file.as_deref())?;
    let started = Instant::now();
    let summary = migrate_single_to_multi_db(from, to, &key)?;
    println!(
        "Migrated `{}` -> multi-DB directory `{}` in {:.2}s ({} databases, {} tables, {} rows)",
        from.display(),
        to.display(),
        started.elapsed().as_secs_f64(),
        summary.databases,
        summary.tables,
        summary.rows
    );
    Ok(())
}

fn handle_compact(args: &CliArgs) -> Result<()> {
    let db_path = args
        .local
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("`hpql compact` requires `--local <db-file-or-dir>`"))?;
    let key = load_key(args.key_file.as_deref())?;
    let started = Instant::now();
    if MultiDbStorage::is_multi_db_dir(db_path) {
        let results = MultiDbStorage::compact_dir(db_path, &key, args.database.as_deref())?;
        for (name, changed) in &results {
            println!("  compacted `{name}` (changed={changed})");
        }
        println!(
            "Compacted {} database file(s) in `{}` in {:.3}s",
            results.len(),
            db_path.display(),
            started.elapsed().as_secs_f64()
        );
        return Ok(());
    }
    let before = fs::metadata(db_path)
        .with_context(|| format!("failed to stat `{}`", db_path.display()))?
        .len();
    let compacted = RedbStorage::compact_encrypted(db_path, &key)?;
    let after = fs::metadata(db_path)?.len();
    #[allow(clippy::cast_precision_loss)]
    let before_mb = (before as f64) / 1_048_576.0;
    #[allow(clippy::cast_precision_loss)]
    let after_mb = (after as f64) / 1_048_576.0;
    println!(
        "Compacted `{}` in {:.3}s (changed={compacted}): {before_mb:.2} MiB -> {after_mb:.2} MiB",
        db_path.display(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

#[cfg(test)]
mod stdout_tests {
    use super::*;

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    #[test]
    fn broken_pipe_on_query_output_exits_cleanly_without_panicking() {
        let mut w = BrokenPipeWriter;
        let cols = vec!["id".to_owned()];
        let rows = vec![hpql_core::Row {
            values: vec![hpql_core::Value::I64(1)],
        }];
        let res = ignore_broken_pipe(write_rows_to(&mut w, &cols, &rows, None, 0));
        assert!(res.is_ok());
    }
}

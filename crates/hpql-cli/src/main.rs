#![forbid(unsafe_code)]

//! `hpql` — CLI client, REPL, migration tool, `MariaDB`/Prisma importer, and benchmarker.

mod codegen_ts;
mod mariadb_import;
mod prisma_import;

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use hpql_client::{Client, ClientConfig, Endpoint};
use hpql_crypto::{MASTER_KEY_LEN, MasterKey};
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_lang::{parse_program, tokenize};
use hpql_storage::RedbStorage;
use hpql_wire::QueryResponse;

use crate::codegen_ts::generate_typescript;
use crate::mariadb_import::translate_mariadb_dump;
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
    #[arg(short = 'p', long, env = "HPQL_PASSWORD", default_value = "")]
    password: String,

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
    /// Apply a `.hpql` schema file to the target database.
    Migrate {
        /// Path to the `.hpql` schema file.
        schema: PathBuf,
    },
    /// Create an encrypted online backup snapshot.
    Backup {
        /// Destination path for the backup archive.
        output: PathBuf,
    },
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
    /// High-speed bulk load rows from NDJSON (one JSON object per line) into `--local` encrypted DB.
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
        bail!("--key-file is required for --local encrypted mode (generate with `hpql keygen <path>`)");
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
        .ok_or_else(|| anyhow::anyhow!("--local path not provided"))?;
    let key = load_key(args.key_file.as_deref())?;
    let storage = Arc::new(RedbStorage::open_encrypted(db_path, &key)?);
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

fn print_query_result(res: &QueryResult) {
    match res {
        QueryResult::Message(msg) => println!("{msg}"),
        QueryResult::Explain(plan) => println!("{plan}"),
        QueryResult::Rows {
            columns,
            rows,
            next_cursor,
            affected,
        } => print_rows(columns, rows, next_cursor.as_deref(), *affected),
    }
}

fn print_wire_response(res: &QueryResponse) {
    match res {
        QueryResponse::Message(msg) => println!("{msg}"),
        QueryResponse::Explain(plan) => println!("{plan}"),
        QueryResponse::Rows {
            columns,
            rows,
            next_cursor,
            affected,
        } => print_rows(columns, rows, next_cursor.as_deref(), *affected),
        _ => println!("{res:?}"),
    }
}

fn print_rows(
    columns: &[String],
    rows: &[hpql_core::Row],
    next_cursor: Option<&str>,
    affected: u64,
) {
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
            hpql_core::Value::Json(serde_json::Value::Object(map).to_string())
        }
    }
}

fn handle_import_ndjson(
    args: &CliArgs,
    table: &str,
    input: &Path,
    chunk_size: usize,
    verify: bool,
) -> Result<()> {
    let (engine, mut session) = open_local_engine(args)?;
    let file =
        fs::File::open(input).with_context(|| format!("failed to open `{}`", input.display()))?;
    let reader = io::BufReader::new(file);
    let started = Instant::now();
    let batch_cap = chunk_size.max(1);
    let mut batch = Vec::with_capacity(batch_cap);
    let mut total = 0usize;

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
            total +=
                engine.bulk_insert_rows(&session.database, table, std::mem::take(&mut batch))?;
        }
    }
    if !batch.is_empty() {
        total += engine.bulk_insert_rows(&session.database, table, batch)?;
    }
    let elapsed = started.elapsed();
    #[allow(clippy::cast_precision_loss)]
    let rate = (total as f64) / elapsed.as_secs_f64().max(0.000_001);
    println!(
        "Bulk-loaded {total} rows into `{}.{table}` in {:.3}s ({:.0} rows/s)",
        session.database,
        elapsed.as_secs_f64(),
        rate
    );
    if verify {
        let res = engine.execute_str(
            &mut session,
            &format!("GET {table} SCAN SELECT COUNT(*);"),
            &Params::new(),
        )?;
        print_query_result(&res);
    }
    Ok(())
}

fn handle_import(args: &CliArgs, source: &ImportSource) -> Result<()> {
    match source {
        ImportSource::Ndjson {
            table,
            input,
            chunk_size,
            verify,
        } => handle_import_ndjson(args, table, input, *chunk_size, *verify)?,
        ImportSource::Prisma { schema, output } => {
            let src = fs::read_to_string(schema)
                .with_context(|| format!("failed to read `{}`", schema.display()))?;
            let report = translate_prisma_schema(&src);
            // Validate every generated statement parses cleanly.
            let parsed = parse_program(&report.ddl)
                .context("generated HPQL DDL failed parser verification")?;
            if let Some(out_path) = output {
                fs::write(out_path, &report.ddl)?;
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
                fs::write(out_path, &report.ddl)?;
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

fn handle_backup(args: &CliArgs, output: &Path) -> Result<()> {
    let db_path = args.local.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "specify `--local <path.hpqldb> --key-file <key>` to create an encrypted snapshot backup"
        )
    })?;
    let key = load_key(args.key_file.as_deref())?;
    let _verified = RedbStorage::open_encrypted(db_path, &key)?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let bytes = fs::copy(db_path, output).with_context(|| {
        format!(
            "failed to copy `{}` to `{}`",
            db_path.display(),
            output.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(output, fs::Permissions::from_mode(0o600))?;
    }
    println!(
        "Created verified encrypted backup at `{}` ({bytes} bytes, mode 0600)",
        output.display()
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
        fs::write(out_path, &code)?;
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
    let key = MasterKey::generate();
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
    println!(
        "Generated 256-bit master key at `{}` (mode 0600)",
        output.display()
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = CliArgs::parse();

    match &args.command {
        Command::Keygen { output } => handle_keygen(output)?,
        Command::Lex { statement } => {
            for tok in tokenize(statement)? {
                println!("{:?} @ {}..{}", tok.kind, tok.span.start, tok.span.end);
            }
        }
        Command::Import { source } => handle_import(&args, source)?,
        Command::Query { statement } => {
            if args.local.is_some() {
                let (engine, mut session) = open_local_engine(&args)?;
                let params = Params::new();
                for stmt in parse_program(statement)? {
                    let res = engine.execute(&mut session, &stmt, &params)?;
                    print_query_result(&res);
                }
            } else {
                let mut client = Client::connect(&build_client_config(&args)).await?;
                let res = client.query(statement, HashMap::new()).await?;
                print_wire_response(&res);
                client.close().await?;
            }
        }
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
        Command::Migrate { schema } => {
            let ddl = fs::read_to_string(schema)
                .with_context(|| format!("failed to read `{}`", schema.display()))?;
            let stmts = parse_program(&ddl)?;
            if args.local.is_some() {
                let (engine, mut session) = open_local_engine(&args)?;
                let params = Params::new();
                for stmt in &stmts {
                    let _ = engine.execute(&mut session, stmt, &params)?;
                }
                println!("Applied {} statements locally", stmts.len());
            } else {
                let mut client = Client::connect(&build_client_config(&args)).await?;
                let mut applied = 0usize;
                for raw_stmt in ddl.split(';') {
                    let s = raw_stmt.trim();
                    if s.is_empty() {
                        continue;
                    }
                    let _ = client.query(s, HashMap::new()).await?;
                    applied += 1;
                }
                client.close().await?;
                println!("Applied {applied} statements to server");
            }
        }
        Command::Repl => {
            if args.local.is_some() {
                let (engine, mut session) = open_local_engine(&args)?;
                run_local_repl(&engine, &mut session)?;
            } else {
                run_remote_repl(&build_client_config(&args)).await?;
            }
        }
        Command::Backup { output } => handle_backup(&args, output)?,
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

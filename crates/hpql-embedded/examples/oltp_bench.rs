#![forbid(unsafe_code)]

//! Reproducible small-write OLTP & compaction benchmark for `hpql-embedded`
//! (`PackedStorage` LSM vs `RedbStorage` B-tree).
//!
//! Run in release mode:
//! ```bash
//! cargo run --release --example oltp_bench -p hpql-embedded -- --backend packed --durability normal
//! ```

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use hpql_core::{HpqlError, Value};
use hpql_embedded::{Database, OpenOptions, StorageDurability};
use hpql_engine::{Engine, Params, Session};
use hpql_lang::parse_statement;
use hpql_storage::{Durability, RedbStorage, StorageEngine};
use serde_json::{Value as JsonValue, json};

#[derive(Clone, Copy, PartialEq, Eq)]
enum BackendKind {
    Packed,
    Redb,
}

impl BackendKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Packed => "packed",
            Self::Redb => "redb",
        }
    }
}

struct Config {
    backend: BackendKind,
    durability: StorageDurability,
    workload: String,
    commits: usize,
    rows_per_tx: usize,
    seed_rows: usize,
    payload_bytes: usize,
    churn_commits: usize,
    mixed_ops: usize,
    soak_secs: u64,
    cache_bytes: usize,
    auto_compact_segments: Option<usize>,
    work_dir: Option<PathBuf>,
    json_only: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            backend: BackendKind::Packed,
            durability: StorageDurability::Normal,
            workload: "all".to_owned(),
            commits: 50_000,
            rows_per_tx: 1,
            seed_rows: 10_000,
            payload_bytes: 8_192,
            churn_commits: 10_000,
            mixed_ops: 25_000,
            soak_secs: 20,
            cache_bytes: 4 * 1024 * 1024,
            auto_compact_segments: None,
            work_dir: None,
            json_only: false,
        }
    }
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = env::args().skip(1);
    let mut commits_explicit = false;
    while let Some(arg) = args.next() {
        let next = |args: &mut std::iter::Skip<env::Args>, flag: &str| -> Result<String, String> {
            args.next()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_str() {
            "--backend" => {
                cfg.backend = match next(&mut args, "--backend")?.as_str() {
                    "packed" => BackendKind::Packed,
                    "redb" => BackendKind::Redb,
                    other => return Err(format!("unknown backend `{other}`")),
                };
            }
            "--durability" => {
                cfg.durability = match next(&mut args, "--durability")?.as_str() {
                    "normal" => StorageDurability::Normal,
                    "full" => StorageDurability::Full,
                    "none" => StorageDurability::None,
                    other => return Err(format!("unknown durability `{other}`")),
                };
            }
            "--workload" => cfg.workload = next(&mut args, "--workload")?,
            "--commits" => {
                cfg.commits = next(&mut args, "--commits")?
                    .parse()
                    .map_err(|e| format!("invalid --commits: {e}"))?;
                commits_explicit = true;
            }
            "--rows-per-tx" => {
                cfg.rows_per_tx = next(&mut args, "--rows-per-tx")?
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --rows-per-tx: {e}"))?
                    .max(1);
            }
            "--seed-rows" => {
                cfg.seed_rows = next(&mut args, "--seed-rows")?
                    .parse()
                    .map_err(|e| format!("invalid --seed-rows: {e}"))?;
            }
            "--payload-bytes" => {
                cfg.payload_bytes = next(&mut args, "--payload-bytes")?
                    .parse()
                    .map_err(|e| format!("invalid --payload-bytes: {e}"))?;
            }
            "--churn-commits" => {
                cfg.churn_commits = next(&mut args, "--churn-commits")?
                    .parse()
                    .map_err(|e| format!("invalid --churn-commits: {e}"))?;
            }
            "--mixed-ops" => {
                cfg.mixed_ops = next(&mut args, "--mixed-ops")?
                    .parse()
                    .map_err(|e| format!("invalid --mixed-ops: {e}"))?;
            }
            "--soak-secs" => {
                cfg.soak_secs = next(&mut args, "--soak-secs")?
                    .parse()
                    .map_err(|e| format!("invalid --soak-secs: {e}"))?;
            }
            "--cache-mb" => {
                let mb: usize = next(&mut args, "--cache-mb")?
                    .parse()
                    .map_err(|e| format!("invalid --cache-mb: {e}"))?;
                cfg.cache_bytes = mb * 1024 * 1024;
            }
            "--auto-compact" => {
                let n: usize = next(&mut args, "--auto-compact")?
                    .parse()
                    .map_err(|e| format!("invalid --auto-compact: {e}"))?;
                cfg.auto_compact_segments = (n > 0).then_some(n);
            }
            "--work-dir" => cfg.work_dir = Some(PathBuf::from(next(&mut args, "--work-dir")?)),
            "--json" => cfg.json_only = true,
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    if !commits_explicit && cfg.durability == StorageDurability::Full {
        cfg.commits = 1_500;
    }
    Ok(cfg)
}

#[derive(Clone, Copy, Default)]
struct IoCounters {
    wchar: u64,
    write_bytes: u64,
}

fn read_proc_io() -> IoCounters {
    let Ok(text) = fs::read_to_string("/proc/self/io") else {
        return IoCounters::default();
    };
    let mut out = IoCounters::default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("wchar:") {
            out.wchar = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("write_bytes:") {
            out.write_bytes = rest.trim().parse().unwrap_or(0);
        }
    }
    out
}

fn read_rss_kib() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    (rss, hwm)
}

fn file_size_bytes(path: &Path) -> u64 {
    fs::metadata(path).map_or(0, |m| m.len())
}

struct LatencyStats {
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    p999_us: f64,
    max_us: f64,
    pauses_gt_5ms: usize,
    pauses_gt_20ms: usize,
}

#[allow(clippy::cast_precision_loss)]
fn summarize_latencies(mut nanos: Vec<u64>) -> LatencyStats {
    if nanos.is_empty() {
        return LatencyStats {
            p50_us: 0.0,
            p95_us: 0.0,
            p99_us: 0.0,
            p999_us: 0.0,
            max_us: 0.0,
            pauses_gt_5ms: 0,
            pauses_gt_20ms: 0,
        };
    }
    let pauses_gt_5ms = nanos.iter().filter(|&&ns| ns > 5_000_000).count();
    let pauses_gt_20ms = nanos.iter().filter(|&&ns| ns > 20_000_000).count();
    nanos.sort_unstable();
    let at = |pct: f64| -> f64 {
        let max_i = nanos.len() - 1;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let idx = ((pct * max_i as f64).round() as usize).min(max_i);
        nanos[idx] as f64 / 1_000.0
    };
    LatencyStats {
        p50_us: at(0.50),
        p95_us: at(0.95),
        p99_us: at(0.99),
        p999_us: at(0.999),
        max_us: *nanos.last().unwrap_or(&0) as f64 / 1_000.0,
        pauses_gt_5ms,
        pauses_gt_20ms,
    }
}

/// Unified handle allowing identical OLTP workloads against `PackedStorage` (`hpql-embedded`)
/// and `RedbStorage`.
enum BenchDb {
    Packed(Arc<Database>),
    Redb { engine: Arc<Engine>, path: PathBuf },
}

impl BenchDb {
    fn open(cfg: &Config, path: &Path) -> Result<Self, HpqlError> {
        let _ = fs::remove_file(path);
        match cfg.backend {
            BackendKind::Packed => {
                let db = OpenOptions::new()
                    .unencrypted()
                    .cache_bytes(cfg.cache_bytes)
                    .search_cache_bytes(0)
                    .durability(cfg.durability)
                    .auto_compact_segments(cfg.auto_compact_segments)
                    .open(path)?;
                Ok(Self::Packed(Arc::new(db)))
            }
            BackendKind::Redb => {
                let dur = match cfg.durability {
                    StorageDurability::Full => Durability::Full,
                    StorageDurability::Normal => Durability::Normal,
                    StorageDurability::None => Durability::None,
                };
                let storage: Arc<dyn StorageEngine> = Arc::new(
                    RedbStorage::open_unencrypted_with_options(path, cfg.cache_bytes, dur)?,
                );
                let mut engine = Engine::open(storage)?;
                engine.set_search_cache_bytes(0);
                Ok(Self::Redb {
                    engine: Arc::new(engine),
                    path: path.to_path_buf(),
                })
            }
        }
    }

    fn path(&self) -> &Path {
        match self {
            Self::Packed(db) => db.path().unwrap_or_else(|| Path::new("")),
            Self::Redb { path, .. } => path.as_path(),
        }
    }

    fn segment_count(&self) -> usize {
        match self {
            Self::Packed(db) => db.segment_count().unwrap_or(0),
            Self::Redb { .. } => 0,
        }
    }

    fn engine(&self) -> Result<&Engine, HpqlError> {
        match self {
            Self::Packed(db) => db.engine(),
            Self::Redb { engine, .. } => Ok(engine.as_ref()),
        }
    }

    fn exec_ddl(&self, ddl: &str) -> Result<(), HpqlError> {
        let mut session = Session::default();
        let _ = self
            .engine()?
            .execute_str(&mut session, ddl, &Params::new())?;
        Ok(())
    }

    fn seed_items(&self, count: usize, payload_bytes: usize) -> Result<(), HpqlError> {
        let base_payload = make_payload(0, payload_bytes);
        let chunk = 1_000usize;
        let mut start = 0usize;
        while start < count {
            let end = (start + chunk).min(count);
            let mut rows = Vec::with_capacity(end - start);
            for i in start..end {
                #[allow(clippy::cast_possible_wrap)]
                let id = i as i64;
                let tenant = id % 100;
                let status = if i % 4 == 0 { "pending" } else { "active" };
                rows.push(vec![
                    Value::I64(id),
                    Value::I64(tenant),
                    Value::Str(status.to_owned()),
                    Value::I64(0),
                    Value::Str(base_payload.clone()),
                    Value::I64(1_700_000_000 + id),
                ]);
            }
            self.engine()?
                .bulk_insert_positional("default", "items", rows)?;
            start = end;
        }
        Ok(())
    }
}

fn make_payload(seq: usize, target_len: usize) -> String {
    let prefix = format!("{{\"seq\":{seq},\"kind\":\"event\",\"body\":\"");
    let suffix = "\"}";
    let pad = target_len.saturating_sub(prefix.len() + suffix.len());
    let mut s = String::with_capacity(prefix.len() + pad + suffix.len());
    s.push_str(&prefix);
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789_-";
    for i in 0..pad {
        let idx = (seq.wrapping_mul(31).wrapping_add(i.wrapping_mul(7))) % alphabet.len();
        s.push(alphabet[idx] as char);
    }
    s.push_str(suffix);
    s
}

#[inline]
fn next_rng(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

#[inline]
fn pick_hot_key(rng: &mut u64, n: usize) -> i64 {
    let r = next_rng(rng);
    // 80% hot working set (10% of keys), 20% uniform across all keys.
    let hot = (n / 10).max(1);
    #[allow(clippy::cast_possible_wrap, clippy::cast_possible_truncation)]
    if r % 100 < 80 {
        ((r >> 8) as usize % hot) as i64
    } else {
        ((r >> 8) as usize % n.max(1)) as i64
    }
}

const SCHEMA_DDL: &str = "
TABLE items {
  id i64 PRIMARY KEY,
  tenant_id i64,
  status str,
  counter i64,
  payload str,
  updated_at i64,
  INDEX idx_tenant_updated (tenant_id, updated_at DESC),
  INDEX idx_status (status)
};
";

#[allow(clippy::cast_precision_loss)]
fn run_small_updates(cfg: &Config, dir: &Path) -> Result<JsonValue, HpqlError> {
    let path = dir.join(format!(
        "small_updates_{}_{}.hpqldb",
        cfg.backend.as_str(),
        cfg.rows_per_tx
    ));
    let db = BenchDb::open(cfg, &path)?;
    db.exec_ddl(SCHEMA_DDL)?;
    db.seed_items(cfg.seed_rows, 200)?;

    let update_stmt = parse_statement(
        "UPDATE items WHERE id = $id SET counter = $c, status = $st, updated_at = $ts;",
    )?;
    let engine = db.engine()?;
    let mut session = Session::default();
    let mut params = Params::with_capacity(4);
    let mut rng = 0x5EED_1234_u64;
    let mut latencies = Vec::with_capacity(cfg.commits);
    let io_before = read_proc_io();
    let start = Instant::now();

    for commit_idx in 0..cfg.commits {
        let t0 = Instant::now();
        if cfg.rows_per_tx == 1 {
            let id = pick_hot_key(&mut rng, cfg.seed_rows);
            let status = if commit_idx % 3 == 0 {
                "pending"
            } else {
                "active"
            };
            params.clear();
            params.insert("id".to_owned(), Value::I64(id));
            #[allow(clippy::cast_possible_wrap)]
            params.insert("c".to_owned(), Value::I64(commit_idx as i64));
            params.insert("st".to_owned(), Value::Str(status.to_owned()));
            #[allow(clippy::cast_possible_wrap)]
            params.insert(
                "ts".to_owned(),
                Value::I64(1_700_100_000 + commit_idx as i64),
            );
            let _ = engine.execute(&mut session, &update_stmt, &params)?;
        } else {
            engine.begin_write_tx_session(&mut session)?;
            for k in 0..cfg.rows_per_tx {
                let id = pick_hot_key(&mut rng, cfg.seed_rows);
                let status = if (commit_idx + k) % 3 == 0 {
                    "pending"
                } else {
                    "active"
                };
                params.clear();
                params.insert("id".to_owned(), Value::I64(id));
                #[allow(clippy::cast_possible_wrap)]
                params.insert("c".to_owned(), Value::I64((commit_idx * 10 + k) as i64));
                params.insert("st".to_owned(), Value::Str(status.to_owned()));
                #[allow(clippy::cast_possible_wrap)]
                params.insert(
                    "ts".to_owned(),
                    Value::I64(1_700_100_000 + (commit_idx * 10 + k) as i64),
                );
                let _ = engine.execute(&mut session, &update_stmt, &params)?;
            }
            engine.commit_tx_session(&mut session)?;
        }
        latencies.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }

    let elapsed = start.elapsed().as_secs_f64();
    let io_after = read_proc_io();
    let stats = summarize_latencies(latencies);
    let (rss_kib, hwm_kib) = read_rss_kib();
    let disk_bytes = file_size_bytes(db.path());
    let segs = db.segment_count();
    let tx_per_sec = cfg.commits as f64 / elapsed.max(1e-9);
    let logical_bytes = (cfg.commits * cfg.rows_per_tx * 240) as u64;
    let wchar_delta = io_after.wchar.saturating_sub(io_before.wchar);
    let write_bytes_delta = io_after.write_bytes.saturating_sub(io_before.write_bytes);

    Ok(json!({
        "workload": format!("small_updates_{}r", cfg.rows_per_tx),
        "commits": cfg.commits,
        "rows_per_tx": cfg.rows_per_tx,
        "elapsed_s": elapsed,
        "tx_per_sec": tx_per_sec,
        "p50_us": stats.p50_us,
        "p95_us": stats.p95_us,
        "p99_us": stats.p99_us,
        "p999_us": stats.p999_us,
        "max_us": stats.max_us,
        "pauses_gt_5ms": stats.pauses_gt_5ms,
        "pauses_gt_20ms": stats.pauses_gt_20ms,
        "disk_bytes": disk_bytes,
        "segments": segs,
        "rss_kib": rss_kib,
        "vm_hwm_kib": hwm_kib,
        "wchar_delta": wchar_delta,
        "write_bytes_delta": write_bytes_delta,
        "write_amp_wchar": wchar_delta as f64 / logical_bytes.max(1) as f64,
    }))
}

#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
fn run_mixed_rw(cfg: &Config, dir: &Path, read_pct: usize) -> Result<JsonValue, HpqlError> {
    let path = dir.join(format!("mixed_{read_pct}_{}.hpqldb", cfg.backend.as_str()));
    let db = BenchDb::open(cfg, &path)?;
    db.exec_ddl(SCHEMA_DDL)?;
    db.seed_items(cfg.seed_rows, 256)?;

    let total_ops = cfg.mixed_ops;
    let write_ops = (total_ops * (100 - read_pct) / 100).max(1);
    let read_ops_per_reader = (total_ops * read_pct / 100 / 2).max(1);

    let done = Arc::new(AtomicBool::new(false));
    let start = Instant::now();

    let (w_lats, r_lats, disk_bytes, segs) = match &db {
        BenchDb::Packed(pdb) => {
            let mut reader_handles = Vec::new();
            for r_id in 0..2usize {
                let rdb = Arc::clone(pdb);
                let seed_rows = cfg.seed_rows;
                reader_handles.push(thread::spawn(move || -> Result<Vec<u64>, HpqlError> {
                    let point_stmt =
                        rdb.prepare("GET items WHERE id = $id SELECT id, counter, status;")?;
                    let range_stmt = rdb.prepare(
                        "GET items WHERE tenant_id = $t ORDER BY updated_at DESC LIMIT 10 SELECT id, updated_at, status;",
                    )?;
                    let mut rng = 0xCAFE_0000_u64 + (r_id as u64) * 997;
                    let mut lats = Vec::with_capacity(read_ops_per_reader);
                    for i in 0..read_ops_per_reader {
                        let t0 = Instant::now();
                        if i % 2 == 0 {
                            let id = pick_hot_key(&mut rng, seed_rows);
                            let _ = rdb.query_prepared_1(&point_stmt, "id", &Value::I64(id))?;
                        } else {
                            #[allow(clippy::cast_possible_wrap)]
                            let tenant = (next_rng(&mut rng) % 100) as i64;
                            let _ =
                                rdb.query_prepared_1(&range_stmt, "t", &Value::I64(tenant))?;
                        }
                        lats.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
                    }
                    Ok(lats)
                }));
            }

            let update_stmt = pdb.prepare(
                "UPDATE items WHERE id = $id SET counter = $c, status = $st, updated_at = $ts;",
            )?;
            let mut rng = 0xBEEF_4242_u64;
            let mut w_lats = Vec::with_capacity(write_ops);
            let mut params = Params::with_capacity(4);
            for i in 0..write_ops {
                let t0 = Instant::now();
                let id = pick_hot_key(&mut rng, cfg.seed_rows);
                params.clear();
                params.insert("id".to_owned(), Value::I64(id));
                #[allow(clippy::cast_possible_wrap)]
                params.insert("c".to_owned(), Value::I64(i as i64));
                params.insert(
                    "st".to_owned(),
                    Value::Str(if i % 3 == 0 { "pending" } else { "active" }.to_owned()),
                );
                #[allow(clippy::cast_possible_wrap)]
                params.insert("ts".to_owned(), Value::I64(1_700_200_000 + i as i64));
                let _ = pdb.execute_prepared(&update_stmt, &params)?;
                w_lats.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
            }
            done.store(true, Ordering::Release);
            let mut r_lats = Vec::with_capacity(read_ops_per_reader * 2);
            for h in reader_handles {
                let part = h
                    .join()
                    .map_err(|_| HpqlError::Storage("reader thread panicked".into()))??;
                r_lats.extend(part);
            }
            (
                w_lats,
                r_lats,
                file_size_bytes(db.path()),
                db.segment_count(),
            )
        }
        BenchDb::Redb { engine, .. } => {
            let mut reader_handles = Vec::new();
            for r_id in 0..2usize {
                let eng = Arc::clone(engine);
                let seed_rows = cfg.seed_rows;
                reader_handles.push(thread::spawn(move || -> Result<Vec<u64>, HpqlError> {
                    let point_stmt = parse_statement(
                        "GET items WHERE id = $id SELECT id, counter, status;",
                    )?;
                    let range_stmt = parse_statement(
                        "GET items WHERE tenant_id = $t ORDER BY updated_at DESC LIMIT 10 SELECT id, updated_at, status;",
                    )?;
                    let point_c = eng.compile_fast_get("default", &point_stmt)?;
                    let range_c = eng.compile_fast_get("default", &range_stmt)?;
                    let mut rng = 0xCAFE_0000_u64 + (r_id as u64) * 997;
                    let mut lats = Vec::with_capacity(read_ops_per_reader);
                    for i in 0..read_ops_per_reader {
                        let t0 = Instant::now();
                        if i % 2 == 0 {
                            let id = pick_hot_key(&mut rng, seed_rows);
                            let val = Value::I64(id);
                            let slice: [(&str, &Value); 1] = [("id", &val)];
                            if let Some(c) = &point_c {
                                let _ = eng.execute_compiled_get_fast_with_strict(
                                    true,
                                    c,
                                    slice.as_slice(),
                                )?;
                            }
                        } else {
                            #[allow(clippy::cast_possible_wrap)]
                            let tenant = (next_rng(&mut rng) % 100) as i64;
                            let val = Value::I64(tenant);
                            let slice: [(&str, &Value); 1] = [("t", &val)];
                            if let Some(c) = &range_c {
                                let _ = eng.execute_compiled_get_fast_with_strict(
                                    true,
                                    c,
                                    slice.as_slice(),
                                )?;
                            }
                        }
                        lats.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
                    }
                    Ok(lats)
                }));
            }

            let update_stmt = parse_statement(
                "UPDATE items WHERE id = $id SET counter = $c, status = $st, updated_at = $ts;",
            )?;
            let mut session = Session::default();
            let mut rng = 0xBEEF_4242_u64;
            let mut w_lats = Vec::with_capacity(write_ops);
            let mut params = Params::with_capacity(4);
            for i in 0..write_ops {
                let t0 = Instant::now();
                let id = pick_hot_key(&mut rng, cfg.seed_rows);
                params.clear();
                params.insert("id".to_owned(), Value::I64(id));
                #[allow(clippy::cast_possible_wrap)]
                params.insert("c".to_owned(), Value::I64(i as i64));
                params.insert(
                    "st".to_owned(),
                    Value::Str(if i % 3 == 0 { "pending" } else { "active" }.to_owned()),
                );
                #[allow(clippy::cast_possible_wrap)]
                params.insert("ts".to_owned(), Value::I64(1_700_200_000 + i as i64));
                let _ = engine.execute(&mut session, &update_stmt, &params)?;
                w_lats.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
            }
            done.store(true, Ordering::Release);
            let mut r_lats = Vec::with_capacity(read_ops_per_reader * 2);
            for h in reader_handles {
                let part = h
                    .join()
                    .map_err(|_| HpqlError::Storage("reader thread panicked".into()))??;
                r_lats.extend(part);
            }
            (
                w_lats,
                r_lats,
                file_size_bytes(db.path()),
                db.segment_count(),
            )
        }
    };

    let elapsed = start.elapsed().as_secs_f64();
    let total_done = w_lats.len() + r_lats.len();
    let ws = summarize_latencies(w_lats);
    let rs = summarize_latencies(r_lats);
    let (rss_kib, hwm_kib) = read_rss_kib();

    Ok(json!({
        "workload": format!("mixed_{read_pct}_{}", 100 - read_pct),
        "total_ops": total_done,
        "elapsed_s": elapsed,
        "ops_per_sec": total_done as f64 / elapsed.max(1e-9),
        "write_p50_us": ws.p50_us,
        "write_p95_us": ws.p95_us,
        "write_p99_us": ws.p99_us,
        "write_max_us": ws.max_us,
        "read_p50_us": rs.p50_us,
        "read_p95_us": rs.p95_us,
        "read_p99_us": rs.p99_us,
        "read_max_us": rs.max_us,
        "disk_bytes": disk_bytes,
        "segments": segs,
        "rss_kib": rss_kib,
        "vm_hwm_kib": hwm_kib,
    }))
}

#[allow(clippy::cast_precision_loss)]
fn run_payload_churn(cfg: &Config, dir: &Path) -> Result<JsonValue, HpqlError> {
    let path = dir.join(format!(
        "payload_churn_{}_{}.hpqldb",
        cfg.backend.as_str(),
        cfg.payload_bytes
    ));
    let db = BenchDb::open(cfg, &path)?;
    db.exec_ddl(SCHEMA_DDL)?;
    let seed = 2_000usize.min(cfg.seed_rows);
    db.seed_items(seed, cfg.payload_bytes)?;

    let update_stmt = parse_statement(
        "UPDATE items WHERE id = $id SET counter = $c, payload = $p, updated_at = $ts;",
    )?;
    let engine = db.engine()?;
    let mut session = Session::default();
    let mut params = Params::with_capacity(4);
    let mut latencies = Vec::with_capacity(cfg.churn_commits);
    let io_before = read_proc_io();
    let start = Instant::now();

    for i in 0..cfg.churn_commits {
        #[allow(clippy::cast_possible_wrap)]
        let id = (i % seed) as i64;
        let payload = make_payload(i, cfg.payload_bytes);
        params.clear();
        params.insert("id".to_owned(), Value::I64(id));
        #[allow(clippy::cast_possible_wrap)]
        params.insert("c".to_owned(), Value::I64(i as i64));
        params.insert("p".to_owned(), Value::Str(payload));
        #[allow(clippy::cast_possible_wrap)]
        params.insert("ts".to_owned(), Value::I64(1_700_300_000 + i as i64));
        let t0 = Instant::now();
        let _ = engine.execute(&mut session, &update_stmt, &params)?;
        latencies.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }

    let elapsed = start.elapsed().as_secs_f64();
    let io_after = read_proc_io();
    let stats = summarize_latencies(latencies);
    let (rss_kib, hwm_kib) = read_rss_kib();
    let disk_bytes = file_size_bytes(db.path());
    let segs = db.segment_count();
    let logical_bytes = (cfg.churn_commits * cfg.payload_bytes) as u64;
    let wchar_delta = io_after.wchar.saturating_sub(io_before.wchar);
    let write_bytes_delta = io_after.write_bytes.saturating_sub(io_before.write_bytes);

    Ok(json!({
        "workload": format!("payload_churn_{}B", cfg.payload_bytes),
        "commits": cfg.churn_commits,
        "payload_bytes": cfg.payload_bytes,
        "elapsed_s": elapsed,
        "tx_per_sec": cfg.churn_commits as f64 / elapsed.max(1e-9),
        "p50_us": stats.p50_us,
        "p95_us": stats.p95_us,
        "p99_us": stats.p99_us,
        "p999_us": stats.p999_us,
        "max_us": stats.max_us,
        "pauses_gt_5ms": stats.pauses_gt_5ms,
        "pauses_gt_20ms": stats.pauses_gt_20ms,
        "disk_bytes": disk_bytes,
        "segments": segs,
        "rss_kib": rss_kib,
        "vm_hwm_kib": hwm_kib,
        "wchar_delta": wchar_delta,
        "write_bytes_delta": write_bytes_delta,
        "write_amp_wchar": wchar_delta as f64 / logical_bytes.max(1) as f64,
    }))
}

#[allow(clippy::cast_precision_loss)]
fn run_soak(cfg: &Config, dir: &Path) -> Result<JsonValue, HpqlError> {
    let path = dir.join(format!("soak_{}.hpqldb", cfg.backend.as_str()));
    let db = BenchDb::open(cfg, &path)?;
    db.exec_ddl(SCHEMA_DDL)?;
    db.seed_items(cfg.seed_rows, 512)?;

    let update_stmt = parse_statement(
        "UPDATE items WHERE id = $id SET counter = $c, payload = $p, updated_at = $ts;",
    )?;
    let engine = db.engine()?;
    let mut session = Session::default();
    let mut params = Params::with_capacity(4);
    let mut rng = 0x50A4_0001_u64;
    let mut all_lats = Vec::with_capacity(200_000);
    let mut windows = Vec::new();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(cfg.soak_secs);
    let mut win_start = start;
    let mut win_lats = Vec::with_capacity(16_384);
    let mut total_commits = 0usize;
    let mut max_disk_bytes = 0u64;
    let mut max_segs = 0usize;

    while Instant::now() < deadline {
        let id = pick_hot_key(&mut rng, cfg.seed_rows);
        let payload = make_payload(total_commits, 512);
        params.clear();
        params.insert("id".to_owned(), Value::I64(id));
        #[allow(clippy::cast_possible_wrap)]
        params.insert("c".to_owned(), Value::I64(total_commits as i64));
        params.insert("p".to_owned(), Value::Str(payload));
        #[allow(clippy::cast_possible_wrap)]
        params.insert(
            "ts".to_owned(),
            Value::I64(1_700_400_000 + total_commits as i64),
        );
        let t0 = Instant::now();
        let _ = engine.execute(&mut session, &update_stmt, &params)?;
        let ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
        all_lats.push(ns);
        win_lats.push(ns);
        total_commits += 1;

        if win_start.elapsed() >= Duration::from_secs(1) {
            let ws = summarize_latencies(std::mem::take(&mut win_lats));
            let disk = file_size_bytes(db.path());
            let segs = db.segment_count();
            max_disk_bytes = max_disk_bytes.max(disk);
            max_segs = max_segs.max(segs);
            windows.push(json!({
                "sec": windows.len() + 1,
                "p50_us": ws.p50_us,
                "p99_us": ws.p99_us,
                "max_us": ws.max_us,
                "disk_bytes": disk,
                "segments": segs,
            }));
            win_start = Instant::now();
        }
    }

    let elapsed = start.elapsed().as_secs_f64();
    let stats = summarize_latencies(all_lats);
    let (rss_kib, hwm_kib) = read_rss_kib();
    let final_disk = file_size_bytes(db.path());
    let final_segs = db.segment_count();
    max_disk_bytes = max_disk_bytes.max(final_disk);
    max_segs = max_segs.max(final_segs);

    Ok(json!({
        "workload": format!("soak_{}s", cfg.soak_secs),
        "commits": total_commits,
        "elapsed_s": elapsed,
        "tx_per_sec": total_commits as f64 / elapsed.max(1e-9),
        "p50_us": stats.p50_us,
        "p95_us": stats.p95_us,
        "p99_us": stats.p99_us,
        "p999_us": stats.p999_us,
        "max_us": stats.max_us,
        "pauses_gt_5ms": stats.pauses_gt_5ms,
        "pauses_gt_20ms": stats.pauses_gt_20ms,
        "disk_bytes": final_disk,
        "max_disk_bytes": max_disk_bytes,
        "segments": final_segs,
        "max_segments": max_segs,
        "rss_kib": rss_kib,
        "vm_hwm_kib": hwm_kib,
        "windows": windows,
    }))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = parse_args().map_err(std::io::Error::other)?;
    let tmp = if cfg.work_dir.is_none() {
        Some(tempfile::tempdir()?)
    } else {
        None
    };
    let dir = cfg
        .work_dir
        .clone()
        .unwrap_or_else(|| tmp.as_ref().expect("tempdir").path().to_path_buf());
    fs::create_dir_all(&dir)?;

    let mut results = Vec::new();
    match cfg.workload.as_str() {
        "small_updates" => results.push(run_small_updates(&cfg, &dir)?),
        "mixed_80_20" => results.push(run_mixed_rw(&cfg, &dir, 80)?),
        "mixed_95_5" => results.push(run_mixed_rw(&cfg, &dir, 95)?),
        "payload_churn" => results.push(run_payload_churn(&cfg, &dir)?),
        "soak" => results.push(run_soak(&cfg, &dir)?),
        "all" => {
            results.push(run_small_updates(&cfg, &dir)?);
            results.push(run_mixed_rw(&cfg, &dir, 80)?);
            results.push(run_mixed_rw(&cfg, &dir, 95)?);
            results.push(run_payload_churn(&cfg, &dir)?);
            if cfg.soak_secs > 0 {
                results.push(run_soak(&cfg, &dir)?);
            }
        }
        other => return Err(format!("unknown workload `{other}`").into()),
    }

    let report = json!({
        "engine": format!("hpql-{}", cfg.backend.as_str()),
        "durability": format!("{:?}", cfg.durability),
        "cache_bytes": cfg.cache_bytes,
        "auto_compact_segments": cfg.auto_compact_segments,
        "results": results,
    });

    if cfg.json_only {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}

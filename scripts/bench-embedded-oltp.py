#!/usr/bin/env python3
"""Reproducible embedded OLTP benchmark: hpql-embedded (PackedStorage & RedbStorage) vs SQLite WAL."""

import argparse
import concurrent.futures
import json
import os
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path


def read_proc_io():
    wchar = 0
    write_bytes = 0
    try:
        with open("/proc/self/io", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("wchar:"):
                    wchar = int(line.split(":", 1)[1].strip())
                elif line.startswith("write_bytes:"):
                    write_bytes = int(line.split(":", 1)[1].strip())
    except OSError:
        pass
    return wchar, write_bytes


def read_rss_kib():
    rss = 0
    hwm = 0
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1])
    except OSError:
        pass
    return rss, hwm


def sqlite_total_bytes(db_path: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            total += p.stat().st_size
    return total


def make_payload(seq: int, target_len: int) -> str:
    prefix = f'{{"seq":{seq},"kind":"event","body":"'
    suffix = '"}'
    pad = max(0, target_len - len(prefix) - len(suffix))
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_-"
    chunk = "".join(alphabet[(seq * 31 + i * 7) % len(alphabet)] for i in range(min(pad, 64)))
    if pad > len(chunk) and chunk:
        body = (chunk * ((pad // len(chunk)) + 1))[:pad]
    else:
        body = chunk[:pad]
    return prefix + body + suffix


def next_rng(state: int) -> int:
    return (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF


def pick_hot_key(rng: int, n: int):
    rng = next_rng(rng)
    hot = max(1, n // 10)
    if (rng % 100) < 80:
        key = (rng >> 8) % hot
    else:
        key = (rng >> 8) % max(1, n)
    return rng, key


def summarize_latencies(nanos):
    if not nanos:
        return {
            "p50_us": 0.0,
            "p95_us": 0.0,
            "p99_us": 0.0,
            "p999_us": 0.0,
            "max_us": 0.0,
            "pauses_gt_5ms": 0,
            "pauses_gt_20ms": 0,
        }
    gt5 = sum(1 for x in nanos if x > 5_000_000)
    gt20 = sum(1 for x in nanos if x > 20_000_000)
    nanos.sort()
    m = len(nanos) - 1

    def at(p):
        return nanos[min(m, int(round(p * m)))] / 1000.0

    return {
        "p50_us": at(0.50),
        "p95_us": at(0.95),
        "p99_us": at(0.99),
        "p999_us": at(0.999),
        "max_us": nanos[-1] / 1000.0,
        "pauses_gt_5ms": gt5,
        "pauses_gt_20ms": gt20,
    }


def open_sqlite(path: Path, durability: str, cache_mb: int) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=30.0, isolation_level=None)
    conn.execute("PRAGMA journal_mode = WAL;")
    sync_mode = {"full": "FULL", "normal": "NORMAL", "none": "OFF"}[durability]
    conn.execute(f"PRAGMA synchronous = {sync_mode};")
    conn.execute(f"PRAGMA cache_size = -{cache_mb * 1024};")
    conn.execute("PRAGMA busy_timeout = 30000;")
    return conn


def init_sqlite_schema(conn: sqlite3.Connection):
    conn.executescript(
        """
        CREATE TABLE items (
          id INTEGER PRIMARY KEY,
          tenant_id INTEGER NOT NULL,
          status TEXT NOT NULL,
          counter INTEGER NOT NULL,
          payload TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE INDEX idx_tenant_updated ON items (tenant_id, updated_at DESC);
        CREATE INDEX idx_status ON items (status);
        """
    )


def seed_sqlite(conn: sqlite3.Connection, seed_rows: int, payload_bytes: int):
    payload = make_payload(0, payload_bytes)
    conn.execute("BEGIN")
    rows = [
        (i, i % 100, "pending" if i % 4 == 0 else "active", 0, payload, 1_700_000_000 + i)
        for i in range(seed_rows)
    ]
    conn.executemany(
        "INSERT INTO items (id, tenant_id, status, counter, payload, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.execute("COMMIT")


def bench_sqlite_small_updates(work_dir: Path, durability: str, commits: int, rows_per_tx: int, seed_rows: int, cache_mb: int):
    db_path = work_dir / f"sqlite_small_{durability}_{rows_per_tx}.db"
    for s in ("", "-wal", "-shm"):
        p = Path(str(db_path) + s)
        if p.exists():
            p.unlink()
    conn = open_sqlite(db_path, durability, cache_mb)
    init_sqlite_schema(conn)
    seed_sqlite(conn, seed_rows, 200)

    rng = 0x5EED1234
    lats = []
    wchar0, wb0 = read_proc_io()
    t_start = time.perf_counter()
    for i in range(commits):
        t0 = time.perf_counter_ns()
        if rows_per_tx == 1:
            rng, row_id = pick_hot_key(rng, seed_rows)
            st = "pending" if i % 3 == 0 else "active"
            conn.execute(
                "UPDATE items SET counter = ?, status = ?, updated_at = ? WHERE id = ?",
                (i, st, 1_700_100_000 + i, row_id),
            )
        else:
            conn.execute("BEGIN IMMEDIATE")
            for k in range(rows_per_tx):
                rng, row_id = pick_hot_key(rng, seed_rows)
                st = "pending" if (i + k) % 3 == 0 else "active"
                conn.execute(
                    "UPDATE items SET counter = ?, status = ?, updated_at = ? WHERE id = ?",
                    (i * 10 + k, st, 1_700_100_000 + i * 10 + k, row_id),
                )
            conn.execute("COMMIT")
        lats.append(time.perf_counter_ns() - t0)
    elapsed = time.perf_counter() - t_start
    wchar1, wb1 = read_proc_io()
    disk = sqlite_total_bytes(db_path)
    rss, hwm = read_rss_kib()
    conn.close()
    s = summarize_latencies(lats)
    logical = max(1, commits * rows_per_tx * 240)
    return {
        "workload": f"small_updates_{rows_per_tx}r",
        "commits": commits,
        "rows_per_tx": rows_per_tx,
        "elapsed_s": elapsed,
        "tx_per_sec": commits / max(elapsed, 1e-9),
        **s,
        "disk_bytes": disk,
        "segments": 0,
        "rss_kib": rss,
        "vm_hwm_kib": hwm,
        "wchar_delta": max(0, wchar1 - wchar0),
        "write_bytes_delta": max(0, wb1 - wb0),
        "write_amp_wchar": max(0, wchar1 - wchar0) / logical,
    }


def bench_sqlite_mixed(work_dir: Path, durability: str, read_pct: int, total_ops: int, seed_rows: int, cache_mb: int):
    db_path = work_dir / f"sqlite_mixed_{durability}_{read_pct}.db"
    for s in ("", "-wal", "-shm"):
        p = Path(str(db_path) + s)
        if p.exists():
            p.unlink()
    conn = open_sqlite(db_path, durability, cache_mb)
    init_sqlite_schema(conn)
    seed_sqlite(conn, seed_rows, 256)

    write_ops = max(1, total_ops * (100 - read_pct) // 100)
    read_ops_per_reader = max(1, total_ops * read_pct // 100 // 2)

    def reader_fn(rid: int):
        rconn = open_sqlite(db_path, durability, cache_mb)
        rng = 0xCAFE0000 + rid * 997
        rlats = []
        for i in range(read_ops_per_reader):
            t0 = time.perf_counter_ns()
            if i % 2 == 0:
                rng, row_id = pick_hot_key(rng, seed_rows)
                rconn.execute("SELECT id, counter, status FROM items WHERE id = ?", (row_id,)).fetchall()
            else:
                rng = next_rng(rng)
                tenant = rng % 100
                rconn.execute(
                    "SELECT id, updated_at, status FROM items WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT 10",
                    (tenant,),
                ).fetchall()
            rlats.append(time.perf_counter_ns() - t0)
        rconn.close()
        return rlats

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(reader_fn, 0), pool.submit(reader_fn, 1)]
        rng = 0xBEEF4242
        wlats = []
        for i in range(write_ops):
            t0 = time.perf_counter_ns()
            rng, row_id = pick_hot_key(rng, seed_rows)
            st = "pending" if i % 3 == 0 else "active"
            conn.execute(
                "UPDATE items SET counter = ?, status = ?, updated_at = ? WHERE id = ?",
                (i, st, 1_700_200_000 + i, row_id),
            )
            wlats.append(time.perf_counter_ns() - t0)
        rlats = futs[0].result() + futs[1].result()
    elapsed = time.perf_counter() - t_start
    disk = sqlite_total_bytes(db_path)
    rss, hwm = read_rss_kib()
    conn.close()
    ws = summarize_latencies(wlats)
    rs = summarize_latencies(rlats)
    total_done = len(wlats) + len(rlats)
    return {
        "workload": f"mixed_{read_pct}_{100 - read_pct}",
        "total_ops": total_done,
        "elapsed_s": elapsed,
        "ops_per_sec": total_done / max(elapsed, 1e-9),
        "write_p50_us": ws["p50_us"],
        "write_p95_us": ws["p95_us"],
        "write_p99_us": ws["p99_us"],
        "write_max_us": ws["max_us"],
        "read_p50_us": rs["p50_us"],
        "read_p95_us": rs["p95_us"],
        "read_p99_us": rs["p99_us"],
        "read_max_us": rs["max_us"],
        "disk_bytes": disk,
        "segments": 0,
        "rss_kib": rss,
        "vm_hwm_kib": hwm,
    }


def bench_sqlite_payload_churn(work_dir: Path, durability: str, commits: int, payload_bytes: int, seed_rows: int, cache_mb: int):
    db_path = work_dir / f"sqlite_churn_{durability}_{payload_bytes}.db"
    for s in ("", "-wal", "-shm"):
        p = Path(str(db_path) + s)
        if p.exists():
            p.unlink()
    conn = open_sqlite(db_path, durability, cache_mb)
    init_sqlite_schema(conn)
    seed = min(2000, seed_rows)
    seed_sqlite(conn, seed, payload_bytes)

    lats = []
    wchar0, wb0 = read_proc_io()
    t_start = time.perf_counter()
    for i in range(commits):
        row_id = i % seed
        payload = make_payload(i, payload_bytes)
        t0 = time.perf_counter_ns()
        conn.execute(
            "UPDATE items SET counter = ?, payload = ?, updated_at = ? WHERE id = ?",
            (i, payload, 1_700_300_000 + i, row_id),
        )
        lats.append(time.perf_counter_ns() - t0)
    elapsed = time.perf_counter() - t_start
    wchar1, wb1 = read_proc_io()
    disk = sqlite_total_bytes(db_path)
    rss, hwm = read_rss_kib()
    conn.close()
    s = summarize_latencies(lats)
    logical = max(1, commits * payload_bytes)
    return {
        "workload": f"payload_churn_{payload_bytes}B",
        "commits": commits,
        "payload_bytes": payload_bytes,
        "elapsed_s": elapsed,
        "tx_per_sec": commits / max(elapsed, 1e-9),
        **s,
        "disk_bytes": disk,
        "segments": 0,
        "rss_kib": rss,
        "vm_hwm_kib": hwm,
        "wchar_delta": max(0, wchar1 - wchar0),
        "write_bytes_delta": max(0, wb1 - wb0),
        "write_amp_wchar": max(0, wchar1 - wchar0) / logical,
    }


def bench_sqlite_soak(work_dir: Path, durability: str, soak_secs: int, seed_rows: int, cache_mb: int):
    db_path = work_dir / f"sqlite_soak_{durability}.db"
    for s in ("", "-wal", "-shm"):
        p = Path(str(db_path) + s)
        if p.exists():
            p.unlink()
    conn = open_sqlite(db_path, durability, cache_mb)
    init_sqlite_schema(conn)
    seed_sqlite(conn, seed_rows, 512)

    rng = 0x50A40001
    all_lats = []
    win_lats = []
    windows = []
    t_start = time.perf_counter()
    deadline = t_start + soak_secs
    win_start = t_start
    total = 0
    max_disk = 0
    while time.perf_counter() < deadline:
        rng, row_id = pick_hot_key(rng, seed_rows)
        payload = make_payload(total, 512)
        t0 = time.perf_counter_ns()
        conn.execute(
            "UPDATE items SET counter = ?, payload = ?, updated_at = ? WHERE id = ?",
            (total, payload, 1_700_400_000 + total, row_id),
        )
        ns = time.perf_counter_ns() - t0
        all_lats.append(ns)
        win_lats.append(ns)
        total += 1
        now = time.perf_counter()
        if now - win_start >= 1.0:
            ws = summarize_latencies(win_lats)
            win_lats = []
            disk = sqlite_total_bytes(db_path)
            max_disk = max(max_disk, disk)
            windows.append(
                {
                    "sec": len(windows) + 1,
                    "p50_us": ws["p50_us"],
                    "p99_us": ws["p99_us"],
                    "max_us": ws["max_us"],
                    "disk_bytes": disk,
                    "segments": 0,
                }
            )
            win_start = now

    elapsed = time.perf_counter() - t_start
    disk = sqlite_total_bytes(db_path)
    max_disk = max(max_disk, disk)
    rss, hwm = read_rss_kib()
    conn.close()
    s = summarize_latencies(all_lats)
    return {
        "workload": f"soak_{soak_secs}s",
        "commits": total,
        "elapsed_s": elapsed,
        "tx_per_sec": total / max(elapsed, 1e-9),
        **s,
        "disk_bytes": disk,
        "max_disk_bytes": max_disk,
        "segments": 0,
        "max_segments": 0,
        "rss_kib": rss,
        "vm_hwm_kib": hwm,
        "windows": windows,
    }


def run_hpql_bench(bin_path: Path, backend: str, durability: str, args, work_dir: Path):
    cmd = [
        str(bin_path),
        "--backend",
        backend,
        "--durability",
        durability,
        "--workload",
        args.workload,
        "--commits",
        str(args.commits if durability != "full" else args.full_commits),
        "--rows-per-tx",
        str(args.rows_per_tx),
        "--seed-rows",
        str(args.seed_rows),
        "--payload-bytes",
        str(args.payload_bytes),
        "--churn-commits",
        str(args.churn_commits if durability != "full" else min(args.churn_commits, args.full_commits)),
        "--mixed-ops",
        str(args.mixed_ops if durability != "full" else min(args.mixed_ops, args.full_commits * 5)),
        "--soak-secs",
        str(args.soak_secs if durability != "full" else 0),
        "--cache-mb",
        str(args.cache_mb),
        "--work-dir",
        str(work_dir),
        "--json",
    ]
    if args.auto_compact is not None and backend == "packed":
        cmd.extend(["--auto-compact", str(args.auto_compact)])
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return json.loads(proc.stdout)


def main():
    parser = argparse.ArgumentParser(description="Benchmark hpql-embedded vs SQLite WAL on OLTP workloads")
    parser.add_argument("--durability", choices=["normal", "full", "both"], default="normal")
    parser.add_argument("--workload", default="all")
    parser.add_argument("--commits", type=int, default=50_000)
    parser.add_argument("--full-commits", type=int, default=1_000)
    parser.add_argument("--redb-commits", type=int, default=None, help="Optional commit cap for redb backend")
    parser.add_argument("--backends", default="packed,redb,sqlite", help="Comma-separated backends: packed,redb,sqlite")
    parser.add_argument("--rows-per-tx", type=int, default=1)
    parser.add_argument("--seed-rows", type=int, default=10_000)
    parser.add_argument("--payload-bytes", type=int, default=8_192)
    parser.add_argument("--churn-commits", type=int, default=10_000)
    parser.add_argument("--mixed-ops", type=int, default=25_000)
    parser.add_argument("--soak-secs", type=int, default=15)
    parser.add_argument("--cache-mb", type=int, default=4)
    parser.add_argument("--auto-compact", type=int, default=None)
    parser.add_argument("--work-dir", type=Path, default=None)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--out-json", type=Path, default=None)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    if not args.skip_build:
        subprocess.run(
            ["cargo", "build", "--release", "--example", "oltp_bench", "-p", "hpql-embedded"],
            cwd=repo_root,
            check=True,
        )
    bin_path = repo_root / "target" / "release" / "examples" / "oltp_bench"

    durabilities = ["normal", "full"] if args.durability == "both" else [args.durability]
    selected_backends = [b.strip() for b in args.backends.split(",") if b.strip()]
    reports = []

    with tempfile.TemporaryDirectory(prefix="hpql-oltp-bench-") as tmp_dir:
        base_dir = args.work_dir or Path(tmp_dir)
        base_dir.mkdir(parents=True, exist_ok=True)
        for dur in durabilities:
            for backend in ("packed", "redb"):
                if backend not in selected_backends:
                    continue
                sub = base_dir / f"{backend}_{dur}"
                sub.mkdir(parents=True, exist_ok=True)
                saved_commits = args.commits
                saved_churn = args.churn_commits
                saved_mixed = args.mixed_ops
                if backend == "redb" and args.redb_commits is not None:
                    args.commits = min(args.commits, args.redb_commits)
                    args.churn_commits = min(args.churn_commits, args.redb_commits)
                    args.mixed_ops = min(args.mixed_ops, args.redb_commits * 5)
                try:
                    reports.append(run_hpql_bench(bin_path, backend, dur, args, sub))
                finally:
                    args.commits = saved_commits
                    args.churn_commits = saved_churn
                    args.mixed_ops = saved_mixed

            if "sqlite" not in selected_backends:
                continue
            sq_dir = base_dir / f"sqlite_{dur}"
            sq_dir.mkdir(parents=True, exist_ok=True)
            commits = args.commits if dur != "full" else args.full_commits
            churn = args.churn_commits if dur != "full" else min(args.churn_commits, args.full_commits)
            mixed = args.mixed_ops if dur != "full" else min(args.mixed_ops, args.full_commits * 5)
            soak = args.soak_secs if dur != "full" else 0
            sq_results = []
            if args.workload in ("all", "small_updates"):
                sq_results.append(
                    bench_sqlite_small_updates(sq_dir, dur, commits, args.rows_per_tx, args.seed_rows, args.cache_mb)
                )
            if args.workload in ("all", "mixed_80_20"):
                sq_results.append(bench_sqlite_mixed(sq_dir, dur, 80, mixed, args.seed_rows, args.cache_mb))
            if args.workload in ("all", "mixed_95_5"):
                sq_results.append(bench_sqlite_mixed(sq_dir, dur, 95, mixed, args.seed_rows, args.cache_mb))
            if args.workload in ("all", "payload_churn"):
                sq_results.append(
                    bench_sqlite_payload_churn(sq_dir, dur, churn, args.payload_bytes, args.seed_rows, args.cache_mb)
                )
            if args.workload in ("all", "soak") and soak > 0:
                sq_results.append(bench_sqlite_soak(sq_dir, dur, soak, args.seed_rows, args.cache_mb))
            reports.append(
                {
                    "engine": f"sqlite-wal-{sqlite3.sqlite_version}",
                    "durability": dur.capitalize(),
                    "cache_bytes": args.cache_mb * 1024 * 1024,
                    "results": sq_results,
                }
            )

    if args.out_json:
        args.out_json.write_text(json.dumps(reports, indent=2), encoding="utf-8")

    # Print readable summary table
    for dur in durabilities:
        print(f"\n=== Durability: {dur.upper()} ===")
        print(
            f"{'Engine':<22} {'Workload':<22} {'Rate/s':>10} {'p50 us':>9} {'p99 us':>10} {'max us':>10} {'Disk MiB':>9} {'Segs':>5} {'HWM MiB':>8}"
        )
        print("-" * 112)
        for rep in reports:
            if rep["durability"].lower() != dur:
                continue
            for r in rep["results"]:
                rate = r.get("tx_per_sec", r.get("ops_per_sec", 0.0))
                p50 = r.get("p50_us", r.get("write_p50_us", 0.0))
                p99 = r.get("p99_us", r.get("write_p99_us", 0.0))
                mx = r.get("max_us", r.get("write_max_us", 0.0))
                disk_mb = r.get("disk_bytes", 0) / (1024 * 1024)
                segs = r.get("segments", 0)
                hwm_mb = r.get("vm_hwm_kib", 0) / 1024.0
                print(
                    f"{rep['engine']:<22} {r['workload']:<22} {rate:>10.1f} {p50:>9.1f} {p99:>10.1f} {mx:>10.1f} {disk_mb:>9.2f} {segs:>5} {hwm_mb:>8.1f}"
                )


if __name__ == "__main__":
    main()

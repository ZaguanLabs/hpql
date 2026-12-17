#!/usr/bin/env python3
"""Measure verified concurrent writes to disposable encrypted HPQL databases."""

import argparse
import contextlib
import os
from pathlib import Path
import secrets
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk/python"))
from hpql.client import HpqlClient


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextlib.contextmanager
def database(binaries, parent):
    # Keep database files on the selected filesystem, even if /tmp is in RAM.
    env = {k: v for k, v in os.environ.items() if not k.startswith("HPQL_")}
    env["HPQL_ROOT_PASSWORD"] = secrets.token_hex(16)
    env["RUST_LOG"] = "error"
    with tempfile.TemporaryDirectory(dir=parent) as work, tempfile.TemporaryDirectory() as ipc:
        root = Path(work)
        sock = Path(ipc) / "db.sock"
        subprocess.run([binaries / "hpql", "keygen", root / "key"], env=env,
                       check=True, stdout=subprocess.DEVNULL, timeout=30)
        proc = subprocess.Popen(
            [binaries / "hpqld", "--key-file", root / "key", "--data-dir", root / "db",
             "--unix-socket", sock, "--max-memory-mb", "32"], env=env
        )
        try:
            for _ in range(500):
                if sock.exists():
                    break
                require(proc.poll() is None, "test server exited")
                time.sleep(0.02)
            else:
                raise TimeoutError("local server startup")

            def connect():
                return HpqlClient.connect(username="root", password=env["HPQL_ROOT_PASSWORD"],
                                          socket_path=str(sock), timeout=30)

            yield proc.pid, connect
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            require(proc.returncode == 0, "test server exited abnormally")


def rss(pid):
    path = Path(f"/proc/{pid}/status")
    if path.exists():
        for line in path.read_text().splitlines():
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024, 1)
    return None


INCREMENT = "UPDATE counters WHERE id=$id SET n=n+1;"
INSERT = "PUT activity {worker:$id};"
BATCH = "PUT activity " + ",".join(["{worker:$id}"] * 4) + ";"


def write(client, sql, key, affected=1):
    reply = client.query(sql, {"id": key})
    require(reply["affected"] == affected, f"wrong affected count for {sql}")


def run_load(clients, mode, steps):
    start = threading.Barrier(len(clients) + 1, timeout=30)

    def work(i, client):
        samples = []
        start.wait()
        for _ in range(steps):
            before = time.monotonic_ns()
            if mode == "transfer":
                client.query("BEGIN;")
                write(client, INCREMENT, i)
                write(client, INCREMENT, -i)
                client.query("COMMIT;")
            elif mode == "insert":
                write(client, INSERT, i)
            elif mode == "batch4":
                write(client, BATCH, i, 4)
            else:
                write(client, INCREMENT, 0 if mode == "hot" else i)
            samples.append((time.monotonic_ns() - before) // 1000)
        return samples

    with ThreadPoolExecutor(len(clients)) as pool:
        jobs = [pool.submit(work, i, c) for i, c in enumerate(clients, 1)]
        before = time.monotonic()
        start.wait()
        durations = [us for job in jobs for us in job.result()]
        elapsed = time.monotonic() - before
    durations.sort()
    size = len(durations)
    return (round(size / elapsed), *(durations[size * p // 100] for p in (50, 95, 99)))


def check_counters(client, expected):
    rows = client.query_rows("GET counters SCAN SELECT id,n;")
    actual = {r["id"]: r["n"] for r in rows}
    require(actual == expected, f"counter mismatch {actual} vs {expected}")


def soak(pid, clients, expected, seconds):
    stop = threading.Event()

    def mixed(i, client):
        updates = 0
        requests = 0
        while not stop.is_set():
            if requests % 10 == 0:
                write(client, INCREMENT, i)
                updates += 1
            else:
                rows = client.query_rows("GET counters WHERE id=$id SELECT n;", {"id": i})
                require(rows == [{"n": expected[i] + updates}], "read-after-write mismatch")
            requests += 1
        return requests, updates

    with ThreadPoolExecutor(len(clients)) as pool:
        samples = [rss(pid)]
        jobs = [pool.submit(mixed, i, c) for i, c in enumerate(clients, 1)]
        try:
            for _ in range(seconds):
                time.sleep(1)
                samples.append(rss(pid))
                if any(job.done() for job in jobs):
                    break
        finally:
            stop.set()
        requests = updates = 0
        for i, job in enumerate(jobs, 1):
            n, writes = job.result()
            expected[i] += writes
            requests += n
            updates += writes
    check_counters(clients[0], expected)
    print(f"mixed {requests} requests including {updates} writes, RSS MiB each second {samples}",
          flush=True)


def trial(binaries, args):
    with database(binaries, args.work_dir) as (pid, connect), contextlib.ExitStack() as stack:
        clients = [stack.enter_context(connect()) for _ in range(args.workers)]
        admin = clients[0]
        admin.query("TABLE counters {id i64 PRIMARY KEY, n i64};")
        admin.query("TABLE activity {id i64 PRIMARY KEY AUTO_INCREMENT, worker i64, INDEX by_worker(worker)};")
        expected = dict.fromkeys(range(-args.workers, args.workers + 1), 0)
        admin.query("PUT counters " + ",".join(f"{{id:{i},n:0}}" for i in expected) + ";")
        results = {}
        modes = ["independent", "hot", "transfer"]
        if not args.updates_only:
            modes.extend(["insert", "batch4"])
        for mode in modes:
            results[mode] = run_load(clients, mode, args.steps)
            print(f"  {mode:12} {results[mode]}  RSS {rss(pid)} MiB", flush=True)
        inserts = 0 if args.updates_only else 5 * args.steps
        for i in range(1, args.workers + 1):
            expected[i] = 2 * args.steps
            expected[-i] = args.steps
            rows = admin.query_rows("GET activity WHERE worker=$id SELECT COUNT(*) AS n;", {"id": i})
            require(rows == [{"n": inserts}], "secondary index count mismatch")
        expected[0] = args.steps * args.workers
        check_counters(admin, expected)
        rows = admin.query_rows("GET activity SCAN SELECT COUNT(*) AS n;")
        require(rows == [{"n": inserts * args.workers}], "insert count mismatch")
        if args.soak_seconds:
            soak(pid, clients, expected, args.soak_seconds)
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/release"))
    parser.add_argument("--baseline-dir", type=Path)
    parser.add_argument("--work-dir", type=Path, default=Path("target"))
    parser.add_argument("--updates-only", action="store_true", help="skip generated-ID inserts")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--steps", type=int, default=100)
    parser.add_argument("--soak-seconds", type=int, default=0)
    args = parser.parse_args()
    if min(args.workers, args.steps, args.rounds) < 1 or args.soak_seconds < 0:
        parser.error("use positive counts and a nonnegative soak time")
    variants = {"current": args.bin_dir}
    if args.baseline_dir:
        variants["baseline"] = args.baseline_dir
    samples = {}
    print("Each tuple gives transactions/sec, p50, p95 and p99 in microseconds")
    for n in range(args.rounds):
        for label in list(variants)[::1 if n % 2 else -1]:
            print(f"Round {n + 1} {label}", flush=True)
            for mode, result in trial(variants[label], args).items():
                samples.setdefault((mode, label), []).append(result)
    print("Median across verified rounds")
    for (mode, label), results in sorted(samples.items()):
        print(f"{mode:12} {label:10}", tuple(map(statistics.median, zip(*results))))


if __name__ == "__main__":
    main()

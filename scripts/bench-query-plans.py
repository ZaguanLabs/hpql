#!/usr/bin/env python3
"""Check Gitea-style reads and measure latency on disposable encrypted databases."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import statistics
import subprocess
import tempfile
import time


@contextlib.contextmanager
def database(binaries):
    # Ignore any configured server, credentials, data directory and network listeners.
    env = {k: v for k, v in os.environ.items() if not k.startswith("HPQL_")}
    env["HPQL_ROOT_PASSWORD"] = env["HPQL_PASSWORD"] = secrets.token_hex(16)
    env["RUST_LOG"] = "error"
    with tempfile.TemporaryDirectory(prefix="hpql-plans-") as work:
        root = Path(work)
        sock = root / "db.sock"
        env["HPQL_SOCKET"] = str(sock)

        def cli(*args):
            return subprocess.check_output(
                [binaries / "hpql", *args], env=env, text=True, timeout=120
            )

        cli("keygen", root / "key")
        server = subprocess.Popen(
            [binaries / "hpqld", "--key-file", root / "key",
             "--data-dir", root / "db", "--unix-socket", sock], env=env
        )
        try:
            for _ in range(500):
                if sock.exists():
                    break
                if server.poll() is not None:
                    raise RuntimeError("local server exited")
                time.sleep(0.02)
            else:
                raise TimeoutError("local server startup")
            for table, schema, rows in fixtures():
                cli("query", f"TABLE {table} {{ {schema} }};")
                path = root / f"{table}.ndjson"
                with path.open("w", encoding="utf-8") as output:
                    for row in rows:
                        print(json.dumps(row), file=output)
                cli("import", "ndjson", "--table", table, "--input", path, "--chunk-size", "1000")
            yield cli
        finally:
            if server.poll() is None:
                server.send_signal(signal.SIGINT)
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def fixtures():
    yield ("repository", "id i64 PRIMARY KEY, name str",
           (dict(id=i, name=f"repo-{i}") for i in range(1, 4001)))
    yield ("action", "id i64 PRIMARY KEY, repo_id i64, act_user_id i64, op_type i64, "
           "created_unix i64, ref_name str, INDEX by_repo (repo_id), "
           "INDEX by_time (repo_id, created_unix)",
           (dict(id=i, repo_id=7 if i % 2 == 0 else 8 + i % 3900,
                 act_user_id=i % 1024, op_type=i % 5, created_unix=1700000000 + i // 4,
                 ref_name="refs/heads/main") for i in range(1, 8001)))


def workloads():
    yield "point", "GET action WHERE id=42 SELECT id;", [[42]], 4000
    yield "count", "GET action SCAN SELECT COUNT(*);", [[8000]], 64
    yield "filtered", "GET action SCAN WHERE op_type=1 LIMIT 20 SELECT id;", [
        [1 + 5 * i] for i in range(20)
    ], 64
    yield "activity", ("GET action WHERE repo_id=7 LIMIT 20 "
                       "SELECT id, op_type, act_user_id, ref_name, created_unix;"), [
        [i, i % 5, i, "refs/heads/main", 1700000000 + i // 4] for i in range(2, 41, 2)
    ], 1000
    yield "feed", ("GET action WHERE repo_id=7 AND op_type=1 ORDER BY id DESC "
                   "LIMIT 20 OFFSET 5 SELECT id;"), [[i] for i in range(7946, 7746, -10)], 64
    yield "timeline", ("GET action WHERE repo_id=7 ORDER BY created_unix DESC, id DESC "
                       "LIMIT 20 SELECT id;"), [[i] for i in range(8000, 7960, -2)], 64
    yield "join", ("GET action a INNER JOIN repository r ON r.id=a.repo_id "
                   "WHERE a.id=42 SELECT a.id, r.name;"), [[42, "repo-7"]], 64
    yield "secondary", ("GET repository r INNER JOIN action a ON r.id=a.repo_id "
                        "WHERE r.id=9 SELECT a.id;"), [[1], [3901], [7801]], 64
    yield "groups", ("GET action SCAN GROUP BY act_user_id LIMIT 20 "
                     "SELECT act_user_id, COUNT(*);"), [[i, 8] for i in range(1, 21)], 64
    yield "distinct", "GET DISTINCT action SCAN SELECT act_user_id;", [
        [i % 1024] for i in range(1, 1025)
    ], 64


def check(cli, sql, expected):
    lines = cli("query", sql).splitlines()[2:]
    result = [[next(iter(json.loads(c).values())) for c in line.split(" | ")]
              for line in lines if not line.startswith("(next_cursor:")]
    if result != expected:
        raise ValueError(f"{sql} returned {len(result)} rows beginning with {result[:3]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/release"))
    parser.add_argument("--baseline-dir", type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    with contextlib.ExitStack() as stack:
        clients = {}
        if args.baseline_dir:
            clients["baseline"] = stack.enter_context(database(args.baseline_dir))
        clients["current"] = stack.enter_context(database(args.bin_dir))
        print("Median of per-round p50 and p95 in microseconds, one client")
        for name, sql, expected, requests in workloads():
            samples = {key: [] for key in clients}
            for cli in clients.values():
                check(cli, sql, expected)
            print(name, clients["current"]("query", "EXPLAIN " + sql).strip().replace("\n", " / "))
            for n in range(args.rounds):
                for key in list(clients)[::1 if n % 2 == 0 else -1]:
                    out = clients[key]("bench", "-c", "1", "-n", str(requests), "-q", sql)
                    match = re.search(r"p50=(\d+)µs p95=(\d+)µs", out)
                    if not match:
                        raise ValueError(out)
                    samples[key].append(tuple(map(int, match.groups())))
            for key, values in samples.items():
                p50, p95 = map(statistics.median, zip(*values))
                print(f"  {key:8} {p50:9g} {p95:9g}", flush=True)


if __name__ == "__main__":
    main()

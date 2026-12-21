#!/usr/bin/env python3
"""Synthetic, disposable .LIFE workload. No app, keys, or live data required."""
import argparse
import concurrent.futures
import json
import math
import multiprocessing
import os
from pathlib import Path
import random
import secrets
import statistics
import subprocess
import sys
import tempfile
import threading
import time

from smoke import ROOT, run, service

sys.path.insert(0, str(ROOT / "sdk/python"))
from hpql import HpqlClient

CLOCK = time.perf_counter
DIM = 384


def process_metrics():
    # The only subprocess at a sampling boundary is the isolated server.
    pid = Path(f"/proc/self/task/{os.getpid()}/children").read_text().split()[0]
    directory = Path("/proc") / pid
    ticks = directory.joinpath("stat").read_text().split()
    io = dict(line.split(": ") for line in directory.joinpath("io").read_text().splitlines())
    return ((int(ticks[13]) + int(ticks[14])) / os.sysconf("SC_CLK_TCK"), int(io["wchar"]))


def coordinates(rng, index, clustered):
    values = [x - 128 for x in rng.randbytes(DIM)]
    if not clustered:
        return values
    centre = random.Random(20261221 + index % 64).randbytes(DIM)
    return [v + 2 * (c - 128) for v, c in zip(values, centre)]


def distribution(values):
    ordered = sorted(values)
    return dict(n=len(values), **{
        f"p{q}_ms": round(ordered[math.ceil(q * len(values) / 100) - 1] * 1000, 4)
        for q in (50, 95, 99)
    })


def timed(db, sql, params):
    start = CLOCK()
    rows = db.query_rows(sql, params)
    return CLOCK() - start, rows


def search(db, req):
    return db.search("passages", req)


def load(db, tmp, cli, env, n, hybrid, clustered):
    text_column = "body str," if hybrid else ""
    db.query("""TABLE passages {id i64 PRIMARY KEY, eligible bool, family i64, v vec<f32,384>,
             """ + text_column + """
             bucket i64, INDEX subset(eligible), INDEX by_bucket(bucket),
             VECTOR INDEX idx (v) USING HNSW METRIC cosine};""")
    db.query("TABLE capture {id i64 PRIMARY KEY, body str};")
    db.query("TRACK capture $r;", {"r": {"retention": 20000, "version": "id"}})
    rng = random.Random(20261220)
    path = tmp / "part.ndjson"
    start = CLOCK()
    # Bounded import files, including for the million-row growth case.
    for block in range(0, n, 10000):
        with path.open("w") as out:
            for i in range(block, min(n, block + 10000)):
                v = coordinates(rng, i, clustered)
                if i % 20 == 1:
                    v = previous
                previous = v
                row = dict(id=i+1, eligible=i < 10000, family=i//4, v=v, bucket=i % 1000)
                if hybrid:
                    row["body"] = f"verksted v{i % 97}.2"
                out.write(json.dumps(row, separators=(",", ":")) + "\n")
        subprocess.run([cli, "import", "ndjson", "--table", "passages", "--input", path,
                        "--chunk-size", "1000"], env=env, check=True, stdout=subprocess.DEVNULL)
    path.unlink()
    return CLOCK() - start


def traffic(connect, params, count, clients, processes):
    sql = "GET passages WHERE bucket IN (" + ",".join(str(i) for i in range(10)) + ") NEAR(v,$q,LIMIT 5) SELECT id;"
    # Each process opens its own connection and has a separate interpreter
    # lock. Retain the threaded configuration for comparison with older runs.
    context = multiprocessing.get_context("fork")
    barrier = (context if processes else threading).Barrier(clients, timeout=60)

    def worker(worker_id):
        with connect() as db:
            for i in range(25):
                timed(db, sql, params[i % len(params)])
            barrier.wait()
            times = []
            start = CLOCK()
            for i in range(worker_id, count, clients):
                latency, rows = timed(db, sql, params[i % len(params)])
                if len(rows) != 5:
                    raise RuntimeError("underfilled selective query")
                times.append(latency)
            return times, CLOCK() - start

    cpu, _ = process_metrics()
    if processes:
        elapsed = context.RawArray("d", clients)
        latencies = context.RawArray("d", count)

        def record(i):
            values, elapsed[i] = worker(i)
            latencies[i::clients] = values

        children = [context.Process(target=record, args=(i,)) for i in range(clients)]
        for child in children:
            child.start()
        for child in children:
            child.join()
        if any(child.exitcode for child in children):
            raise RuntimeError("selective search worker failed")
        duration = max(elapsed)
    else:
        with concurrent.futures.ThreadPoolExecutor(clients) as pool:
            shards = list(pool.map(worker, range(clients)))
        latencies = [t for ts, _ in shards for t in ts]
        duration = max(t for _, t in shards)
    return dict(clients=clients, processes=processes, **distribution(latencies),
                cpu_ms_per_query_with_warmup=round((process_metrics()[0] - cpu) * 1000 / (count + 25 * clients), 4),
                qps=round(count / duration, 1))


def writes(connect, db, request, first, count, rate, mixed):
    # Isolate the client GIL as well as sockets. Forking happens only after
    # the concurrent-client thread pool has shut down.
    context = multiprocessing.get_context("fork")
    stop = context.Event()
    started = context.Event()
    jobs = context.Value("i", 0)

    def dream():
        with connect() as reader:
            while not stop.is_set():
                search(reader, dict(request, background=True))
                jobs.value += 1
                started.set()

    child = context.Process(target=dream) if mixed else None
    if child:
        child.start()
    try:
        if child and not started.wait(timeout=30):
            raise RuntimeError("background search failed")
        samples = []
        _, written = process_metrics()
        start = CLOCK()
        for i in range(count):
            time.sleep(max(0, start + i / rate - CLOCK()))
            t = CLOCK()
            db.query("PUT capture {id:$id,body:$body};", {"id": first + i, "body": "synthetic"})
            samples.append(CLOCK() - t)
    finally:
        stop.set()
        if child:
            child.join()
            if child.exitcode != 0:
                raise RuntimeError("background search failed")
    return dict(**distribution(samples), jobs=jobs.value,
                server_write_bytes_per_capture=(process_metrics()[1]-written)/count)


def exercise(args, cli, tmp, env, sock, password):
    def connect():
        return HpqlClient.connect(socket_path=str(sock), database="fixture", username="root",
                                  password=password, timeout=300)

    run(cli, "query", "CREATE DATABASE fixture;", env=env)
    env = dict(env, HPQL_DATABASE="fixture")
    rng = random.Random(442)
    params = [{"q": coordinates(rng, i, args.clustered)} for i in range(128)]
    with connect() as db:
        report = dict(rows=args.rows, dimensions=DIM, work_limit=args.work_limit, cache_mib=64, degree=args.degree, effort=args.effort,
                      cpu=next((x.split(":")[-1].strip() for x in Path("/proc/cpuinfo").read_text().splitlines()
                                if x.startswith("model name")), None),
                      load_seconds=round(load(db, tmp, cli, env, args.rows, args.hybrid, args.clustered), 3), clustered=args.clustered)
        if args.sdk:
            report["sdk"] = json.loads(run("bun", "scripts/bench-retrieval-sdk.ts", str(args.requests), env=env))
            return report
        if args.hybrid:
            # One broad pass makes the cost of the full growth case visible
            # even if the scoped scenario is the only one suitable for serving.
            request = dict(inputs=[dict(id="probe", text="v1.2", vector=params[0]["q"])], column="v", limit=10,
                           lexical=dict(column="body", keep_punctuation=True), group_by="family")
            report["query_mib"] = args.query_mib
            for key, criteria, n in [("broad", {}, 1), ("scoped", {"bucket":0}, args.requests)]:
                samples = []
                request["filter"] = criteria
                for i in range(n):
                    request["inputs"][0]["vector"] = params[i % len(params)]["q"]
                    start = CLOCK()
                    result = search(db, request)
                    samples.append(CLOCK()-start)
                    hits = result["results"][0]["hits"]
                    assert len({h["group"] for h in hits}) == min(10,result["eligible_keys"])
                    if criteria:
                        assert all((h["id"]-1) % 1000 == 0 for h in hits)
                latency = distribution(samples) if n > 1 else dict(n=1, elapsed_ms=samples[0] * 1000)
                report[key] = dict(**latency, eligible=result["eligible_keys"],
                                   work=result["work_charged"], plan=result["plan"], engine_us=result["engine_us"])
            return report
        if args.dense:
            probes = [q for q in params]
            sql = "GET passages NEAR(v,$q,LIMIT 5) SELECT id, _distance;"
            for i in range(25):
                timed(db, sql, params[i])
            report["dense"] = []
            for _ in range(args.trials):
                samples = []
                cpu, _ = process_metrics()
                for i in range(args.requests):
                    t, rows = timed(db, sql, probes[i % len(probes)])
                    if len(rows) != 5:
                        raise RuntimeError("dense query returned too few rows")
                    samples.append(t)
                report["dense"].append(dict(**distribution(samples), qps=round(len(samples)/sum(samples), 1),
                                            cpu_ms_per_query=round((process_metrics()[0]-cpu)*1000/len(samples), 4)))
            return report
        report["buckets"] = {}
        for n in (0, 1, 10, 100, 1000):
            keys = ",".join(str(i) for i in range(n)) or "-1"
            sql = f"GET passages WHERE bucket IN ({keys}) NEAR(v,$q,LIMIT 5) SELECT id;"
            if n == 1000:
                sql = "GET passages NEAR(v,$q,LIMIT 5) SELECT id;"
            plan = json.loads(db.query("EXPLAIN ANALYZE " + sql, params[0])["text"])
            assert plan["vector"]["vectors_scored"] == sum(i % 1000 < n for i in range(args.rows))
            report["buckets"][n] = plan
        report["selective_trials"] = [traffic(connect, params, args.requests, c, args.process_clients)
                                       for c in args.clients for _ in range(args.trials)]
        inputs = [dict(id=str(i), vector=p["q"]) for i, p in enumerate(params[:32])]
        request = dict(column="v", inputs=inputs, filter=dict(eligible=True), group_by="family", limit=5)
        batch = search(db, request)
        assert batch["vectors_scored"] == min(args.rows, 10000) * 32
        report["grouped"] = {k: v for k, v in batch.items() if k != "results"}
        ratios = []
        for _ in range(args.batch_trials):
            start = CLOCK()
            serial = [search(db, dict(request, inputs=[item]))["results"][0] for item in inputs]
            elapsed = CLOCK()-start
            start = CLOCK()
            grouped = search(db, request)
            ratios.append(elapsed/(CLOCK()-start))
            assert serial == grouped["results"]
        report["grouped"]["speedup"] = round(statistics.median(ratios), 3)
        report["search"] = {}
        if args.graph:
            probes = [dict(id=str(i), vector=p["q"]) for i, p in enumerate(params)]
            for mode in ("exact", "approximate"):
                q = dict(column="v", inputs=inputs[:1], limit=10, mode=mode, effort=args.effort, degree=args.degree)
                start = CLOCK()
                warm = search(db, q)
                metrics = dict(cold_seconds=round(CLOCK()-start, 4), graph_bytes=warm["graph_bytes"],
                               build_comparisons=warm["build_comparisons"], plan=warm["plan"])
                metrics["trials"] = []
                for _ in range(args.trials):
                    timings, ids = [], []
                    cpu, _ = process_metrics()
                    for i in range(args.requests):
                        q["inputs"] = [probes[i % len(probes)]]
                        start = CLOCK()
                        result = search(db, q)
                        timings.append(CLOCK()-start)
                        ids.append(set(h["id"] for h in result["results"][0]["hits"]))
                    if mode == "exact":
                        truth = ids
                    metrics["trials"].append(dict(**distribution(timings),
                        qps=round(len(timings)/sum(timings), 1),
                        cpu_ms_per_query=round((process_metrics()[0]-cpu)*1000/len(timings), 4),
                        recall_at_10=statistics.mean(len(a & b) / len(a) for a, b in zip(truth, ids))))
                report["search"][mode] = metrics
        if args.writes:
            report["write_rate"] = args.rate
            report["idle"] = writes(connect, db, request, 1, args.writes, args.rate, False)
            report["mixed"] = writes(connect, db, request, args.writes+1, args.writes, args.rate, True)
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/release")
    parser.add_argument("--rows", type=int, default=12000)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--requests", type=int, default=100)
    parser.add_argument("--clients", type=int, nargs="+", default=[1])
    parser.add_argument("--process-clients", action="store_true", help="Give each selective search client its own Python interpreter")
    parser.add_argument("--batch-trials", type=int, default=3)
    parser.add_argument("--writes", type=int, default=500)
    parser.add_argument("--rate", type=int, default=100)
    parser.add_argument("--clustered", action="store_true", help="Draw rows and held-out probes from 64 seeded clusters")
    parser.add_argument("--graph", action="store_true")
    parser.add_argument("--archive", choices=["uniform", "common"], help="Use ten synthetic length bins and a 6,400-term vocabulary with --life")
    parser.add_argument("--prose", action="store_true", help="Use mixed-length journal passages in --life mode")
    parser.add_argument("--life", action="store_true", help="Run the ten-year scoped journal workload with Bun, including default limits and reopen")
    parser.add_argument("--sdk", action="store_true", help="Compare negotiated packed f32 with JSON using Bun")
    parser.add_argument("--hybrid", action="store_true", help="One broad and multiple indexed BM25 + vector queries")
    parser.add_argument("--query-mib", type=int, default=64)
    parser.add_argument("--dense", action="store_true", help="Run only broad exact NEAR trials")
    parser.add_argument("--effort", type=int, default=128)
    parser.add_argument("--degree", type=int, default=8)
    parser.add_argument("--work-limit", type=int, default=200_000_000)
    args = parser.parse_args()
    if args.archive and (not args.life or args.prose):
        parser.error("--archive requires --life and selects its own passage lengths")
    if args.prose and not args.life:
        parser.error("--prose is a modifier for --life")
    binaries = args.bin_dir.resolve()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HPQL_", "HPQLD_"))}
    with tempfile.TemporaryDirectory(prefix="hpql-retrieval-") as work:
        tmp = Path(work)
        sock, key = tmp / "db.sock", tmp / "key"
        password = secrets.token_hex(24)
        cli = binaries / "hpql"
        run(cli, "keygen", key, env=env)
        daemon = [binaries / "hpqld", "--data-dir", tmp / "data", "--key-file", key, "--unix-socket", sock,
                  "--max-query-memory-mb", str(args.query_mib), "--query-pool-mb", str(max(args.query_mib, 256)),
                  "--max-memory-mb", "64", "--max-query-work", str(args.work_limit)]
        env.update(RUST_LOG="error", HPQL_USER="root", HPQL_PASSWORD=password, HPQL_SOCKET=str(sock))
        server_env = dict(env, HPQL_ROOT_PASSWORD=password)
        if args.life:
            if args.requests < 1:
                parser.error("--life needs at least one request per shape")
            def journal(phase):
                output = subprocess.check_output(
                    ["bun", "scripts/bench-life.ts", phase, str(args.requests), cli, tmp,
                     args.archive or ("prose" if args.prose else "labels")],
                    env=env, cwd=ROOT, timeout=300 + args.requests * 5)
                return json.loads(output)
            base = daemon[:daemon.index("--max-query-memory-mb")] + ["--max-memory-mb", "64"]
            with service(base, sock, server_env):
                run(cli, "query", "CREATE DATABASE fixture;", env=env)
                defaults = journal("default")
        with service(daemon, sock, server_env):
            if args.life:
                report = dict(rows=109_500, families=36_500, conditions=10_000, dimensions=DIM,
                              cache_mib=64, query_mib=args.query_mib, work_limit=args.work_limit,
                              prose=args.prose, archive=args.archive, default=defaults, raised=journal("raised"))
            else:
                report = exercise(args, cli, tmp, env, sock, password)
            pid = Path(f"/proc/self/task/{os.getpid()}/children").read_text().split()[0]
            status = Path(f"/proc/{pid}/status").read_text().splitlines()
            report["peak_rss_kib"] = int(next(x for x in status if x.startswith("VmHWM:")).split()[1])
            report["storage_bytes"] = sum(f.stat().st_size for f in (tmp / "data").rglob("*.hpqldb"))
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

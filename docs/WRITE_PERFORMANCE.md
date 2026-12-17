# Concurrent writes and recovery

## Local comparison on 2026-12-17

Eight clients used Unix sockets and an encrypted redb database on local ext4, with a 32 MiB redb cache. The machine ran Linux on a Ryzen 9 5950X with Rust 1.95.0. The comparison used release builds immediately before and after the write changes. Both used the same Python client. Results include client overhead and exclude initial connections and fixture creation.

The tables report the median of five rounds, alternating which build ran first. Latency is in milliseconds. One four-row insert counts as one transaction. Each two-row transaction uses an explicit `BEGIN`, two updates and a `COMMIT`. These are generated workloads. Actual performance depends on storage latency, application traffic and data distribution.

### All writes, 64 transactions per client per workload

| Workload | Before, tx/s | After, tx/s | Before p50 | After p50 | Before p99 | After p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Generated ID, one row | 150 | 2,115 | 16.79 | 3.55 | 347.53 | 7.67 |
| Generated IDs, four rows | 36 | 1,022 | 129.59 | 5.68 | 1,161.57 | 35.05 |
| Independent counters | 3,658 | 3,427 | 2.06 | 2.09 | 3.46 | 3.67 |
| One shared counter | 893 | 913 | 4.43 | 8.28 | 65.13 | 12.28 |
| Two-row transactions | 3,880 | 3,641 | 1.94 | 2.00 | 2.96 | 3.54 |

HPQL now reserves up to 64 generated IDs in a durable catalog update. Previously it serialized and saved the catalog separately for every ID. Both builds wait for durable commit before acknowledging writes. In the five rounds, four-row throughput ranged from 29 to 51 tx/s before the change and 505 to 1,454 tx/s afterwards. The exact speedup varied with disk activity.

### Updates only, 256 transactions per client per workload

| Workload | Before, tx/s | After, tx/s | Before p50 | After p50 | Before p99 | After p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Independent counters | 4,022 | 3,938 | 1.88 | 1.91 | 2.83 | 2.71 |
| One shared counter | 984 | 992 | 3.75 | 7.93 | 68.93 | 10.28 |
| Two-row transactions | 4,039 | 3,948 | 1.91 | 1.93 | 2.82 | 2.92 |

With FIFO handoff, the next waiter receives the row before a new request can acquire it. On one shared row, median latency increased and the longest waits became shorter. Independent updates and two-row transactions achieved about 2% lower throughput in the longer comparison. This tradeoff matters for workloads where many clients repeatedly write to one row.

### Mixed load

A separate 60-second run issued 1,655,177 requests including 165,524 durable updates. Each client updated its counter once every ten requests and checked the following reads against the expected value. All final counters matched. Linux reported 50.6 MiB of server resident memory at the start and 40.6 MiB at the end, sampled once per second. The sample covers a small working set over one minute. Longer runs with growing datasets and long-lived snapshots are still needed to characterize memory use in production.

## Reproduce the comparison

Run from the repository root with Python 3.10 or later. Set `--baseline-dir` to an earlier directory containing both `hpql` and `hpqld`, or omit that flag to test only the current build.

```bash
cargo build --release --bin hpql --bin hpqld
python3 scripts/bench-writes.py --baseline-dir /path/to/earlier/release --rounds 5 --steps 64
python3 scripts/bench-writes.py --baseline-dir /path/to/earlier/release --rounds 5 --steps 256 --updates-only
python3 scripts/bench-writes.py --rounds 1 --steps 30 --soak-seconds 60
```

The script ignores inherited `HPQL_*` environment variables and creates a fresh encrypted database under `target` for each trial. Use `--work-dir` to select an existing directory on a different filesystem. It verifies affected row counts, final counter values, table counts and secondary index counts. A failed check stops the run. Linux RSS samples require `/proc`.

## Recovery checks

```bash
cargo test -p hpql-engine --test writes
cargo test -p hpql-engine --lib locks::tests
cargo test -p hpql-storage --lib
cargo test -p hpql-server --test crash_recovery
```

The Unix crash tests kill an isolated child server. They cover an open transaction and four concurrent writers crossing a generated-ID reservation boundary. After reopening, each recovered event must agree with the corresponding counter and secondary index. A client with a pending commit can have one extra durable event beyond its last reply. Storage tests inject a sync error and require the writer to return an error. They also verify that a group consisting only of conflicts does not request another durable sync.

Two additional local release runs killed the server ten times each during concurrent 8 KiB inserts. All 873 acknowledged inserts were present on recovery. Another 35 inserts committed without a reply. Check an application-level operation ID before retrying an ambiguous write. See [transaction and generated-ID semantics](TRANSACTIONS.md) for rollback, restart gaps and retry behavior.

A process kill leaves the operating system and drive running. These checks do not simulate a power cut, a torn device write or a failing disk controller.

## Additional mixed-load check

With 12 native clients on Linux tmpfs, a development build with the Gitea compatibility changes completed 3,811,911 requests including 381,197 updates in a 120-second workload. The benchmark verified the reads after each write and the final values of all counters. Server RSS started at 53.0 MiB, peaked at a sampled 54.8 MiB and finished at 46.2 MiB. The run shared the machine with other tests. The in-memory filesystem and limited working set make this a concurrency check. Use persistent storage to measure commit latency or test persistence.

```bash
python3 -B scripts/bench-writes.py --work-dir /dev/shm --bin-dir target/hpql-release \
    --rounds 1 --steps 50 --workers 12 --soak-seconds 120
```

See the [Gitea application test](GITEA_TESTS.md) for a separate HTTP workload through the bridge on local ext4, including verification after a process crash.

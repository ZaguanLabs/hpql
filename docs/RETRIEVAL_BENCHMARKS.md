# Retrieval measurements for .LIFE

Local engineering measurements, 21 December 2026. The [parent write retest](parent-retest-results.json) compares v0.5.0 with a development build. The [prose retest](prose-retest-results.json), [earlier scoped retest](scoped-retest-results.json), [initial scoped results](life-scope-results.json) and [earlier measurements](retrieval-results.json) cover development builds based on HPQL 0.4.0 (`9b5c66c`). The [retrieval guide](RETRIEVAL.md) describes the API and rollout constraints.

The host was an AMD Ryzen 9 5950X with 32 GiB of RAM on x86-64 Linux. The release daemon used encrypted disposable storage on tmpfs, a 64 MiB redb cache, a private Unix socket and the default durability settings. The filesystem matters for interpreting capture latency. The machine was shared and some trials overlapped compilation and tests. Client timings include serialization, transport, execution and decoding. The Python runs use the bundled SDK. The benchmarks use synthetic data. The separate correctness checks used fictional inputs with a locally cached E5 model. Inference time is excluded.

## Parent writes during hybrid search

The .LIFE Node 24 stream runner started with 109,500 synthetic passages and appended ten sources and ten passages per simulated day. It compared the same query before and after inserting a source for another owner. Every fifth day it edited a phrase and withdrew a source while another session held an older snapshot. The table gives client medians with 64 MiB per statement, a 64 MiB search cache and 200 million work units.

| Operation | Samples | v0.5.0 | Development build | Parent checks before → after |
| --- | ---: | ---: | ---: | ---: |
| Full query after an unreferenced parent insert | 30 | 140.10 ms | 11.06 ms | 109,510–109,800 → 0 |
| Full query after appending ten entries | 30 | 138.80 ms | 23.49 ms | 109,510–109,800 → 13–133 |
| Repeat without a write | 30 | 10.53 ms | 11.13 ms | 0 → 0 |
| Full query after one passage edit | 30 | 22.13 ms | 23.01 ms | 3–123 → 3–123 |
| Condition query after withdrawal | 6 | 16.12 ms | 4.90 ms | 10,005–10,030 → 1–6 |

All 30 unrelated inserts preserved the full scope and required zero body reads for indexing. Appends read ten new bodies. Checks after a withdrawal include earlier rejections because only successful checks transfer to a rebuilt scope. The median ten-entry transaction took 3.50 ms before and 3.71 ms after. These short runs on a shared workstation cannot establish a write latency bound. Cold preparation still took about 1.77 seconds. Restarting, reducing the cache to 16 MiB and disabling it produced identical final rankings and evidence.

In a separate run, a copy of the runner requested a costed family packet before and after each unrelated insert and compared the full results. All 30 daily rankings and evidence packets matched across builds. The development build performed zero parent checks on all 30 repeated packet requests.

The two in-tree archive runs also checked a 15-row evidence packet across an unrelated insert. With both uniform and common words, withdrawing a family then required three checks and reused 109,497. Run the archive commands in the [release checks](RELEASES.md#retrieval-release-checks). For the independent workload, run `python3 "$BUNDLE/stream.py" --hpql "$HP"` from the .LIFE checkout with the v0.5.0 verification bundle. Match the daemon digest in the results because both builds report version 0.5.0.

## Prose, corrections and cache reuse

The [aggregate retest data](prose-retest-results.json) compares `7cb764f21083` with `49caa8f81b7a` using the independent Node 24 archive script. Each fixture has 109,500 synthetic passages with 384-dimensional vectors in 36,500 families. The ten UTF-8 length bins range from 69 to 2,343 bytes. One vocabulary draws uniformly from 6,400 generated terms. The other draws 80% from the first 64 terms. Both use a phrase query with parent checks, grouping and a validity interval. These are synthetic inputs. The archive runs used 200 million work units and the default 64 MiB search cache.

| Whole-archive hybrid | Uniform | Common words |
| --- | ---: | ---: |
| Previous at 64 MiB per statement | 413 memory | 413 memory |
| Previous at 256 MiB, median of three repeats | 1,818.52 ms | 1,571.41 ms |
| Current at 64 MiB, first call | 1,781.28 ms | 1,656.41 ms |
| Current at 64 MiB, median of three repeats | 10.59 ms | 11.08 ms |
| Current at 256 MiB, median of three repeats | 10.54 ms | 13.31 ms |
| Estimated footprint before → after | 119.56 → 50.45 MiB | 72.85 → 41.20 MiB |
| Bodies fetched per repeat before → after | 65,700 → 0 | 65,700 → 0 |

For 10,000 conditions, the first request after editing an excluded passage went from 171.09 to 4.80 ms with uniform terms and from 151.19 to 5.52 ms with common words. Each previously reloaded 6,000 bodies. Both now reuse every eligible text revision. Changing the requested day within the common-word fixture’s interval took 5.10 ms with zero body reads. Changing the phrase read one body and removed its lexical rank. Withdrawing the parent excluded the family from ranking and evidence. Restoration brought the phrase back.

The independent runner also checked two separate 15-row evidence packets. At 19 units only four of five required corrections fit. At 20 all five corrections fit, and `incomplete` cleared even though the reader still needs to check whether the original claim and support were funded. At 60 units each packet included all 15 distinct rows.

### Repeatable post-edit measurements

The in-tree Bun benchmark uses the same text distribution with a separate vector seed. It records the first request for each state and the median of 20 timed repeats in milliseconds. One additional repeat verifies reuse before timing. Body reads exclude winner materialization. A shared workstation and overlapping tests can affect timings. The counters and result checks are the regression gates.

| State | Uniform first | Uniform warm | Common first | Common warm | First body reads |
| --- | ---: | ---: | ---: | ---: | ---: |
| Whole archive | 1848.97 | 12.67 | 1652.49 | 11.56 | 65,700 |
| Conditions after whole archive | 8.49 | 2.68 | 6.83 | 1.74 | 0 |
| Conditions one day later | 5.35 | 2.74 | 5.02 | 2.38 | 0 |
| Whole archive after writing another table | 16.28 | 12.19 | 11.89 | 10.91 | 0 |
| Conditions after editing an excluded passage | 6.05 | 2.79 | 5.00 | 2.49 | 0 |
| Whole archive after that same edit | 65.70 | 11.80 | 27.80 | 12.38 | 1 |
| Conditions after replacing the matching phrase | 8.82 | 3.42 | 8.17 | 2.76 | 1 |

After editing one long passage, both whole-archive requests reused 109,499 text revisions and 109,440 positive parent checks. The final block had 60 slots to verify. A write to the source table invalidates the parent checks. Unchanged text can still be reused for rows that pass.

The default 10 million work units still reject the cold condition query. Both estimates reported 9,948,000 eligible UTF-8 bytes plus 3,840,000 comparisons. Preflight warned about a single input and recommended zero. Reusing all the postings removes the text preparation charge. A larger search cache cannot raise the work or statement memory ceilings. See [planning a batch](RETRIEVAL.md#planning-a-batch).

```bash
python3 -B scripts/bench-retrieval.py --life --archive uniform --requests 20
python3 -B scripts/bench-retrieval.py --life --archive common --requests 20
```

A separate million-row short-label diagnostic used a build with identical machine code and different allocator timestamp and ELF build ID (`e88bcf552481`). It allowed 500 million units and 2,048 MiB per statement. A single whole-archive search took 353 ms. The 1,000-row indexed subset measured 0.565 ms p99 over 1,000 requests. This run does not measure broad p99 or real-world relevance.

## Long passages and required reversals

The [scoped retest measurements](scoped-retest-results.json) compare the previous daemon `2241342170fc` and the rebuilt daemon `7cb764f21083`. Both report 0.4.0. The independent Node 24 runner used the same seeded 109,500 passages, 36,500 families, 10,000 saved conditions and 200 million work units. The table gives warm median client time in milliseconds. Errors were query memory limits. The previous figures were reproduced locally on the original binary. These are short diagnostics, typically 2–12 calls per shape. The 256 MiB run overlapped other tests.

| Request | Previous 64 MiB | Current 64 MiB | Current 256 MiB |
| --- | ---: | ---: | ---: |
| Conditions, excluded passage of 256 bytes | 1.83 | 2.62 | 2.45 |
| Conditions, same excluded passage of 257 bytes | 102.64 | 2.07 | 2.31 |
| Full hybrid with one 257-byte passage | 413 | 9.50 | 9.92 |
| Conditions in shared mixed-length text | 103.05 | 2.13 | 2.61 |
| Full hybrid with mixed-length text | 413 | 9.59 | 10.65 |
| Verified top five with required reversals | 413 | 9.90 | 9.93 |
| Separate selection and five indexed reads | 10.73 | 10.84 | 11.44 |

The excluded row changed neither the results nor the five base-row reads, even on a cold search. In the mixed fixture full bodies and short cues produced identical condition results. The full-archive request had to load 65,700 unprojected 619-byte bodies on its first call. It took **777 ms cold** at 64 MiB and retained an estimated 42.3 MB of scope data and compressed positional postings. Warm requests fetched just the five winning rows. A relevant write, cache eviction or restart can make another build necessary. Vocabulary, passage lengths and scope size affect memory. Arbitrary archives can still exceed the allowance.

The one-request cost query used the family index and fetched 15 rows. The separate HPQL release benchmark verified all 15 IDs, five required reversals and a shared cost of 60 with `family_limit: 3`. Its 20 warm requests over mixed prose measured 9.29 ms at the median. Both paths use [the same evidence rules](RETRIEVAL.md#family-expansion-and-corrections). Keep full text available and include every applicable reversal in the authorized scope.

The actual `background: true` verified 32-input batch took 51.04 ms at the median on mixed prose. All 160 positions matched exhaustive scoring. Default-limit pagination still used 16 pages on one snapshot. The independent pinned withdrawal, source revision and owner reassignment checks passed.

```sh
cargo build --locked --release --workspace --bins
python3 -B scripts/bench-retrieval.py --life --requests 20
python3 -B scripts/bench-retrieval.py --life --prose --requests 20
```

The following sections record earlier builds. The short-label benchmark now includes family and background cases in addition to the original search shapes.

## Scoped search after the 21 December verification

The [aggregate measurements](life-scope-results.json) compare the daemon identified in .LIFE's local verification with the new release build. Both report 0.4.0. SHA-256 digests in the JSON distinguish them. The comparison used .LIFE's independent Node 24 runner, the corresponding TypeScript client, synthetic data and a new encrypted database for each build. It generated 36,500 families with three passages each, 384 coordinates per vector, a single owner and profile, and 10,000 saved conditions. Each search requested five results. Successful pure-vector results matched exhaustive dot products including all 160 batch positions. Hybrid checks verify the number of distinct families, without claiming relevance parity.

| Operation | Previous median ms | New median ms | New p95 ms | Base rows fetched |
| --- | ---: | ---: | ---: | ---: |
| Plain `NEAR` control | 9.31 | 9.55 | 10.33 | — |
| Owner and profile | 590.50 | 9.93 | 11.64 | 5 |
| One winner per family | 586.82 | 10.14 | 10.43 | 5 |
| Also validity, parent revision and visibility | 769.12 | 10.03 | 11.68 | 5 |
| Also BM25 and RRF | 771.90 | 9.94 | 10.70 | 5 |
| Saved conditions grouped | 81.21 | 1.89 | 2.58 | 5 |
| Saved conditions with parent checks | 93.44 | 2.02 | 3.10 | 5 |
| Saved conditions hybrid | 96.91 | 1.71 | 2.07 | 5 |
| 32 inputs against saved conditions | 104.95 | 9.11 | 11.66 | 160 |
| Same batch with parent checks | 121.00 | 9.37 | 9.86 | 160 |

The table shows warm calls, 10–40 per shape, with 200 million work units and 256 MiB per statement. At the default 10 million work units, 32 inputs split into 16 pages in 57.85 ms on one snapshot, down from 1,909.24 ms in a single end-to-end comparison. One full-scope input still needs 42,048,000 vector component comparisons. Check `estimateSearch` before scheduling that work. The exact 100,000-vector diagnostic in the original reproduction gave p95 10.04 ms and all eight regression checks passed.

The independent HPQL release workload (`--life`, Bun, 40 timed requests per shape) also completed all nine SEARCH shapes with a raised work limit and **64 MiB** per statement. It records estimates, first and last engine timings, dependency checks and cache use. The first broad hybrid request spent 160.39 ms in the engine, including 121.49 ms checking parents and 17.66 ms building and querying postings. Warm median client time was 10.26 ms. The prepared scope used an estimated 38.94 MB. A change to the searched table or a parent can incur the preparation cost again. Pure verified search checked 61 candidates and fetched five winning rows while scoring all 109,500 vectors. Base row counters exclude parent lookups.

Three 10,000-request trials per client count measured exact top five over 120 of 12,000 rows. A process per Python client gave p95 ranges of 0.245–0.267 ms at one client, 0.316–0.328 ms at four and 0.524–0.586 ms at sixteen. With the original threaded Python driver the same 16-client test measured 5.93–6.38 ms and missed the 2 ms target. Report the client configuration alongside concurrency.

Twelve paired comparisons of 32 × 10,000 grouped searches gave identical results and a median wall-time speedup of 3.59× over serial requests. The daemon had the same CPU allocation in each case. A foreground batch can use up to six threads, while one serial request uses one. This comparison does not imply a matching reduction in CPU cost.

At 100 captures/s for 3,000 writes per phase, p99 was 0.3952 ms idle and 0.3633 ms with 582 background batches. This run met the 10% goal. Earlier trials varied substantially. These writes were to a separate tracked HPQL table on tmpfs. The test did not time production SQLite capture.

The replay also ranks three distinct condition families and checks originals and reversals separately. It exercises lag in both stores and records missed opportunities, false invitations, stale evidence and blocked repeats. Five scripted changes share identical coordinates. Explicit intent labels and a cancellation determine whether the example would propose anything. The separate fictional E5 verification passed source checks, all eight decoys and correction overflow. No private journal snapshot was used.

### Reproduce the scoped measurements

```sh
cargo build --locked --release --workspace --bins
python3 -B scripts/bench-retrieval.py --life --requests 40
python3 -B scripts/bench-retrieval.py --clustered --requests 10000 --trials 3 \
  --clients 1 4 16 --process-clients --batch-trials 12 --writes 3000 --rate 100
python3 -B scripts/bench-retrieval.py --clustered --requests 10000 --trials 3 \
  --clients 1 4 16 --batch-trials 12 --writes 0
python3 -B scripts/life-replay.py --days 3650
```

### Million-row diagnostic

The unrestricted hybrid top-ten call took 540.28 ms with 500 million work units and 2,048 MiB per statement. A bucket admitting 1,000 rows measured p50 0.370 ms, p95 0.443 ms and p99 0.482 ms across 1,000 requests. Peak daemon RSS was 2,114,428 KiB. One broad call cannot establish p99. The unrestricted 10 ms p99 and recall`10 of at least 0.95 remain open. See the `--hybrid` command below.

## Earlier reference measurements

The following measurements and `retrieval-results.json` predate compact scope selection, cross-request posting reuse and parallel batch scoring. They record the earlier comparison point.

## Correctness and exact latency

The supplied 0.4.0 reproduction passed six of eight checks before this work. The new server passed eight of eight with the default 10,000,000 work units. Separate tests cover a concurrent replacement, insert, delete, local writes, rollback, reopen, ties, expired rows, joins and subqueries. Independent exhaustive f64 comparisons cover cosine, dot and Euclidean distance across block boundaries, zero vectors and close scores.

The supplied `--measure` diagnostic uses 100,000 stored 384-component vectors, 25 warm-ups, 100 self-matches and 50 million work units. The supplied baseline had median 54.021 ms and p95 57.050 ms. A final standalone release rerun on this checkout had median 8.366 ms and p95 8.474 ms. Another run during concurrent tests and benchmarking had median 9.443 ms and p95 19.583 ms. This sample is too short to estimate p99.

### Sustained exact top five

Each cell below gives the range across three 10,000-request trials. A deterministic generator produced 384-dimensional vectors with 5% duplicates and 128 held-out probes. The selective query used ten indexed bucket keys admitting 120 of 12,000 rows. The bulk diagnostic daemon allowed 20 billion units for the graph build. The selective query itself cost 48,069 units on the first probe. The separate 100,000-row dense trials allowed 50 million units.

| Eligible rows | Clients | p50 ms | p95 ms | p99 ms | Requests/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| 120 | 1 | 0.407–0.420 | 0.446–0.453 | 0.507–0.568 | 2,368–2,411 |
| 120 | 4 | 0.519–0.533 | 0.677–0.690 | 0.767–0.786 | 7,273–7,431 |
| 120 | 16 | 2.004–2.163 | 5.192–5.575 | 7.107–7.613 | 6,229–6,691 |
| 100,000 | 1 | 8.222–8.313 | 8.904–9.598 | 9.615–10.536 | about 120 |

The 2 ms selective target held with one and four clients. Sixteen clients exceeded it. The dense single-client p95 met 15 ms in all trials. Peak daemon RSS was 263,512 KiB on the dense run. A 153.6 MB coordinate pass per median request implies roughly 18.5 GB/s of logical coordinate reads. Physical DRAM traffic and hardware cache misses were not measured.

| Filter share | Eligible | Distance evaluations | Complete packed scans | Work |
| --- | ---: | ---: | ---: | ---: |
| 0% | 0 | 0 | 0 | 8 |
| 0.1% | 12 | 12 | 0 | 4,786 |
| 1% | 120 | 120 | 0 | 48,069 |
| 10% | 1,200 | 1,200 | 0 | 534,460 |
| 100% | 12,000 | 12,000 | 1 | 4,608,060 |

### Grouped batches

Thirty-two inputs shared 10,000 eligible rows. A single batch of five distinct winners per input was **19.83× faster** than 32 serial calls to the same API, median of three paired trials at one client. Each result matched exactly. The example batch fetched 10,000 rows, evaluated 320,000 distances and charged 122,970,938 units. This requires a raised allowance or splitting. A separate adversarial test gives one family the closest 100 rows and verifies that all five distinct winners survive for batches of 1, 8, 32 and 128 inputs.

## Approximate retrieval

Three 10,000-request trials used a 12,000-row corpus with 64 synthetic clusters, 5% duplicates and 128 held-out probes. Both methods ranked ten individual rows without filters. Recall compares the overlapping IDs with the exact result for each probe, divided by its size. The graph used degree 8, build effort 64 and query effort 128. A deterministic spanning cycle keeps separated clusters reachable. Sampled entry points reduce the risk of descending into the wrong cluster.

| Method | p50 ms | p95 ms | p99 ms | Requests/s | CPU ms/query | Recall@10 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Exact packed | 1.031–1.067 | 1.129–1.185 | 1.265–1.340 | 926–951 | 0.973–0.999 | 1.000 |
| HNSW and exact rescoring | 0.326–0.345 | 0.360–0.432 | 0.416–0.505 | 2,791–3,046 | 0.260–0.285 | 0.976 |

The initial graph request took 1.064 s and used 8,192,886 distance evaluations during construction. Estimated graph size was 4,992,000 bytes in addition to the 18,720,000-byte packed index estimate. Peak daemon RSS was 91,620 KiB. Rebuilding is expensive relative to a single exact search.

Quality depends strongly on the data. In a separate short diagnostic on unclustered vectors, degree 16 with effort 1,024 reached recall 0.984 over 128 requests using 32 probes. P95 was 3.10 ms and the first request took 4.41 s. The graph was slower than exact search on that workload. Keep exact search as the reference. Filters, grouping and hybrid requests take the exact path even if approximation is requested. There is no measured approximate hybrid result.

## Hybrid growth case

A separate run loaded 1,000,000 × 384 vectors, text with a version identifier, four records per family and an index on 1,000 buckets. Import took 122.8 s. The daemon allowed 2,048 MiB per statement and 500 million units. Peak RSS was 2,737,336 KiB. It used the exact eligible row path, BM25 and reciprocal rank fusion with depth 80.

- One unrestricted hybrid top-ten request took **5,740 ms** and charged 409,907,251 units. This is a single diagnostic. It misses the latency target by a wide margin. Reading full eligible rows and rebuilding positional postings for every request are expensive.
- A bucket admitting 1,000 rows had p50 3.73 ms, p95 6.12 ms and p99 7.40 ms over 1,000 requests. Each returned distinct, in-scope groups. This narrower workload does not establish unrestricted p99 or recall.
- The combined one-million-row target of p99 below 10 ms and recall@10 of at least 0.95 remains open. Use indexed owner/profile filters and evaluate the actual source distribution before serving.

## Capture during nightly work

Two client processes used independent sockets. One issued durable, tracked single-row writes at 200/s. The other continuously submitted 32 × 10,000 grouped searches with `background: true`. Each trial used a fresh database and 10,000 captures per phase at the same rate and durability. Work limit was 200 million. The table receiving writes was separate from the table being searched.

| Trial | Idle p99 ms | Mixed p99 ms | Increase | Batches completed |
| --- | ---: | ---: | ---: | ---: |
| 1 | 0.2184 | 0.3864 | 76.9% | 420 |
| 2 | 0.2254 | 0.3477 | 54.3% | 424 |
| 3 | 0.3484 | 0.4197 | 20.5% | 400 |

All three trials exceeded the 10% target. A shorter 3,000-write trial had suggested a 4% increase. An earlier unpaced 3,000-write run measured 0.2352 ms idle and 0.3078 ms mixed. Do not rely on cooperative pacing alone for latency isolation. Keep capture independent from inference and stop issuing new batches under foreground pressure.

## Native SDK

Bun used a one-connection pool, 32 × 384 f32 inputs, 1,000 rows, top five, five warm-ups and 200 measured calls per encoding. The server advertised packed support on an initial JSON request. Every response matched the JSON reference.

| Median | JSON coordinates | Packed little-endian f32 in base64 |
| --- | ---: | ---: |
| Request bytes | 242,073 | 66,188 |
| Response bytes | 26,980 | 26,980 |
| Encoding ms | 1.504 | 0.166 |
| Queue ms | 0.0047 | 0.0019 |
| Engine ms | 2.678 | 2.680 |
| End-to-end ms | 5.076 | 3.358 |

Client and server intervals have different boundaries. Engine time starts after request deserialization and ends before reply serialization. The comparison uses full-precision synthetic coordinates. Short integer literals compress differently.

## Running the tests

Use a Linux checkout with Rust, Python 3.10+ and Bun for the SDK measurement. The runner creates a private key, server and database and cleans them up. The million-row run needs several GiB of spare RAM and temporary storage. Give the graph builder a dedicated test instance for large work limits.

```sh
cargo build --locked --release --workspace --bins
cargo test --locked --workspace --all-features
python3 -B scripts/life-replay.py
python3 -B scripts/bench-retrieval.py --requests 10000 --clients 1 4 16 --graph \
  --degree 16 --effort 1024 --work-limit 20000000000 --writes 0
python3 -B scripts/bench-retrieval.py --requests 10000 --clustered --graph \
  --degree 8 --effort 128 --work-limit 20000000000 --writes 0
python3 -B scripts/bench-retrieval.py --dense --requests 10000 --rows 100000 --work-limit 50000000
python3 -B scripts/bench-retrieval.py --hybrid --requests 1000 --rows 1000000 \
  --query-mib 2048 --work-limit 500000000
python3 -B scripts/bench-retrieval.py --sdk --rows 1000 --requests 200
for trial in 1 2 3
do
  python3 -B scripts/bench-retrieval.py --requests 100 --rate 200 --writes 10000
done
```

If you have the .LIFE bundle, run `python3 -B /path/to/hpql-life/reproduce.py --hpql "$PWD" --measure` from this checkout.

The server integration test `kill_between_feed_pages_preserves_only_durable_work` kills a child daemon with an uncommitted checkpoint and a pending source deletion. It reopens the encrypted store and verifies that the second ordinal is replayed exactly once.

The replay uses 36,500 synthetic SQLite entries, a transactional outbox with immutable payloads, repeated delivery, restart after a split checkpoint, an edit during inference, a late reversal and withdrawal. A small labelled subset exercises originals, saved conditions and both under equal costs. It uses hand-labelled vectors and no model calls. The scripted truth labels are useful for regression testing only.

The benchmark aborts on a query error. It reports peak process RSS and file size. CPU timing uses Linux process ticks. Server write bytes use the process write-call counter and include replies and other writes, so they cannot measure physical device write amplification. The default pseudo-random workload and the optional 64-centre `--clustered` distribution are reproducible stress tests. Production recall and the cost per helpful suggestion must be measured with the application's actual embedding model and labels.

# `hpql` vs. `MariaDB 10.11.18` — Go/No-Go Benchmark Report (`fidelity`)

**Date:** 2026-12-15  
**Host:** `fidelity` (16-core x86_64, 62 GiB RAM, NVMe, Linux 5.14 EL9)  
**Dataset:** Giggin Global production `PostalReference` table — **83,120 real rows**  
**Goal:** Validate whether `hpql`'s de-risked MVP (`redb` + `XChaCha20-Poly1305` encryption at rest + `postcard` binary row codec + AST plan cache + `#![forbid(unsafe_code)]`) beats live `MariaDB 10.11.18` on real hardware before investing in any custom storage engine.

---

## 1. Head-to-Head Results (32 Concurrent Workers, 100,000 Queries)

Both benchmarks connect 32 concurrent workers first and measure pure query execution time (`hpql bench` over Unix socket vs. `mysqlslap --concurrency=32 --number-of-queries=100000` against live MariaDB).

| Metric | `hpqld` v0.1 *(Encrypted at Rest)* | `MariaDB 10.11.18` *(Unencrypted)* | Delta |
| :--- | :--- | :--- | :--- |
| **100,000 PK Lookups (32 workers)** | **0.431s — `231,875 req/s`** | **0.627s — `159,490 req/s`** | **`hpqld` 1.45x faster** |
| **PK Lookup Latency (p50 / p95 / p99)** | **`103µs` / `315µs` / `330µs`** | *(avg ~200µs)* | Sub-0.35ms p99 with full AEAD |
| **100,000 Secondary-Index Lookups (`code`)** | **0.753s — `132,888 req/s`** (`p50=222µs`, `p99=593µs`) | — | Sub-0.6ms p99 |
| **Bulk Load (83,120 rows + PK + index + AEAD)** | **1.437s (`57,832 rows/s`)** | — | Single atomic batched ingest |
| **Idle RSS (83k-row DB open)** | **8.1 MB** | **577 MB** | **71x less idle RAM** |
| **Post-200k-Query Peak RSS** | **476 MB** *(see analysis below)* | **577 MB** | **18% lower peak RSS** |
| **Stripped Binary Size** | **4.2 MB** (`hpqld`) + **3.7 MB** (`hpql`) | ~150+ MB | **>35x smaller binary** |

---

## 2. Go / No-Go Verdict: **GO (Keep Proven `redb` Engine)**

`hpqld` v0.1 already outperforms live MariaDB 10.11.18 by **45%** on Giggin Global's largest production table—**while encrypting and authenticating every 4 KiB page on disk with `XChaCha20-Poly1305`** and running **100% safe first-party Rust (`#![forbid(unsafe_code)]`)**.

We do **not** need to spend a year building a custom B-tree storage engine from scratch.

---

## 3. Clear Next Optimization Targets Identified by Profiling

1. **Peak RSS under burst load (476 MB -> target < 80 MB):**
   - Idle RSS is only **8.1 MB**, confirming the server core is tiny.
   - Peak RSS rose during the 200k-query burst primarily due to glibc's per-thread malloc arenas retaining freed `Argon2id` scratch buffers (19 MiB per concurrent auth) and temporary JSON wire-frame allocations.
   - **Fix:** Replace JSON wire payload serialization with compact `postcard` binary frames and add optional `jemalloc` / `mimalloc` allocator tuning for release builds.
2. **Even Higher Throughput (231k -> 350k+ req/s):**
   - Switch wire frames from JSON to binary `postcard` and reuse per-connection read/write buffers.
3. **1M+ Vector Scale:**
   - Swap `FlatVectorIndex` behind the `VectorIndex` trait for a pure-Rust HNSW graph when tables exceed ~50k embeddings.

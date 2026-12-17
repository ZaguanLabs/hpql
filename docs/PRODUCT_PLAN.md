# `hpql` — Product Plan
**High Performance Query Language & Lean Relational + Vector CRUD Server**

> [!IMPORTANT]
> **Core Thesis:** 90% of modern web & AI applications only need structured schemas, indexed CRUD, joins/nested relational fetches, foreign keys, native vector search, and short ACID transactions—yet pay 100% of the CPU, memory, and operational tax of MariaDB/Postgres *plus* a separate vector database. **`hpql`** is a secure, Rust-native database server built exclusively for that 90%, designed to handle **thousands of concurrent requests per second over millions of rows** at a fraction of the RAM and CPU footprint.

---

## 1. Strategic Approach: De-Risked MVP First

Writing a crash-safe, concurrent database storage engine from scratch is a multi-year risk—it could be a breakthrough or a massive sunk cost. **`hpql` eliminates that gamble with a two-stage architecture:**

1. **Stage 1 — Proven-Engine MVP (Fast Validation):**
   - Isolate storage behind clean Rust traits (`StorageEngine`, `VectorIndex`).
   - Power the MVP with battle-tested, pure-Rust libraries: **`redb`** (ACID copy-on-write B-tree, zero C/C++ deps, custom `StorageBackend` hook for encryption at rest) for relational tables/indexes, paired with a pure-Rust HNSW vector index.
   - Focus engineering effort where `hpql` wins: the **language**, **deterministic planner**, **nested/join executor**, **binary wire protocol**, **security**, **MariaDB migration tool**, and **Next.js/PHP/Python SDKs**.
2. **Stage 2 — Real-World Go / No-Go Benchmark Gate (Customer #0):**
   - Migrate **Customer #0** (your live MariaDB production project, millions of rows) onto your actual server hardware and benchmark `hpql` head-to-head against MariaDB.
   - **If the MVP already beats MariaDB decisively on CPU, RAM, and latency:** ship it and avoid unnecessary storage-engine R&D.
   - **If profiling proves the embedded engine is the bottleneck:** swap in a custom storage backend behind the *exact same* `StorageEngine` trait—zero breaking changes to queries, wire protocol, or clients.

---

## 2. Customer #0 Audit: Giggin Global (`fidelity`)

An empirical audit of **Giggin Global** (Next.js + Prisma + MariaDB 10.11.18) on `fidelity` (16-core x86_64, 62 GiB RAM, NVMe) directly validates the `hpql` thesis:

| Live Metric (`fidelity` / Giggin) | Observed Value | Implication for `hpql` |
| :--- | :--- | :--- |
| **Schema Scale** | **204 tables**, **847 indexes**, **295 foreign keys** | Foreign keys, composite indexes, and multi-level nested queries are core Day-1 requirements. |
| **Legacy DB Bloat Used** | **0 triggers, 0 stored routines, 0 views** | 100% of MariaDB's 30-year procedural/view/trigger engine is completely unused. |
| **Workload Mix (~48 days)** | **97.4% reads** (573M `SELECT`s vs 15.4M writes; ~200 q/s avg) | Read-heavy MVCC (`redb` concurrent zero-blocking readers in MVP) is an ideal match. |
| **Current Footprint** | ~79 MB data+indexes on disk, yet `mariadbd` uses **406 MB RSS** (72 active / 155 max conns) | Massive opportunity to slash RSS & CPU overhead on a single server as Giggin scales to tens of thousands of users. |
| **Data Types Used** | Only 10 logical types (`varchar`/`text`/`char`, `datetime`, `date`, `int`, `bigint`, `tinyint`/bool, `double`, `decimal`, `enum`, `json`, `varbinary`) | A tiny, strict type system covers 100% of Giggin's 204 tables with zero loss. |
| **Real App Query Primitives** | Heavy Prisma `include`/`select` nesting, interactive `$transaction`, `SELECT ... FOR UPDATE`, `GROUP BY` + `COUNT`/`AVG` | Confirmed must-haves: **interactive stateful transactions**, **`FOR UPDATE` row locking**, **`AVG` + indexed `GROUP BY`**, and **`hpql import prisma`** alongside `hpql import mariadb`. |

> [!TIP]
> **Growth Target:** Giggin aims to grow to **tens of thousands of users** on a single `fidelity`-class server. Because `IdentitySession`, `IdentityOAuthAccessToken`, and audit/event tables grow linearly with user activity, `hpql`'s native `TTL`, bounded cache, async connection multiplexing, and 97%-read-optimized B-tree will let `fidelity` absorb 10x–50x traffic growth with headroom to spare.

### Where `hpql` Fits
| Dimension | MariaDB / Postgres (+ Vector DB) | SQLite | `hpql` |
| :--- | :--- | :--- | :--- |
| **Binaries** | Heavy server + extensions/sidecars | Embedded library | **2 lean Rust binaries**: `hpqld` (server) + `hpql` (CLI) |
| **Idle Memory** | 100 MB – GBs (`mariadbd`: 406 MB on `fidelity`) | ~2 MB | **< 20 MB** (strictly bounded cache) |
| **Query Model** | Full SQL + heavy optimizer | Full SQL | **Deterministic, index-first HPQL (CRUD + Joins + Nested + Vector)** |
| **Databases & Auth** | Multi-DB + `CREATE USER` / `GRANT` | File-level only | **MariaDB-style Multi-DB + `CREATE USER` / `GRANT`** |
| **Security** | C/C++ codebase, optional/complex encryption | External extensions | **`#![forbid(unsafe_code)]`, native Encryption at Rest, TLS 1.3, Unix sockets** |
| **Concurrency** | Heavyweight connections | Single-writer lock | **Async multiplexed (10k+ conns)** |

---

## 3. Security Architecture (First-Class, Non-Negotiable)

Security is built into the foundation, not bolted on later:

1. **100% Safe First-Party Rust:**
   - Workspace-wide `[workspace.lints.rust] unsafe_code = "forbid"` (`#![forbid(unsafe_code)]`) across **every `hpql-*` crate**.
   - Third-party crates are strictly audited in CI via `cargo-deny` and `cargo-audit` (preferring pure-Rust, audited crates like `rustls`, `argon2`, `aes-gcm`/`chacha20poly1305`).
2. **Encryption at Rest (Native):**
   - Authenticated page-level encryption (**AES-256-GCM** or **XChaCha20-Poly1305** via audited RustCrypto crates) wrapping the storage backend (e.g., via `redb`'s `StorageBackend` trait) and WAL/vector files.
   - Unique per-page nonce/IV + tamper detection (authenticated tag verification on every read).
   - Master key supplied via environment variable, protected keyfile, or KMS hook—never stored alongside data files. Key rotation supported via envelope encryption (KEK/DEK).
3. **Flexible, Safe Networking:**
   - **Unix Domain Sockets:** First-class support (e.g., `/run/hpqld/hpql.sock` with strict `0600`/`0660` permissions) for zero-TCP-overhead local apps.
   - **Secure TCP (TLS 1.3):** Pure-Rust `rustls` (no OpenSSL C dependencies), with optional mutual TLS (mTLS).
   - **Non-Secure TCP (Opt-In):** Supported for trusted private networks, containers, or localhost benchmarks—explicitly enabled via config (`allow_insecure_tcp = true`) and bound to `127.0.0.1` by default to prevent accidental public exposure.
4. **MariaDB-Style Users, Databases & Privileges:**
   - Familiar multi-database model inside a single `hpqld` server (`CREATE DATABASE`, `DROP DATABASE`, `USE`).
   - Familiar user & permission management (`CREATE USER`, `ALTER USER`, `DROP USER`, `GRANT`, `REVOKE`) with `Argon2id` password hashing, constant-time verification, per-database/per-table scopes, and optional host/CIDR restrictions.
5. **Injection-Proof Protocol:**
   - Native `$param` bindings over the binary wire protocol make query injection structurally impossible.

---

## 4. The `hpql` Language

`hpql` combines MariaDB's familiar database/user ergonomics with a strict, index-first query syntax supporting **CRUD, multi-level nested queries, indexed joins, and native vector search**.

### Databases & Users (MariaDB-Inspired)
```hpql
CREATE DATABASE myapp;

CREATE USER 'app_user'@'10.0.0.%' IDENTIFIED BY 'strong-secret-password';
GRANT READ, WRITE ON myapp.* TO 'app_user'@'10.0.0.%';
GRANT READ ON myapp.products TO 'readonly'@'localhost';
```

### Schema Definition (Relational + Native Vector)
Strict types, non-null by default (`?` for nullable), built-in `uuid7`, exact `decimal`, UTC-only `timestamp`, foreign keys, composite indexes, TTLs, and native `vec<f32, N>`:

```hpql
USE myapp;

TABLE users {
  id         uuid7 PRIMARY KEY,
  email      str UNIQUE,
  name       str,
  bio        str?,
  role       enum('member', 'admin') DEFAULT 'member',
  created_at timestamp DEFAULT now()
}

TABLE products {
  id          uuid7 PRIMARY KEY,
  category_id uuid7 REFERENCES categories(id) ON DELETE RESTRICT,
  name        str,
  price_cents i64 CHECK (price_cents >= 0),
  in_stock    bool DEFAULT true,
  embedding   vec<f32, 1536>,               -- native vector column

  INDEX idx_category (category_id, in_stock),
  VECTOR INDEX idx_embedding (embedding) USING HNSW METRIC cosine
}

TABLE orders {
  id          uuid7 PRIMARY KEY,
  user_id     uuid7 REFERENCES users(id) ON DELETE CASCADE,
  status      enum('pending', 'paid', 'refunded'),
  total_cents i64,
  created_at  timestamp DEFAULT now(),

  INDEX idx_user_recent (user_id, created_at DESC),
  INDEX idx_status (status)
}

TABLE sessions {
  token      bytes PRIMARY KEY,
  user_id    uuid7 REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamp,

  TTL expires_at
}
```

### Nested Queries, Indexed Joins & Hybrid Vector Search
```hpql
-- 1. Multi-level nested relational query (FK-guided, single round-trip, zero parent duplication)
GET users
  WHERE email = $email
  SELECT id, name, role,
    orders(WHERE status = 'paid' ORDER BY created_at DESC LIMIT 10) {
      id, total_cents, created_at,
      order_items {
        qty, unit_cents,
        product { id, name, price_cents }
      }
    }
  LIMIT 1;

-- 2. Explicit indexed JOIN (flat rows, INNER JOIN and LEFT JOIN)
GET orders o
  INNER JOIN users u ON o.user_id = u.id
  LEFT JOIN shipments s ON s.order_id = o.id
  WHERE o.status = 'paid' AND o.created_at >= $since
  ORDER BY o.created_at DESC
  AFTER $cursor
  LIMIT 50
  SELECT o.id, o.total_cents, u.name, s.tracking_code;

-- 3. Hybrid Vector + Relational Search (filtered ANN + nested FK fetch in one query!)
GET products
  WHERE category_id = $cat_id AND in_stock = true
  NEAR(embedding, $query_vec, LIMIT 10)
  SELECT id, name, price_cents, _distance,
    category { id, name };

-- 4. Guarded upsert / atomic update
PUT users { email: $email, name: $name }
  ON CONFLICT (email) UPDATE { name: $name }
  RETURN id, created_at;
```

---

## 5. Core Deliverables: Two Lean Binaries

1. **`hpqld` (Server Daemon)**
   - Single stripped Rust binary (`< 15 MB`).
   - Manages multiple logical databases, users/privileges, encryption-at-rest keys, Unix socket + TLS 1.3 + opt-in plaintext TCP listeners, and async connection multiplexing.
2. **`hpql` (Client CLI Tool)**
   - Interactive REPL (`hpql -u app_user -p -d myapp` or `--socket /run/hpqld/hpql.sock`).
   - `hpql query` / `hpql explain`, `hpql migrate`, `hpql import mariadb`, `hpql backup` / `hpql restore`, `hpql codegen`, and `hpql bench`.

---

## 6. Essential Features vs. Explicit Non-Goals

### Included (High-Value, Zero-Bloat)
- **CRUD, Nested Queries & Indexed Joins** (`INNER`/`LEFT JOIN`, multi-level FK nesting, `WHERE EXISTS`).
- **Native Vector DB** (`vec<f32, N>` / quantized `vec<f16, N>`, HNSW index with `cosine`/`l2`/`dot`, hybrid relational pre/post-filtering).
- **MariaDB-Style Databases & Users** (`CREATE DATABASE`, `CREATE USER`, `GRANT`/`REVOKE`).
- **ACID Interactive Transactions & Row Locking** (Snapshot Isolation, stateful `BEGIN` / `COMMIT` / `ROLLBACK` for multi-step app transactions, and `FOR UPDATE` row locking for marketplace/finance invariants).
- **MariaDB & Prisma Migration Tools** (`hpql import mariadb` + `hpql import prisma` — schema translation, parallel bulk ingest, `--verify` checker).
- **Cursor Pagination** (`AFTER $cursor` currently searches the ordered results for the previous primary key. See [query plans](QUERY_PLANS.md) for costs and limits).
- **Native Row `TTL`** (replaces manual cleanup cron jobs for sessions, OAuth tokens, OTPs, rate limits).
- **No-Silent-Scan Guardrail** (rejects unindexed scans by default unless `SCAN` is explicit).
- **Essential Aggregations** (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`, `EXISTS`, hash-based `GROUP BY`).
- **Online Migrations & Hot Backups** (encrypted snapshots).

### Explicit Non-Goals (The Bloat We Cut)
- **No SQL wire-protocol compatibility** (no MySQL/Postgres protocol emulation overhead).
- **No stored procedures, triggers, or server-side UDFs.**
- **No OLAP analytics engine** (no window functions, recursive CTEs, materialized views, or unindexed ad-hoc joins).
- **No GIS/spatial or XML engines.**
- **No multi-master distributed consensus in v1** (vertical scaling + optional async read replicas later).

---

## 7. MariaDB Migration Pipeline (`hpql import mariadb`)

1. **Schema Introspection & Translation:** Reads live MariaDB (or `.sql` dump), maps types (`INT`/`BIGINT`, `VARCHAR`/`TEXT`, `TINYINT(1)` -> `bool`, `DECIMAL`, `DATETIME`, `ENUM`, `JSON`, `BLOB`), preserves PKs, indexes, and FKs, and prints a clear report of any unsupported constructs (triggers/views/stored procs).
2. **Parallel Bulk Ingest:** Streams millions of rows in chunked transactions directly into `hpqld` (or offline database files) with deferred secondary/vector index builds for maximum speed.
3. **Verification & Delta Sync:** `--verify` checks row counts, FK integrity, and sample checksums against MariaDB; supports incremental catch-up sync for minimal cutover downtime on your live site.

---

## 8. Ecosystem: Framework Connectors & AI Agent Skill

1. **TypeScript / JavaScript + Next.js & React (Priority #1):**
   - `@hpql/client` (binary protocol over Unix socket, TLS, or plaintext TCP) + `@hpql/next` (App Router / Server Components / Server Actions singleton pooling & cache-tag helpers) + `hpql codegen ts` (end-to-end TypeScript types for tables, nested queries, and vector results).
2. **PHP (Priority #2):**
   - `hpql/php-client` (Composer package with persistent connections & prepared query caching; Laravel/Symfony adapters) + optional Rust PHP extension (`ext-hpql`) for peak throughput.
3. **Python (Priority #3):**
   - `hpql` PyPI package (sync + `asyncio`, Pydantic/dataclass support, optional PyO3 binary codec).
4. **Rust (`hpql-client`) & Go (`hpql-go`).**
5. **Official `hpql` AI Agent Skill (`SKILL.md`):**
   - Teaches AI coding agents the complete `hpql` grammar, index-first rules, nested/join/vector query idioms, MariaDB migration workflow, and Next.js/PHP/Python SDKs—removing the learning-curve barrier from Day 1.

---

## 9. System Architecture (Rust, `#![forbid(unsafe_code)]`)

```mermaid
flowchart TD
    Clients["SDKs (Next.js/TS, PHP, Python, Rust)"] -->|Unix Socket / TLS 1.3 / Opt-In TCP| Net["hpql-wire (Async Multiplexer)"]
    CLI["hpql CLI (REPL, Migrate, Import, Bench)"] -->|Binary Protocol| Net
    MariaDB[("Live MariaDB")] -->|hpql import mariadb| CLI
    Net --> Auth["MariaDB-Style Auth & RBAC (Argon2id)"]
    Auth --> Cache["Prepared Plan Cache"]
    Cache -->|Miss| Parser["hpql-lang (Zero-Copy Lexer & Parser)"]
    Parser --> Planner["Deterministic Planner (Index, Join, Vector & FK)"]
    Cache -->|Hit| Exec["hpql-engine (Executor, Nested/Join, Vector, TX)"]
    Planner --> Exec
    Exec --> StorageTrait["StorageEngine Trait (MVP: redb | Future: Custom)"]
    Exec --> VecTrait["VectorIndex Trait (MVP: Pure-Rust HNSW)"]
    StorageTrait --> Enc["Encrypted Page Backend (AES-256-GCM / XChaCha20)"]
    VecTrait --> Enc
    Enc --> Disk[("Encrypted On-Disk Files")]
```

### Cargo Workspace Layout
- `hpql-core` — Types (including `vec<f32, N>`), binary value codec, schema AST, errors.
- `hpql-crypto` — Authenticated page encryption at rest (AEAD), KEK/DEK key management, `Argon2id` auth helpers.
- `hpql-lang` — Lexer, parser, AST, formatter, `EXPLAIN`.
- `hpql-storage` — `StorageEngine` & `VectorIndex` traits + MVP `redb` (with encrypted `StorageBackend`) & HNSW adapters.
- `hpql-engine` — Deterministic planner, executor (CRUD, joins, nested fetches, hybrid vector search), multi-DB catalog, RBAC, FK enforcer, TTL sweeper.
- `hpql-wire` — Binary wire protocol, Unix sockets, `rustls` TLS 1.3, opt-in plaintext TCP, async multiplexer.
- `hpql-server` — `hpqld` daemon binary.
- `hpql-cli` — `hpql` client binary.
- `hpql-client` — Official Rust async client.

---

## 10. Performance Targets & Go/No-Go Benchmark Gate

Measured on your production server hardware against MariaDB on millions of rows and thousands of concurrent req/sec:

| Metric | Target |
| :--- | :--- |
| **Binaries (`hpqld` + `hpql`)** | `< 15 MB` each (stripped release) |
| **Idle Memory (RSS)** | `< 20 MB` |
| **10,000 Idle Connections** | `< 50 MB` additional RAM |
| **Indexed Point Lookup (10M rows, p99)** | `< 0.5 ms` (Unix socket / localhost) |
| **2-Level Nested / Indexed Join (10M rows, p99)** | `< 2.0 ms` |
| **Hybrid Vector Search (1M vectors, top-10, p99)** | `< 10 ms` |
| **CPU & RAM vs. MariaDB (Customer #0 Workload)** | **>= 3x lower CPU & >= 3x lower RAM** at equal or higher throughput |

---

## 11. Phased Roadmap

### Phase 0 — Spec & Safe Workspace (Weeks 1–2)
- ~~Audit Customer #0's MariaDB schema & top queries~~ **(Completed on `fidelity` / Giggin Global)**.
- Finalize `hpql` grammar (CRUD, joins, nested queries, `FOR UPDATE`, `GROUP BY`/`AVG`, vector search, databases/users) and binary wire protocol spec.
- Scaffold Cargo workspace with `#![forbid(unsafe_code)]`, `cargo-deny`, and `hpqld` + `hpql` binary shells.

### Phase 1 — MVP Core Engine (Proven Crates + Encryption at Rest) (Weeks 3–8)
- Implement `hpql-crypto` (encrypted page `StorageBackend`) + `StorageEngine` on `redb` + `VectorIndex` (pure-Rust HNSW).
- Implement `hpql-lang` parser + deterministic planner (index enforcement, joins, nested fetches, vector `NEAR`).
- Implement multi-DB catalog, MariaDB-style `CREATE USER`/`GRANT`, FKs, CRUD, cursor pagination, and ACID transactions.
- Ship working `hpql` CLI (embedded/local mode + `EXPLAIN` + `bench`).

### Phase 2 — `hpqld` Server, MariaDB Importer & Go/No-Go Benchmark (Weeks 9–14)
- Build `hpql-wire` + `hpqld` daemon (Unix sockets, TLS 1.3 via `rustls`, opt-in insecure TCP, async multiplexing).
- Build `hpql import mariadb` (schema converter, parallel bulk loader, `--verify`).
- **GO / NO-GO GATE:** Load Customer #0's millions-of-rows dataset on your real server and benchmark against MariaDB. Decide whether `redb` + HNSW meets targets or if a custom storage engine is warranted later.

### Phase 3 — Next.js / React SDK & Production Cutover (Weeks 15–20)
- Ship `@hpql/client`, `@hpql/next`, and `hpql codegen ts`.
- Add native row `TTL`, online migrations (`hpql migrate`), and encrypted hot backups (`hpql backup`).
- Cut over Customer #0 from MariaDB to `hpql`.

### Phase 4 — Multi-Language Ecosystem, AI Skill & Scale (Weeks 21+)
- Ship **PHP** (`hpql/php-client` + optional Rust extension) and **Python** (`hpql` PyPI) SDKs.
- Publish the official **`hpql` AI Agent Skill (`SKILL.md`)**.
- Optional custom storage backend (only if Phase 2/3 profiling justifies it) and async read replicas.

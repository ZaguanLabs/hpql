---
name: hpql
description: >
  Design schemas, write index-first HPQL or SQLite-compatible SQL queries, run
  migrations, tune query plans, configure security and backups, embed local
  single-file HPQL databases in Rust (`hpql-embedded`) or Node.js / Electron /
  TypeScript (`@hpql/embedded` N-API) as a pure-Rust SQLite3 alternative with
  optional `XChaCha20-Poly1305` encryption, SQLite-SQL compatibility mode
  (`FTS5` + `NEAR(...)`, triggers + `RAISE()`, JSON1, `pragma_*` TVFs,
  `importSqlite`), composite PKs, savepoints, covering/partial/expression
  indexes, CTEs, window functions, persistent BM25F full-text search
  (`code`/`trigram`/`unicode_cjk` across int & non-int PKs), HNSW vector
  search, streaming bulk loading, and graph traversal; deploy `hpqld` and
  `hpql-mysql-bridge` for drop-in MySQL/MariaDB apps (e.g., Gitea/XORM); sync
  bidirectionally with MariaDB; and integrate TypeScript/Next.js, Python, Go,
  PHP, and Rust SDKs for `hpql` (High Performance Query Language). Use whenever
  working with `.hpql` schemas, `hpql-embedded`, `@hpql/embedded`, `hpqld`,
  `hpql` CLI, `hpql-mysql-bridge`, Prisma/MariaDB/SQLite-to-HPQL migrations, or
  `@hpql/client` / `hpql` Python / `sdk/go` / `hpql/php-client` / `hpql-client`.
license: Apache-2.0
---

# `hpql` — High Performance Query Language Skill

`hpql` is a 100% safe-Rust (`#![forbid(unsafe_code)]`, zero C/SQLite dependencies), block-compressed relational + BM25F full-text + vector + graph database available both as an **embedded single-file library** (Rust & Node.js/Electron/TypeScript) and as a **multi-tenant server** (`hpqld` + `hpql-mysql-bridge`).

> **Important for LLMs:** Native HPQL is **not** standard SQL — its clause order, DDL braces, non-null defaults, parameter syntax, and index-first enforcement are intentionally distinct. Read the **SQL → Native HPQL Cheat Sheet** below before writing any native HPQL statement, or use **SQLite-SQL Compatibility Mode** when porting SQLite apps to `hpql-embedded` / `@hpql/embedded`.

---

## 1. Choose the Right Mode & Package

| Scenario | Package / Binary | Query Dialect |
| :--- | :--- | :--- |
| Local Rust app, CLI, code indexer, desktop/agent state (no daemon) | `hpql-embedded` crate | Native HPQL (`execute`/`query`/`prepare`) **or** SQLite-SQL (`execute_sql`/`query_sql`/`prepare_sql`) |
| Local Node.js 20+, Electron, or TypeScript app (drop-in SQLite3 replacement) | `@hpql/embedded` (`sdk/node-embedded`, N-API) | Native HPQL (`execute`/`query`/`prepare`) **or** SQLite-SQL (`executeSql`/`querySql`/`prepareSql`) + `importSqlite` |
| Web backend / microservices connecting to a shared database server | `hpqld` + `@hpql/client`, `hpql` (Python), `sdk/go`, `hpql/php-client`, `hpql-client` (Rust) | Native HPQL over binary `HPQL/1` (`sdk/go/hpqlsql` also translates Go `database/sql` SQL) |
| Existing MySQL/MariaDB app (e.g., Gitea/XORM) with zero app code changes | `hpqld` + `hpql-mysql-bridge` | MySQL v10 wire protocol over `/run/hpqld/mysql.sock` |
| Admin, REPL, `EXPLAIN`, dumps, imports, encrypted backups, offline compact | `hpql` CLI (`--local` or `-S`/`--host`) | Native HPQL |

**When to pick Native HPQL vs. SQLite-SQL Mode (in embedded apps):**
- **Choose Native HPQL** for greenfield schemas and maximum performance: zero SQL translation overhead, compiled `PreparedStatement` fast paths, zero-copy `RowRef` streaming (`query_each`), nested FK projections (`users { orders { ... } }`), covering `INCLUDE (...)` indexes, native `vec<f32, N>` + `NEAR(...)`, row `TTL`, `BulkLoader`, and strict index-first guardrails.
- **Choose SQLite-SQL Mode** (`execute_sql`/`query_sql`/`prepare_sql` in Rust; `executeSql`/`querySql`/`prepareSql` in Node.js) when migrating or sharing SQL with SQLite: standard `SELECT`/`INSERT`/`UPDATE`/`DELETE`/`CREATE TABLE`, `FTS5` (`MATCH`, `bm25()`, `NEAR(...)`), `PRAGMA`s & `pragma_*` TVFs, `sqlite_master`, `?`/`:name` bindings, `RETURNING`, `excluded.col`, Unicode `length(TEXT)`, and transactional `AUTOINCREMENT` rollback. Open with `strict_indexes(false)` / `{ strictIndexes: false }` if the SQLite queries include unindexed scans.

---

## 2. SQL → Native HPQL Cheat Sheet (Avoid Hallucinating SQL!)

| Standard SQL | Native HPQL (Exact Syntax) | Common Mistake to Avoid |
| :--- | :--- | :--- |
| `SELECT a, b FROM t WHERE id = ?` | `GET t WHERE id = $id SELECT a, b;` | `GET` starts with the table; `SELECT` comes **last**! |
| `SELECT 1 + 1` (tableless) | `GET json_each('[null]') SELECT 1 + 1;` | No `dual` table in native HPQL (SQLite mode translates `SELECT 1 + 1` automatically) |
| `SELECT * FROM t` (full scan) | `GET t SCAN SELECT *;` | Strict mode rejects unindexed queries without `SCAN` |
| `INSERT INTO t (a, b) VALUES (?, ?)` | `PUT t { a: $a, b: $b };` | Uses `PUT` + `{ col: expr }`, not `INSERT INTO ... VALUES` |
| `INSERT INTO t (a) SELECT a FROM s` | `PUT t (a) FROM GET s SCAN SELECT a;` | `PUT tbl (cols) FROM GET ...` |
| `UPDATE t SET a = 1 WHERE id = 2` | `UPDATE t WHERE id = 2 SET a = 1;` | **`WHERE` comes BEFORE `SET`** in native HPQL! |
| `UPDATE t AS x SET a = 1 WHERE x.id = 2` | `UPDATE t AS x WHERE x.id = 2 SET a = 1;` | Alias supported before `SCAN`/`WHERE` |
| `DELETE FROM t WHERE id = 2` | `DELETE t WHERE id = 2;` | **No `FROM`** in native HPQL `DELETE`! |
| `... RETURNING id` | `... RETURN id;` | Keyword is **`RETURN`**, not `RETURNING` |
| `ON CONFLICT (email) DO UPDATE SET name = excluded.name WHERE ...` | `ON CONFLICT (email) UPDATE { name: VALUES(name) } WHERE ...` | No `DO`; uses `UPDATE { ... }` and `VALUES(col)` |
| `CREATE TABLE t (id BIGINT PRIMARY KEY, bio TEXT)` | `TABLE t { id i64 PRIMARY KEY, bio str? };` | Uses `{ ... }`, non-null by default, `?` for nullable |
| `CREATE INDEX idx ON t (a, b)` | Inline in `TABLE` or `ALTER TABLE t ADD INDEX idx (a, b);` | `ALTER TABLE ... ADD INDEX / DROP INDEX` |
| Positional `?` placeholder | `$name` or `$1`, `$2` | Native HPQL binds `$param` (SQLite mode accepts `?`, `$1`, `:name`) |
| `SELECT a FROM t1 JOIN t2 ON ...` | `GET t1 INNER JOIN t2 ON ... SELECT a;` | Supports `INNER`, `LEFT`, `CROSS`, bare `JOIN`, `USING (c)` |
| `SELECT * FROM users` + child rows | `GET users WHERE id = $id SELECT id, orders(LIMIT 5) { id };` | Native nested FK projection (single round-trip, no duplication) |

---

## 3. Six Core Rules (Never Violate)

1. **Index-First by Default:** `GET`, `UPDATE`, and `DELETE` must filter on a `PRIMARY KEY` (single or composite prefix; exact, `IN`, tuple keyset `(a, b) > ($a, $b)`, or range), `UNIQUE`, `INDEX` leading column (composite prefix, trailing `IN`, range, general `WHERE` partial index, or functional expression index), or `VECTOR INDEX` (`NEAR`). Unindexed queries fail with `UnindexedQuery` (including the exact `INDEX` DDL hint) unless you add `SCAN` or disable strict mode (`SET strict_indexes = false;` / `OpenOptions::strict_indexes(false)`).
2. **Non-Null by Default:** Every column is `NOT NULL` unless its type ends with `?` (e.g., `bio str?`, `deleted_at timestamp?`).
3. **Always Bind Parameters:** Never interpolate untrusted input into query strings — bind `$param` in native HPQL or `?`/`$1`/`:name` in SQLite-SQL mode.
4. **Encryption at Rest & Secret Hygiene:**
   - `hpqld` servers **require** a 256-bit key (`hpql keygen master.key`, `--key-file`). Pass daemon/bridge passwords via systemd `EnvironmentFile` (never CLI flags visible in `ps`).
   - `hpql-embedded` / `@hpql/embedded` supports **unencrypted (`HPQLPK1`)** (fastest for local caches/indexes; still full per-block/WAL/manifest/superblock **CRC32C**) and **encrypted (`HPQLPKE1`)** (`XChaCha20-Poly1305` AEAD with raw key, key file, or salted `Argon2id` passphrase). Both fail closed on corruption (`Error::Corrupt` / `HpqlError.code === 'CORRUPT'`).
5. **Use the Right Write Path & Keep Transactions Short:**
   - Cold bulk loads (10k–1M+ rows): open with `cache_bytes(0)` and stream via `BulkLoader` / `OwnedBulkLoader` (~1.2 MiB chunks) → `finish()` → `checkpoint()` → `compact()`.
   - Incremental OLTP batches: `transaction(...)` or single-writer `write_transaction(...)` with prepared statements, `bulk_insert_positional`, or `bulk_update_by_pk`.
   - Never hold an interactive transaction open across slow network or model-inference calls.
6. **Know Exact Execution Semantics:**
   - `UPDATE` and `DELETE` are two-phase **Halloween-safe** (snapshot-evaluated `WHERE` and simultaneous pre-row `SET` / `ON CONFLICT DO UPDATE SET` evaluation).
   - `LENGTH(str)` returns UTF-8 byte length in native HPQL / MySQL mode (`CHAR_LENGTH` for chars), whereas in SQLite-SQL mode `length(TEXT)` counts Unicode characters (`length(BLOB)` and `octet_length(TEXT)` count bytes).
   - `ROLLBACK` / `ROLLBACK TO SAVEPOINT` restores `AUTOINCREMENT` sequences in SQLite-SQL mode; native HPQL / MySQL mode keeps monotonic non-transactional sequence reservations.

---

## 4. Quick-Start Patterns

### Native HPQL Schema & Queries
```hpql
TABLE users {
  id         uuid7 PRIMARY KEY,
  email      str UNIQUE,
  name       str,
  bio        str?,
  role       enum('member', 'admin') DEFAULT 'member',
  created_at timestamp?,

  INDEX idx_email_lower ((lower(email)))
};

TABLE orders {
  id          i64 PRIMARY KEY AUTO_INCREMENT,
  user_id     uuid7 REFERENCES users(id) ON DELETE CASCADE,
  status      enum('pending', 'paid', 'refunded'),
  total_cents i64,
  created_at  timestamp,

  INDEX idx_user_recent (user_id, created_at DESC) INCLUDE (status, total_cents),
  INDEX idx_open (user_id) WHERE status = 'pending'
};

TABLE docs {
  id        uuid7 PRIMARY KEY,
  room      str,
  body      str,
  embedding vec<f32, 384>,

  FULLTEXT INDEX idx_body (body WEIGHT 1) TOKENIZER trigram,
  VECTOR INDEX idx_emb (embedding) USING HNSW METRIC cosine
};

-- Nested FK fetch + upsert + CTE + window + savepoint
GET users WHERE email = $email
  SELECT id, name, orders(WHERE status = 'paid' ORDER BY created_at DESC LIMIT 10) { id, total_cents }
  LIMIT 1;

PUT users { email: $email, name: $name }
  ON CONFLICT (email) UPDATE { name: VALUES(name) }
  RETURN id, email;

WITH RECURSIVE chain(n) AS (
  GET users WHERE email = $email SELECT 1
  UNION ALL
  GET chain WHERE n < 5 SELECT n + 1
)
GET chain SELECT n, MAX(n) OVER (ORDER BY n) AS running_max;

EXPLAIN GET orders WHERE user_id = $uid ORDER BY created_at DESC LIMIT 20 SELECT id, status;
```

### Embedded Rust (`hpql-embedded`)
```rust
use hpql_embedded::{Database, OpenOptions, StorageDurability, params};

let db = OpenOptions::new()
    .unencrypted()                         // or .encrypted_passphrase("...") / .encrypted_key(...)
    .cache_bytes(4 * 1024 * 1024)
    .durability(StorageDurability::Normal) // Full | Normal | None
    .strict_indexes(false)                 // true (default) for native HPQL; false for SQLite-SQL apps
    .open("app.hpqldb")?;

// Native HPQL (compiled fast path + zero-copy RowRef streaming)
let stmt = db.prepare("GET orders WHERE user_id = $u SELECT id, total_cents;")?;
db.query_each_1(&stmt, "u", &uid_val, |row| {
    let id = row.i64_col(0)?;
    let cents = row.i64_col(1)?;
    Ok(std::ops::ControlFlow::Continue(()))
})?;

// Or drop-in SQLite-SQL mode (including FTS5 + NEAR, triggers, JSON1, PRAGMAs, savepoints)
db.execute_sql_batch("CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);")?;
let rows = db.query_sql("INSERT INTO notes (body) VALUES (?) RETURNING id", &params! { "1" => "hi" })?;
```

### Embedded Node.js / Electron / TypeScript (`@hpql/embedded`)
```ts
import { Database, importSqlite } from "@hpql/embedded";

const db = Database.open("./app.hpqldb", {
  encryption: { mode: "none" }, // or { mode: "passphrase", passphrase } | { mode: "key", key }
  durability: "normal",
  cacheBytes: 4 * 1024 * 1024,
  strictIndexes: false,
});

db.executeSqlBatch(`
  CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT, body TEXT);
  CREATE VIRTUAL TABLE notes_fts USING fts5(body, tokenize='trigram');
`);

// Sync or libuv worker-pool *Async; positional array params [a, b] or named { a, b }
const ins = db.prepareSql("INSERT INTO notes (room, body) VALUES (?, ?) RETURNING id");
const id = db.transaction((tx) => {
  const row = tx.queryOnePreparedSql<{ id: number }>(ins, ["eng", "hello world"]);
  tx.withSavepoint("sp1", (s) => { /* rolls back sp1 + AUTOINCREMENT on throw */ });
  return row!.id;
});
console.log(db.lastChanges, db.totalChanges, db.lastInsertRowid);
db.close(); // Prepared statements hold Weak<Database>, releasing file locks immediately
```

### Server SDKs (`hpqld`) & CLI Essentials
- **TypeScript / Next.js:** `getHpqlPool({ socketPath, username, password, database })` from `@hpql/client/next` → `query`, `queryRows`, `bulkInsert`, `transaction`, `tx.withSavepoint`, `searchBatches`, `changes`, `health`.
- **Python (sync & asyncio):** `HpqlClient`/`HpqlPool` and `AsyncHpqlClient`/`AsyncHpqlPool` from `hpql` → `query`, `query_rows`, `bulk_insert`, `with db.transaction():`, `with db.savepoint("sp1"):`, `search`, `changes`, `health`.
- **Go:** `github.com/ZaguanLabs/hpql/sdk/go` (`hpql.Connect`, `Query`, `BulkInsert`, `Transaction`, `Savepoint`, `Search`, `Changes`, `Health`) and `database/sql` driver `_ "github.com/ZaguanLabs/hpql/sdk/go/hpqlsql"`.
- **PHP 8.2+:** `Hpql\HpqlClient::connect([...])` → `query`, `queryRows`, `bulkInsert`, `transaction`, `savepoint`, `search`, `changes`, `health`.
- **Rust client:** `hpql_client::Client::connect(&cfg)` → `query`, `bulk_insert`, `savepoint`/`release_savepoint`/`rollback_to_savepoint`, `search`, `health`.
- **CLI:** `hpql keygen`, `hpql query`, `hpql explain`, `hpql migrate`, `hpql import {hpql|mariadb|prisma|ndjson}`, `hpql dump --format {hpql|ndjson|mariadb}`, `hpql backup`/`restore`/`backup-merge`, `hpql compact`, `hpql codegen ts`, `hpql health`, `hpql bench`.

---

## 5. Deep Reference Guides (Load On Demand)

Read the relevant reference file whenever you need exact syntax, signatures, or operational runbooks:

| Task | Read This Reference |
| :--- | :--- |
| Full HPQL grammar, all 22 types, DDL/DML, all built-in scalar/JSON1/date/aggregate/window functions, `EXPLAIN` & planner tuning | [references/language-and-sql.md](references/language-and-sql.md) |
| SQLite-SQL compatibility mode (`execute_sql`/`executeSql`), `FTS5` + `NEAR(...)`, triggers + `RAISE()`, `PRAGMA`s & `pragma_*` TVFs, `importSqlite`, SQLite nuances | [references/sqlite-compat.md](references/sqlite-compat.md) |
| Embedded Rust (`hpql-embedded`) & Node.js/TS (`@hpql/embedded`) APIs, `BulkLoader`, `query_each`/`RowRef`, multi-process `read_only`, compaction, error codes | [references/embedded-rust-and-node.md](references/embedded-rust-and-node.md) |
| `hpqld` wire SDK cookbooks (Rust, TS/Next.js, Python, Go/`hpqlsql`, PHP) & structured retrieval (`SEARCH`, `CHANGES`, `TRACK`, `HISTORY`, `TRAVERSE`) | [references/server-sdks-and-retrieval.md](references/server-sdks-and-retrieval.md) |
| `hpql` CLI flags, `hpqld` + `hpql-mysql-bridge` deployment, RBAC, encrypted backups (`HPQLBAK5`/`HPQLDIF1`/`HPQLIDX1`), compaction, MariaDB standby sync | [references/operations-cli-and-bridge.md](references/operations-cli-and-bridge.md) |
| Authenticated readiness checks (`hpql health --metrics`), metric interpretation, slow-query logging, and graceful service shutdown | [references/health-and-shutdown.md](references/health-and-shutdown.md) |

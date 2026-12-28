---
name: hpql
description: >
  Design schemas, write index-first queries, run migrations, configure security,
  embed local single-file HPQL databases in Rust (`hpql-embedded`) or Node.js /
  Electron / TypeScript (`@hpql/embedded` N-API) as a pure-Rust SQLite3
  alternative with optional encryption, SQLite-SQL compatibility mode (`FTS5`,
  triggers, JSON1, `pragma_*` TVFs, `importSqlite`), composite PKs, savepoints,
  covering/partial/expression indexes, CTEs, window functions, persistent BM25F
  full-text search (`code`/`trigram`/`unicode_cjk` across int & non-int PKs),
  streaming bulk loading, and graph traversal; deploy `hpql-mysql-bridge` for
  drop-in MySQL/MariaDB apps (e.g., Gitea/XORM); sync bidirectionally with
  MariaDB; and integrate TypeScript/Next.js, PHP, Python, Go, and Rust SDKs for
  `hpql` (High Performance Query Language) and `hpqld`. Use whenever working
  with `.hpql` schemas, `hpql-embedded` / `@hpql/embedded`, `hpqld` servers,
  `hpql` CLI commands, `hpql-mysql-bridge`, Prisma/MariaDB/SQLite-to-HPQL
  migrations, or `@hpql/client` / `hpql/php-client` / `hpql` Python / `sdk/go`
  drivers.
license: Apache-2.0
---

# `hpql` Agent Skill

`hpql` is a lean, 100% safe-Rust (`#![forbid(unsafe_code)]`), block-compressed relational + full-text + vector + graph database available both as a standalone embedded Rust library and as a multi-tenant database server:
- `hpql-embedded`: zero-C, zero-daemon embeddable Rust crate (no `tokio`/`rustls`/`clap`/SQLite) backed by single-file block-compressed LSM storage (`HPQLPK1` unencrypted with full CRC32C checksums, or `HPQLPKE1` with `XChaCha20-Poly1305` AEAD + optional `Argon2id` passphrase, plus crash-safe A/B superblocks), with full native HPQL and drop-in SQLite-SQL compatibility mode (`execute_sql` / `query_sql` / `prepare_sql`).
- `@hpql/embedded` (`sdk/node-embedded`): official Node.js / Electron / TypeScript N-API bindings for `hpql-embedded`, exposing both sync and libuv worker-pool `*Async` APIs, positional array params, compact array rows, SQLite-SQL compatibility mode, and streaming `importSqlite`.
- `hpqld`: the database server daemon (Unix socket, TLS 1.3, opt-in plaintext TCP, keyed BLAKE2b auth cache, group-commit writer).
- `hpql`: the CLI tool (REPL, queries, `EXPLAIN`, migrations, Prisma/MariaDB/NDJSON importers, online streaming `mariadb`/`hpql`/`ndjson` dumps, TS codegen, encrypted backups, offline `compact`, and benchmarker).
- `hpql-mysql-bridge`: drop-in MySQL v10 wire-protocol proxy (`mysql_native_password`, binary prepared statements, `INFORMATION_SCHEMA`, slow-SQL logging) letting existing MySQL/MariaDB apps (like Gitea/XORM) run on `hpqld` over a Unix socket with zero app code changes.

---

## 1. Core Rules (Never Violate)

1. **Index-First by Default:** `GET`, `UPDATE`, and `DELETE` MUST filter on a `PRIMARY KEY` (single or composite prefix; exact, `IN`, tuple keyset `(a, b) > ($a, $b)`, or range `<`/`<=`/`>`/`>=`/`BETWEEN`), `UNIQUE`, `INDEX` leading column (supports composite prefixes, trailing `IN (...)` multi-lookups, trailing range scans, general partial-index `WHERE` predicates, and functional/expression indexes including SQLite boolean `= 1`/`= 0` probes), or `VECTOR INDEX` (`NEAR`). Unindexed queries fail fast in `strict` mode unless you explicitly opt in with `SCAN` (or disable per session with `SET strict_indexes = false;` for ORM/SQLite workloads). Unfiltered `SELECT MIN(col)` / `SELECT MAX(col)` on PK or leading index columns execute in O(1) (`TABLE_MIN_MAX`), filtered range `MIN`/`MAX` over ordered PK/index scans short-circuit in O(log N), and `JOIN rhs ON rhs.col = <left-expr>` executes as an O(log N) per-left-row index probe (`PROBE PRIMARY` / `PROBE <idx>`).
2. **Non-Null by Default:** Columns are `NOT NULL` unless suffixed with `?` (e.g., `bio str?`).
3. **Always Bind `$params`:** Never interpolate untrusted user input into HPQL strings—always use `$param` bindings in SDK calls.
4. **Encryption at Rest & Checksums:** For `hpqld` servers, encryption is mandatory — generate a 256-bit key (`hpql keygen master.key`), pass `--key-file`, never commit key files, and supply daemon/bridge secrets via `EnvironmentFile` (never CLI argv flags visible in `ps`). For local `hpql-embedded` databases, choose **unencrypted (`HPQLPK1`)** for disposable caches/code indexers (still protected by per-block/manifest/superblock/WAL CRC32C checksums + A/B superblocks) or **encrypted (`HPQLPKE1`)** (`XChaCha20-Poly1305` + raw key or per-file salted `Argon2id` passphrase) for sensitive local stores. Both modes fail closed on corruption, wrong keys, or cross-mode opens.
5. **Single-Socket MariaDB-Style Model:** Run **one** `hpqld` daemon on `/run/hpqld/hpql.sock` (`0600 hpql:hpql`) and **one** stateless, zero-secret `hpql-mysql-bridge` on `/run/hpqld/mysql.sock` (`0660 hpql:hpql-clients`). Just run `CREATE DATABASE`, `CREATE USER`, and `GRANT ALL ON db.* TO 'user'@'localhost'` — every app immediately connects to the same `/run/hpqld/mysql.sock` with full per-database RBAC enforced by `hpqld` (zero bridge user files, zero restarts). Use TLS 1.3 (`--listen-tls`) across networks; only enable `--listen-insecure --allow-insecure-tcp` on trusted private networks.

---

## 2. MariaDB-Style Databases & Users

```hpql
CREATE DATABASE myapp;
USE myapp;

CREATE USER 'app'@'localhost' IDENTIFIED BY 'strong-password';
GRANT READ, WRITE ON myapp.* TO 'app'@'localhost';
GRANT READ ON myapp.products TO 'analytics'@'10.0.0.%';

SHOW DATABASES;
SHOW TABLES;
SHOW COLUMNS FROM orders;
SHOW USERS;
SHOW INDEXES ON orders;
```

Privileges: `ALL`, `READ`, `WRITE`, `DDL`, `ADMIN`.

---

## 3. Schema DDL & Types

Column defaults accept null, Boolean, integer and string constants. Pass dynamic timestamps explicitly when inserting rows.

Supported column types:
`bool`, `i32`, `i64`, `f64`, `decimal(p, s)`, `str`, `str(N)`, `bytes`, `uuid`, `uuid7`, `timestamp` (UTC µs), `date`, `enum('a', 'b')`, `json`, `vec<f32, N>`, `vec<f16, N>`.

```hpql
TABLE users {
  id         uuid7 PRIMARY KEY,
  email      str UNIQUE,
  name       str,
  bio        str?,
  role       enum('member', 'admin') DEFAULT 'member',
  created_at timestamp?
};

TABLE orders {
  id          uuid7 PRIMARY KEY,
  user_id     uuid7 REFERENCES users(id) ON DELETE CASCADE,
  status      enum('pending', 'paid', 'refunded'),
  total_cents i64,
  created_at  timestamp?,

  INDEX idx_user_recent (user_id, created_at DESC),
  INDEX idx_status (status)
};

TABLE products {
  id          uuid7 PRIMARY KEY,
  name        str,
  in_stock    bool DEFAULT true,
  embedding   vec<f32, 1536>,

  VECTOR INDEX idx_emb (embedding) USING HNSW METRIC cosine
};

TABLE sessions {
  token      str PRIMARY KEY,
  user_id    uuid7 REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamp,

  TTL expires_at
};

-- Covering indexes (`INCLUDE`), general partial indexes (`WHERE`), expression indexes, composite PKs,
-- triggers, and persistent BM25F `FULLTEXT INDEX` (`code` | `trigram` | `unicode_cjk` on int or non-int PKs)
TABLE symbols {
  rowid          i64 PRIMARY KEY,
  id             str UNIQUE,
  name           str,
  qualified_name str,
  symbol_type    str,
  file_path      str,
  start_line     i32,
  signature      str?,
  docstring      str?,

  INDEX idx_sym_file (file_path, start_line) INCLUDE (name, symbol_type, start_line),
  INDEX idx_sym_name (name) INCLUDE (id, file_path, start_line),
  INDEX idx_sym_lower ((lower(name))),
  FULLTEXT INDEX idx_sym_fts (name WEIGHT 8, qualified_name WEIGHT 5, signature WEIGHT 2, docstring WEIGHT 1) TOKENIZER code
};

TABLE memberships {
  org_id   uuid7,
  user_id  uuid7,
  role     str,
  deleted_at timestamp?,

  PRIMARY KEY (org_id, user_id),
  INDEX idx_active_org (org_id, role) WHERE deleted_at IS NULL
};

TABLE messages {
  id   uuid7 PRIMARY KEY,
  room str,
  body str,

  FULLTEXT INDEX idx_msg_trigram (body WEIGHT 1) TOKENIZER trigram
};

TABLE relationships {
  rowid            i64 PRIMARY KEY,
  source_symbol_id i64,
  target_symbol_id str?,
  target_rowid     i64?,
  relationship_type str,
  line             i32,

  INDEX idx_rel_src (source_symbol_id) INCLUDE (target_symbol_id, target_rowid, relationship_type, line),
  INDEX idx_rel_tgt (target_symbol_id) INCLUDE (source_symbol_id, line) WHERE target_symbol_id IS NOT NULL
};
```

---

## 4. Query Idioms (CRUD, Nested FK, Joins, Subqueries, Vector, Aggregates)

```hpql
-- Multi-level nested FK fetch (single round-trip, zero parent duplication)
GET users
  WHERE email = $email
  SELECT id, name,
    orders(WHERE status = 'paid' ORDER BY created_at DESC LIMIT 10) {
      id, total_cents, created_at
    }
  LIMIT 1;

-- Explicit hash/probe-joined INNER / LEFT / CROSS / bare JOIN, JOIN ... USING, AS aliases, and table.*
GET orders AS o
  INNER JOIN users AS u ON o.user_id = u.id
  LEFT JOIN invoices USING (order_id)
  WHERE o.status = 'paid'
  ORDER BY o.created_at DESC
  AFTER $cursor
  LIMIT 25
  SELECT o.*, u.name;

-- CTEs (WITH / WITH RECURSIVE, multi-anchor, writable CTEs), set ops (UNION [ALL] / INTERSECT / EXCEPT),
-- window functions (ROW_NUMBER/RANK/DENSE_RANK/COUNT/SUM/AVG/MIN/MAX/LAG/LEAD + ROWS frames), and tuple keyset
WITH RECURSIVE tree(id, depth) AS (
  GET nodes WHERE id = $root SELECT id, 0
  UNION ALL
  GET nodes AS n INNER JOIN tree AS t ON n.parent_id = t.id WHERE t.depth < 10 SELECT n.id, t.depth + 1
)
GET tree
  SELECT id, depth,
         ROW_NUMBER() OVER (PARTITION BY depth ORDER BY id) AS rn,
         LAG(id) OVER (ORDER BY depth, id) AS prev_id;

GET events
  WHERE (created_at, id) > ($last_ts, $last_id)
  ORDER BY created_at ASC, id ASC
  LIMIT 50
  SELECT id, created_at;

-- Nested savepoints inside interactive transactions
BEGIN;
PUT orders { id: $id1, status: 'pending', total_cents: 100 };
SAVEPOINT sp1;
PUT orders { id: $id2, status: 'pending', total_cents: 200 };
ROLLBACK TO SAVEPOINT sp1;
RELEASE SAVEPOINT sp1;
COMMIT;

-- JSON1 scalars/aggregates (json_extract, json_set/json_insert intermediate paths, json_group_array/object, json_each)
GET items
  WHERE json_extract(meta, '$.active') = true
  SELECT json_group_array(id) AS ids, json_set(meta, '$.nested.flag', 1) AS patched;

-- Derived-table subquery JOIN + GROUP BY + expression ORDER BY (CASE WHEN)
GET `review` AS `latest`
  INNER JOIN (
    GET `review` WHERE issue_id IN ($i1, $i2) GROUP BY issue_id, reviewer_id SELECT MAX(id) AS id
  ) `r` ON latest.id = r.id
  ORDER BY CASE WHEN latest.dismissed = false THEN 0 ELSE 1 END ASC, latest.updated_unix DESC
  SELECT latest.*;

-- Correlated scalar subquery & EXISTS / NOT EXISTS
GET `repository` repo
  WHERE repo.num_issues <> (GET `issue` WHERE repo_id = repo.id AND is_pull = false SELECT COUNT(*))
    AND NOT EXISTS (GET `archive_lock` WHERE repo_id = repo.id SELECT id)
  SELECT repo.id;

-- Hybrid Vector + Relational Search (returns `_distance`)
GET products
  WHERE in_stock = true
  NEAR(embedding, $query_vec, LIMIT 10)
  SELECT id, name, _distance;

-- Pessimistic row lock inside interactive transaction
GET orders WHERE id = $id FOR UPDATE SELECT id, status;

-- Aggregates: COUNT(*), COUNT(DISTINCT col), SUM/AVG(DISTINCT col), MIN, MAX, COALESCE/IFNULL
GET orders
  WHERE status = 'paid'
  GROUP BY status
  HAVING COUNT(*) > 5
  SELECT status, COUNT(DISTINCT user_id) AS buyers, AVG(total_cents);

-- Upsert with RETURN (also populates `last_insert_id` for AUTO_INCREMENT tables)
PUT users { email: $email, name: $name }
  ON CONFLICT (email) UPDATE { name: $name }
  RETURN id, email;

-- Guarded atomic UPDATE & DELETE (two-phase snapshot-isolated / Halloween-safe for subqueries in WHERE & SET)
UPDATE orders WHERE id = $id SET status = 'paid' RETURN id, status;
DELETE orders WHERE id = $id;

-- Upsert with optional DO UPDATE WHERE guard
PUT items { id: $id, status: $status, version: $v }
  ON CONFLICT (id) UPDATE { status: $status, version: $v } WHERE version < excluded.version;

-- Explicit full scan (uses scan_window pushdown when combined with LIMIT/OFFSET)
GET users SCAN LIMIT 250 OFFSET 0 SELECT *;

-- Auto-increment integer PK + backtick identifiers (reserved words safe)
TABLE `repository` {
  id       i64 PRIMARY KEY AUTO_INCREMENT,
  owner_id i64,
  `index`  i64,
  name     str,
  INDEX idx_owner_name (owner_id, name)
};

-- Online schema evolution (backfills new indexes & rewrites positional rows on DROP COLUMN)
ALTER TABLE `repository` ADD description str?, ADD INDEX idx_name (name);
ALTER TABLE `repository` DROP INDEX idx_name;

-- Opt out of strict-index enforcement per session for ORM queries
SET strict_indexes = false;

-- Always inspect plans during tuning (PK, composite prefix, IN multi-scan, selectivity)
EXPLAIN GET `repository` WHERE owner_id = 54 AND name IN ('a', 'b') SELECT id, name;
```

---

## 5. CLI, Bridge, Compaction & Bidirectional MariaDB Sync

Use `hpql health --timeout-secs 5` with a dedicated native login and no selected database for readiness. Global `ADMIN` or `ALL` is required for `hpql health --metrics`. Check the exit status even when stdout is empty. See [health and shutdown](../../docs/DEPLOYMENT.md#health-and-shutdown) before restarting either service.

```bash
# 1. Generate 256-bit encryption key (mode 0600)
hpql keygen /etc/hpqld/master.key

# 2. Boot hpqld (prefer EnvironmentFile in systemd so passwords never appear in `ps`)
hpqld \
  --data-dir /var/lib/hpqld \
  --key-file /etc/hpqld/master.key \
  --unix-socket /run/hpqld/hpql.sock \
  --max-memory-mb 256

# 3. Boot stateless, zero-secret hpql-mysql-bridge (single socket for all DBs/users, like MariaDB)
hpql-mysql-bridge \
  --hpql-socket /run/hpqld/hpql.sock \
  --mysql-socket /run/hpqld/mysql.sock \
  --socket-mode 0660

# 4. Use the private native socket for administration. Supply HPQL_PASSWORD securely.
export HPQL_SOCKET=/run/hpqld/hpql.sock HPQL_USER=root
hpql query "CREATE DATABASE myapp;"
hpql query - < /run/secrets/create-myapp-user.hpql
hpql query "GRANT READ, WRITE ON myapp.* TO 'myapp_user'@'localhost';"

# 5. Bulk load NDJSON online into live hpqld (zero downtime!) or offline with `--local`
hpql -S /run/hpqld/hpql.sock -u root -d myapp \
  import ndjson --table sessions --input sessions.ndjson --chunk-size 2500

# 6. Stop the server before local access to its database file. Logical dump / export (`.hpql`, `ndjson`, or online streaming `mariadb` SQL)
hpql --local /var/lib/hpqld/hpql.hpqldb --key-file /etc/hpqld/master.key -d myapp dump -o dump.hpql
hpql --local /var/lib/hpqld/hpql.hpqldb --key-file /etc/hpqld/master.key -d myapp export --table users --format ndjson -o users.ndjson
# Online zero-downtime sync straight from live hpqld -> MariaDB:
hpql -S /run/hpqld/hpql.sock -d myapp dump --format mariadb | mysql myapp

# 7. Stop the server before any --local operation on its data dir/file. Use fresh output names.
# Encrypted HPQLBAK5 (master) + HPQLDIF1 (diff) + HPQLIDX1 (compact offsite index) are the defaults.
# Restore also accepts HPQLBAK4, HPQLBAK3, HPQLBAK2 and HPQLBAK1.
hpql --local /var/lib/hpqld --key-file /etc/hpqld/master.key backup /backups/master.hpqlbak --write-index /backups/master.hpqlidx
hpql --local /var/lib/hpqld --key-file /etc/hpqld/master.key backup /backups/day1.hpqldiff --base /backups/master.hpqlidx
hpql --local /var/lib/hpqld-restored --key-file /etc/hpqld/new-master.key restore /backups/master.hpqlbak --apply /backups/day1.hpqldiff --backup-key-file /etc/hpqld/master.key --multi-db
hpql backup-merge /backups/master.hpqlbak --apply /backups/day1.hpqldiff -o /backups/consolidated.hpqlbak --backup-key-file /etc/hpqld/master.key
hpql --local /var/lib/hpqld --key-file /etc/hpqld/master.key compact

# 8. Gitea standby sync and planned cutover (`deploy/sync-gitea-db.sh`)
sync-gitea-db.sh status             # Compare row counts across all tables
sync-gitea-db.sh hpql-to-mariadb    # Online sync: live hpqld -> MariaDB standby
sync-gitea-db.sh switch mariadb     # Stop Gitea -> final sync -> switch app.ini -> start
sync-gitea-db.sh switch hpql        # Offline copy and import. All HPQL databases pause during refresh.
```

---

## 6. SDK Quick Reference

### Next.js / TypeScript (`@hpql/client`)
```ts
import { getHpqlPool } from "@hpql/client/next";

export const db = getHpqlPool({
  socketPath: process.env.HPQL_SOCKET ?? "/run/hpqld/hpql.sock",
  username: process.env.HPQL_USER!,
  password: process.env.HPQL_PASSWORD!,
  database: "myapp",
  maxConnections: 16,
});

const rows = await db.queryRows(
  "GET users WHERE email = $email SELECT id, name, orders(WHERE status = 'paid') { id, total_cents };",
  { email },
);
// For AUTO_INCREMENT inserts, `res.lastInsertId` returns the assigned id:
const ins = await db.query("PUT posts { title: $title };", { title: "Hello" });
// Transactions & nested savepoints:
await db.transaction(async (tx) => {
  await tx.withSavepoint("sp1", async () => {
    await tx.query("PUT posts { title: $t };", { t: "Draft" });
  });
});
```

### PHP (`hpql/php-client`)
```php
use Hpql\HpqlClient;

$db = HpqlClient::connect([
    'socketPath' => '/run/hpqld/hpql.sock',
    'username' => 'app',
    'password' => getenv('HPQL_PASSWORD'),
    'database' => 'myapp',
    'persistent' => true,
]);

$rows = $db->queryRows(
    'GET users WHERE email = $email SELECT id, name;',
    ['email' => $email],
);
// `$res = $db->query('PUT posts { title: $t };', ['t' => 'Hi']);` -> `$res['lastInsertId']`
// Transactions & nested savepoints: `$db->transaction(fn ($tx) => $tx->savepoint('sp1', fn ($c) => ...));`
```

### Go (`sdk/go` — Native Client & `database/sql` Driver)
```go
import (
    "database/sql"
    _ "github.com/ZaguanLabs/hpql/sdk/go/hpqlsql"
)

db, _ := sql.Open("hpql", "unix:///run/hpqld/hpql.sock?user=app&password=secret&database=myapp&strict_indexes=false")
var name string
_ = db.QueryRow("SELECT name FROM `repository` WHERE id = ?", 1).Scan(&name)
// Supports recursive subqueries, composite PK DDL, derived-table JOINs, JOIN USING, CROSS JOIN,
// LIMIT offset,count, ORDER BY CASE, COUNT(DISTINCT ...), LastInsertId(), and client.Savepoint(ctx, "sp1", fn).
```

### Python (`hpql` — Sync & Asyncio)
```python
from hpql import AsyncHpqlClient

async with await AsyncHpqlClient.connect(
    socket_path="/run/hpqld/hpql.sock",
    username="app",
    password=os.environ["HPQL_PASSWORD"],
    database="myapp",
) as db:
    hits = await db.query_rows(
        "GET products WHERE in_stock = true NEAR(embedding, $vec, LIMIT 5) SELECT id, name, _distance;",
        {"vec": embedding},
    )
    # `res = await db.query("PUT posts { title: $t };", {"t": "Hi"})` -> `res["last_insert_id"]`
    # Transactions & nested savepoints: `async with db.transaction(): async with db.savepoint("sp1"): ...`
```

---

## 7. Embedded Rust SDK (`hpql-embedded`)

Use `hpql-embedded` when an application wants a fast, single-file local database without running `hpqld` or linking C/`libsqlite3` (for example, local code indexers like Bit Lantern, CLI tools, desktop apps, and local agent state).

### Dependency & Architecture Guarantees
- Add `hpql-embedded` to `Cargo.toml` (100% `#![forbid(unsafe_code)]`, zero C dependencies, no `tokio`/`rustls`/`clap`).
- Storage engine: single-file block-compressed LSM (`PackedStorage`) with LZ4 blocks (8 KiB data/FTS, 4 KiB secondary indexes), prefix-compressed `KeyIndex` + 4 B/block contiguous `BlockDirectory`, per-segment immutable footers (`SEG_FOOTER_V1`) referenced by a 20 B/segment pointer manifest (`MANIFEST_V3`, eliminating O(N²) manifest bloat on multi-thousand-commit builds), automatic size-tiered L0→L1 minor compaction (32-segment default ceiling, or configurable via `auto_compact_segments(Some(n))` / `db.compact_minor()`), 4-shard Clock `RowCache` + `BlockCache`, and clean-close WAL checkpointing.
- Integrity & recovery: per-block, per-WAL-frame, manifest, and A/B ping-pong superblock **CRC32C** even in unencrypted `HPQLPK1` mode; optional **`XChaCha20-Poly1305` AEAD** + per-file salted **`Argon2id`** in `HPQLPKE1` mode. Physical corruption, checksum mismatch, truncation, and decompression failures return typed **`Error::Corrupt(String)`** (distinct from transient I/O or lock errors in `Error::Storage`), while automatically truncating torn trailing WAL bytes and falling back across A/B superblocks on crash.

### Opening a Local Database
```rust
use hpql_embedded::{Database, EncryptionKey, OpenOptions, StorageDurability};

// 1. Unencrypted local file (fastest for disposable local caches / code indexes; still CRC32C-checked)
let db = OpenOptions::new()
    .unencrypted()
    .cache_bytes(4 * 1024 * 1024)       // 0 for write-only build processes; 3–4 MiB for query processes
    .search_cache_bytes(0)              // set > 0 only when using structured `SEARCH` vector+lexical scopes
    .durability(StorageDurability::Normal) // Full (fsync/tx), Normal (OS-buffered WAL + fsync on segment/close), None
    .auto_compact_segments(Some(8))     // optional: auto-compact in place when segments exceed threshold (None by default)
    .open("index.hpqldb")?;

// 2. Concurrent multi-process read-only reader (no exclusive OS flock; coexists with 0 or 1 writer!)
let reader = OpenOptions::new()
    .unencrypted()
    .read_only(true)
    .cache_bytes(4 * 1024 * 1024)
    .open("index.hpqldb")?;
// Pick up new writer WAL commits, flushed segments, or post-compaction inode replacements:
if reader.refresh_snapshot()? { /* catalog & snapshot refreshed */ }

// 3. Authenticated encrypted file (`HPQLPKE1`) via 256-bit key, key file, or Argon2id passphrase
let key = EncryptionKey::generate();
let enc_db = Database::open_encrypted("vault.hpqldb", &key)?;
let keyfile_db = Database::open_with_key_file("vault.hpqldb", "master.key")?;
let pass_db = Database::open_with_passphrase("vault.hpqldb", "strong-passphrase")?;

// 4. Ephemeral in-memory database (tests / scratch)
let mem_db = Database::in_memory()?;
```

### Cold Bulk Indexing (`BulkLoader`, `OwnedBulkLoader`, `checkpoint` & Online `compact`)
For large initial builds, open with `.cache_bytes(0).search_cache_bytes(0)` and stream positional rows into `db.bulk_loader()` (or `arc_db.bulk_loader_owned()` for `'static + Send` producer-consumer writer threads) with bounded chunks (~1.2 MiB) so peak RSS stays ~11–14 MiB even on 800k+ row corpora:
```rust
use hpql_core::Value;

let mut loader = db.bulk_loader(); // or `arc_db.bulk_loader_owned()` across threads
for sym in stream_symbols() {
    loader.push("symbols", vec![
        Value::I64(sym.rowid),
        Value::Str(sym.id),
        Value::Str(sym.name),
        // ... all columns in table schema order
    ]);
    if loader.buffered_bytes() >= 1_200_000 {
        loader.flush_chunk()?; // writes compressed segment; defers manifest until finish()
    }
}
loader.finish()?;   // releases bulk arenas, publishes one atomic manifest + A/B superblock flip
db.checkpoint()?;   // flushes any pending WAL and fsyncs durably
if db.segment_count()? > 1 {
    db.compact()?;  // online interior-mutable `&self` compaction (works on `Arc<Database>`; preserves PreparedStatements & exclusive lock!)
}
```

### Incremental Transactional Updates & Batch PK Updates
Always prepare `DELETE`/`GET` statements once, wrap mutations in `db.transaction(...)` (or `db.write_transaction(...)` / `db.write_transaction_with_retry(16, ...)` for large single-writer multi-pass pipelines to skip per-row OCC read-set tracking while still failing closed on concurrent commits), and prefer `execute_prepared_1`, `bulk_insert_positional`, and `bulk_update_by_pk` (which stably sorts updates by PK, reuses a block-cached point cursor, raw-copies untouched columns without decoding/re-encoding them, shortcuts `INCLUDE`-only covering index updates, stages large batches into compact flat arenas instead of per-entry `BTreeMap` allocations, and commits large transactions `>= 8 MiB` straight to compressed segments):
```rust
let del_rels = db.prepare("DELETE relationships WHERE source_file_path = $f;")?;
let del_syms = db.prepare("DELETE symbols WHERE file_path = $f;")?;

db.write_transaction(|tx| {
    tx.execute_prepared_1(&del_rels, "f", Value::Str(file_path.clone()))?;
    tx.execute_prepared_1(&del_syms, "f", Value::Str(file_path.clone()))?;
    tx.bulk_insert_positional("symbols", new_symbol_rows)?;
    tx.bulk_insert_positional("relationships", new_rel_rows)?;
    // Batch-update specific columns by PK (zero RowMap, partial-patch untouched columns, sorted block-cached lookup, flat staging):
    tx.bulk_update_by_pk("files", &["mtime", "content_hash"], file_updates)?;
    // Transactions also support fast compiled reads & zero-copy streaming:
    // `tx.query_prepared_1(...)`, `tx.query_prepared_args(...)`, `tx.query_each(...)`
    Ok(())
})?;
```

### Low-Latency Queries, Zero-Copy Streaming Scans, Index-Only `COUNT(*)`, Persistent Full-Text Search & Native Graph Traversal
- **Pre-compiled single-table `GET`s, Covering `FullScan`, Range Scans, & Index-Only `COUNT(*)`**: `db.prepare(...)` compiles eligible PK lookups, PK/index range scans (`<`, `<=`, `>`, `>=`, `BETWEEN`), covering/partial/secondary index scans, zero-`RowMap` `FullScan`s, and `SELECT COUNT(*)` queries into `CompiledGet` plans.
  - When a `FullScan` (with or without `WHERE` / compatible `ORDER BY`) only references columns present in a narrower non-partial index (`key_cols ∪ include_cols ∪ pk_col`, including `UNIQUE` indexes), HPQL automatically streams that covering index without decompressing the main data table (check `stmt.uses_covering_index()`).
  - When `GET tbl WHERE k = $v [AND ...] SELECT COUNT(*)` is fully covered by a secondary or partial index prefix, both prepared (`stmt.uses_index_count()`) and ad-hoc queries count matching keys directly from block key headers with zero data-table reads and zero row decoding.
  - Call `db.query_prepared_1(&stmt, "id", &val)` or `db.query_prepared_args(&stmt, &[...])` (or inside `tx`) to avoid `HashMap` parameter allocations.
- **Zero-Copy O(1)-Memory Streaming `query_each` (Even Across Dirty Transactions & Many Segments)**: Use `db.query_each(&stmt, &params, |row| { ... Ok(ControlFlow::Continue(())) })` (plus `query_each_1`, `query_each_args`, and `tx.query_each*`) to stream large full/range/index scans with zero intermediate `Vec<Row>` allocation and early termination via `ControlFlow::Break(())`. Inside `query_each*`, `RowRef` is backed directly by block / covering-index byte slices — call borrowed accessors **`row.str_col(idx)`**, **`row.i64_col(idx)`**, **`row.i32_col(idx)`**, **`row.f64_col(idx)`**, **`row.bool_col(idx)`**, **`row.bytes_col(idx)`**, and **`row.is_null_col(idx)`** to read columns with zero per-row `Vec<Value>` or `String` heap allocations (`row.get_at`, `row.get`, `row.values()`, and `row.to_json()` remain lazily supported). Open transactions with staged writes use an O(1)-memory streaming merge (`snapshot` ∪ `tx.changes`), and `PackedStorage` uses per-segment key-range pruning + an O(K)-memory streaming k-way merge across arbitrary numbers of uncompacted segments (inspectable via `db.segment_count()?`).
- **Nested Savepoints, Change Counters & Safe Close**: Inside `db.transaction(|tx| ...)` / `db.write_transaction(|tx| ...)`, call `tx.savepoint("sp1")`, `tx.release_savepoint("sp1")`, `tx.rollback_to_savepoint("sp1")`, or `tx.with_savepoint("sp1", |tx| ...)`. Inspect handle counters directly with `db.last_changes()`, `db.total_changes()`, and `db.last_insert_rowid()`.
- **Covering, Partial, & Expression Indexes + O(1)/O(log N) `MIN`/`MAX`**: Add `INCLUDE (...)` on hot secondary indexes so `GET` skips the main data table completely; add general `WHERE` predicates on partial indexes (never mistakenly selected for unconstrained `JOIN` lookups) and functional/expression indexes (including boolean expressions queried with SQLite `= 1`/`= 0`). Unfiltered `SELECT MIN(id)` / `MAX(id)` run in O(1) (`TABLE_MIN_MAX`), filtered range `MIN`/`MAX` short-circuit in O(log N), and `JOIN rhs ON rhs.col = <left-expr>` uses O(log N) per-left-row index probes.
- **Persistent BM25F Full-Text Search (Int & Non-Int PKs + 3 Tokenizers)**: Declare `FULLTEXT INDEX idx (col1 WEIGHT 8, col2 WEIGHT 5, ...) TOKENIZER code | trigram | unicode_cjk` on `i32`, `i64`, `str`, `uuid`, or `uuid7` PK tables. `code` splits ASCII/Unicode `camelCase`/`PascalCase`/`snake_case` + 1-char exact tokens; `trigram` provides case/diacritic-folded substring matching with stride-3 minimum-cover postings and `early_stop`; `unicode_cjk` tokenizes CJK bigrams + Latin terms. `FtsHit` includes typed `pk: Value`, and supports:
  - `db.fts_search("symbols", "idx", "parse tree*", 25)?` (multi-term AND + `prefix*`)
  - `db.fts_search_with_options("symbols", "idx", "http json", FtsSearchOptions::new(25).mode(FtsQueryMode::Or { min_should_match: 1 }).early_stop(true))?`
  - `db.fts_search_rows("symbols", "idx", "parse", FtsSearchOptions::new(20), Some("lang = $l"), &params! { "l" => "rust" }, &["id", "name"])?` (single-pass rank-order filter pushdown + selective column projection!)
- **SQLite-SQL Compatibility Mode (`execute_sql`, `query_sql`, `prepare_sql`)**: Run standard SQLite SQL directly on `hpql-embedded` (`db.execute_sql`, `db.execute_sql_batch`, `db.query_sql`, `db.prepare_sql`, and `tx.execute_sql`/`query_sql`/`execute_prepared_sql`/`query_prepared_sql`) with support for:
  - SQLite DDL (`CREATE TABLE`, `INTEGER PRIMARY KEY AUTOINCREMENT`, `DEFAULT CURRENT_TIMESTAMP`, transactional DDL & `ALTER TABLE RENAME`, `CREATE [UNIQUE] INDEX` with partial/expression predicates, `DROP TABLE/INDEX`), hidden monotonic `rowid` on non-integer (`TEXT`) PK tables, and `VACUUM`.
  - `FTS5` virtual tables (`CREATE VIRTUAL TABLE ... USING fts5(...)`), `MATCH` + `bm25()` (including in CTEs and `JOIN`s on `rowid`), `delete-all` / `rebuild` commands, and `BEFORE`/`AFTER` triggers with `WHEN` subqueries, `OLD`/`NEW.rowid`, and `RAISE(ABORT|ROLLBACK|FAIL|IGNORE, msg)`.
  - `PRAGMA`s and `pragma_*` table-valued functions (`pragma_table_info`, `pragma_index_list`, `pragma_index_info`, `pragma_foreign_key_list`, `pragma_data_version`), `sqlite_master`/`sqlite_schema`, `EXPLAIN QUERY PLAN`, `changes()`, `total_changes()`, `last_insert_rowid()`, `ON CONFLICT DO UPDATE WHERE`, `JOIN ... USING`, `CROSS JOIN`, `LEFT JOIN` without `ON`, JSON1 (`json_extract`, `json_set`/`json_insert` intermediate path auto-creation, `json_replace`, `json_remove`, `json_valid`, `json_type`, `json_array_length`, `json_group_array`, `json_group_object`, `json_each`), and transactional `AUTOINCREMENT` sequence rollback on `ROLLBACK` / `ROLLBACK TO SAVEPOINT`.
- **Zero-JSON Integer Graph BFS**: Pre-compile with `db.prepare_traverse_i64("relationships", "source_symbol_id", "target_rowid", Some("relationship_type"))?` (supports covering and `WHERE <endpoint> IS NOT NULL` partial indexes!) and execute via `db.execute_traverse_i64(&plan, start_rowid, Some("calls"), 2, 8, 32)?`.
- **Typed Deserialization & Scalar Lookups**: Use `db.query_as::<T>(...)`, `db.query_one::<T>(...)`, `db.query_scalar::<T>(...)`, and `db.query_prepared_as::<T>(...)` / `query_prepared_scalar::<T>(...)` (plus `params! { "k" => v }`).
- **Concurrency**: `Database` is `Send + Sync`; share `Arc<Database>` across threads for concurrent lock-free snapshot reads, online `compact(&self)`, and serialized MVCC writes with `transaction_with_retry`, or open multiple OS processes with `OpenOptions::read_only(true)` + `refresh_snapshot()`.

---

## 8. Embedded Node.js / Electron / TypeScript SDK (`@hpql/embedded`)

Use `@hpql/embedded` (`sdk/node-embedded`) to embed `hpql-embedded` directly in Node.js 20+, Electron, or TypeScript apps without running `hpqld` or linking SQLite.

- **Sync & Event-Loop-Safe Async**: Every query, transaction, prepared statement, `executeMany`, FTS search, traversal, bulk flush, and compaction has both sync and `*Async` methods executing on libuv's worker pool.
- **Fast Bindings & Typed Errors**: Accepts named param objects `{ id: 1 }` or zero-`HashMap` positional arrays `[1, 'a']`, returns object rows (`query`) or compact array rows (`queryValues` / `{ returnArrays: true }`), supports `safeIntegers` (`BigInt`), holds `Weak<Database>` in prepared statements so `db.close()` releases file locks immediately, and classifies errors via `HpqlError.code` (`CORRUPT`, `CONFLICT`, `CONSTRAINT`, `STORAGE`, `SYNTAX`, `UNINDEXED`, `TYPE_MISMATCH`, `TX_STATE`, `CRYPTO`, `RESOURCE_LIMIT`).
- **SQLite-SQL & Streaming Import**: Drop-in `executeSql`, `executeSqlBatch`, `querySql`, `queryOneSql`, `queryValuesSql`, `prepareSql`, handle counters (`db.lastChanges`, `db.totalChanges`, `db.lastInsertRowid`), plus `importSqlite(srcSqlitePath, destHpqlPath)` for streaming migration from existing SQLite databases.

```ts
import { Database, importSqlite } from "@hpql/embedded";

const db = Database.open("./app.hpqldb", {
  encryption: { mode: "none" }, // or { mode: "passphrase", passphrase: "..." } / { mode: "key", key }
  durability: "normal",
  cacheBytes: 4 * 1024 * 1024,
  strictIndexes: false, // recommended for SQLite-SQL workloads
});

db.executeSqlBatch(`
  CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL, body TEXT NOT NULL);
  CREATE INDEX idx_notes_room ON notes (room);
`);

const insert = db.prepareSql("INSERT INTO notes (room, body) VALUES (?, ?) RETURNING id");
const rows = db.transaction((tx) => {
  const r1 = tx.queryOnePreparedSql(insert, ["eng", "hello world"]);
  tx.withSavepoint("sp1", (s) => {
    s.executePreparedSql(insert, ["eng", "rolled back"]);
    throw new Error("abort sp1");
  });
  return r1;
});
// Inspect counters directly or via SQL (`changes()`, `total_changes()`, `last_insert_rowid()`):
console.log(db.lastChanges, db.totalChanges, db.lastInsertRowid);
db.close();
```

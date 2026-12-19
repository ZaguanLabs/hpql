---
name: hpql
description: >
  Design schemas, write index-first queries, run migrations, configure security,
  deploy `hpql-mysql-bridge` for drop-in MySQL/MariaDB apps (e.g., Gitea/XORM),
  sync bidirectionally with MariaDB, and integrate TypeScript/Next.js, PHP,
  Python, Go, and Rust SDKs for `hpql` (High Performance Query Language) and
  `hpqld`. Use whenever working with `.hpql` schemas, `hpqld` servers, `hpql`
  CLI commands, `hpql-mysql-bridge`, Prisma/MariaDB-to-HPQL migrations, or
  `@hpql/client` / `hpql/php-client` / `hpql` Python / `sdk/go` drivers.
license: Apache-2.0
---

# `hpql` Agent Skill

`hpql` is a lean, 100% safe-Rust (`#![forbid(unsafe_code)]`), encrypted-at-rest (`XChaCha20-Poly1305` + transparent pure-Rust LZ4 large-row compression) relational + vector database server consisting of three binaries:
- `hpqld`: the database server daemon (Unix socket, TLS 1.3, opt-in plaintext TCP, keyed BLAKE2b auth cache, group-commit writer).
- `hpql`: the CLI tool (REPL, queries, `EXPLAIN`, migrations, Prisma/MariaDB/NDJSON importers, online streaming `mariadb`/`hpql`/`ndjson` dumps, TS codegen, encrypted backups, offline `compact`, and benchmarker).
- `hpql-mysql-bridge`: drop-in MySQL v10 wire-protocol proxy (`mysql_native_password`, binary prepared statements, `INFORMATION_SCHEMA`, slow-SQL logging) letting existing MySQL/MariaDB apps (like Gitea/XORM) run on `hpqld` over a Unix socket with zero app code changes.

---

## 1. Core Rules (Never Violate)

1. **Index-First by Default:** `GET`, `UPDATE`, and `DELETE` MUST filter on a `PRIMARY KEY`, `UNIQUE`, `INDEX` leading column (supports composite prefixes & `IN (...)` multi-lookups), or `VECTOR INDEX` (`NEAR`). Unindexed queries fail fast in `strict` mode unless you explicitly opt in with `SCAN` (or disable per session with `SET strict_indexes = false;` for ORM workloads).
2. **Non-Null by Default:** Columns are `NOT NULL` unless suffixed with `?` (e.g., `bio str?`).
3. **Always Bind `$params`:** Never interpolate untrusted user input into HPQL strings—always use `$param` bindings in SDK calls.
4. **Encryption at Rest Is Mandatory:** Always generate a 256-bit key (`hpql keygen master.key`) and pass `--key-file`. Never commit key files, and pass daemon/bridge secrets via `EnvironmentFile` (never CLI argv flags visible in `ps`).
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

-- Explicit hash-joined INNER / LEFT / bare JOIN + AS aliases + table.* projection
GET orders AS o
  INNER JOIN users AS u ON o.user_id = u.id
  WHERE o.status = 'paid'
  ORDER BY o.created_at DESC
  AFTER $cursor
  LIMIT 25
  SELECT o.*, u.name;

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

-- Guarded atomic UPDATE & DELETE
UPDATE orders WHERE id = $id SET status = 'paid' RETURN id, status;
DELETE orders WHERE id = $id;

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
```

### Go (`sdk/go` — Native Client & `database/sql` Driver)
```go
import (
    "database/sql"
    _ "github.com/zaguan/hpql/sdk/go/hpqlsql"
)

db, _ := sql.Open("hpql", "unix:///run/hpqld/hpql.sock?user=app&password=secret&database=myapp&strict_indexes=false")
var name string
_ = db.QueryRow("SELECT name FROM `repository` WHERE id = ?", 1).Scan(&name)
// Supports recursive subqueries, derived-table JOINs, LIMIT offset,count, ORDER BY CASE, COUNT(DISTINCT ...), and LastInsertId().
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
```

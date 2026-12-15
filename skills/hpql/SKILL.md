---
name: hpql
description: >
  Design schemas, write index-first queries, run migrations, configure security,
  and integrate TypeScript/Next.js, PHP, Python, and Rust SDKs for `hpql`
  (High Performance Query Language) and `hpqld`. Use whenever working with
  `.hpql` schemas, `hpqld` servers, `hpql` CLI commands, Prisma/MariaDB-to-HPQL
  migrations, or `@hpql/client` / `hpql/php-client` / `hpql` Python drivers.
license: Apache-2.0
---

# `hpql` Agent Skill

`hpql` is a lean, Rust-native (`#![forbid(unsafe_code)]`), encrypted-at-rest relational + vector CRUD database server consisting of two binaries:
- `hpqld`: the database server daemon (Unix socket, TLS 1.3, opt-in plaintext TCP).
- `hpql`: the CLI tool (REPL, queries, `EXPLAIN`, migrations, Prisma/MariaDB importers, TS codegen, encrypted backups, and benchmarker).

---

## 1. Core Rules (Never Violate)

1. **Index-First by Default:** `GET`, `UPDATE`, and `DELETE` MUST filter on a `PRIMARY KEY`, `UNIQUE`, `INDEX` leading column, or `VECTOR INDEX` (`NEAR`). Unindexed queries fail fast in `strict` mode unless you explicitly opt in with `SCAN`.
2. **Non-Null by Default:** Columns are `NOT NULL` unless suffixed with `?` (e.g., `bio str?`).
3. **Always Bind `$params`:** Never interpolate untrusted user input into HPQL strings—always use `$param` bindings in SDK calls.
4. **Encryption at Rest Is Mandatory:** Always generate a 256-bit key (`hpql keygen master.key`) and pass `--key-file`. Never commit key files.
5. **Prefer Unix Sockets for Co-Located Apps:** Use `--unix-socket /run/hpqld/hpql.sock` (mode `0600`) for zero-TCP-overhead local Next.js/PHP/Python backends. Use TLS 1.3 (`--listen-tls`) across networks; only enable `--listen-insecure --allow-insecure-tcp` on trusted private networks.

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
SHOW USERS;
SHOW INDEXES ON orders;
```

Privileges: `ALL`, `READ`, `WRITE`, `DDL`, `ADMIN`.

---

## 3. Schema DDL & Types

Supported column types:
`bool`, `i32`, `i64`, `f64`, `decimal(p, s)`, `str`, `str(N)`, `bytes`, `uuid`, `uuid7`, `timestamp` (UTC µs), `date`, `enum('a', 'b')`, `json`, `vec<f32, N>`, `vec<f16, N>`.

```hpql
TABLE users {
  id         uuid7 PRIMARY KEY,
  email      str UNIQUE,
  name       str,
  bio        str?,
  role       enum('member', 'admin') DEFAULT 'member',
  created_at timestamp DEFAULT now()
};

TABLE orders {
  id          uuid7 PRIMARY KEY,
  user_id     uuid7 REFERENCES users(id) ON DELETE CASCADE,
  status      enum('pending', 'paid', 'refunded'),
  total_cents i64,
  created_at  timestamp DEFAULT now(),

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

## 4. Query Idioms (CRUD, Nested FK, Joins, Vector, Aggregates)

```hpql
-- Multi-level nested FK fetch (single round-trip, zero parent duplication)
GET users
  WHERE email = $email
  SELECT id, name,
    orders(WHERE status = 'paid' ORDER BY created_at DESC LIMIT 10) {
      id, total_cents, created_at
    }
  LIMIT 1;

-- Explicit indexed INNER / LEFT JOIN
GET orders o
  INNER JOIN users u ON o.user_id = u.id
  WHERE o.status = 'paid'
  ORDER BY o.created_at DESC
  AFTER $cursor
  LIMIT 25
  SELECT o.id, o.total_cents, u.name;

-- Hybrid Vector + Relational Search (returns `_distance`)
GET products
  WHERE in_stock = true
  NEAR(embedding, $query_vec, LIMIT 10)
  SELECT id, name, _distance;

-- Pessimistic row lock inside interactive transaction
GET orders WHERE id = $id FOR UPDATE SELECT id, status;

-- Indexed GROUP BY + aggregates (COUNT, SUM, AVG, MIN, MAX)
GET orders
  WHERE status = 'paid'
  GROUP BY status
  SELECT status, COUNT(*), AVG(total_cents);

-- Upsert with RETURN
PUT users { email: $email, name: $name }
  ON CONFLICT (email) UPDATE { name: $name }
  RETURN id, email;

-- Guarded atomic UPDATE & DELETE
UPDATE orders WHERE id = $id SET status = 'paid' RETURN id, status;
DELETE orders WHERE id = $id;

-- Explicit full scan (only when intentional)
GET users SCAN WHERE name CONTAINS $q LIMIT 20;

-- Auto-increment integer PK + backtick identifiers + LIKE / CASE WHEN / OFFSET / subquery
TABLE `repository` {
  id       i64 PRIMARY KEY AUTO_INCREMENT,
  owner_id i64,
  name     str,
  INDEX idx_owner (owner_id)
};

GET DISTINCT `repository`
  WHERE name LIKE 'hpql-%' AND id IN (GET `runner_access` SELECT repo_id)
  ORDER BY id ASC LIMIT 10 OFFSET 0
  SELECT id, CASE WHEN owner_id = 20 THEN 'org' ELSE 'personal' END AS kind;

-- Online schema evolution (backfills new indexes automatically)
ALTER TABLE `repository` ADD description str?, ADD INDEX idx_name (name);

-- Opt out of strict-index enforcement per session for ORM queries
SET strict_indexes = false;

-- Always inspect plans during tuning
EXPLAIN GET users WHERE email = $email SELECT id, name;
```

---

## 5. CLI Operations & Migrations

```bash
# 1. Generate 256-bit encryption key (mode 0600)
hpql keygen /etc/hpqld/master.key

# 2. Boot hpqld on Unix socket (and/or --listen-tls)
hpqld \
  --data-dir /var/lib/hpqld \
  --key-file /etc/hpqld/master.key \
  --unix-socket /run/hpqld/hpql.sock \
  --max-memory-mb 256 \
  --root-user root \
  --root-password "$HPQL_ROOT_PASSWORD"

# 3. Migrate from Prisma or MariaDB dump -> .hpql -> TypeScript types
hpql import prisma prisma/schema.prisma -o schema.hpql
hpql import mariadb --dump dump.sql -o schema.hpql
hpql codegen ts schema.hpql -o src/db/hpql.types.ts

# 4. Apply schema & benchmark
hpql -S /run/hpqld/hpql.sock -u root -p "$PW" -d myapp migrate schema.hpql
hpql -S /run/hpqld/hpql.sock -u root -p "$PW" -d myapp bench -c 32 -n 10000 -q "GET users WHERE email = 'a@b.c' SELECT id;"

# 5. Logical dump / export and re-import (portable `.hpql` or NDJSON)
hpql --local /var/lib/hpqld/hpql.hpqldb --key-file /etc/hpqld/master.key -d myapp dump -o dump.hpql
hpql --local /var/lib/hpqld/hpql.hpqldb --key-file /etc/hpqld/master.key -d myapp export --table users --format ndjson -o users.ndjson
hpql -S /run/hpqld/hpql.sock -u root -p "$PW" import hpql dump.hpql

# 6. Portable backup (encrypted by default, or `--no-encrypt`) & restore
hpql --local /var/lib/hpqld/hpql.hpqldb --key-file /etc/hpqld/master.key backup /backups/hpql.hpqlbak
hpql --local /var/lib/hpqld/hpql.hpqldb --key-file /etc/hpqld/master.key backup --no-encrypt /backups/hpql-plain.hpqlbak
hpql --local /var/lib/hpqld/restored.hpqldb --key-file /etc/hpqld/new-master.key restore /backups/hpql.hpqlbak --backup-key-file /etc/hpqld/master.key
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
```

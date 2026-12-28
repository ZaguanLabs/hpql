# `hpqld` Wire SDKs & Structured Retrieval (`SEARCH` / `CHANGES` / `TRACK` / `HISTORY` / `TRAVERSE`)

All five official server SDKs speak HPQL's zero-dependency binary `HPQL/1` protocol over Unix domain sockets (preferred for co-located apps), TLS 1.3 (default for TCP), or opt-in plaintext TCP (`insecure: true` on trusted private networks only).

---

## 1. TypeScript / Next.js (`@hpql/client`, `sdk/ts`)

```ts
import { HpqlClient, HpqlError, HpqlPool } from "@hpql/client";
import { getHpqlPool } from "@hpql/client/next";

// Next.js / server-wide singleton pool (separates distinct configs cleanly)
export const db = getHpqlPool({
  socketPath: process.env.HPQL_SOCKET ?? "/run/hpqld/hpql.sock",
  // Or TLS 1.3 TCP: host: "db.internal", port: 7432, caCertPath: "/etc/ssl/ca.pem"
  username: process.env.HPQL_USER!,
  password: process.env.HPQL_PASSWORD!,
  database: "myapp",
  maxConnections: 16,
  timeoutMs: 30_000,
});

// Query rows & AUTO_INCREMENT lastInsertId
const users = await db.queryRows<{ id: string; name: string }>(
  "GET users WHERE email = $email SELECT id, name, orders(LIMIT 5) { id, total_cents };",
  { email },
);
const ins = await db.query("PUT posts { title: $title };", { title: "Hello" });
if (ins.kind === "rows") console.log(ins.lastInsertId, ins.affected);

// Atomic server-side bulk insert (`Opcode::BulkInsert`)
const inserted = await db.bulkInsert("events", [
  { id: 1, kind: "signup" },
  { id: 2, kind: "login" },
]);

// Transaction with nested savepoints & AbortSignal support
await db.transaction(async (tx) => {
  await tx.query("PUT posts { title: $t };", { t: "Outer" });
  await tx.withSavepoint("sp1", async () => {
    await tx.query("PUT posts { title: $t };", { t: "Inner" });
  });
});

// Readiness check (metrics: true requires global ADMIN)
const health = await db.health(false);
```
- `BigInt` (> 2^53) and `decimal(p, s)` preserve exact precision; `Float32Array` or non-empty numeric arrays encode as `VecF32`, while `[]` encodes as JSON `"[]"`.
- Check `err instanceof HpqlError` → `err.code` (HTTP-like codes: `400` syntax, `401` auth, `403` permission, `409` conflict, `410` resnapshot, `413` resource limit with `err.limitKind`: `"work" | "memory" | "frame" | "deadline" | "other"`, `422` unindexed query).

---

## 2. Python (`hpql`, `sdk/python` — Sync & Asyncio)

```python
import os
from hpql import AsyncHpqlClient, AsyncHpqlPool, HpqlClient, HpqlPool

# Asyncio pooled client (preferred for FastAPI / Starlette / async workers)
async with AsyncHpqlPool(
    socket_path="/run/hpqld/hpql.sock",
    username=os.environ["HPQL_USER"],
    password=os.environ["HPQL_PASSWORD"],
    database="myapp",
    max_connections=16,
) as pool:
    rows = await pool.query_rows(
        "GET products WHERE in_stock = true NEAR(embedding, $vec, LIMIT 5) SELECT id, name, _distance;",
        {"vec": embedding},
    )
    affected = await pool.bulk_insert("events", [{"id": 1, "kind": "view"}])

    async with pool.transaction() as tx:
        res = await tx.query("PUT posts { title: $t };", {"t": "Hello"})
        print(res["last_insert_id"])
        async with tx.savepoint("sp1"):
            await tx.query("PUT posts { title: $t };", {"t": "Nested"})

# Synchronous client / pool (same API without `await`)
with HpqlPool(socket_path="/run/hpqld/hpql.sock", username="app", password="...", database="myapp") as pool:
    with pool.transaction() as tx:
        with tx.savepoint("sp1"):
            tx.query("PUT posts { title: $t };", {"t": "Sync"})
```
- `decimal.Decimal` preserves exact fixed-point precision; `[]` encodes as JSON, non-empty float/int sequences encode as `VecF32`.

---

## 3. Go (`github.com/ZaguanLabs/hpql/sdk/go` & `hpqlsql`)

### Native Binary Client (`hpql`)
```go
package main

import (
    "context"
    "time"
    "github.com/ZaguanLabs/hpql/sdk/go"
)

func example(ctx context.Context) error {
    client, err := hpql.Connect(ctx, hpql.Config{
        SocketPath: "/run/hpqld/hpql.sock",
        Username:   "app",
        Password:   "secret",
        Database:   "myapp",
        Timeout:    15 * time.Second,
    })
    if err != nil {
        return err
    }
    defer client.Close()

    rows, err := client.QueryRows(ctx, "GET users WHERE email = $email SELECT id, name;", map[string]any{"email": "a@b.com"})
    if err != nil {
        return err
    }
    _ = rows

    _, err = client.BulkInsert(ctx, "events", []map[string]any{{"id": 1, "kind": "boot"}})
    if err != nil {
        return err
    }

    return client.Transaction(ctx, func(ctx context.Context, tx *hpql.Client) error {
        if _, err := tx.Query(ctx, "PUT posts { title: $t };", map[string]any{"t": "Outer"}); err != nil {
            return err
        }
        return tx.Savepoint(ctx, "sp1", func(ctx context.Context, s *hpql.Client) error {
            _, err := s.Query(ctx, "PUT posts { title: $t };", map[string]any{"t": "Inner"})
            return err
        })
    })
}
```

### Standard `database/sql` / XORM Driver (`hpqlsql`)
```go
import (
    "database/sql"
    _ "github.com/ZaguanLabs/hpql/sdk/go/hpqlsql"
)

db, err := sql.Open("hpql", "unix:///run/hpqld/hpql.sock?user=app&password=secret&database=myapp&strict_indexes=false")
// Translates standard SQL (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, composite PK `CREATE TABLE`,
// `CREATE [UNIQUE] INDEX`, `DROP INDEX`, `JOIN ... USING`, `CROSS JOIN`, `LIMIT offset, count`,
// recursive inline `(SELECT ...)` subqueries, `COUNT(1)` -> `COUNT(*)`) and `?` -> `$p1, $p2, ...`.
// Native HPQL statements (`GET`, `PUT`, `TABLE`, `ALTER TABLE`, `SAVEPOINT`, `EXPLAIN`) pass through unchanged.
```

---

## 4. PHP 8.2+ (`hpql/php-client`, `sdk/php`)

```php
<?php
use Hpql\HpqlClient;

$db = HpqlClient::connect([
    'socketPath' => '/run/hpqld/hpql.sock',
    'username'   => 'app',
    'password'   => getenv('HPQL_PASSWORD'),
    'database'   => 'myapp',
    'timeoutSeconds' => 15.0,
]);

$rows = $db->queryRows('GET users WHERE email = $email SELECT id, name;', ['email' => $email]);
$res  = $db->query('PUT posts { title: $t };', ['t' => 'Hi']); // $res['lastInsertId']
$cnt  = $db->bulkInsert('events', [['id' => 1, 'kind' => 'login']]);

$db->transaction(function (HpqlClient $tx): void {
    $tx->query('PUT posts { title: $t };', ['t' => 'Outer']);
    $tx->savepoint('sp1', function (HpqlClient $s): void {
        $s->query('PUT posts { title: $t };', ['t' => 'Inner']);
    });
});
$db->close();
```
> Note: PHP client intentionally uses dedicated non-persistent sockets (`STREAM_CLIENT_CONNECT`) to prevent protocol desync and cross-tenant session bleed across PHP-FPM workers.

---

## 5. Rust Async Wire Client (`hpql-client`)

```rust
use std::collections::HashMap;
use std::path::PathBuf;
use hpql_client::{Client, ClientConfig, Endpoint};
use hpql_core::Value;

let cfg = ClientConfig {
    endpoint: Endpoint::UnixSocket(PathBuf::from("/run/hpqld/hpql.sock")),
    // Or Endpoint::Tls { host, port, ca_cert_pem }
    username: "app".into(),
    password: password,
    database: Some("myapp".into()),
};
let mut client = Client::connect(&cfg).await?;
client.query("BEGIN;", HashMap::new()).await?;
client.savepoint("sp1").await?;
client.query(
    "PUT posts { title: $t };",
    HashMap::from([("t".into(), Value::Str("Hello".into()))]),
).await?;
client.release_savepoint("sp1").await?;
client.query("COMMIT;", HashMap::new()).await?;
client.close().await?;
```

---

## 6. Structured Retrieval Statements (`SEARCH`, `CHANGES`, `TRACK`, `HISTORY`, `TRAVERSE`)

All five statements bind one JSON request parameter (`SEARCH <table> $request;`) and return a single row whose `result` JSON column holds the typed response. Every SDK (TS, Python, Go, PHP, Rust `hpql-client`, and `hpql-embedded`) exposes typed helpers (`search`, `estimateSearch`/`estimate_search`, `changes`, `searchBatches`).

### `SEARCH` (Batched Exact/Hybrid Vector + Lexical Retrieval on One Snapshot)
- Use `GET ... NEAR(v, $q, LIMIT k)` for a single ordered query.
- Use `SEARCH passages $r;` for a **batch of independent inputs** sharing one read boundary (`boundary`), optional grouping (`group_by`), lexical BM25 fusion, parent dependency checks (`dependencies`), and cached scopes (`--search-cache-mb`, default `64 MiB`).
- SDKs automatically negotiate `packed_f32_le` binary vector packing after the first response (`packed_supported: true`) and `pool.searchBatches(...)` in TypeScript automatically runs `estimateSearch`, pins one snapshot transaction, and halves batches if a resource limit (`work`/`memory`/`frame`) is hit.

```json
{
  "column": "v",
  "inputs": [{ "id": "q1", "vector": [0.1, 0.2], "text": "optional lexical query" }],
  "filter": { "owner_id": 42, "eligible": true },
  "group_by": "family",
  "fields": ["source_id", "start_offset", "end_offset"],
  "dependencies": [{
    "table": "sources",
    "source_id": "source_id",
    "source_version": "source_version",
    "version": "version",
    "filter": { "visible": true }
  }],
  "limit": 10
}
```
- Set `"estimate_only": true` with 1 input to plan batch page size without scoring.
- Inspect `EXPLAIN ANALYZE GET ... NEAR(...)` for `eligible_keys`, `vectors_visited`, `vectors_scored`, `rows_fetched`, `fallback_reason`, `scope_cached`, and microsecond `timings`.

### `TRACK`, `CHANGES`, `HISTORY` & `TRAVERSE`
- `TRACK <table> $req;` — enable ordered change tracking on a table.
- `CHANGES <table> $req;` — read paginated change feed (`{ "since": "...", "through": "...", "limit": 100 }`).
- `HISTORY <table> $req;` — read key version history.
- `TRAVERSE <table> $req;` — multi-hop graph traversal over an edge table (or use zero-JSON `prepare_traverse_i64` / `execute_traverse_i64` in `hpql-embedded` / `@hpql/embedded`).

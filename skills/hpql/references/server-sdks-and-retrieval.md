# Connect to hpqld over HPQL/1

Use the native HPQL socket or verified TLS (default TCP port 7432). The MySQL bridge has a separate listener. These clients send [native statements](language-and-sql.md). For embedded files see [embedded Rust and Node.js](embedded-rust-and-node.md). For search inputs, change cursors and graph payloads see [retrieval](retrieval.md).

The examples below read Dee from the [users fixture](../SKILL.md). Supply `HPQL_SOCKET`, `HPQL_USER`, `HPQL_PASSWORD` and `HPQL_DATABASE` through the process environment. The variable names are conventions for these examples. Pass the values into each SDK explicitly. Keep credentials on the server.

| SDK | Source in an HPQL checkout | Row query | Write result and cursor |
| --- | --- | --- | --- |
| TypeScript `@hpql/client` | `sdk/ts` | `queryRows` | `query` → `affected`, `lastInsertId`, `nextCursor` for `kind === "rows"` |
| Python `hpql` | `sdk/python` | `query_rows` | `query` → `affected`, `last_insert_id`, `next_cursor` |
| Go `hpql` | `sdk/go` | `QueryRows` | `Query` → `Affected`, `LastInsertID`, `NextCursor` |
| PHP `hpql/php-client` | `sdk/php` | `queryRows` | `query` → `rows`, `positionalRows`, `affected`, `lastInsertId`, `nextCursor`; `queryRaw` → positional `rows`, wire `types`, `rawRows` |
| Rust `hpql-client` | `crates/hpql-client` | `query` | `hpql_wire::QueryResponse::Rows` → `affected`, `last_insert_id`, `next_cursor` |

Send one statement per call. Bind without the dollar sign in parameter keys. Choose the full result method for messages, plans, counts and pagination. Use a reserved connection for session settings, transactions, savepoints and related reads. Avoid `USE` on arbitrary pooled calls. Set the database when connecting.

## TypeScript and Next.js

```ts
import { getHpqlPool } from "@hpql/client/next";

const pool = getHpqlPool({
  socketPath: process.env.HPQL_SOCKET!,
  username: process.env.HPQL_USER!,
  password: process.env.HPQL_PASSWORD!,
  database: process.env.HPQL_DATABASE!,
  maxConnections: 8,
  timeoutMs: 10000,
});

export async function findUser(email: string) {
  return pool.queryRows<{ id: number | bigint; name: string }>(
    "GET users WHERE email = $email SELECT id, name;", { email }
  );
}

export async function renameUser(id: number, name: string) {
  return pool.transaction(async tx => {
    const result = await tx.query(
      "UPDATE users WHERE id = $id SET name = $name RETURN id;", { id, name }
    );
    if (result.kind !== "rows" || result.affected !== 1) throw new Error("Missing user");
    return tx.withSavepoint("readback", s =>
      s.queryRows("GET users WHERE id = $id SELECT id, name;", { id })
    );
  });
}
```

- Use a Node-capable server runtime. `getHpqlPool` reuses a pool per configuration. For general TypeScript use `new HpqlPool(config)` or `await HpqlClient.connect(config)` from `@hpql/client`. Call `await pool.close()` for an owned pool or `await resetHpqlPool()` from the Next helper at shutdown or test teardown.
- For TLS omit `socketPath` and set `host`, `port` and optionally `caCertPath`. Pass an AbortSignal to supported methods, e.g. `pool.transaction(fn, signal)`. Cancellation during a write requires the same outcome checks as a disconnect.
- Use `bigint` for large i64 inputs, `Uint8Array` for bytes and `Float32Array` for vectors. Direct nonempty numeric arrays also encode as vectors. Empty arrays encode as JSON. Decimal outputs are formatted as exact strings.
- Other calls include `bulkInsert(table, rows)`, `health(false)`, `changes(table, request)`, `estimateSearch`, `search` and `pool.searchBatches(table, request, options)`.

## Python 3.10+ and asyncio

```python
import os
from hpql import HpqlPool, AsyncHpqlPool

config = dict(socket_path=os.environ["HPQL_SOCKET"], username=os.environ["HPQL_USER"],
              password=os.environ["HPQL_PASSWORD"], database=os.environ["HPQL_DATABASE"])
stmt = "GET users WHERE email = $email SELECT id, name;"

with HpqlPool(max_connections=4, **config) as pool:
    print(pool.query_rows(stmt, {"email": "dev@example.org"}))

async def rename_user(pool: AsyncHpqlPool, user_id: int, name: str):
    async with pool.transaction() as tx:
        async with tx.savepoint("edit"):
            result = await tx.query(
                "UPDATE users WHERE id = $id SET name = $name RETURN id;",
                {"id": user_id, "name": name},
            )
            if result["affected"] != 1:
                raise LookupError(user_id)
        return await tx.query_rows("GET users WHERE id = $id SELECT name;", {"id": user_id})
```

Create `async with AsyncHpqlPool(**config) as pool:` in the async application's lifespan. For a single session use `HpqlClient.connect(**config)` or `await AsyncHpqlClient.connect(**config)`. Synchronous transactions use `with pool.transaction() as tx:` and `with tx.savepoint("edit"):`. TLS options include `host`, `port` and `ca_cert_path`. Set `timeout` and `io_timeout` in seconds.

Python preserves `decimal.Decimal` and decodes bytes. A nonempty list of finite numbers encodes as a vector. Other methods include `bulk_insert`, `health`, `estimate_search`, `search` and `changes`. A generic structured request uses `tx.query_rows("TRAVERSE edges $r;", {"r": request})[0]["result"]`.

## Go and database/sql

```go
package main

import (
    "context"
    "fmt"
    "os"
    "time"

    hpql "github.com/ZaguanLabs/hpql/sdk/go"
)

func main() {
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()
    client, err := hpql.Connect(ctx, hpql.Config{
        SocketPath: os.Getenv("HPQL_SOCKET"), Username: os.Getenv("HPQL_USER"),
        Password: os.Getenv("HPQL_PASSWORD"), Database: os.Getenv("HPQL_DATABASE"),
    })
    if err != nil { panic(err) }
    defer client.Close()
    rows, err := client.QueryRows(ctx, "GET users WHERE email = $email SELECT id, name;",
        map[string]any{"email": "dev@example.org"})
    if err != nil { panic(err) }
    fmt.Println(rows)
}
```

- Use `client.Transaction(ctx, func(ctx context.Context, tx *hpql.Client) error { ... })` and `tx.Savepoint(ctx, "edit", fn)` with the same callback signature. Propagate errors to trigger rollback. Other methods include `BulkInsert`, `Health`, `Search`, `EstimateSearch` and `Changes`.
- For `database/sql` or XORM, register `_ "github.com/ZaguanLabs/hpql/sdk/go/hpqlsql"` and call `sql.Open("hpql", dsn)`. A Unix DSN has form `unix:///run/hpqld/hpql.sock?user=app&password=<encoded>&database=myapp`. Construct it with `net/url`, keep it private and use `PingContext` to verify. The driver translates a subset of SQL and `?` bindings, including CRUD, joins, subqueries and table/index DDL. It also passes native statements such as GET and PUT. Check ORM-generated SQL against the driver. Set `strict_indexes=false` only for intentional scan workloads.

## PHP 8.2+

```php
<?php
use Hpql\HpqlClient;
require __DIR__ . '/vendor/autoload.php';

$db = HpqlClient::connect([
    'socketPath' => getenv('HPQL_SOCKET'),
    'username' => getenv('HPQL_USER'),
    'password' => getenv('HPQL_PASSWORD'),
    'database' => getenv('HPQL_DATABASE'),
    'timeoutSeconds' => 10.0,
]);
try {
    $rows = $db->queryRows('GET users WHERE email = $email SELECT id, name;',
                           ['email' => 'dev@example.org']);
    print_r($rows);
} finally {
    $db->close();
}
```

Keep PHP query strings single quoted so PHP leaves `$email` intact.

- **TLS options:** omit `socketPath` and set `host`, `port`, and optionally `caCertPath`, `verifyPeer` (default `true`), `verifyPeerName` (default `true`), `allowSelfSigned` (default `false`), and `peerName` (defaults to `host`). Persistent streams are intentionally disabled.
- **Database switching:** `$db->currentDatabase()` (and `$db->database`) updates automatically after `USE <db>;` or `$db->useDatabase($name)`.
- **Duplicate columns & wire types:** `query()` returns both associative `rows` and lossless positional `positionalRows`. Use `$db->queryRaw($sql, $params)` for positional decoded `rows`, per-cell wire type tags (`types`, e.g. `Json` vs `Str`, `Bytes` vs `Str`, `Timestamp` vs `I64`, `Date` vs `I32`), and `rawRows`.
- **Explicit parameter wrappers:** bare nonempty numeric lists encode as `VecF32` for backward compatibility. Wrap binary data with `Hpql\HpqlBytes`, JSON parameters (especially numeric arrays such as `new HpqlJson([1, 2, 3])` or `HpqlJson::fromRaw('[1,2,3]')`) with `Hpql\HpqlJson`, and explicit vectors with `Hpql\HpqlVector`.
- **Transactions & retrieval helpers:** use `$db->transaction(function (HpqlClient $tx) { ... })` and `$tx->savepoint('edit', $callback)` (throw on failure). Other methods include `bulkInsert`, `health`, `search`, `estimateSearch`, `changes`, `track`, `history`, and `traverse`. Backtick identifiers support up to 256 non-control UTF-8 bytes.

## Async Rust

Use matching versions of `hpql-client`, `hpql-core` and `hpql-wire` with a Tokio runtime. This function can run from an async caller.

```rust
use hpql_client::{Client, ClientConfig, Endpoint};
use hpql_core::Value;
use hpql_wire::QueryResponse;
use std::{collections::HashMap, env};

async fn find_user(email: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = ClientConfig {
        endpoint: Endpoint::UnixSocket(env::var("HPQL_SOCKET")?.into()),
        username: env::var("HPQL_USER")?,
        password: env::var("HPQL_PASSWORD")?,
        database: Some(env::var("HPQL_DATABASE")?),
    };
    let connection = Client::connect(&cfg).await;
    cfg.zeroize_password();
    let mut client = connection?;
    let result = client.query(
        "GET users WHERE email = $email SELECT id, name;",
        HashMap::from([("email".into(), Value::Str(email.into()))]),
    ).await?;
    if let QueryResponse::Rows { columns, rows, .. } = result {
        println!("{columns:?} {rows:?}");
    }
    client.close().await?;
    Ok(())
}
```

Use `Endpoint::Tls { host, port, ca_cert_pem }` for TCP. Inside one mutable client, send `BEGIN;`, use `savepoint`, `rollback_to_savepoint` or `release_savepoint`, then send `COMMIT;` or `ROLLBACK;` with empty maps. Other calls include `bulk_insert`, `health`, `search` and `estimate_search`. Use `hpql_client::search::Search` for typed requests and `Value::Json(serialized_request)` with ordinary queries for the other retrieval statements.

## Batch and error handling

Bulk inserts are atomic per frame and require autocommit. Put parents first, chunk by encoded bytes as well as row count and verify each chunk. For multiple writes in a transaction use parameterized multi-row `PUT`. The wire payload limit is 16 MiB. A statement or work budget can impose a smaller limit.

Read `HpqlError.code` in TypeScript or Python, `*hpql.Error.Code` in Go, `HpqlException::$statusCode` in PHP or `hpql_core::HpqlError` variants in Rust. These are protocol codes. A driver can also report local transport errors.

| Code | Response |
| --- | --- |
| 400 | Check dialect, syntax offset, identifiers, parameter types and request shape. |
| 401 / 403 | Verify credentials, account host and database, then grants on all referenced objects. See [access and operations](operations-cli-and-bridge.md). |
| 409 | Distinguish a transaction conflict from invalid state. Roll back remaining work. Only retry a confirmed conflict from a fresh transaction, with bounded backoff and repeatable side effects. |
| 410 | Rebuild a change consumer from a [new baseline](retrieval.md). |
| 413 | Check work, memory, frame or deadline limits. Reduce page, projection or batch size and inspect the plan. A plain read may be retried on the pinned snapshot. Roll back failed writes or locking reads. |
| 422 | Repair an unindexed access path or explicitly permit a deliberate scan. |
| 500 | Inspect the actual message, including constraint and storage errors. Check [service health](health-and-shutdown.md) for I/O failures. |
| 504, lost commit or autocommit write reply | Outcome may be unknown. Reconnect and verify the operation's durable identifier or postcondition before any retry. |

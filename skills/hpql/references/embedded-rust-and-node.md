# Embedded Rust and Node.js

Use `hpql-embedded` (Rust) or `@hpql/embedded` (Node.js 20+, Electron, TypeScript) for local packed storage. Jump to the [Rust example](#rust), [Node example](#nodejs-and-typescript), [write paths](#transactions-and-bulk-loading) or [maintenance](#maintenance-and-recovery). For SQLite applications see [SQL methods and import](sqlite-compat.md).

## Opening and sharing files

| Choice | Rust | Node.js |
| --- | --- | --- |
| Discardable test | `Database::in_memory()?` | `Database.inMemory()` |
| File without encryption | `OpenOptions::new().unencrypted().open(path)?` | `Database.open(path, { encryption: { mode: "none" } })` |
| Existing key file | `Database::open_with_key_file(path, key_path)?` | `Database.open(path, { encryption: { mode: "keyFile", path: keyPath } })` |
| 32-byte key | `Database::open_encrypted(path, &key)?` with `EncryptionKey` | `Database.open(path, { encryption: { mode: "key", key } })` with Uint8Array |
| Passphrase | `Database::open_with_passphrase(path, passphrase)?` | `Database.open(path, { encryption: { mode: "passphrase", passphrase } })` |

- File opens default to unencrypted, full durability, strict indexes, logical database `default`, and creation if missing. Symlinked file paths are resolved safely for both read-write and read-only opens while preserving the symlink across compaction. For an existing file set `.create_if_missing(false)` or `createIfMissing: false`. Use the original encryption mode and key. Generate a new key only for a new file (`EncryptionKey::generate()` / `Database.generateEncryptionKey()`) and keep it available for subsequent opens and recovery.
- `HPQLPK1` uses checksums. `HPQLPKE1` uses XChaCha20-Poly1305 and derives passphrase keys with Argon2id. An encrypted server data directory and an embedded file have different formats.
- `StorageDurability::Full` / `"full"` syncs commits. `Normal` / `"normal"` can lose recent writes on power loss. Use `None` / `"none"` for rebuildable output. Preserve deliberate application settings.
- Share one writable handle per file, using `Arc<Database>` across Rust threads. Other processes can open read-only (`.read_only(true)` / `readOnly: true`) and call `refresh_snapshot()?` / `refreshSnapshot()` to observe subsequent commits and compaction. Use [hpqld](server-sdks-and-retrieval.md) for writers in multiple processes.
- Use `.cache_bytes(n)` and `.search_cache_bytes(n)` or `cacheBytes` and `searchCacheBytes` to tune distinct caches. The defaults are 4 MiB each. A write-only build can use zero. These settings do not cap total memory.

## Rust

The following example uses only `hpql-embedded`. Match crate versions if accessing raw `hpql_core::Value` or wire types. In the HPQL checkout the crate lives in `crates/hpql-embedded`.

```rust
use hpql_embedded::{Database, Error, params};
use std::ops::ControlFlow;

fn main() -> Result<(), Error> {
    let db = Database::in_memory()?;
    db.execute_batch("
        TABLE messages {
          id i64 PRIMARY KEY, room str, body str,
          INDEX by_room (room, id) INCLUDE (body),
          FULLTEXT INDEX words (body WEIGHT 1) TOKENIZER code
        };
    ")?;
    let insert = db.prepare("PUT messages { id: $id, room: $room, body: $body };")?;
    db.transaction(|tx| {
        tx.execute_prepared(&insert, &params! {
            "id" => 1_i64, "room" => "eng", "body" => "blue sky"
        })?;
        Ok(())
    })?;

    let stmt = db.prepare("GET messages WHERE room = $r ORDER BY id SELECT id, body;")?;
    let args = params! { "r" => "eng" };
    db.query_each(&stmt, &args, |row| {
        let id = row.get_at::<i64>(0)?;
        assert_eq!((id, row.str_col(1)), (1, Some("blue sky")));
        Ok(ControlFlow::Continue(()))
    })?;
    let hits = db.fts_search("messages", "words", "sky", 10)?;
    assert_eq!(hits.len(), 1);
    Ok(())
}
```

- `execute` returns `ExecOutcome` (message, plan or rows). For writes check `.affected()` and `.last_insert_id()`. Standalone autocommit writes (`execute`, `execute_prepared`, `execute_batch`) also sync `db.last_changes()`, `db.total_changes()`, `db.last_insert_rowid()` and SQL `changes()` (resetting to 0 on 0-row `UPDATE`/`DELETE`). `query` returns `Rows` with `.columns()`, `.first()`, `.iter()` and `.next_cursor()`. Use `query_as::<T>`, `query_one::<T>`, `query_scalar::<T>` or their prepared equivalents for typed results.
- Inspect `db.explain(statement, &args)?` (works on `GET`, `UPDATE` and `DELETE`, and resolves bound `LIMIT $n`), `stmt.is_compiled()`, `stmt.uses_covering_index()` and `stmt.uses_index_count()` on hot reads. For one borrowed value use `db.query_prepared_1(&stmt, "r", &value)?` or `db.query_each_1(&stmt, "r", &value, callback)?`. For several, `query_prepared_args` accepts a slice of name/value-reference pairs.
- A streaming `RowRef` borrows data for the callback. Copy anything retained. `str_col`, `bytes_col`, `i32_col`, `i64_col`, `bool_col` and `f64_col` return **Option**. Use `get::<T>("name")?` or `get_at::<T>(index)?` for a **Result**. Return `Ok(ControlFlow::Break(()))` to stop. Complex plans may materialize results.
- For persistent BM25F with filtering, `db.fts_search_rows("messages", "words", "sky", hpql_embedded::FtsSearchOptions::new(10), Some("room = $r"), &args, &["id", "body"])?` returns `(hits, rows)`. Requesting only the primary key in `select_cols` skips base-table reads entirely, and requesting columns covered by an `INDEX (pk) INCLUDE (...)` avoids decoding large row payloads; unfiltered/safe calls also use two-pass early stopping automatically. For OR use `.mode(FtsQueryMode::Or { min_should_match: 1 })`. Posting caps and explicit `early_stop` can change ranking.
- Repeated integer edge traversal uses `let plan = db.prepare_traverse_i64("edges", "from_id", "to_id", Some("kind"))?;` followed by `db.execute_traverse_i64(&plan, 1, Some("supports"), 2, 8, 120)?` for node/hop pairs. Use [structured retrieval](retrieval.md) for visibility, version and dependency checks.

## Node.js and TypeScript

For a source build, run `npm run build` inside `sdk/node-embedded` to create the platform-specific N-API addon. Check `index.d.ts` for signatures. Run in a Node-capable process with the addon packaged for the target platform.

```ts
import { Database } from "@hpql/embedded";

const db = Database.inMemory();
try {
  db.executeBatch(`
    TABLE messages {
      id i64 PRIMARY KEY, room str, body str,
      INDEX by_room (room, id) INCLUDE (body),
      FULLTEXT INDEX words (body WEIGHT 1) TOKENIZER code
    };
  `);
  const put = db.prepare("PUT messages { id: $1, room: $2, body: $3 };");
  await db.transactionAsync(async tx => {
    await tx.executePreparedAsync(put, [1, "eng", "blue sky"]);
    await tx.withSavepointAsync("edit", async s => {
      await s.executeAsync("UPDATE messages WHERE id = $id SET body = $body;",
                           { id: 1, body: "clear sky" });
    });
  });
  const read = db.prepare("GET messages WHERE room = $1 ORDER BY id SELECT id, body;");
  console.log(read.queryValues(["eng"])); // [[1, "clear sky"]]
  const { hits, rows } = await db.ftsSearchRowsAsync("messages", "words", "sky", {
    limit: 10, filterSql: "room = $r", params: { r: "eng" }, selectCols: ["id", "body"]
  });
  console.log(hits.length, rows[0]?.body); // 1, clear sky
} finally {
  db.close();
}
```

- Use `execute` for metadata. Narrow on `result.kind === "rows"` before accessing `affected`, `lastInsertId`, `nextCursor` or `rows`. Standalone writes (`execute`, `executeMany({ atomic: false })`, prepared executes) update `db.lastChanges`, `db.totalChanges`, `db.lastInsertRowid` and `changes()` (resetting to `0` on 0-row `UPDATE`/`DELETE`). Use `query` for objects, `queryOne` for one row or null, `queryValues` for arrays and `prepared.queryEach(params, callback)` for synchronous iteration. Return false to stop.
- Use `db.explain(statement, params)` on `GET`, `UPDATE` or `DELETE`; passing representative bindings resolves bound `LIMIT $n` so `STREAM PAGE` is reported accurately. For `ftsSearchRows` / `ftsSearchRowsAsync` on tables with large text/JSON columns, pass narrow `selectCols` (PK-only skips base-table reads; adding `INDEX (pk) INCLUDE (...)` reads from the covering index).
- Use named objects or positional arrays. Values include strings, booleans, null, numbers, `bigint` for i64, `Uint8Array` / Buffer for bytes, `Float32Array` for vectors and plain objects/arrays for JSON. Set `safeIntegers: true` to read i64 as bigint. A TypeScript row generic describes the expected shape without validating it.
- Await `*Async` operations before closing. Use `transactionAsync` with async callbacks and `transaction` with synchronous callbacks. Use `tx.queryPrepared` or `tx.executePrepared` inside a transaction. Calling the prepared object's methods directly uses the database handle.
- `db.prepareTraverseI64("edges", "from_id", "to_id", "kind")` returns a plan. Call `plan.execute(1, { allowedKind: "supports", maxHops: 2, fanOut: 8, maxVisited: 120 })` or `executeAsync`. Structured `db.search` is synchronous.

## Transactions and bulk loading

| Workload | Write path |
| --- | --- |
| Parameterized reads and writes with rollback | `db.transaction` and `tx.with_savepoint` / `tx.withSavepoint`. The outer callback commits on success and rolls back on error. Keep external effects out of retries. |
| Mixed Node statements | `db.executeMany([{ stmt: put, params: [2, "eng", "hello"] }], { atomic: true })`. Items can contain native strings, prepared native statements or prepared SQL. |
| Large single-writer transactions | `write_transaction` / `writeTransaction` serializes these writers and skips per-read dependency tracking. An intervening external commit can still cause a conflict. |
| Repeated inserts or patches | `tx.bulk_insert_positional` / `tx.bulkInsertPositional` takes rows in schema order. `tx.bulk_update_by_pk` / `tx.bulkUpdateByPk` takes the table, changed column names and pairs of key plus replacement values in that column order. |
| Initial build from a stream | Create tables and indexes on a fresh target. Use `BulkLoader`, batch by buffered bytes, finish, checkpoint, reopen and verify before publishing. `BulkLoader` evaluates `GENERATED ALWAYS AS (...) STORED` columns (whether omitted or passed as `null`) and indexes them. Use a fresh target after an interrupted build. |

For Rust, given the messages table above, an iterator of `(i64, String, String)` and a matching `hpql-core` dependency, load into an empty table with this function.

```rust
use hpql_core::Value;
use hpql_embedded::{Database, Error};

fn load(db: &Database, input: impl Iterator<Item = (i64, String, String)>) -> Result<usize, Error> {
    let mut loader = db.bulk_loader();
    for (id, room, body) in input {
        loader.push("messages", vec![Value::I64(id), Value::Str(room), Value::Str(body)]);
        if loader.buffered_bytes() >= 4 * 1024 * 1024 {
            loader.flush_chunk()?;
        }
    }
    let count = loader.finish()?;
    db.checkpoint()?;
    Ok(count)
}
```

Tune chunk size to available memory. `flush_chunk` defers manifest publication until `finish`. Rust also provides `bulk_loader_owned()` on `Arc<Database>`, `with_timeout`, `with_deadline`, `with_cancel` and `finish_table`. In Node, use `db.bulkLoader()`, `await loader.extendAsync(table, rows)`, `loader.bufferedBytes`, `await loader.flushChunkAsync()`, `await loader.finishAsync()` and `await db.checkpointAsync()`.

## Maintenance and recovery

- Rust `db.storage_stats()?` exposes file, live, dead, WAL and memory bytes, segment counts and format-upgrade status. Use `db.compact_if_needed(hpql_embedded::CompactPolicy::default())?` for policy-based maintenance. `compact_minor` / `compactMinor` merges smaller segments. `compact` / `compactAsync` can reclaim space online and can return false for an already clean file. Avoid an unconditional rewrite after each batch.
- Drop Rust handles or close Node handles before replacing a file. Test upgrades on a copy. New catalog features can prevent an older binary from opening the file.
- Match Rust `Error` variants or Node `HpqlError.code`. For `UNINDEXED`, `SYNTAX`, `TYPE_MISMATCH`, `CONSTRAINT` and `TX_STATE`, fix the query, input or session state. For `RESOURCE_LIMIT` reduce the batch or query work. For `CONFLICT` retry the whole transaction with a bound (`transaction_with_retry` or `write_transaction_with_retry` in Rust).
- On `COMMIT_OUTCOME_UNKNOWN`, reconcile before retry. For `STORAGE`, check file locks, permissions, free space and I/O. For `CORRUPT` or `CRYPTO`, preserve the original file and check the path, format, key and version before repair or restore.

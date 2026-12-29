# Embedded SDK Reference: `hpql-embedded` (Rust) & `@hpql/embedded` (Node.js / TS)

Use `hpql-embedded` (Rust) or `@hpql/embedded` (Node.js 20+ / Electron / TypeScript N-API) when you want a zero-daemon, zero-C, single-file local database backed by block-compressed LSM storage (`PackedStorage`).

---

## 1. Storage Architecture, Integrity & Concurrency

- **File Formats:**
  - `HPQLPK1` (**unencrypted**): LZ4 block-compressed LSM (8 KiB data/FTS blocks, 4 KiB secondary index blocks), prefix-compressed `KeyIndex`, 4 B/block `BlockDirectory`, per-segment footers (`SEG_FOOTER_V1`), 20 B/segment pointer manifest (`MANIFEST_V3`), A/B ping-pong superblocks, and **full CRC32C checksums** on every block, WAL frame, manifest, and superblock.
  - `HPQLPKE1` (**encrypted**): Authenticated `XChaCha20-Poly1305` AEAD per block/WAL/manifest/superblock using a 256-bit raw key, key file, or per-file salted `Argon2id` passphrase.
  - Both modes fail closed on physical corruption, wrong keys, or cross-mode opens with typed `HpqlError::Corrupt` (`HpqlError.code === 'CORRUPT'`), distinct from transient lock/IO errors (`STORAGE`), while auto-truncating torn trailing WAL bytes on crash recovery.
- **Durability Modes:**
  - `Full`: `fsync` on every commit (highest durability).
  - `Normal` (recommended default): OS-buffered WAL per commit + `fsync` on segment flush, checkpoint, and clean close.
  - `None`: no `fsync` (fastest for disposable caches / rebuildable indexes).
- **Compaction:** Size-tiered L0→L1 minor compaction runs automatically (32-segment default ceiling); configure via `auto_compact_segments(Some(n))` or call `db.compact_minor()` / online `db.compact()` (interior-mutable `&self`, preserves `PreparedStatement`s and file lock).
- **Multi-Process & Multi-Thread Concurrency:**
  - Single-process: `Database` is `Send + Sync` — share `Arc<Database>` across threads for concurrent lock-free snapshot reads and serialized MVCC writes.
  - Multi-process: 1 writer + unlimited concurrent `read_only(true)` / `{ readOnly: true }` processes (no exclusive flock for readers; call `reader.refresh_snapshot()` / `reader.refreshSnapshot()` to observe new WAL commits, flushed segments, or compacted inodes).
  - Safe close/reopen: Prepared statements hold `Weak<Database>` handles so `db.close()` immediately releases OS file locks even if prepared handles are still in scope.

---

## 2. Rust Embedded SDK (`hpql-embedded`)

### Opening Databases
```rust
use hpql_embedded::{Database, EncryptionKey, OpenOptions, StorageDurability};

// 1. Unencrypted local file (fastest for caches/indexers; full CRC32C integrity)
let db = OpenOptions::new()
    .unencrypted()
    .cache_bytes(4 * 1024 * 1024)       // 0 for cold write-only builds; 3–8 MiB for query processes
    .search_cache_bytes(0)              // > 0 only when using structured `SEARCH`
    .durability(StorageDurability::Normal)
    .strict_indexes(true)               // set false for SQLite-SQL apps with unindexed scans
    .auto_compact_segments(Some(8))
    .open("index.hpqldb")?;

// 2. Concurrent multi-process read-only reader
let reader = OpenOptions::new().unencrypted().read_only(true).open("index.hpqldb")?;
if reader.refresh_snapshot()? { /* catalog & snapshot updated */ }

// 3. Authenticated encrypted file (`HPQLPKE1`)
let key = EncryptionKey::generate();
let enc_db = Database::open_encrypted("vault.hpqldb", &key)?;
let kf_db  = Database::open_with_key_file("vault.hpqldb", "master.key")?;
let pw_db  = Database::open_with_passphrase("vault.hpqldb", "strong-passphrase")?;

// 4. In-memory ephemeral DB (tests / scratch)
let mem = Database::in_memory()?;
```

### Cold Bulk Indexing (`BulkLoader` & `OwnedBulkLoader`)
For 10k–1M+ row initial builds, open with `.cache_bytes(0).search_cache_bytes(0)` and stream positional rows in ~1.2 MiB chunks (keeps peak RSS ~11–14 MiB even on 800k+ row corpora):
```rust
use hpql_core::Value;

let mut loader = db.bulk_loader(); // or `arc_db.bulk_loader_owned()` for 'static + Send writer threads
for sym in stream_symbols() {
    loader.push("symbols", vec![Value::I64(sym.rowid), Value::Str(sym.id), Value::Str(sym.name)]);
    if loader.buffered_bytes() >= 1_200_000 {
        loader.flush_chunk()?; // compressed segment; defers manifest until finish()
    }
}
loader.finish()?;   // publishes one atomic manifest + A/B superblock flip
db.checkpoint()?;   // durable WAL flush + fsync
if db.segment_count()? > 1 {
    db.compact()?;  // online interior-mutable compaction
}
```

### Transactions, Savepoints, Batch Writes & Counters
```rust
let del_syms = db.prepare("DELETE symbols WHERE file_path = $f;")?;

// Use `write_transaction` (or `write_transaction_with_retry(16, ...)`) for single-writer multi-pass
// batches to skip per-row OCC read-set tracking while still failing closed on concurrent commits.
db.write_transaction(|tx| {
    tx.execute_prepared_1(&del_syms, "f", Value::Str(path.clone()))?;
    tx.bulk_insert_positional("symbols", new_rows)?;
    // Partial-patch specific columns by PK (sorted block-cached lookup, zero RowMap, raw-copies untouched cols):
    tx.bulk_update_by_pk("files", &["mtime", "content_hash"], file_updates)?;

    // Nested savepoints
    tx.with_savepoint("sp1", |s| {
        s.execute("PUT audit { msg: $m };", &params! { "m" => "attempt" })?;
        Ok(())
    })?;
    Ok(())
})?;

// Direct handle counters (O(1), no query roundtrip)
let (_last, _total, _rowid) = (db.last_changes(), db.total_changes(), db.last_insert_rowid());
```

### Low-Latency Compiled Queries, Zero-Copy `query_each`, FTS & Graph BFS
```rust
use std::ops::ControlFlow;
use hpql_embedded::{FtsQueryMode, FtsSearchOptions, params};

// Pre-compiled single-table GETs (covering FullScan, index-only COUNT(*), range/PK lookups)
let stmt = db.prepare("GET symbols WHERE file_path = $f SELECT id, name, start_line;")?;
assert!(stmt.uses_covering_index()); // check covering / stmt.uses_index_count()

// Zero-HashMap prepared lookups
let rows = db.query_prepared_1(&stmt, "f", &Value::Str("src/lib.rs".into()))?;
let rows2 = db.query_prepared_args(&stmt, &[("f", &Value::Str("src/lib.rs".into()))])?;

// Zero-copy O(1)-memory streaming scan (even across dirty tx and many segments!)
db.query_each_1(&stmt, "f", &Value::Str("src/lib.rs".into()), |row| {
    let id: &str = row.str_col(0)?;        // zero per-row String/Vec<Value> heap allocs!
    let line: i32 = row.i32_col(2)?;       // also: i64_col, f64_col, bool_col, bytes_col, is_null_col
    if line > 500 {
        return Ok(ControlFlow::Break(())); // early stop
    }
    Ok(ControlFlow::Continue(()))
})?;

// Typed serde deserialization & scalar helpers
// db.query_as::<T>(...), db.query_one::<T>(...), db.query_scalar::<T>(...)
// db.query_prepared_as::<T>(...), db.query_prepared_scalar::<T>(...)

// Persistent BM25F Full-Text Search (int & str/uuid/uuid7 PKs; code/trigram/unicode_cjk; NEAR(...))
let hits = db.fts_search("symbols", "idx_fts", "parse tree*", 25)?;
let (cols, matched_rows) = db.fts_search_rows(
    "symbols",
    "idx_fts",
    r#"NEAR("http" "handler", 10)"#,
    FtsSearchOptions::new(20).mode(FtsQueryMode::And),
    Some("lang = $l"),
    &params! { "l" => "rust" },
    &["id", "name"],
)?;

// Zero-JSON integer multi-hop graph BFS (supports covering & `WHERE col IS NOT NULL` partial indexes)
let plan = db.prepare_traverse_i64("relationships", "source_id", "target_id", Some("kind"))?;
let visited = db.execute_traverse_i64(&plan, start_rowid, Some("calls"), 2, 8, 32)?;
```

---

## 3. Node.js / Electron / TypeScript Embedded SDK (`@hpql/embedded`)

Located in `sdk/node-embedded`. Every query, transaction, prepared statement, `executeMany`, FTS search, traversal, bulk flush, and compaction has **both synchronous and non-blocking `*Async` forms** (running on the libuv worker pool so the Node/Electron event loop never stalls).

### Opening & Native Type Mapping
- JS types map natively: `null`/`undefined` → `Null`, `boolean` → `Bool`, `number` → `I64`/`F64`, `bigint` → `I64` (set `safeIntegers: true` on `OpenOptions` or `QueryOptions` to always return `BigInt` for 64-bit ints), `string` → `Str`, `Uint8Array`/`Buffer` → `Bytes`, `Float32Array` → `VecF32`, plain object/array → `Json`.
- **Fast parameter & row modes:**
  - Positional array params (`[val1, val2]`) bypass JS object key iteration and `HashMap` construction on hot sync prepared queries (`<= 32` params).
  - Compact array rows (`queryValues` / `queryOneValues` / `{ returnArrays: true }`) skip per-row JS object property allocation (~30–40% faster on point reads and range scans).

```ts
import { Database, HpqlError, importSqlite, importSqliteNativeAsync } from "@hpql/embedded";

const db = Database.open("./app.hpqldb", {
  encryption: { mode: "none" }, // or { mode: "key", key } | { mode: "keyFile", path } | { mode: "passphrase", passphrase }
  durability: "normal",         // "full" | "normal" | "none"
  cacheBytes: 4 * 1024 * 1024,
  strictIndexes: true,          // set false for SQLite-SQL mode with unindexed scans
  safeIntegers: false,
  readOnly: false,
  autoCompactSegments: 8,
});

// Prepared native HPQL (object rows or compact array rows + streaming queryEach)
const getByRoom = db.prepare("GET messages WHERE room = $1 SELECT id, body;");
const objs = getByRoom.query(["eng"]);
const arrs = getByRoom.queryValues(["eng"]); // [[id, body], ...]
const visitedCount = getByRoom.queryEach(["eng"], (row) => {
  if (row.id === "stop") return false; // returning false stops streaming early
});

// Atomic multi-statement batch (mix prepared HPQL, PreparedSql, or raw strings)
db.executeMany(
  [
    { stmt: "PUT messages { room: $1, body: $2 };", params: ["eng", "one"] },
    { stmt: "PUT messages { room: $1, body: $2 };", params: ["eng", "two"] },
  ],
  { atomic: true },
);

// Async transactions & nested savepoints (never blocks event loop)
await db.transactionAsync(async (tx) => {
  await tx.executeSqlAsync("INSERT INTO notes (body) VALUES (?)", ["keep"]);
  await tx.withSavepointAsync("sp1", async (s) => {
    await s.executeSqlAsync("INSERT INTO notes (body) VALUES (?)", ["discard"]);
    throw new Error("rollback sp1 only");
  }).catch(() => {});
});

// BulkLoader (parallel row encoding + async extend/flush keep event loop responsive)
const loader = db.bulkLoader();
await loader.extendAsync("messages", [["id1", "eng", "hello"], ["id2", "eng", "world"]]);
if (loader.bufferedBytes >= 128 * 1024 * 1024) await loader.flushChunkAsync();
await loader.finishAsync();
if (db.segmentCount() > 1) await db.compactAsync();

// FTS search with pushdown filter + projection
const res = await db.ftsSearchRowsAsync("messages", "idx_body", 'NEAR("auth" "token", 5)', {
  limit: 20,
  mode: "and",
  filterSql: "room = $r",
  params: { r: "eng" },
  selectCols: ["id", "body"],
});

// Handle counters & immediate lock release
console.log(db.lastChanges, db.totalChanges, db.lastInsertRowid);
db.close();
```

### Typed Error Handling (`HpqlError.code`)
```ts
try {
  db.executeSql("INSERT INTO users (id) VALUES (1)");
} catch (err) {
  if (err instanceof HpqlError) {
    // err.code is one of:
    // 'CORRUPT' | 'CONFLICT' | 'CONSTRAINT' | 'STORAGE' | 'SYNTAX' | 'UNINDEXED' |
    // 'TYPE_MISMATCH' | 'TX_STATE' | 'CRYPTO' | 'RESOURCE_LIMIT' | 'AUTH' |
    // 'PERMISSION' | 'RESNAPSHOT' | 'WIRE'
  }
}
```

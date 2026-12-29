# `@hpql/embedded`

Official Node.js / Electron / TypeScript N-API bindings for [`hpql-embedded`](../../crates/hpql-embedded) — a single-file, block-compressed relational + BM25F full-text + HNSW vector + `XChaCha20-Poly1305` encrypted database engine with zero external daemon.

## Features

- **Single-file storage**: LZ4 block-compressed LSM (`HPQLPK1` unencrypted with CRC32C checksums, or `HPQLPKE1` with `XChaCha20-Poly1305` AEAD + optional `Argon2id` passphrase).
- **Event-loop safe**: Every query, transaction (including prepared statements and atomic `executeMany`), bulk flush, FTS search, traversal, and compaction is available in both synchronous and non-blocking `*Async` forms running on the libuv worker thread pool.
- **Native JS types & fast encodings**: `string`, `number` / `bigint` (with opt-in `safeIntegers`), `boolean`, `null`, `Uint8Array` (`bytes`), `Float32Array` (`vec<f32, N>`), and JSON objects; zero-`HashMap` positional `HpqlValue[]` parameters and compact array-row output (`queryValues` / `returnArrays`).
- **Relational, triggers & JSON1**: ACID MVCC transactions with nested savepoints (`tx.savepoint` / `tx.withSavepoint`), composite primary keys, general partial, covering, and functional/expression indexes (including SQLite boolean `= 1`/`= 0` index probes), `BEFORE`/`AFTER` `CREATE TRIGGER` / `DROP TRIGGER` with `WHEN` subqueries + `RAISE()`, JSON1 scalar & aggregate functions (`json_group_array`, `json_group_object`, intermediate path auto-creation in `json_set`/`json_insert`) + `json_each`, SQL date/time & scalar functions, `UNION [ALL]` / `INTERSECT` / `EXCEPT`, `WITH` / `WITH RECURSIVE` CTEs (multi-anchor, writable CTEs, deep recursion), `CROSS JOIN` / `JOIN ... USING` / `LEFT JOIN` without `ON`, O(log N) per-left-row probe joins & filtered range `MIN`/`MAX`, snapshot-isolated `UPDATE`/`DELETE`, and window functions (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `COUNT`, `SUM`, `AVG`, `MIN`, `MAX`, `LAG`, `LEAD` with `ROWS` frames).
- **SQLite-SQL compatibility mode & streaming importer**: Drop-in `executeSql`, `executeSqlBatch`, `querySql`, and `prepareSql` (`PreparedSql`) supporting SQLite DDL, transactional DDL & `ALTER TABLE RENAME`, `DEFAULT CURRENT_TIMESTAMP`, `FTS5` `MATCH` + `bm25()` (including in CTEs and on hidden monotonic `rowid` for non-integer PKs), `PRAGMA`s & `pragma_*` table-valued functions (`pragma_table_info`, `pragma_index_list`, `pragma_index_info`, `pragma_foreign_key_list`, `pragma_data_version`), `sqlite_master`/`sqlite_schema`, `EXPLAIN QUERY PLAN`, `ON CONFLICT DO UPDATE WHERE`, `VACUUM`, `changes()`, `total_changes()`, `last_insert_rowid()`, transactional `AUTOINCREMENT` rollback on `ROLLBACK`/`SAVEPOINT`, and direct `db.lastChanges` / `db.totalChanges` / `db.lastInsertRowid` getters, plus a pure-Rust native `SQLite3` B-tree + WAL importer (`importSqlite`, `importSqliteNative`, `importSqliteNativeAsync`, and `scripts/import-sqlite.mjs`) and non-blocking `loader.extendAsync` for high-throughput migration from existing SQLite files.
- **Safe close & reopen**: Prepared statements hold `Weak<Database>` handles so `db.close()` immediately releases file locks even when prepared statements remain in scope.
- **Full-text search**: Persistent BM25F with `code`, `trigram` (case/diacritic-folded substrings with stride-3 minimum cover and `earlyStop`), and `unicode_cjk` (CJK bigrams + Latin) tokenizers across `i32`, `i64`, `uuid`, `uuid7`, and `str` primary keys.
- **Typed error codes**: `HpqlError.code` cleanly distinguishes `CORRUPT`, `CONFLICT`, `CONSTRAINT`, `STORAGE`, `SYNTAX`, `UNINDEXED`, `TYPE_MISMATCH`, `TX_STATE`, `CRYPTO`, and `RESOURCE_LIMIT`.

## Building & Testing Locally

```bash
cd sdk/node-embedded
npm run build      # builds release N-API .node addon
npm test           # runs Node test suite
npm run bench      # benchmarks @hpql/embedded vs node:sqlite (DatabaseSync)
```

## Quick Example

```ts
import { Database } from '@hpql/embedded';

const db = Database.open('./app.hpqldb', {
  encryption: { mode: 'none' },
  durability: 'normal',
  cacheBytes: 4 * 1024 * 1024,
});

db.executeBatch(`
  TABLE messages {
    id uuid7 PRIMARY KEY,
    room str,
    body str,
    FULLTEXT INDEX idx_body (body WEIGHT 1) TOKENIZER trigram
  };
`);

const hits = await db.ftsSearchRowsAsync('messages', 'idx_body', 'auth_token', {
  limit: 20,
  filterSql: 'room = $r',
  params: { r: 'eng' },
});
```

## Benchmark vs. `node:sqlite` (`DatabaseSync`)

Measured on Linux x86_64 (Node.js v26.13.0, release build, 25,000 rows with secondary covering index + full-text index, `npm run bench`):

| Benchmark | `@hpql/embedded` | `node:sqlite` (`DatabaseSync`) |
| --- | ---: | ---: |
| Bulk ingest + FTS (25,000 rows) | 150.3 ms (166,343/s) | 61.3 ms (407,653/s) |
| Point reads — object rows (10,000) | 32.6 ms (306,645/s) | 16.4 ms (611,442/s) |
| Point reads — array rows (10,000) | 23.3 ms (428,944/s) | 14.2 ms (701,979/s) |
| Index range scans — object rows (2,000) | 28.2 ms (70,993/s) | 22.1 ms (90,601/s) |
| Index range scans — array rows (2,000) | 17.8 ms (112,353/s) | 14.4 ms (138,715/s) |
| FTS queries (500) | **88.7 ms (5,636/s)** | 691.6 ms (723/s) |
| On-disk footprint | **3.09 MiB** | 3.98 MiB |

## Prebuilt Platform Targets

Published optional dependencies target:
- `darwin-arm64` (`aarch64-apple-darwin`)
- `darwin-x64` (`x86_64-apple-darwin`)
- `linux-x64-gnu` (`x86_64-unknown-linux-gnu`)
- `linux-arm64-gnu` (`aarch64-unknown-linux-gnu`)
- `win32-x64-msvc` (`x86_64-pc-windows-msvc`)
- `win32-arm64-msvc` (`aarch64-pc-windows-msvc`)

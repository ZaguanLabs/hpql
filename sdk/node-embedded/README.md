# `@hpql/embedded`

Official Node.js / Electron / TypeScript N-API bindings for [`hpql-embedded`](../../crates/hpql-embedded) — a single-file, block-compressed relational + BM25F full-text + HNSW vector + `XChaCha20-Poly1305` encrypted database engine with zero external daemon.

## Features

- **Single-file storage**: LZ4 block-compressed LSM (`HPQLPK1` unencrypted with CRC32C checksums, or `HPQLPKE1` with `XChaCha20-Poly1305` AEAD + optional `Argon2id` passphrase).
- **Event-loop safe**: Every query, transaction, bulk flush, FTS search, traversal, and compaction is available in both synchronous and non-blocking `*Async` forms running on the libuv worker thread pool.
- **Native JS types**: `string`, `number` / `bigint`, `boolean`, `null`, `Uint8Array` (`bytes`), `Float32Array` (`vec<f32, N>`), and JSON objects.
- **Relational & transactional**: ACID MVCC transactions with nested savepoints (`tx.savepoint` / `tx.withSavepoint`), composite primary keys, general partial & covering indexes, `UNION [ALL]`, `WITH` / `WITH RECURSIVE` CTEs, and window functions.
- **Full-text search**: Persistent BM25F with `code`, `trigram` (case/diacritic-folded substrings), and `unicode_cjk` (CJK bigrams + Latin) tokenizers across `i32`, `i64`, `uuid`, `uuid7`, and `str` primary keys.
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
| Bulk ingest + FTS (25,000 rows) | 152.0 ms (164,508/s) | 60.6 ms (412,270/s) |
| Point reads (10,000) | 30.8 ms (324,757/s) | 15.1 ms (662,716/s) |
| Index range scans (2,000) | 26.9 ms (74,226/s) | 21.3 ms (93,988/s) |
| FTS queries (500) | **132.5 ms (3,773/s)** | 662.0 ms (755/s) |
| On-disk footprint | **3.09 MiB** | 3.98 MiB |

## Prebuilt Platform Targets

Published optional dependencies target:
- `darwin-arm64` (`aarch64-apple-darwin`)
- `darwin-x64` (`x86_64-apple-darwin`)
- `linux-x64-gnu` (`x86_64-unknown-linux-gnu`)
- `linux-arm64-gnu` (`aarch64-unknown-linux-gnu`)
- `win32-x64-msvc` (`x86_64-pc-windows-msvc`)
- `win32-arm64-msvc` (`aarch64-pc-windows-msvc`)

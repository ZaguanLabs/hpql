# SQLite-SQL Compatibility Mode & Migration Reference

Both **`hpql-embedded`** (Rust) and **`@hpql/embedded`** (Node.js / Electron / TypeScript) include a built-in SQLite-SQL translator and runtime mode (`execute_sql`, `execute_sql_batch`, `query_sql`, `prepare_sql` in Rust; `executeSql`, `executeSqlBatch`, `querySql`, `queryOneSql`, `queryValuesSql`, `prepareSql`, `importSqlite` in Node.js).

> **Tip:** Open the database with `strict_indexes(false)` (Rust) or `{ strictIndexes: false }` (Node.js) when running existing SQLite applications whose queries may not cover every `WHERE` with an index.

---

## 1. Entry Points (Rust & Node.js)

| Operation | Rust (`hpql-embedded`) | Node.js / TS (`@hpql/embedded`) |
| :--- | :--- | :--- |
| Single statement | `db.execute_sql(sql, &params)` | `db.executeSql(sql, params, opts)` / `executeSqlAsync` |
| Query rows | `db.query_sql(sql, &params)` | `db.querySql(sql, params, opts)` / `queryOneSql` / `queryValuesSql` (+ `*Async`) |
| Multi-statement script | `db.execute_sql_batch(script)` | `db.executeSqlBatch(script)` / `executeSqlBatchAsync` |
| Prepared statement | `db.prepare_sql(sql)` → `db.query_prepared_sql(&ps, &params)` / `_args` / `_1` | `db.prepareSql(sql)` → `ps.execute`/`query`/`queryOne`/`queryValues` (+ `*Async`) |
| Inside transaction | `tx.execute_sql` / `tx.query_sql` / `tx.execute_prepared_sql` / `tx.query_prepared_sql` | `tx.executeSql` / `tx.querySql` / `tx.executePreparedSql` / `tx.queryPreparedSql` (+ `*Async`) |
| Import `.sqlite` file | `db.import_sqlite_native(path, &SqliteImportOptions::default())` | `importSqlite(src, dst, opts)` / `importSqliteNative` / `importSqliteNativeAsync` |

**Parameter binding in SQLite-SQL mode:**
- Positional `?` placeholders bind to 1-based keys (`"1"`, `"2"`, ...) in Rust `params! { "1" => v1, "2" => v2 }` or directly to a JS array `[v1, v2]` in `@hpql/embedded`.
- Named `:name`, `@name`, `$name` placeholders bind to `{ name: val }`.

---

## 2. Supported SQLite Feature Matrix (Verified)

### DDL & Schema
- `CREATE [TEMP|TEMPORARY] TABLE [IF NOT EXISTS]` with SQLite affinities (`INTEGER`, `INT`, `BIGINT`, `REAL`, `TEXT`, `BLOB`, `NUMERIC`, `BOOLEAN`), `PRIMARY KEY [AUTOINCREMENT]`, composite `PRIMARY KEY (a, b)`, `WITHOUT ROWID`, `UNIQUE`, `NOT NULL`, `DEFAULT <literal>`, `DEFAULT CURRENT_TIMESTAMP`, `REFERENCES ... ON DELETE/UPDATE CASCADE|RESTRICT|SET NULL`, and inline/trailing SQL comments.
- **Hidden monotonic `rowid` on non-integer PK tables:** Tables with `TEXT` / non-integer PKs automatically maintain a hidden monotonic `rowid` column (excluded from `SELECT *`, selectable via `SELECT rowid, ...`, usable in `JOIN ON tbl.rowid = ...`, `FTS5` `content_rowid='rowid'`, and trigger `OLD.rowid` / `NEW.rowid`) unless declared `WITHOUT ROWID`.
- **Transactional DDL:** `CREATE TABLE`, `DROP TABLE`, `ALTER TABLE ADD COLUMN`, `ALTER TABLE RENAME TO`, `ALTER TABLE RENAME COLUMN`, `CREATE [UNIQUE] INDEX` (including partial `WHERE ...` and functional/expression indexes like `(completed_at IS NULL)` or `(lower(email))`), `DROP INDEX`, `CREATE TRIGGER`, and `DROP TRIGGER` participate in transactions and roll back cleanly on `ROLLBACK` / `ROLLBACK TO SAVEPOINT`.
- `VACUUM` runs online compaction (`db.compact()`).

### DML, Joins, CTEs, Windows & Upserts
- Full `SELECT`, `INSERT [OR IGNORE | OR REPLACE] INTO ... VALUES ...`, `INSERT INTO ... SELECT ...` (including tableless `INSERT INTO t SELECT 1 WHERE ...`), `UPDATE [tbl AS alias] SET ... WHERE ...`, `DELETE FROM [tbl AS alias] WHERE ...`, `RETURNING ...`.
- `ON CONFLICT [(cols)] DO NOTHING` and `ON CONFLICT [(cols)] DO UPDATE SET col = excluded.col, ... [WHERE ...]` with simultaneous pre-row `SET` evaluation (`excluded.col != tbl.col` compares against the **pre-update** row).
- `UPDATE` and `DELETE` are two-phase **Halloween-safe** (self-referencing subqueries in `WHERE` and `SET` observe the pre-mutation snapshot), bind outer `AS alias` inside correlated subqueries and `RETURNING`, and automatically skip untouched secondary, partial, expression, unique, and FTS indexes (plus unaffected FKs on the fast positional `UPDATE` path).
- `INNER JOIN`, `LEFT [OUTER] JOIN` (with or without `ON`), `CROSS JOIN`, `JOIN ... USING (c1, ...)`, derived-table `JOIN`s (with empty-LHS short-circuiting, RHS `WHERE` / `INDEXED BY` / partial-index pushdown, and unique-PK RHS `INNER JOIN` reordering), correlated & cached uncorrelated (`WITH` CTE / derived / `UNION [ALL]`) `IN` / `EXISTS` / `NOT EXISTS` / scalar subqueries (with pre-plan `IN (SELECT ...)` and `WHERE` scalar subquery constant-folding), `INDEXED BY <index_name | sqlite_autoindex_<table>_<n>>` / `NOT INDEXED` query hints, streaming `MIN`/`MAX` index seeks (including scalar wrappers like `MAX(col) + 1` and `COALESCE(MAX(col), 0)`), and subqueries inside `JOIN ON`, `ORDER BY`, `OFFSET`, `IN (...)`/`NOT IN (...)`, `CASE`, `COALESCE`, and aggregates.
- Aggregate `FILTER (WHERE <expr>)` clauses (for `COUNT`, `SUM`, `AVG`, `TOTAL`, `MIN`, `MAX`, `GROUP_CONCAT`, `json_group_array`, `json_group_object`, including subquery filters with shared `SubqueryCache` and optional `OVER (...)`).
- `WITH` and `WITH RECURSIVE` (honoring `AS MATERIALIZED` barriers and flattening `AS NOT MATERIALIZED` / eligible single-use CTEs on `FROM` and `INNER`/`CROSS JOIN` RHS as well as simple derived subqueries `FROM (SELECT ...)`, eliminating dead 1-to-1 PK/`UNIQUE` `LEFT JOIN`s, streaming 1-to-1 PK `LEFT JOIN`s including expression/subquery PK probes with selective `IndexedRowView` column decoding, zero-`RowMap` positional tuple execution for materialized CTEs/derived tables, multi-anchor `UNION` / `UNION ALL`, up to `100,000` iterations, writable CTEs, and automatic unused CTE pruning).
- Window functions: `ROW_NUMBER()`, `RANK()`, `DENSE_RANK()`, `COUNT`, `SUM`, `AVG`, `MIN`, `MAX`, `LAG`, `LEAD` with `PARTITION BY`, `ORDER BY`, and `ROWS BETWEEN ... AND ...` frames.
- Tuple keyset comparisons: `(a, b) > (?, ?)`, parameterized `LIMIT ? OFFSET ?`, unary `+`/`-`/`NOT` (handling SQLite `0`/`1` booleans like `NOT json_valid(body)`).

### `FTS5` Virtual Tables & Proximity Search
```sql
CREATE VIRTUAL TABLE docs_fts USING fts5(
  title, body,
  content='docs', content_rowid='rowid',
  tokenize='trigram'   -- 'trigram' | 'unicode61' | default (code)
);

-- Standard MATCH, bm25(), ORDER BY rowid DESC (uncapped when no LIMIT pushed), CTE MATCH, and NEAR(...)
SELECT rowid, bm25(docs_fts) AS score
FROM docs_fts
WHERE docs_fts MATCH 'NEAR("run" "the" "app", 51)'
ORDER BY score ASC
LIMIT 20;

-- FTS5 maintenance commands
INSERT INTO docs_fts(docs_fts) VALUES('delete-all');
INSERT INTO docs_fts(docs_fts) VALUES('rebuild');
```
- `NEAR(phrase1 phrase2 ..., N)` supports order-independent proximity matching with default `N = 10` when omitted, multi-word quoted phrases, and exact SQLite intervening-token distances for `trigram`, `unicode61`/`unicode_cjk`, and `code` tokenizers (lowercase `"near"` stays a literal search term).
- Contentless syntax (`content='', contentless_delete=1`) is supported seamlessly.
- Multi-row `INSERT INTO <fts5> (...) SELECT ...` (64+ rows) automatically routes through the parallel sorted FTS posting builder (`bulk_load_sorted` in autocommit or `insert_positional_fast_tx` in explicit transactions) for fast full-text rebuilds.

### Triggers, JSON1, Introspection & `PRAGMA`s
- **`BEFORE` and `AFTER` triggers** (`INSERT`, `UPDATE [OF cols]`, `DELETE`) with `WHEN` clauses (including correlated subqueries), `OLD.*`/`NEW.*` + `OLD.rowid`/`NEW.rowid`, and `RAISE(IGNORE | ABORT | ROLLBACK | FAIL, 'msg')`.
- **JSON1:** `json`, `json_valid`, `json_extract` (plus `->` / `->>`), `json_type`, `json_array_length`, `json_object`, `json_array`, `json_set` & `json_insert` (auto-creating missing intermediate objects and `[0]`/`[#]` arrays), `json_replace` (no-op on missing paths), `json_remove`, `json_patch`, `json_quote`, `json_group_array`, `json_group_object`, and correlated `json_each(col)` in `SELECT` / `UPDATE` / `DELETE`.
- **Metadata & `EXPLAIN QUERY PLAN`:**
  - `sqlite_master` / `sqlite_schema` queries.
  - `EXPLAIN QUERY PLAN SELECT ...` returning SQLite-shaped rows (`id`, `parent`, `notused`, `detail`).
  - Standalone `PRAGMA` statements: `table_info`, `table_xinfo`, `database_list`, `page_size`, `page_count`, `freelist_count`, `data_version`, `auto_vacuum`, `journal_mode`, `synchronous`, `busy_timeout`, `foreign_keys`, `cache_size`, `temp_store`, `wal_checkpoint`, `incremental_vacuum`.
  - **`pragma_*` table-valued functions:** `pragma_table_info('t')`, `pragma_table_xinfo('t')`, `pragma_database_list`, `pragma_page_size`, `pragma_page_count`, `pragma_freelist_count`, `pragma_data_version` (including combined queries like `SELECT data_version, total_changes() FROM pragma_data_version`).
- **SQLite Session & Value Semantics:**
  - Booleans returned as `0`/`1` integers in SQLite mode (`true`/`false` in native HPQL).
  - `INTEGER`, `REAL`, `NUMERIC`, and implicit `rowid` columns coerce well-formed numeric strings in comparisons (`WHERE rowid > ?` / `WHERE n = ?` with `"1"` / `"2"` / 64-bit `CAST(rowid AS TEXT)` cursors, including PK/index/range lookups and `PreparedSql`), while untyped literals (`SELECT 1 = '1'` → `0`) and `TEXT` column vs integer parameters keep exact SQLite rules.
  - JSON1 mutators coerce to `TEXT` columns and return JSON strings.
  - `length(TEXT)` counts **Unicode characters** (`6` for `'RÉSUMÉ'`), while `length(CAST(x AS BLOB))` and `octet_length(TEXT)` count **bytes** (`8`).
  - `changes()`, `total_changes()`, and `last_insert_rowid()` work standalone, inside `SELECT ... FROM pragma_data_version`, and directly via `db.lastChanges` / `db.totalChanges` / `db.lastInsertRowid`.
  - `ROLLBACK` and `ROLLBACK TO SAVEPOINT` restore `AUTOINCREMENT` sequences cleanly in SQLite mode.

---

## 3. Native Pure-Rust Migration from Existing SQLite Files (`import_sqlite_native` / `importSqlite`)

Both Rust (`hpql-embedded`) and Node.js (`@hpql/embedded`) include a pure-Rust (`#![forbid(unsafe_code)]`, zero-external-dep) `SQLite3` B-tree + live `-wal` reader that streams directly into HPQL's parallel `BulkLoader`:
- **Index-before-load DDL ordering**: Creates physical tables (with automatic FK dependency retry ordering), secondary/partial/expression indexes (with per-row `json_extract` caching), and virtual tables *before* `BulkLoader`, populates all tables and readable `FTS5` indexes in parallel with durability suspended to `'none'`, creates triggers *after* `loader.finish()`, compacts only if `segment_count() > 1`, and finishes with a durable `checkpoint()`.
- **Full SQLite fidelity**: Reads uncheckpointed `-wal` committed frames, multi-page overflow chains, `WITHOUT ROWID` index B-trees, exact `rowid` preservation (including deletion gaps on `TEXT PRIMARY KEY` tables), `ALTER TABLE ADD COLUMN` defaults, standalone & external-content `FTS5` tables, and cleanly skips internal shadow tables and contentless `FTS5` (`content = ''`) row reads.

```rust
use hpql_embedded::{Database, SqliteImportOptions};

let db = Database::builder().unencrypted().strict_indexes(false).open("./migrated.hpqldb")?;
let stats = db.import_sqlite_native("./legacy.sqlite", &SqliteImportOptions::default())?;
println!("imported {} rows in {:.1} ms", stats.rows, stats.duration_ms);
```

```ts
import { importSqlite, importSqliteNativeAsync } from "@hpql/embedded";

// Uses the pure-Rust native SQLite3 reader by default (pass { engine: "node:sqlite" } for JS fallback)
const stats = importSqlite("./legacy.sqlite", "./migrated.hpqldb", {
  flushBytes: 128 * 1024 * 1024, // default 128 MiB byte-budget chunking
  batchRows: 16384,
  compact: true,
  openOptions: {
    encryption: { mode: "passphrase", passphrase: process.env.DB_PASS! },
    durability: "normal",
    strictIndexes: false,
  },
});
console.log(stats); // { tables, indexes, triggers, rows, durationMs }

// Non-blocking worker-thread migration (keeps Node.js / Electron event loop responsive)
const asyncStats = await importSqliteNativeAsync("./legacy.sqlite", "./migrated-async.hpqldb");
```

CLI helper script (inside `sdk/node-embedded`):
```bash
node scripts/import-sqlite.mjs ./legacy.sqlite ./migrated.hpqldb
```

---

## 4. Subtle Differences vs. SQLite to Keep in Mind

1. **Strict indexes default:** Native HPQL defaults to `strictIndexes: true`. Always pass `{ strictIndexes: false }` (or `.strict_indexes(false)`) when porting an existing SQLite codebase that runs unindexed scans.
2. **Column types are enforced:** Unlike SQLite's dynamic flexible typing, HPQL enforces declared column types (with sensible SQLite-mode coercions for `0`/`1` bools and JSON-to-TEXT). Don't insert arbitrary strings into `INTEGER` columns.
3. **`CHECK` constraints & `GENERATED` columns:** Not enforced natively — move invariants into `BEFORE` triggers with `RAISE(ABORT, ...)` or application validation.
4. **Only listed `pragma_*` TVFs exist:** Use `pragma_table_info`, `pragma_table_xinfo`, `pragma_database_list`, `pragma_page_size`, `pragma_page_count`, `pragma_freelist_count`, and `pragma_data_version` (or inspect indexes/triggers via `sqlite_master` / `sqlite_schema`).
5. **Single writer, multi-process readers:** Embedded files allow 1 read-write process plus arbitrary concurrent `readOnly: true` processes (calling `refreshSnapshot()` to pick up new commits/compactions). Use `hpqld` if multiple processes need concurrent write access.

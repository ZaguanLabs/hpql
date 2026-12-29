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
| Import `.sqlite` file | *(via SQLite dump or `@hpql/embedded` `importSqlite`)* | `importSqlite(srcSqlitePath, destPathOrDb, { chunkSize, compact, openOptions })` |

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
- `UPDATE` and `DELETE` are two-phase **Halloween-safe** (self-referencing subqueries in `WHERE` and `SET` observe the pre-mutation snapshot) and bind outer `AS alias` inside correlated subqueries and `RETURNING`.
- `INNER JOIN`, `LEFT [OUTER] JOIN` (with or without `ON`), `CROSS JOIN`, `JOIN ... USING (c1, ...)`, derived-table `JOIN`s, correlated `EXISTS` / `NOT EXISTS` / scalar subqueries over base tables, CTEs, and derived tables, and subqueries inside `JOIN ON`, `ORDER BY`, `OFFSET`, `IN (...)`/`NOT IN (...)`, `CASE`, `COALESCE`, and aggregates.
- `WITH` and `WITH RECURSIVE` (including `AS MATERIALIZED` / `AS NOT MATERIALIZED`, multi-anchor `UNION` / `UNION ALL`, up to `100,000` iterations, writable CTEs, and automatic unused CTE pruning).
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

## 3. Streaming Migration from Existing SQLite Files (`importSqlite`)

In Node.js (`@hpql/embedded`), migrate any SQLite `.db`/`.sqlite` file directly into an HPQL file (unencrypted or encrypted) in bounded memory chunks. Physical tables are bulk-loaded first in `ORDER BY rowid ASC` order (for non-`WITHOUT ROWID` tables), followed by secondary/partial/expression indexes, virtual tables (skipping FTS5 shadow tables and contentless `content = ''` row reads safely), and triggers:

```ts
import { importSqlite } from "@hpql/embedded";

const stats = importSqlite("./legacy.sqlite", "./migrated.hpqldb", {
  chunkSize: 5000,
  compact: true,
  openOptions: {
    encryption: { mode: "passphrase", passphrase: process.env.DB_PASS! },
    durability: "normal",
    strictIndexes: false,
  },
});
console.log(stats); // { tables, indexes, triggers, rows, durationMs }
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

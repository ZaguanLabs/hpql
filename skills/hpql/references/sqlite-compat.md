# Embedded SQLite SQL and migration

Use the [embedded libraries](embedded-rust-and-node.md) for SQL translation. They store data in HPQL format. Import an existing SQLite file into a fresh target before opening it as HPQL. The server CLI and MySQL bridge have different interfaces.

## Choose a call

| Operation | Rust `hpql-embedded` | Node.js `@hpql/embedded` |
| --- | --- | --- |
| Single statement | `db.execute_sql(sql, &args)?` | `db.executeSql(sql, args)` |
| Read rows or `RETURNING` | `db.query_sql(sql, &args)?` | `db.querySql`, `queryOneSql`, `queryValuesSql` |
| Unbound script | `db.execute_sql_batch(script)?` | `db.executeSqlBatch(script)` |
| Repeated statement | `db.prepare_sql(sql)?`, then `db.query_prepared_sql(&ps, &args)?` or `execute_prepared_sql` | `db.prepareSql(sql)`, then `ps.query(args)`, `ps.queryOne(args)`, `ps.queryValues(args)` or `ps.execute(args)` |
| Transaction callback | `tx.execute_sql`, `tx.query_sql` | `tx.executeSql`, `tx.querySql`, `tx.executePreparedSql`, `tx.queryOnePreparedSql`, `tx.queryPreparedSql` |

- In 0.9.1 SQL methods permit scans internally, even on a handle with strict native indexes. Keep strict native checks unless the native workload needs a different policy. Use `EXPLAIN QUERY PLAN SELECT ...` to identify costly scans. Inspect the `detail` field.
- Bind `?` from one-based Rust keys (`params! { "1" => value }`) or a JS array (`[value]`). Bind `:name`, `@name`, `$name` by bare name. An omitted `?` can silently yield null, including in prepared queries. Check parameter counts. A missing native `$name` raises an error.
- SQL batches share a session. Include `BEGIN` and `COMMIT` when the whole script needs to be atomic. For bound statements use a transaction callback and its handle. In Rust the borrowed `EmbeddedTx` accepts SQL strings. For prepared SQL inside a transaction call `db.begin_transaction_owned()?` on an `Arc<Database>`, then use `execute_prepared_sql` or `query_prepared_sql` on the resulting `OwnedEmbeddedTx` and commit explicitly. Node also has asynchronous `*Async` variants for execution and queries.

## Run a small port

```rust
use hpql_embedded::{Database, Error, params};

fn main() -> Result<(), Error> {
    let db = Database::in_memory()?;
    db.execute_sql_batch("
        CREATE TABLE notes (
          id INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL, body TEXT NOT NULL
        );
        CREATE INDEX by_room ON notes(room, id);
    ")?;
    let id = db.transaction(|tx| {
        let rows = tx.query_sql(
            "INSERT INTO notes(room, body) VALUES (?, ?) RETURNING id",
            &params! { "1" => "eng", "2" => "hello" },
        )?;
        rows.first().unwrap().get::<i64>("id")
    })?;
    let ps = db.prepare_sql("SELECT body FROM notes WHERE id = :id")?;
    let rows = db.query_prepared_sql(&ps, &params! { "id" => id })?;
    assert_eq!(rows.first().unwrap().str_col(0), Some("hello"));
    Ok(())
}
```

```ts
import { Database } from "@hpql/embedded";

const db = Database.inMemory();
try {
  db.executeSqlBatch(`
    CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL, body TEXT NOT NULL);
    CREATE INDEX by_room ON notes(room, id);
  `);
  const ins = db.prepareSql("INSERT INTO notes(room, body) VALUES (?, ?) RETURNING id");
  const created = db.transaction(tx =>
    tx.queryOnePreparedSql<{id: number}>(ins, ["eng", "hello"])
  );
  if (!created) throw new Error("Missing inserted id");
  console.log(db.queryOneSql("SELECT body FROM notes WHERE id = :id", { id: created.id }));
} finally {
  db.close();
}
```

## Check compatibility by behavior

| Surface | What to exercise |
| --- | --- |
| Schema | `INTEGER`, `REAL`, `NUMERIC`, `TEXT`, `BLOB` affinities, composite keys, `COLLATE NOCASE`, foreign keys, defaults including `CURRENT_TIMESTAMP` and parenthesized scalar expressions. Both column and table `CHECK` constraints are enforced. `GENERATED ALWAYS AS (...) STORED` and `VIRTUAL` expressions recompute on writes. |
| DDL | Test `CREATE TABLE`, `ALTER TABLE ... ADD COLUMN`, table/column renames, `DROP TABLE`, triggers and unique, expression or partial indexes within a transaction and after rollback to a savepoint. Reprepare statements that depend on changed schemas. |
| Identity | `INTEGER PRIMARY KEY` aliases rowid on ordinary tables. Other keys, including text, can have a separate hidden `rowid` omitted from `SELECT *`. `WITHOUT ROWID` has no hidden rowid, requires explicit keys and rejects `AUTOINCREMENT`. Check any use of `rowid`, `_rowid_` and `oid` against declared columns. |
| Mutations | `INSERT ... VALUES`, `INSERT ... SELECT`, `INSERT OR IGNORE`, `OR REPLACE`, `UPDATE`, `DELETE`, `RETURNING`, `ON CONFLICT (key) DO NOTHING` and `DO UPDATE SET body = excluded.body WHERE ...`. An assignment reads the previous row. Verify conflict policy and trigger effects with several rows. |
| Transactions | `ROLLBACK` and `ROLLBACK TO SAVEPOINT` restore SQLite-mode auto-increment sequence state. Check `changes()`, `total_changes()`, `last_insert_rowid()` or handle getters `lastChanges`, `totalChanges`, `lastInsertRowid`. Prefer `RETURNING` for identifying an individual write on a shared handle. |
| Triggers | `BEFORE` / `AFTER` insert, update, `UPDATE OF`, delete, `WHEN`, `OLD`, `NEW`, `SELECT RAISE(IGNORE)` and `SELECT RAISE(ABORT, 'message')`. Test `FAIL` and `ROLLBACK` with enclosing transactions. |
| Queries | Tableless SELECT, joins including `USING`, derived tables, correlated subqueries, `IN`, `EXISTS`, set operations, `WITH [RECURSIVE]`, `AS MATERIALIZED`, `AS NOT MATERIALIZED`, aggregate `FILTER (WHERE ...)`, windows with `ROWS` frames, tuple keysets, `INDEXED BY` and `NOT INDEXED`. |
| Values | Check numeric strings, affinity-dependent comparisons, nulls in `NOT IN`, i64 precision and binary values such as `zeroblob(4)`. SQLite-mode booleans are 0/1. `SELECT 1 = '1'` gives 0. `length('RÉSUMÉ')` gives 6 and `octet_length('RÉSUMÉ')` gives 8. BLOB lengths count bytes. |
| JSON1 | Test the [JSON functions](language-and-sql.md), `->`, `->>`, correlated `json_each` and grouping. `json_set` and `json_insert` can create intermediate paths. `json_replace` requires an existing path. Verify output text versus typed values. |

### FTS5

```sql
CREATE VIRTUAL TABLE docs_fts USING fts5(body, tokenize='unicode61');
INSERT INTO docs_fts(rowid, body) VALUES (7, 'blue winter sky');
SELECT rowid, bm25(docs_fts) AS score
FROM docs_fts
WHERE docs_fts MATCH 'NEAR("blue" "sky", 2)'
ORDER BY score ASC LIMIT 10;
```

Expect rowid 7. Use `MATCH ?` in the application. FTS5 proximity uses intervening token distances. The default distance is 10. Tokenizers include `unicode61`, `trigram` and `code`. For external content such as `content='docs', content_rowid='rowid'`, verify initial population and trigger maintenance on insert, update and delete. Verify contentless indexes separately. `INSERT INTO docs_fts(docs_fts) VALUES('rebuild')` rebuilds from available content. `'delete-all'` clears indexed content.

### Introspection and maintenance

- Query `sqlite_master` / `sqlite_schema`, `PRAGMA table_info(t)`, `PRAGMA table_xinfo(t)`, `PRAGMA index_list(t)`, `PRAGMA index_info(idx)` or `PRAGMA foreign_key_list(t)`. `table_info` omits generated columns. `table_xinfo` uses hidden 2 for virtual and 3 for stored.
- Table-valued forms include `pragma_table_info('t')`, `pragma_table_xinfo('t')`, `pragma_index_list('t')`, `pragma_index_info('idx')`, `pragma_foreign_key_list('t')`, `pragma_database_list`, `pragma_data_version`, `pragma_page_size`, `pragma_page_count`, `pragma_freelist_count`, `pragma_user_version`, `pragma_application_id`, `pragma_foreign_keys`, `pragma_synchronous` and `pragma_journal_mode`.
- Check `foreign_keys`, `recursive_triggers`, `busy_timeout`, `user_version`, `application_id` and `synchronous` on the intended handle. `synchronous` changes durability. `VACUUM` compacts. Other compatibility settings include `cache_size`, `temp_store`, `auto_vacuum`, `wal_checkpoint` and `incremental_vacuum`.
- Some answers are compatibility values. In 0.9.1 `journal_mode` reports `wal` and `integrity_check` / `quick_check` return a fixed `ok`. Verify migrated data by reopening and comparing real queries.

## Import a SQLite file

1. Use a consistent SQLite snapshot. The native reader handles committed WAL frames. If copying files, keep the matching WAL or create a self-contained snapshot through SQLite. Preserve the source.
2. Choose a new, empty HPQL target with the intended encryption. Keep it private during loading. The importer can suspend durability for bulk work and can leave a partial target after failure.
3. Pick one of the following methods. Rust expects an open destination database. In Node a target path lets the helper open and close it. When given a handle, the caller owns it.

```rust
use hpql_embedded::{Database, Error, SqliteImportOptions};

fn migrate(db: &Database) -> Result<(), Error> {
    let stats = db.import_sqlite_native("legacy.sqlite", &SqliteImportOptions::default())?;
    println!("Imported {} rows in {:.1} ms", stats.rows, stats.duration_ms);
    Ok(())
}
```

```ts
import { importSqliteNativeAsync } from "@hpql/embedded";

const passphrase = process.env.DB_PASS;
if (!passphrase) throw new Error("Set DB_PASS for the new target");
const stats = await importSqliteNativeAsync("legacy.sqlite", "migrated.hpqldb", {
  openOptions: { encryption: { mode: "passphrase", passphrase }, durability: "full" },
  compact: true
});
console.log(stats.tables, stats.rows, stats.indexes, stats.triggers, stats.durationMs);
```

Synchronous `importSqlite` defaults to the native reader. `engine: "node:sqlite"` selects the JS fallback where available. For a disposable **unencrypted** conversion from `sdk/node-embedded`, use `node scripts/import-sqlite.mjs legacy.sqlite migrated.hpqldb`. Tune `flush_bytes` / `flushBytes` and `batch_rows` / `batchRows` for memory. The native importer creates indexes before bulk data and triggers afterward. It reads ordinary and WITHOUT ROWID tables, standalone FTS content and supported external-content FTS. It skips contentless row reads and external content backed by WITHOUT ROWID tables.

Before switching callers, reopen with the intended options. Compare per-table counts, primary keys and rowid gaps, nulls, BLOBs, generated values, index definitions, representative joins and FTS matches. Rebuild missing search data from authoritative text. Exercise constraints, triggers, rollback and a restart on a copy. Keep the prior database until the application checks pass.

---
name: hpql
description: >-
  Use for HPQL (High Performance Query Language) schemas, .hpql files, indexed
  queries, query plans, full-text/vector search, graph traversal and change feeds.
  Integrate hpql-embedded or @hpql/embedded in Rust, Node.js or Electron, including
  SQLite compatibility and imports. Work with hpqld, the hpql CLI, @hpql/client
  for TypeScript/Next.js, Python hpql, Go hpqlsql, hpql/php-client, Rust hpql-client,
  hpql-mysql-bridge, MariaDB or Prisma migrations to HPQL, backups and recovery.
license: Apache-2.0
---

# HPQL

Start with the call site, package and schema. Preserve the project's dialect, connection type and durability requirements. Examples target HPQL 0.9.4. Check the installed version, SDK signatures and `hpql <command> --help` if they differ. In a source checkout, resolve syntax questions with `crates/hpql-lang/src/parser.rs` and behavior questions with the matching engine or embedded tests.

## Choose the interface

| Task | Entry point and guide |
| --- | --- |
| Design tables, write native HPQL, tune a plan, use transactions | [Language, functions and plans](references/language-and-sql.md) |
| Use a local file or in-memory database from Rust or Node.js | [Embedded APIs](references/embedded-rust-and-node.md) for `hpql-embedded` and `@hpql/embedded`, prepared statements, streaming, bulk loads and compaction |
| Port SQLite queries or import a SQLite file | [SQLite compatibility](references/sqlite-compat.md) for embedded `query_sql` / `querySql`, FTS5, triggers, PRAGMAs and migration checks |
| Connect an application to `hpqld` | [Server SDKs](references/server-sdks-and-retrieval.md) for native HPQL/1, pools, error codes and the Go `database/sql` adapter |
| Retrieve ranked results, follow relationships or process changes | [Retrieval](references/retrieval.md) for BM25F, `NEAR`, `SEARCH`, `TRAVERSE`, `TRACK`, `CHANGES` and `HISTORY` |
| Run the CLI, deploy, manage grants, import MariaDB/Prisma, use the MySQL bridge, back up or restore | [Operations](references/operations-cli-and-bridge.md) |
| Diagnose availability, resource limits or shutdown | [Health, metrics and shutdown](references/health-and-shutdown.md) |

Use native HPQL for the CLI, direct wire clients and embedded `execute` / `query` / `prepare`. SQLite SQL goes through the embedded SQL methods. Existing MySQL clients speak to `hpql-mysql-bridge` on its own socket. The CLI's `--local` opens offline **server storage**. Open a packed embedded file with the embedded library, even when both files end in `.hpqldb`.

## Write native HPQL

For an existing database, inspect migrations or use `SHOW TABLES;`, `SHOW CREATE TABLE orders;`, `SHOW COLUMNS FROM orders;`, `SHOW INDEXES ON orders;` and `SHOW TRIGGERS [ON orders];` in the intended database. Check keys, relation names, defaults, nullability and index order before choosing predicates. For a programmatic inventory, session limits or live sessions, query the [`_hpql_*` system tables](references/health-and-shutdown.md) (`_hpql_tables`, `_hpql_columns`, `_hpql_indexes`, `_hpql_triggers`, `_hpql_foreign_keys`, `_hpql_checks`, `_hpql_budget`, `_hpql_metrics`, `_hpql_live_subscriptions`, and Admin-only `_hpql_sessions`/`_hpql_processes`; note `SHOW COLUMNS` uses `column`/`type` while `_hpql_columns` uses `column_name`/`col_type`/`type_sql`).

| SQL intent | Native spelling |
| --- | --- |
| Define a table | `TABLE t { id i64 PRIMARY KEY, note str? };` Columns are non-null unless marked `?`. |
| Temporary table | `CREATE TEMP TABLE scratch { id i64 PRIMARY KEY, note str? };` Dropped on close/reopen; omitted from backups. |
| Read by key | `GET t WHERE id = $id SELECT id, note;` |
| Read JSON fields | `GET t WHERE id = $id SELECT doc -> '$.meta' ->> '$.tag' AS tag;` |
| Read a bounded sample | `GET t SCAN LIMIT 10 SELECT *;` |
| Evaluate an expression once | `GET json_each('[null]') SELECT 1 + 1 AS answer;` |
| Insert | `PUT t { id: $id, note: $note } RETURN id;` |
| Upsert | `PUT t { id: $id, note: $note } ON CONFLICT (id) UPDATE { note: VALUES(note) } RETURN id;` |
| Update | `UPDATE t WHERE id = $id SET note = $note RETURN id;` |
| Delete | `DELETE t WHERE id = $id RETURN id;` |

Bind values through the SDK. For `$id` use the key `id`, for `$1` use `"1"` or the first positional value where supported. Choose identifiers from trusted schema names. The CLI takes literal statements and has no parameter map.

For a simple read, use this order and omit unused clauses. Ordinary limits accept bindings. Use literal integer limits inside `NEAR` and nested projections.

```text
GET [DISTINCT] source [AS alias] [SCAN] [JOIN ... ON ...]
  [WHERE ...] [NEAR(column, $vector, LIMIT 5)]
  [GROUP BY ...] [HAVING ...] [ORDER BY ...]
  [AFTER $cursor] [LIMIT n] [OFFSET n] [FOR UPDATE]
  SELECT ...
```

## Try a complete query

Run this script once in an empty scratch database with `execute_batch`, `executeBatch` or the [temporary CLI database](references/operations-cli-and-bridge.md). Batch methods return a statement count. To inspect results in an SDK, send the reads separately.

```hpql
TABLE users { id i64 PRIMARY KEY, email str UNIQUE, name str };
TABLE orders {
  id i64 PRIMARY KEY,
  user_id i64 REFERENCES users(id),
  status enum('pending', 'paid'),
  total_cents i64 CHECK (total_cents >= 0),
  INDEX by_user (user_id, id) INCLUDE (status, total_cents)
};
PUT users { id: 1, email: 'dev@example.org', name: 'Dee' };
PUT orders { id: 10, user_id: 1, status: 'paid', total_cents: 500 },
           { id: 11, user_id: 1, status: 'pending', total_cents: 700 };

GET users WHERE email = 'dev@example.org' LIMIT 1
  SELECT id, name, orders(WHERE status = 'paid' ORDER BY id DESC LIMIT 5) { id, total_cents };
EXPLAIN GET orders WHERE user_id = 1 ORDER BY id DESC LIMIT 20 SELECT id, status;
```

Expect Dee with one paid child (10, 500). The plan should use `by_user` and stream in descending order. Use a join for flat results and a nested projection for related rows per parent.

## Verify the result

- **Native queries default to strict indexing.** For `UnindexedQuery` / 422, check the leading key and any partial predicate. Match equality columns first, then range or order columns. Use `EXPLAIN` on `GET`, `UPDATE` or `DELETE` with representative bindings (including bound `LIMIT $n`) to confirm index access, CTE/subquery plans and `STREAM PAGE`. Reserve `SCAN` for intentional scans. A small `LIMIT` alone can still require reading or sorting the whole table.
- **Check the data too.** Exercise representative matches, an empty result and relevant boundaries such as nulls or tied sort keys. Native tables have no hidden `rowid`; declare an explicit key or a non-PK `AUTO_INCREMENT` column when needed. For mutations check affected rows (`changes()`), or `RETURN`, then read back the changed state. Test rollback in a disposable database.
- **Keep transactions on one session.** Use the transaction handle for every call, including prepared queries. Retry a confirmed conflict from the beginning with a bound on attempts. On `CommitOutcomeUnknown` / 504 or a lost commit reply, reconcile by a durable operation ID before repeating a write.
- **Respect the storage boundary.** Use the live socket or TLS for a running daemon. Stop it before offline access to its directory. Keep keys and passwords out of code, logs and command arguments.

The optional [example check](scripts/check-examples.mjs) runs this skill's native, SQLite and retrieval examples in memory. In an HPQL checkout with the Node addon built, run `node skills/hpql/scripts/check-examples.mjs`. From another project with `@hpql/embedded` installed, pass the absolute path to the skill's script. Test application queries through the interface the application uses.

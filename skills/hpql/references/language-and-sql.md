# Native HPQL language and query plans

The examples extend the [users and orders fixture](../SKILL.md). For embedded SQL, see [SQLite compatibility](sqlite-compat.md). For native search, graph and change requests use [retrieval](retrieval.md). For users and grants see [operations](operations-cli-and-bridge.md).

## Names, literals and parameters

Keywords are case-insensitive. Use simple identifiers such as `order_id` or backticks around reserved names. Separate statements with `;`. Comments use `--` or `/* ... */`. Literal forms include `'it''s'`, `-7`, `3.14`, `TRUE`, `FALSE`, `NULL`, `UNHEX('deadbeef')` and `[0.1, -0.2]`. Bind `$name` or `$1` through the caller. A value parameter cannot substitute for a table, column, sort direction or expression.

A statement is limited to 8 MiB and 524,288 tokens. The parser bounds statement nesting at 32, expression nesting at 128, operator chains at 256 and expression operators at 16,384. Decompressed row payloads are capped symmetrically at 64 MiB on writes, updates and reads. Split huge writes into batches.

## Columns and tables

Choose a non-null primary key for every native table. Add `?` to a type to allow null. Type bounds can exceed row, transport and memory limits.

| Declaration | Meaning |
| --- | --- |
| `bool` | Boolean |
| `i16`, `i32`, `i64`, `u32` | Signed integers or unsigned 32-bit integer |
| `f64`, `decimal(p,s)` | Floating point or exact fixed point with precision 1–38 and scale 0–p. Preserve decimal precision in the client. |
| `str`, `str(N)`, `char(N)` | UTF-8. Width counts Unicode scalar values. `char` accepts 1–255 and preserves trailing spaces without padding. |
| `mediumtext`, `longtext` | UTF-8 up to 16,777,215 or 4,294,967,295 bytes |
| `bytes`, `varbinary(N)`, `blob` | Binary. `varbinary` width 1–65,535. `blob` up to 65,535 bytes. |
| `uuid`, `uuid7` | 16-byte IDs. An omitted `uuid7` primary key generates a time-sortable ID. |
| `timestamp`, `date` | UTC epoch microseconds or calendar days since epoch. Use ISO timestamp strings or microseconds, and `'YYYY-MM-DD'` dates. |
| `enum('pending','paid')`, `json` | Declared variants or a validated JSON document |
| `vec<f32, N>`, `vec<f16, N>` | Fixed-dimensional vectors. Use matching dimension and element type throughout. |

```hpql
TABLE memberships {
  org_id i64,
  user_id i64 REFERENCES users(id) ON DELETE CASCADE,
  role str DEFAULT 'member',
  deleted_at timestamp?,
  PRIMARY KEY (org_id, user_id),
  INDEX by_member (user_id),
  INDEX active_roles (org_id, role) INCLUDE (user_id) WHERE deleted_at IS NULL
};
TABLE lines {
  id i64 PRIMARY KEY AUTO_INCREMENT,
  qty i64 CHECK (qty > 0),
  cents i64,
  subtotal i64 GENERATED ALWAYS AS (qty * cents) STORED,
  CONSTRAINT min_total CHECK (subtotal >= 100)
};
PUT lines { qty: 2, cents: 55 } RETURN id, subtotal;
```

- Use one inline `PRIMARY KEY` or one table-level `PRIMARY KEY (a, b)`. `AUTO_INCREMENT` is allowed on at most one integer column per table — either as the primary key or as a **non-PK column** (e.g. `seq i64 AUTO_INCREMENT` alongside a `str` or composite primary key) — and cannot be combined with `DEFAULT` or `GENERATED`. Use `UNIQUE` inline or `UNIQUE name (a, b)` at table level.
- Native tables do **not** have an implicit hidden `rowid`. Referencing `rowid`, `_rowid_` or `oid` on a native table without such a column raises an unknown-column error; declare an explicit key or non-PK `AUTO_INCREMENT` column instead.
- Create session-scoped temporary tables with `CREATE TEMP TABLE t { ... };` (or `CREATE TEMPORARY TABLE` / `TEMP TABLE`). They drop automatically on close or reopen, are excluded from logical snapshots and backups, and cannot be targeted by persistent table foreign keys.
- Omission uses the default. Explicit null still obeys nullability. Defaults can be compatible literals, `CURRENT_TIMESTAMP`, `CURRENT_DATE`, `CURRENT_TIME` or parenthesized scalar expressions without column references or subqueries. Check the target type.
- Column and table `CHECK` constraints are enforced. Generated expressions can reference other columns, must be deterministic and acyclic, and can be `VIRTUAL` or `STORED`. Omit them from `PUT`/`UPDATE`; `BulkLoader` evaluates `STORED` generated columns (and updates their secondary and `FULLTEXT` indexes) whether omitted or passed as `NULL`. Generated columns cannot have a default, auto-increment or participate in the primary key. The example returns 110 cents.
- Foreign key actions follow `ON DELETE` or `ON UPDATE` and support `RESTRICT`, `CASCADE` and `SET NULL`. The latter requires a nullable child. Index the referencing column for child lookups.
- For expiry add a timestamp column and a table item such as `expires_at timestamp, TTL expires_at`. Expiry follows wall time even during a pinned snapshot.
- Use `COLLATE NOCASE` or `COLLATE BINARY` on text columns where appropriate. For a transformed lookup, index and query the same expression.

### Change a schema

```hpql
ALTER TABLE users ADD phone str?, ADD INDEX by_name (name);
ALTER TABLE users ADD INDEX by_email_lower ((lower(email)));
GET users WHERE lower(email) = 'dev@example.org' SELECT id;
ALTER TABLE users ALTER COLUMN phone SET DEFAULT 'unknown';
ALTER TABLE users ALTER COLUMN phone DROP DEFAULT;
UPDATE users WHERE id = 1 SET phone = '555-0100';
ALTER TABLE users ALTER COLUMN phone SET NOT NULL;
ALTER TABLE users ALTER COLUMN phone DROP NOT NULL;
ALTER TABLE users ALTER COLUMN phone TYPE str(64);
ALTER TABLE users ADD CONSTRAINT chk_name CHECK (LENGTH(name) > 0);
ALTER TABLE users DROP CONSTRAINT chk_name;
ALTER TABLE users ADD FULLTEXT INDEX ft_users (name WEIGHT 2) TOKENIZER code;
ALTER TABLE users DROP INDEX ft_users;
ALTER TABLE users RENAME COLUMN phone TO mobile;
ALTER TABLE users DROP INDEX by_name;
ALTER TABLE users DROP COLUMN mobile;
```

- `ALTER TABLE` supports adding and dropping columns, B-tree/unique/expression/partial indexes, `VECTOR INDEX` (`ADD VECTOR INDEX` / `DROP VECTOR INDEX`), and `FULLTEXT INDEX` (`ADD FULLTEXT INDEX <name> (col [WEIGHT n], ...) [TOKENIZER code|trigram|unicode_cjk]` / `DROP FULLTEXT INDEX`). Generic `DROP INDEX <name>` removes B-tree, vector or full-text indexes by name.
- Schema constraints and expiry can be altered online: `SET TTL <col>` / `ADD TTL <col>` / `DROP TTL`, `ADD [CONSTRAINT <name>] CHECK (<expr>)`, `DROP CONSTRAINT <name>`, `DROP CHECK <name> | (<expr>)`, `ADD [CONSTRAINT <name>] FOREIGN KEY (<col>) REFERENCES target(col) [ON DELETE ...] [ON UPDATE ...]`, and `DROP FOREIGN KEY <col>`. Existing non-expired rows are validated atomically before commit.
- Column nullability and compatible types can be altered via `ALTER [COLUMN] <col> SET/DROP NOT NULL`, `ALTER [COLUMN] <col> [SET DATA] TYPE <type>`, or `MODIFY [COLUMN] <col> <type>[?] [NOT NULL | NULL] [DEFAULT ...]` (rewriting rows and dependent secondary, full-text and vector indexes atomically; primary-key and generated column types cannot be altered in place).
- Use `TABLE IF NOT EXISTS` only when an existing table's shape is acceptable. Inspect full DDL and metadata with `SHOW CREATE TABLE users;`, `SHOW COLUMNS FROM users;` (renders full `enum('a', 'b')` variants), `SHOW INDEXES ON users;` (lists B-tree, vector and full-text indexes), and `SHOW TRIGGERS [ON users];`. Adding a required column to populated data needs a suitable default and can incur a backfill. Other forms include `ALTER TABLE old_name RENAME TO new_name;` and `DROP TABLE IF EXISTS old_name;`.

### Triggers

```hpql
CREATE TRIGGER IF NOT EXISTS guard_delete
BEFORE DELETE ON orders
WHEN OLD.status = 'paid'
BEGIN
  GET json_each('[null]') SELECT RAISE(ABORT, 'cannot delete paid order');
END;
```

Use `BEFORE` or `AFTER` with `INSERT`, `UPDATE [OF columns]` or `DELETE`. Use `OLD` for the previous row and `NEW` for the incoming one. The body accepts native `GET`, `PUT`, `UPDATE` and `DELETE`. The single-row `json_each` source lets a guard evaluate once. Use `RAISE(IGNORE)` to skip a row or `RAISE(ABORT, 'message')` to reject a statement. Test partial effects before choosing `FAIL` or `ROLLBACK`. Remove with `DROP TRIGGER IF EXISTS guard_delete;`.

## Read, join, group and paginate

```hpql
GET orders AS o INNER JOIN users AS u ON u.id = o.user_id
  WHERE o.user_id = 1 ORDER BY o.id SELECT o.id, u.name;
GET orders WHERE user_id = 1
  GROUP BY status HAVING SUM(total_cents) > 0
  ORDER BY status SELECT status, SUM(total_cents) AS cents;
GET orders WHERE user_id = 1 ORDER BY id DESC LIMIT 1 SELECT id, status;
```

- `GET [DISTINCT]` accepts a table, `(GET ...)` derived source or table function. Prefer explicit aliases. Place `SCAN` after the source alias and before joins. Join forms include bare `JOIN`, `INNER JOIN`, `LEFT JOIN`, `CROSS JOIN` and `USING (col, ...)`. Qualify ambiguous columns and alias duplicate field names. Keep optional right-hand filters in `ON` to retain unmatched left rows.
- A projection can include `*`, `alias.*`, expressions with `AS`, and nested relations such as `orders(WHERE status = 'paid' ORDER BY id DESC LIMIT 5) { id, total_cents }`. Follow declared foreign keys. Nested options apply per parent. Check the SDK's nested row shape before indexing by field name.
- Place `WHERE` before grouping, `HAVING` after `GROUP BY ... [WITH ROLLUP]`. Write ordinary ordering and paging before `SELECT` for clarity. Simple queries also accept trailing modifiers. Order expressions accept `ASC` / `DESC` and `NULLS FIRST` / `NULLS LAST`.
- For the last read, take the opaque next cursor from the full result (`nextCursor`, `next_cursor` or Rust embedded `rows.next_cursor()`). Repeat the same query with `ORDER BY id DESC AFTER $cursor LIMIT 1 SELECT id, status` until there is no cursor. Expect IDs 11 then 10. Single-column PK cursors return the raw key string; composite-PK tables return a JSON array string (e.g. `["t1","i1"]`) encoding the full ordered primary key, advancing cleanly past deleted keys and never restarting at row 0 on malformed cursors. Row-only helpers may discard pagination metadata. This cursor differs from a change-feed checkpoint.
- Alternative keyset page with a stable tie breaker and matching index, e.g. `GET events WHERE (created_at, id) > ($ts, $id) ORDER BY created_at, id LIMIT 50 SELECT created_at, id;`. For descending order reverse the comparison. Row-valued tuple comparisons and `IN` against subqueries are also supported, e.g. `WHERE (seq, id) < (GET events WHERE id = $cursor SELECT seq, id)` and `WHERE (a, b) IN (GET ... SELECT a, b)`; uncorrelated forms push down to `INDEX_RANGE_SCAN` / `INDEX_MULTI_SCAN` under `strictIndexes`. Use a short transaction if pages must share a snapshot.
- Ordinary `LIMIT $n OFFSET $skip` supports bindings and preserves `STREAM PAGE` index streaming. The limits **inside** a nested projection and `NEAR` require integer literals in 0.9.4. Use a fixed bound or choose from validated query templates.
- Use `IN (GET ... SELECT key)`, `EXISTS (GET ... SELECT 1)` or a scalar `(GET ... SELECT expr)` for subqueries. A scalar subquery must return one column and at most one row. An empty result yields null. Qualify correlated references. Use `IS NULL` and account for unknown results from nullable `NOT IN` inputs.

```hpql
CREATE TEMP TABLE events_demo {
  id str PRIMARY KEY,
  seq i64 AUTO_INCREMENT,
  meta json,
  INDEX by_seq (seq, id)
};
PUT events_demo { id: 'e1', meta: '{"kind":"ok","tags":["a","b"]}' },
                { id: 'e2', meta: '{"kind":"warn","tags":["c"]}' };
GET events_demo WHERE (seq, id) < (GET events_demo WHERE id = 'e2' SELECT seq, id)
  SELECT id, seq, meta -> '$.kind' AS kind_json, meta ->> '$.kind' AS kind_text,
         CASE meta ->> '$.kind' WHEN 'ok' THEN 1 ELSE 0 END AS is_ok;
GET events_demo SCAN
  SELECT json_group_array(id ORDER BY seq DESC) AS ids,
         json_group_object(id, seq ORDER BY seq ASC) AS by_id;
GET json_tree('{"a":[1,2]}') SELECT fullkey, type, atom;
```

### CTEs, set operations and windows

```hpql
WITH RECURSIVE seq(n) AS (
  GET json_each('[null]') SELECT 1
  UNION ALL
  GET seq WHERE n < 3 SELECT n + 1
)
GET seq ORDER BY n
  SELECT n, SUM(n) OVER (ORDER BY n ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS running;
```

The running totals are 1, 3 and 6. Use a termination predicate for recursion. `WITH` supports multiple named CTEs, including writes with `RETURN`. A CTE consumer cannot combine `FOR UPDATE`, `NEAR` or `AFTER` in this version. Set operations include `UNION`, `UNION ALL`, `INTERSECT` and `EXCEPT`. Match result columns, then apply final ordering and paging to the combined result.

Window choices include `ROW_NUMBER()`, `RANK()`, `DENSE_RANK()`, `LAG(expr, offset, default)`, `LEAD(expr, offset, default)` and aggregates. Use `OVER (PARTITION BY ... ORDER BY ... ROWS BETWEEN ... AND ...)` with a deterministic tie breaker when row order matters. Frame bounds include `CURRENT ROW`, numeric `PRECEDING` / `FOLLOWING` and unbounded endpoints.

## Write and recover

```hpql
BEGIN;
PUT users { id: 2, email: 'two@example.org', name: 'Mo' }
  ON CONFLICT (email) UPDATE { name: VALUES(name) } WHERE users.name != VALUES(name)
  RETURN id, name;
SAVEPOINT trial;
UPDATE users WHERE id = 2 SET name = 'Test' RETURN id, name;
ROLLBACK TO SAVEPOINT trial;
RELEASE SAVEPOINT trial;
GET users WHERE id = 2 FOR UPDATE SELECT name;
DELETE users WHERE id = 2 RETURN id;
COMMIT;
```

- `PUT` accepts comma-separated row blocks in one atomic statement. For existing keys choose `ON CONFLICT (key) NOTHING` or `UPDATE { ... }`. `VALUES(col)` reads the incoming value. The optional update predicate can leave the row unchanged. To copy a query result use `PUT archive (id, name) FROM GET users SCAN SELECT id, name;` with a compatible destination (including bulk batches assigning non-PK `AUTO_INCREMENT` sequences).
- `UPDATE` and `DELETE` require `WHERE` even with `SCAN`. Place aliases before `SCAN`. Assignments such as `SET a = b, b = a` use the pre-update row. Self-referencing selection uses the pre-mutation snapshot. Do not rely on updating a primary key in place.
- `BEGIN` pins a snapshot. Use one connection and `GET ... FOR UPDATE SELECT ...` to lock matching base rows. Acquire locks in consistent order. Scanned ranges enlarge the conflict set. Keep external work outside transactions. `ROLLBACK TO` retains that savepoint and drops inner ones. Row locks can remain until final commit or rollback.
- Table and trigger DDL, including index changes via `ALTER TABLE`, can be staged in an explicit transaction. Database and account administration, grants and `TRACK` require autocommit. The server's separate bulk-insert frame also needs autocommit. Use multi-row `PUT` inside a wire transaction.
- After a failed mutation or locking read, roll back outstanding work. A commit conflict ends the transaction. Retry only a confirmed conflict, including all reads, with bounded backoff. A lost commit acknowledgment requires reconciliation. [Wire error codes](server-sdks-and-retrieval.md) distinguish these cases.
- Read generated IDs from `RETURN id` or insertion metadata. Standalone autocommit writes (`execute`, `execute_prepared`, `executeMany({ atomic: false })`) update `changes()`, `total_changes()` and `last_insert_rowid()`, resetting `changes()` to `0` on a zero-row `UPDATE` or `DELETE`. Native sequence reservations can leave gaps after rollback or crash. SQLite-compatible `AUTOINCREMENT` has different rollback semantics.

## Expressions and functions

| Purpose | Forms |
| --- | --- |
| Predicates | `AND`, `OR`, `NOT`, comparisons, `IS [NOT] NULL`, `IS` / `IS NOT`, `[NOT] IN`, `BETWEEN`, `LIKE`, `ILIKE`, `GLOB`, `CONTAINS`, `STARTS WITH` |
| Arithmetic and branching | `+`, `-`, `*`, `/`, `%`, bit operations, `ABS`, `ROUND`, `FLOOR`, `CASE [expr] WHEN ... THEN ... ELSE ... END` (searched and simple), `IF`, `IIF`, `COALESCE`, `IFNULL`, `NULLIF`, multi-argument `MIN` / `MAX` |
| Conversion and binary | `TYPEOF`, `CAST(x AS INTEGER)` (also SIGNED, INT, REAL, TEXT, BLOB, NUMERIC), `UUID()`, `UUID7()`, `CRC32`, `RANDOMBLOB`, `ZEROBLOB`, `HEX`, `UNHEX`, `CHAR` |
| Text | `LOWER`, `UPPER`, `LENGTH` (native bytes), `OCTET_LENGTH`, `CHAR_LENGTH`, `CHARACTER_LENGTH`, `SUBSTR` / `SUBSTRING(s,pos,len)`, `LOCATE(needle,s)`, `INSTR(s,needle)`, `TRIM`, `LTRIM`, `RTRIM`, `REPLACE`, `CONCAT`, `PRINTF` (including `*`/`.*` dynamic width/precision, `%c` repeat, `%u`, `%o`) |
| Time | `NOW()`, `UNIX_TIMESTAMP()`, `HOUR`, `ADD_SECONDS`, `SUB_SECONDS`, `DATE`, `TIME`, `DATETIME`, `STRFTIME(fmt,t,...)`, `UNIXEPOCH`, `JULIANDAY`. Distinguish Unix seconds from native microseconds. |
| JSON | `->` (JSON subdocument), `->>` (unquoted typed scalar), `JSON`, `JSON_VALID` (128-level max depth matching `JSON_EXTRACT`), `JSON_TYPE`, `JSON_EXTRACT(doc,'$.key')`, `JSON_ARRAY_LENGTH`, `JSON_OBJECT`, `JSON_ARRAY`, `JSON_SET`, `JSON_INSERT`, `JSON_REPLACE`, `JSON_REMOVE`, `JSON_PATCH`, `JSON_QUOTE`, `GET json_each('[1,2]') SELECT key, value;`, `GET json_tree(doc[, path]) SELECT fullkey, value, type;` |
| Aggregates | `COUNT(*)`, `COUNT(DISTINCT col)`, `SUM`, `TOTAL`, `AVG`, `MIN`, `MAX`, `GROUP_CONCAT(expr ORDER BY ... SEPARATOR ',')`, `JSON_GROUP_ARRAY(expr ORDER BY ...)`, `JSON_GROUP_OBJECT(k, v ORDER BY ...)`. Restrict an aggregate with `FILTER (WHERE ...)`. |
| Session values | `CHANGES()`, `TOTAL_CHANGES()`, `LAST_INSERT_ROWID()`, MySQL-style `LAST_INSERT_ID(expr)` |

Integer-only `SUM` returns an exact i64 or an overflow error. Floating input produces f64. Non-null `AVG` is f64. Use `COALESCE(SUM(amount), 0)` for a zero result on empty input.

`json` columns and JSON-producing functions (`json_set`, `json_patch`, `json_object`, etc.) interoperate directly with `->`/`->>`, string functions (`LOWER`, `UPPER`, `SUBSTR`, `TRIM`, `REPLACE`, `CONCAT`, `CRC32`), text predicates (`LIKE`, `ILIKE`, `GLOB`, `CONTAINS`, `STARTS WITH`, `COLLATE NOCASE`), and secondary or expression indexes without manual `CAST(... AS TEXT)`.

For concatenation use `a || b` or `CONCAT(a, b)`. Bit operators include `&`, `|`, `<<` and `>>`. For dates, examples of modifiers include `'unixepoch'`, `'+1 day'`, `'start of month'`, `'weekday 1'`, `'utc'` and `'localtime'`.

## Diagnose an access plan

Run `EXPLAIN GET ...;`, `EXPLAIN UPDATE ...;` or `EXPLAIN DELETE ...;` with representative bindings (including bound `LIMIT $n`). `EXPLAIN UPDATE` and `EXPLAIN DELETE` show structured `ACCESS <table>: ...` plans and enforce `strictIndexes`. `EXPLAIN GET` expands CTE bodies, derived tables (`DERIVED_SCAN`), table functions (`TABLE_FUNC` joins) and correlated/uncorrelated subqueries (adapting outer columns from `json_each`, derived tables and CTEs to indexed predicates). `EXPLAIN ANALYZE GET ...;` runs a non-locking read and returns JSON text with work and retrieval counters. On a rejected query inspect the leading indexed predicate first.

| Observation | Next check |
| --- | --- |
| `PK_LOOKUP`, `PK_PREFIX_SCAN`, `PK_RANGE_SCAN` | Verify exact, prefix or range use of the primary key (including exclusive bounds such as `pk > ''`). |
| `INDEX_SCAN`, `INDEX_MULTI_SCAN`, `INDEX_RANGE_SCAN` | Match equality prefixes, `IN`, `IS`, tuple subqueries and ranges. Include the partial predicate in the query. Match indexed expressions precisely; boolean/integer probes (`= true` / `= 1`) seek JSON expression indexes cleanly. |
| `STREAM PAGE Asc` / `Desc` versus `SORT` | Align indexed columns after the equality prefix with the requested ordering. Pass representative `LIMIT $n` bindings to `EXPLAIN` to confirm streaming without `SORT`. |
| `COVERING`, `INDEX_COUNT`, `TABLE_MIN_MAX` | Check projection and residual filters. `INCLUDE` can avoid extra row fetches but adds write cost. O(1) `MIN(pk)` / `MAX(pk)` satisfies `strictIndexes` without `SCAN`. |
| `PROBE PRIMARY` or a named probe index | Check the join's right-hand key and type (composite PK prefix probes and reversed `INNER JOIN` reorders are supported). Index child foreign keys for repeated lookups. |
| 422 or unexpected full scan | Check `SHOW INDEXES ON t;`, then test a candidate `ALTER TABLE t ADD INDEX by_key (key_col);` on representative data. Session-counter probes (`changes()`, `last_insert_rowid()`) and statically false filters (`1 = 0`, `pk IN ()`) pass `strictIndexes`. |

An explicit `SCAN` permits a scan on one statement. `SET strict_indexes = false;` changes a session. Avoid leaking session settings across pooled users. Embedded callers control the default at open time.

# Native HPQL Language, Type System, Functions & Query Planner Reference

This reference documents the **native HPQL dialect** verified directly against `hpql-lang` and `hpql-engine`. For drop-in SQLite SQL (`SELECT`/`INSERT`/`CREATE TABLE`/`FTS5`/`PRAGMA`), see [sqlite-compat.md](sqlite-compat.md).

---

## 1. Lexical Rules & Identifiers

- **Keywords:** Case-insensitive (`GET`, `get`, `TABLE`, `table`). Canonical style: `UPPERCASE` keywords, `snake_case` identifiers.
- **Identifiers:** `[a-zA-Z_][a-zA-Z0-9_]*` or backtick-quoted `` `identifier` `` (escape reserved words like `` `index` ``, `` `order` ``, `` `group` ``).
- **Parameters:** Named `$name` (`$[a-zA-Z_][a-zA-Z0-9_]*`) or positional `$1`, `$2`, ... Always bind values via params instead of string interpolation.
- **Literals:**
  - Strings: `'hello'`, supports `''`, `\'`, and `\\` escapes.
  - Numbers: integers (`42`, `-7`), floats (`3.14`, `1e-5`).
  - Booleans & Null: `true`, `false`, `null`.
  - Binary hex: `0xdeadbeef`.
  - Vector literal: `[0.1, -0.2, 0.3]`.
- **Comments:** `-- line comment` and `/* block comment */`.
- **Nesting & Limits:** Statement/subquery nesting up to `32`, expression nesting up to `128`, operator chain height `256` (up to `16,384` expression operators), max statement `8 MiB` / `524,288` tokens.

---

## 2. Complete Type System (All 22 Types)

Every column is **`NOT NULL` by default**. Append `?` to allow `NULL` (e.g., `bio str?`, `vec<f32, 384>?`). Out-of-range values fail closed without silent truncation.

| HPQL Type | Semantics / Bounds | Notes |
| :--- | :--- | :--- |
| `bool` | 1-byte boolean (`true` / `false`) | SQLite mode also coerces `0`/`1` |
| `i16` | Signed 16-bit (`-32768..32767`, stored as `I32`) | MariaDB `SMALLINT` |
| `i32` | Signed 32-bit integer | MariaDB `INT` / `MEDIUMINT` |
| `u32` | Unsigned 32-bit (`0..4294967295`, stored as `I64`) | MariaDB `INT UNSIGNED` |
| `i64` | Signed 64-bit integer | Primary key `AUTO_INCREMENT` type |
| `f64` | IEEE 754 64-bit float | `DOUBLE` / `FLOAT` |
| `decimal(p, s)` | Exact fixed-point decimal (`i128` mantissa + scale) | Preserves full precision; SDKs format exact strings / `Decimal` |
| `str` / `str(N)` | Valid UTF-8 string (optional max char/len bound `N`) | `VARCHAR` / `TEXT` |
| `char(N)` | UTF-8 string, `1 <= N <= 255` Unicode scalar values | Preserves trailing spaces (no right-padding) |
| `mediumtext` | UTF-8 up to `16,777,215` bytes | MariaDB `MEDIUMTEXT` |
| `longtext` | UTF-8 up to `4,294,967,295` bytes | MariaDB `LONGTEXT` |
| `bytes` | Arbitrary binary byte slice | `LONGBLOB` / `BINARY` / `Uint8Array` |
| `varbinary(N)` | Binary bytes, `1 <= N <= 65,535` | MariaDB `VARBINARY(N)` |
| `blob` | Binary bytes, max `65,535` bytes | MariaDB `BLOB` |
| `uuid` | 16-byte RFC 9562 UUID | Accepts canonical UUID strings |
| `uuid7` | 16-byte time-sortable UUIDv7 | Auto-generates UUIDv7 if omitted on `PUT` PK |
| `timestamp` | UTC microsecond epoch (`i64`) | ISO-8601 strings & epoch values coerce cleanly |
| `date` | Calendar date (`YYYY-MM-DD`, days since epoch) | Compact `i32` day count |
| `enum('a', 'b')` | Compact 1–2 byte discriminated enum | Validates variant membership on write |
| `json` | Validated JSON document | Queried/mutated via JSON1 functions |
| `vec<f32, N>` | Fixed-dimension `N` float32 embedding | `Float32Array` in JS; indexable with `VECTOR INDEX` |
| `vec<f16, N>` | Fixed-dimension `N` float16 embedding | Compact half-precision embeddings |

**Column defaults (`DEFAULT`):** Accept constant `NULL`, `TRUE`, `FALSE`, integer, or string literals compatible with the column type (plus `DEFAULT CURRENT_TIMESTAMP` in SQLite-SQL DDL). Cannot combine `DEFAULT` with `AUTO_INCREMENT`. Note: `CHECK` constraints are not supported; enforce invariants via `enum`, types, `BEFORE` triggers with `RAISE(ABORT, ...)`, or application logic.

---

## 3. Schema DDL, Indexes, Triggers & Admin

### Tables, Composite PKs, Foreign Keys, TTL, Covering/Partial/Expression/FTS/Vector Indexes
```hpql
TABLE users {
  id         uuid7 PRIMARY KEY,
  email      str UNIQUE,
  name       str,
  bio        str?,
  role       enum('member', 'admin') DEFAULT 'member',
  created_at timestamp?,

  -- Functional / expression index (double parens around expression)
  INDEX idx_email_lower ((lower(email)))
};

TABLE memberships {
  org_id     uuid7,
  user_id    uuid7 REFERENCES users(id) ON DELETE CASCADE ON UPDATE RESTRICT,
  role       str DEFAULT 'member',
  deleted_at timestamp?,

  -- Composite PRIMARY KEY
  PRIMARY KEY (org_id, user_id),

  -- Covering index (INCLUDE avoids main data table lookups) + general partial predicate (WHERE)
  INDEX idx_active_org (org_id, role) INCLUDE (user_id) WHERE deleted_at IS NULL,
  UNIQUE uq_live_member (org_id, user_id) WHERE deleted_at IS NULL
};

TABLE messages {
  id         uuid7 PRIMARY KEY,
  room_id    str,
  body       str,
  embedding  vec<f32, 384>,
  expires_at timestamp,

  -- Persistent BM25F full-text index: TOKENIZER code (default) | trigram | unicode_cjk
  -- Supported PK types: i32, i64, str, uuid, uuid7
  FULLTEXT INDEX idx_body (body WEIGHT 4) TOKENIZER trigram,

  -- Vector index: METRIC cosine | l2 | dot
  VECTOR INDEX idx_emb (embedding) USING HNSW METRIC cosine,

  -- Native row TTL (timestamp column; expired rows are hidden and purged on overwrite/compaction)
  TTL expires_at
};
```

### Online `ALTER TABLE` & `DROP TABLE`
```hpql
ALTER TABLE users ADD phone str?, ADD INDEX idx_name (name);
ALTER TABLE users ALTER COLUMN role SET DEFAULT 'admin';
ALTER TABLE users ALTER COLUMN bio DROP DEFAULT;
ALTER TABLE users RENAME COLUMN bio TO summary;
ALTER TABLE users RENAME TO accounts;
ALTER TABLE accounts DROP INDEX idx_name;
ALTER TABLE accounts DROP COLUMN phone;
DROP TABLE IF EXISTS legacy_tmp;
```
> Inside an active transaction (`BEGIN; ... COMMIT;`), `CREATE TABLE`, `DROP TABLE`, `ALTER TABLE` (including `RENAME`), `CREATE/DROP INDEX`, and `CREATE/DROP TRIGGER` are **transactional** and roll back atomically on `ROLLBACK` or `ROLLBACK TO SAVEPOINT`.

### Triggers (`BEFORE` / `AFTER`, `WHEN`, `OLD`/`NEW`, `RAISE`)
```hpql
CREATE TRIGGER IF NOT EXISTS guard_delete
BEFORE DELETE ON orders
WHEN OLD.status = 'paid'
BEGIN
  GET json_each('[null]') SELECT RAISE(ABORT, 'cannot delete paid order');
END;

DROP TRIGGER IF EXISTS guard_delete;
```
- Trigger body statements in **native HPQL** must be `PUT`, `UPDATE`, `DELETE`, or `GET`. Because HPQL has no built-in `dual` table, use `GET json_each('[null]') SELECT RAISE(...)` for tableless expressions/guards (in SQLite-SQL mode, `SELECT RAISE(...)` is translated automatically).
- `RAISE(IGNORE)` aborts only the current row action silently.
- `RAISE(ABORT, 'msg')` / `RAISE(ROLLBACK, 'msg')` / `RAISE(FAIL, 'msg')` rejects the statement with `'msg'`.
- Triggers support `WHEN` subqueries and `OLD.rowid` / `NEW.rowid` (including hidden monotonic `rowid` on `str` PK tables in SQLite mode).

### MariaDB-Style Databases, Users & RBAC (`hpqld`)
```hpql
CREATE DATABASE IF NOT EXISTS myapp;
USE myapp;
CREATE USER IF NOT EXISTS 'app'@'localhost' IDENTIFIED BY 'strong-password';
ALTER USER 'app'@'localhost' IDENTIFIED BY 'rotated-password';
GRANT READ, WRITE ON myapp.* TO 'app'@'localhost';
GRANT READ ON myapp.orders TO 'analytics'@'10.0.0.%';
REVOKE WRITE ON myapp.* FROM 'app'@'localhost';
DROP USER IF EXISTS 'old'@'localhost';
DROP DATABASE IF EXISTS scratch;

SHOW DATABASES;
SHOW TABLES;
SHOW COLUMNS FROM orders;
SHOW INDEXES ON orders;
SHOW USERS;
```
Privileges: `ALL`, `READ`, `WRITE`, `DDL`, `ADMIN`.

---

## 4. Complete DML Reference (`GET`, `PUT`, `UPDATE`, `DELETE`, `WITH`, `SAVEPOINT`)

### `GET` Clause Order (Strict Order!)
```hpql
[WITH [RECURSIVE] cte_name [(c1, c2)] AS (GET ...), ...]
GET [DISTINCT] <table | (GET ...) | table_func(...)> [[AS] alias] [SCAN]
  [{ [INNER | LEFT | CROSS] JOIN <table | (GET ...) | table_func(...)> [[AS] alias] (ON expr | USING (c1, ...)) }]
  [WHERE expr]
  [NEAR(vec_col, $vec, LIMIT k)]
  [GROUP BY expr, ... [WITH ROLLUP]]
  [HAVING expr]
  [ORDER BY expr [ASC | DESC], ...]
  [AFTER $cursor]
  [LIMIT n | $limit]
  [OFFSET n | $offset]
  [FOR UPDATE]
  SELECT <* | alias.* | expr [AS name] | child_rel([WHERE ...] [ORDER BY ...] [LIMIT ...]) { ... }>, ...
[UNION [ALL] | INTERSECT | EXCEPT GET ...]
[ORDER BY ...] [LIMIT ...] [OFFSET ...];
```

Key query patterns:
- **Nested FK projections:** `GET users WHERE id = $id SELECT id, name, orders(WHERE status = 'paid' ORDER BY created_at DESC LIMIT 5) { id, total_cents };`
- **Tuple keyset pagination:** `GET events WHERE (created_at, id) > ($last_ts, $last_id) ORDER BY created_at ASC, id ASC LIMIT 50 SELECT id, created_at;`
- **Cursor pagination:** `GET orders WHERE user_id = $uid ORDER BY created_at DESC AFTER $cursor LIMIT 25 SELECT id, total_cents;` (reads `next_cursor` from the previous result).
- **Set operations:** `UNION`, `UNION ALL`, `INTERSECT`, `EXCEPT`, with optional outer `ORDER BY` / `LIMIT` / `OFFSET`.
- **CTEs:** `WITH` and `WITH RECURSIVE` (multi-anchor `UNION` / `UNION ALL`, up to `100,000` iterations; unreferenced read-only CTEs are pruned automatically). Writable CTEs (`WITH moved AS (DELETE ... RETURN ...) PUT archive (id) FROM GET moved SELECT id;`) run inside the write transaction.
- **Window functions:** `ROW_NUMBER()`, `RANK()`, `DENSE_RANK()`, `COUNT(* | expr)`, `SUM(expr)`, `AVG(expr)`, `MIN(expr)`, `MAX(expr)`, `LAG(expr [, offset [, default]])`, `LEAD(expr [, offset [, default]])` with `OVER ([PARTITION BY ...] [ORDER BY ...] [ROWS BETWEEN <bound> AND <bound>])` where bounds are `UNBOUNDED PRECEDING`, `N PRECEDING`, `CURRENT ROW`, `N FOLLOWING`, `UNBOUNDED FOLLOWING`.
- **Table-valued functions:** `json_each(json_expr [, path])` (columns: `key`, `value`, `type`, `atom`, `id`, `parent`, `fullkey`, `path`) and `fts_match('table', query [, limit])` (adds `rank` column).

### `PUT`, `UPDATE`, `DELETE` & Transactions
```hpql
-- Single or multi-row PUT + ON CONFLICT + RETURN
PUT users { email: $e1, name: $n1 }, { email: $e2, name: $n2 }
  ON CONFLICT (email) UPDATE { name: VALUES(name) } WHERE users.name != VALUES(name)
  RETURN id, email;

-- INSERT-from-SELECT
PUT archive (id, total_cents) FROM GET orders WHERE status = 'refunded' SELECT id, total_cents;

-- UPDATE: WHERE comes BEFORE SET; optional AS alias; two-phase Halloween-safe; simultaneous pre-row SET evaluation
UPDATE orders AS o
  WHERE o.id = $id AND EXISTS (GET users WHERE id = o.user_id SELECT 1)
  SET status = 'paid', prev_status = o.status
  RETURN o.id, o.status;

-- DELETE: no FROM keyword; optional AS alias; two-phase snapshot-safe
DELETE orders AS o
  WHERE o.id = $id AND NOT EXISTS (GET shipments WHERE order_id = o.id SELECT 1)
  RETURN o.id;

-- Interactive transactions & nested savepoints
BEGIN;
PUT orders { user_id: $uid, status: 'pending', total_cents: 500 };
SAVEPOINT sp1;
PUT orders { user_id: $uid, status: 'pending', total_cents: 999 };
ROLLBACK TO SAVEPOINT sp1;
RELEASE SAVEPOINT sp1;
COMMIT;
```

---

## 5. Complete Built-In Function Catalog (Verified)

- **Operators:** `OR`, `AND`, `NOT`, `=`, `!=`/`<>`, `IS`, `IS NOT`, `<`, `<=`, `>`, `>=`, `BETWEEN ... AND ...`, `IN (...)`, `NOT IN (...)`, `IS [NOT] NULL`, `LIKE`, `ILIKE`, `GLOB`, `CONTAINS`, `STARTS WITH`, `COLLATE NOCASE`, `||` (string concat), `+`, `-`, `*`, `/`, `%`, `|`, `&`, `<<`, `>>`, `CASE WHEN ... THEN ... [ELSE ...] END`.
- **Conditional / Null / Utility:** `COALESCE(...)`, `IFNULL(a, b)`, `NULLIF(a, b)`, `IF(cond, a, b)`, `IIF(cond, a, b)`, `MIN(a, b, ...)` / `MAX(a, b, ...)` (2+ scalar args), `CAST(x AS SIGNED|INT|INTEGER|REAL|TEXT|BLOB|NUMERIC)`, `UUID()`, `UUID7()`, `CRC32(x)`, `RANDOMBLOB(n)`, `HEX(x)`, `UNHEX(s)`, `CHAR(c1, ...)`, `RAISE(IGNORE | ABORT|ROLLBACK|FAIL, msg)`.
- **Strings:** `LOWER(s)`, `UPPER(s)`, `LENGTH(x)` (bytes in native/MySQL mode; Unicode chars for `TEXT` in SQLite mode; bytes for `BLOB`), `OCTET_LENGTH(x)` (always bytes), `CHAR_LENGTH(s)` / `CHARACTER_LENGTH(s)` (always Unicode chars), `SUBSTRING(s, pos [, len])` / `SUBSTR(s, pos [, len])` (1-based, supports negative `pos`), `LOCATE(needle, haystack)`, `INSTR(haystack, needle)`, `TRIM(s [, chars])`, `LTRIM(s [, chars])`, `RTRIM(s [, chars])`, `REPLACE(s, from, to)`, `CONCAT(...)`, `PRINTF(fmt, ...)`.
- **Math:** `ABS(x)`, `ROUND(x [, digits])`, `FLOOR(x)`.
- **Date & Time:** `NOW()`, `UNIX_TIMESTAMP()`, `HOUR(ts)`, `ADD_SECONDS(ts, n)`, `SUB_SECONDS(ts, n)`, `DATE(t [, mod...])`, `TIME(t [, mod...])`, `DATETIME(t [, mod...])`, `STRFTIME(fmt, t [, mod...])`, `UNIXEPOCH(t [, mod...])`, `JULIANDAY(t [, mod...])` (modifiers: `'utc'`, `'localtime'`, `'unixepoch'`, `'auto'`, `'subsec'`, `'+/-N second(s)|minute(s)|hour(s)|day(s)|month(s)|year(s)'`, `'start of day|month|year'`, `'weekday N'`).
- **JSON1:** `JSON(x)`, `JSON_VALID(x)`, `JSON_EXTRACT(doc, path [, ...])` (and `->` / `->>` in SQLite mode), `JSON_TYPE(doc [, path])`, `JSON_ARRAY_LENGTH(doc [, path])`, `JSON_OBJECT(k1, v1, ...)`, `JSON_ARRAY(v1, ...)`, `JSON_SET(doc, path, val, ...)` & `JSON_INSERT(doc, path, val, ...)` (both auto-create missing intermediate objects & `[0]`/`[#]` arrays), `JSON_REPLACE(doc, path, val, ...)` (never creates missing paths), `JSON_REMOVE(doc, path, ...)`, `JSON_PATCH(target, patch)`, `JSON_QUOTE(x)`, `JSON_GROUP_ARRAY(val)`, `JSON_GROUP_OBJECT(k, v)`, and TVF `json_each(doc [, path])`.
- **Aggregates:** `COUNT(*)`, `COUNT([DISTINCT] expr)`, `SUM([DISTINCT] expr)` (exact `i64` for integer-only sums; `f64` if float inputs), `AVG([DISTINCT] expr)` (`f64`), `MIN(expr)`, `MAX(expr)`, `GROUP_CONCAT([DISTINCT] expr [ORDER BY ...] [SEPARATOR sep])`, `JSON_GROUP_ARRAY(expr)`, `JSON_GROUP_OBJECT(k, v)`.
- **Session Counters:** `CHANGES()`, `TOTAL_CHANGES()`, `LAST_INSERT_ROWID()`, `LAST_INSERT_ID(expr)` (atomic MySQL-style sequence update in `UPDATE SET`).

---

## 6. Query Planner & `EXPLAIN` Tuning Guide

Always check hot queries with `EXPLAIN <stmt>;` (or `EXPLAIN ANALYZE GET ...;` for vector/retrieval counters):
- **Fastest plans to aim for:**
  - `PK_LOOKUP` / `PK_PREFIX_SCAN` / `PK_RANGE_SCAN`
  - `INDEX_SCAN` / `INDEX_MULTI_SCAN` (for `IN (...)`) / `INDEX_RANGE_SCAN`
  - `COVERING` (when `INCLUDE (...)` covers every referenced column — zero data-table reads!)
  - `INDEX_COUNT` (for `COUNT(*)` covered by an index prefix — zero row decoding!)
  - `TABLE_MIN_MAX` (O(1) unfiltered `MIN`/`MAX` on PK or leading index col) and O(log N) filtered range `MIN`/`MAX`
  - `STREAM PAGE Asc|Desc` (forward or reverse index streaming for `ORDER BY trailing_col [ASC|DESC] LIMIT K`, including queries with `EXISTS`/subquery `WHERE` filters — zero `SORT`, stops immediately once `K` rows match!)
  - `PROBE PRIMARY` / `PROBE <idx>` (O(log N) per-left-row index probe join for `JOIN rhs ON rhs.col = <left-expr>`, plus O(L + R) hash-probe join when RHS is a CTE/derived table)
  - Correlated subqueries constant-fold deterministic outer expressions (e.g. `msg.id = json_extract(outer.payload, '$.id')` → `PK_LOOKUP`) and stream `EXISTS`/`NOT EXISTS` with `LIMIT 1` early-exit (stopping on the first matching row).
- **Partial & Expression Index rules:**
  - Partial indexes (`WHERE ...`) are only chosen when the query's `WHERE` implies the partial predicate; JOIN lookups never erroneously pick partial or expression indexes.
  - Expression indexes (`INDEX idx ((lower(email)))` or `INDEX idx (thread_id, (completed_at IS NULL))`) match identical AST expressions in `WHERE` (including SQLite `= 1`/`= 0` probes on boolean expression indexes).
- **Session override for ORMs / ad-hoc reporting:** `SET strict_indexes = false;` (or `SCAN` on individual statements).

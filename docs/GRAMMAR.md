# HPQL Formal Grammar & Type Specification (v0.1)

This document defines the lexical rules, type system, and EBNF grammar for **HPQL (High Performance Query Language)**.

---

## 1. Lexical Rules

- **Keywords:** Case-insensitive (`GET`, `get`, `Table`, `TABLE`). Canonical style is `UPPERCASE` for keywords and `snake_case` for identifiers.
- **Identifiers:** `[a-zA-Z_][a-zA-Z0-9_]*` or backtick-quoted `` `identifier` ``.
- **Parameters:** `$[a-zA-Z_][a-zA-Z0-9_]*` (named) or `$[1-9][0-9]*` (positional). Bound natively in the binary wire protocol.
- **Literals:**
  - String: single-quoted `'...'` with `\'` and `\\` escapes.
  - Integer: `[-]?[0-9]+`
  - Float: `[-]?[0-9]+\.[0-9]+([eE][+-]?[0-9]+)?`
  - Boolean: `true` | `false`
  - Null: `null`
  - Hex bytes: `0x[0-9a-fA-F]+`
  - Vector literal: `[0.1, -0.2, 0.3]`
- **Comments:** Line comments `-- ...` and block comments `/* ... */`.
- **Statement terminator:** Optional `;` for single statements, required between multiple statements.

---

## 2. Type System

All columns are **non-null by default**. Append `?` to make a column nullable (e.g., `str?`).

| HPQL Type | Storage / Semantics | MariaDB Mapping |
| :--- | :--- | :--- |
| `bool` | 1-byte boolean | `TINYINT(1)` |
| `i16` | Signed 16-bit range, encoded as `I32` | `SMALLINT` |
| `i32` | Signed 32-bit integer | `INT` / `MEDIUMINT` |
| `u32` | 0 through 4,294,967,295, encoded as `I64` | `INT UNSIGNED` |
| `i64` | Signed 64-bit integer | `BIGINT` |
| `f64` | IEEE 754 64-bit float | `DOUBLE` / `FLOAT` |
| `decimal(p, s)` | Exact fixed-point decimal | `DECIMAL(p, s)` |
| `str` | Valid UTF-8 string (optional max len `str(N)`) | `VARCHAR`, `TEXT` |
| `char(N)` | At most N Unicode scalar values, 1 ≤ N ≤ 255. HPQL preserves trailing spaces without padding. | `CHAR(N)` |
| `mediumtext` | UTF-8, at most 16,777,215 encoded bytes | `MEDIUMTEXT` |
| `longtext` | UTF-8, at most 4,294,967,295 encoded bytes | `LONGTEXT` |
| `bytes` | Arbitrary byte slice | `BINARY`, `LONGBLOB` |
| `varbinary(N)` | At most N bytes, 1 ≤ N ≤ 65,535 | `VARBINARY(N)` |
| `blob` | At most 65,535 bytes | `BLOB` |
| `uuid` | 16-byte UUID (RFC 9562) | `CHAR(36)` / `VARCHAR(36)` / `BINARY(16)` |
| `uuid7` | 16-byte time-sortable UUIDv7 (auto-defaulting) | `CHAR(36)` |
| `timestamp` | UTC microsecond epoch (`i64`) | `DATETIME`, `TIMESTAMP` |
| `date` | Calendar date (`YYYY-MM-DD`, days since epoch) | `DATE` |
| `enum('a', 'b', ...)` | Compact 1–2 byte discriminated enum | `ENUM(...)` |
| `json` | Validated JSON document (stored compactly) | `JSON` / `LONGTEXT` (JSON) |
| `vec<f32, N>` | Fixed-dimension `N` float32 embedding | *(Native Vector DB)* |
| `vec<f16, N>` | Fixed-dimension `N` float16 embedding | *(Native Vector DB)* |

These are type bounds. The row, protocol, memory and backup limits may be lower. The engine rejects out-of-range values without truncation. Existing columns keep their types until explicitly migrated. Older binaries cannot read catalogs that use the new types. Keep a [pre-migration backup](DEPLOYMENT.md#restore-with-a-reference-schema).

---

## 3. EBNF Grammar

```ebnf
program         = { statement [ ";" ] } EOF ;

statement       = admin_stmt
                | ddl_stmt
                | dml_stmt
                | tx_stmt
                | retrieval_stmt
                | explain_stmt ;

(* --- Admin / MariaDB-Style Databases & Users --- *)

admin_stmt      = create_db_stmt
                | drop_db_stmt
                | use_db_stmt
                | show_stmt
                | create_user_stmt
                | alter_user_stmt
                | drop_user_stmt
                | grant_stmt
                | revoke_stmt ;

create_db_stmt  = "CREATE" "DATABASE" [ "IF" "NOT" "EXISTS" ] ident ;
drop_db_stmt    = "DROP" "DATABASE" [ "IF" "EXISTS" ] ident ;
use_db_stmt     = "USE" ident ;
show_stmt       = "SHOW" ( "DATABASES" | "TABLES" | "USERS" | "INDEXES" "ON" ident ) ;

user_spec       = string_lit [ "@" string_lit ] | ident ;
create_user_stmt= "CREATE" "USER" [ "IF" "NOT" "EXISTS" ] user_spec "IDENTIFIED" "BY" string_lit ;
alter_user_stmt = "ALTER" "USER" user_spec "IDENTIFIED" "BY" string_lit ;
drop_user_stmt  = "DROP" "USER" [ "IF" "EXISTS" ] user_spec ;

privilege       = "ALL" | "READ" | "WRITE" | "DDL" | "ADMIN" ;
priv_target     = ( ident | "*" ) "." ( ident | "*" ) ;
grant_stmt      = "GRANT" privilege { "," privilege } "ON" priv_target "TO" user_spec ;
revoke_stmt     = "REVOKE" privilege { "," privilege } "ON" priv_target "FROM" user_spec ;

(* --- Schema DDL --- *)

ddl_stmt        = create_table_stmt | alter_table_stmt | drop_table_stmt ;

create_table_stmt = "TABLE" [ "IF" "NOT" "EXISTS" ] ident "{" table_item { "," table_item } [ "," ] "}" ;

table_item      = column_def
                | index_def
                | vector_index_def
                | unique_def
                | ttl_def ;

column_def      = ident type_spec [ "?" ] { col_constraint } ;

type_spec       = "bool" | "i16" | "i32" | "u32" | "i64" | "f64" | "bytes" | "uuid" | "uuid7"
                | "blob" | "mediumtext" | "longtext" | ( "char" | "varbinary" ) "(" int_lit ")"
                | "timestamp" | "date" | "json"
                | "str" [ "(" int_lit ")" ]
                | "decimal" "(" int_lit "," int_lit ")"
                | "enum" "(" string_lit { "," string_lit } ")"
                | "vec" "<" ( "f32" | "f16" ) "," int_lit ">" ;

col_constraint  = "PRIMARY" "KEY"
                | "UNIQUE"
                | "DEFAULT" default_literal
                | "REFERENCES" ident "(" ident ")" { fk_action } ;
(* Note: CHECK constraints are not supported; enforce invariants in application code or column types/enums. *)

default_literal = "NULL" | "TRUE" | "FALSE" | [ "-" ] int_lit | string_lit ;

fk_action       = "ON" ( "DELETE" | "UPDATE" ) ( "RESTRICT" | "CASCADE" | "SET" "NULL" ) ;

index_def       = "INDEX" ident "(" index_col { "," index_col } ")" ;
unique_def      = "UNIQUE" [ ident ] "(" index_col { "," index_col } ")" ;
index_col       = ident [ "ASC" | "DESC" ] ;

vector_index_def= "VECTOR" "INDEX" ident "(" ident ")" "USING" "HNSW" "METRIC" ( "cosine" | "l2" | "dot" ) ;
ttl_def         = "TTL" ident ;

alter_table_stmt= "ALTER" "TABLE" ident alter_action { "," alter_action } ;
alter_action    = "ADD" ( column_def | index_def | vector_index_def | unique_def )
                | "ALTER" [ "COLUMN" ] ident ( "SET" "DEFAULT" default_literal | "DROP" "DEFAULT" )
                | "DROP" ( "COLUMN" ident | "INDEX" ident ) ;

drop_table_stmt = "DROP" "TABLE" [ "IF" "EXISTS" ] ident ;

(* --- Queries & Mutations (DML) --- *)

dml_stmt        = get_stmt | put_stmt | update_stmt | delete_stmt ;

get_stmt        = "GET" [ "DISTINCT" ] ( ident | derived_source ) [ [ "AS" ] ident ] [ "SCAN" ]
                  { join_clause }
                  [ "WHERE" expr ]
                  [ near_clause ]
                  [ "GROUP" "BY" expr { "," expr } [ "WITH" "ROLLUP" ] ]
                  [ "HAVING" expr ]
                  [ "ORDER" "BY" order_item { "," order_item } ]
                  [ "AFTER" ( param | string_lit ) ]
                  [ "LIMIT" int_lit ]
                  [ "OFFSET" int_lit ]
                  [ "FOR" "UPDATE" ]
                  [ "SELECT" select_item { "," select_item } ] ;

derived_source  = { "(" "SELECT" "@" ident ":=" "0" ")" [ "AS" ] ident "," }
                  "(" get_stmt ")" ;
join_clause     = [ "INNER" | "LEFT" ] "JOIN" ( ident | "(" get_stmt ")" ) [ [ "AS" ] ident ] "ON" expr ;
near_clause     = "NEAR" "(" ident "," ( param | vec_lit ) "," "LIMIT" ( int_lit | param ) ")" ;
order_item      = expr [ "ASC" | "DESC" ] ;

select_item     = "*"
                | nested_select
                | expr [ "AS" ident ] ;

nested_select   = ident [ "(" nested_opts ")" ] "{" select_item { "," select_item } [ "," ] "}" ;
nested_opts     = [ "WHERE" expr ] [ "ORDER" "BY" order_item { "," order_item } ] [ "LIMIT" ( int_lit | param ) ] ;

put_row         = "{" field_assign { "," field_assign } [ "," ] "}" ;
put_stmt        = "PUT" ident put_row { "," put_row }
                  [ on_conflict_clause ]
                  [ return_clause ]
                | "PUT" ident "(" ident { "," ident } ")" "FROM" get_stmt ;

on_conflict_clause = "ON" "CONFLICT" [ "(" ident { "," ident } ")" ]
                     ( "NOTHING" | "UPDATE" "{" field_assign { "," field_assign } [ "," ] "}" ) ;

update_stmt     = "UPDATE" ident [ "SCAN" ]
                  "WHERE" expr
                  "SET" field_assign { "," field_assign }
                  [ return_clause ] ;

delete_stmt     = "DELETE" ident [ "SCAN" ]
                  "WHERE" expr
                  [ return_clause ] ;

field_assign    = ident ( ":" | "=" ) expr ;
return_clause   = "RETURN" select_item { "," select_item } ;

(* --- Transactions & Diagnostics --- *)

tx_stmt         = "BEGIN" | "COMMIT" | "ROLLBACK" ;
explain_stmt    = "EXPLAIN" ( dml_stmt | "ANALYZE" get_stmt ) ;
retrieval_stmt  = ( "SEARCH" | "CHANGES" | "TRACK" | "HISTORY" | "TRAVERSE" ) ident param ;

(* --- Expressions --- *)

expr            = or_expr ;
or_expr         = and_expr { "OR" and_expr } ;
and_expr        = not_expr { "AND" not_expr } ;
not_expr        = [ "NOT" ] cmp_expr ;

cmp_expr        = add_expr [
                    ( "=" | "!=" | "<" | "<=" | ">" | ">=" | "CONTAINS" | "STARTS" "WITH" ) add_expr
                  | "IN" "(" ( expr { "," expr } | param ) ")"
                  | "IS" [ "NOT" ] "NULL"
                  ] ;

add_expr        = mul_expr { ( "+" | "-" ) mul_expr } ;
mul_expr        = primary { ( "*" | "/" ) primary } ;

primary         = literal
                | param
                | exists_expr
                | func_call
                | col_ref
                | "(" expr ")" ;

exists_expr     = "EXISTS" ident "(" [ "WHERE" expr ] ")" ;
func_call       = ident "(" [ expr { "," expr } ] ")" ;
col_ref         = ident [ "." ident ] ;
```

---

## 4. Index-First Execution Rules

1. **Default `strict` mode:** Every `GET`, `UPDATE`, and `DELETE` must bind at least one indexed predicate (`PRIMARY KEY`, `UNIQUE`, `INDEX`, `VECTOR INDEX`, or `JOIN` on an indexed key).
2. **Explicit escape hatch:** Adding `SCAN` after the table name opts into a full table scan for admin/reporting queries.
3. **Actionable errors:** Rejecting an unindexed query returns the exact `INDEX` DDL statement needed to satisfy it.


## Numeric aggregates

`SUM` and `AVG` accept `i32`, `i64` and `f64` inputs. Both return `NULL` when the group has no numeric inputs, including an empty selection or an all-null column. An ungrouped aggregate still returns one row. Use `COALESCE(SUM(size), 0)` to return zero in that row.

Starting with Phase 13, an integer-only `SUM` returns an exact `i64`. A final total outside the signed 64-bit range raises an error. Earlier builds returned `f64` and could round large integer totals. Clients that match on the result type should handle the integer result. A sum with floating-point input and any non-null `AVG` return `f64`.

## Column defaults

```hpql
TABLE jobs {id i64 PRIMARY KEY, attempts i32 DEFAULT 0, label str? DEFAULT 'queued'};
PUT jobs {id: 1}, {id: 2, label: NULL};
ALTER TABLE jobs ADD enabled bool DEFAULT TRUE;
ALTER TABLE jobs ALTER COLUMN attempts SET DEFAULT 1;
ALTER TABLE jobs ALTER COLUMN label DROP DEFAULT;
SHOW COLUMNS FROM jobs;
```

Omitting a column in a regular or bulk insert applies its declared default. Explicit `NULL` follows the column's nullability. An added column with a default backfills existing rows atomically. This can be costly on large tables and can exceed query budgets. Changing or dropping the default changes future inserts only. Native `SHOW COLUMNS` appends the typed literal in `default` and its spelling in `default_sql`. The latter distinguishes an explicit `NULL` from no declaration.

Defaults must be constant null, Boolean, integer or string literals compatible with the column. An auto-increment column cannot also have a default. Supply timestamps from the application when an expression such as `now()` would otherwise be needed. Earlier HPQL releases discarded default clauses. Reapply the intended values from reviewed schema definitions after upgrading.

## Column Metadata (`SHOW COLUMNS` vs `_hpql_columns`)

Both `SHOW COLUMNS FROM <table>` and `GET _hpql_columns` inspect visible (non-hidden) table columns, using distinct column names for backward compatibility:

| Concept | `SHOW COLUMNS FROM <table>` | `GET _hpql_columns` |
| --- | --- | --- |
| Column name | `column` | `column_name` |
| Column type | `type` | `col_type` |
| Nullable | `nullable` | `nullable` |
| Primary key | `primary_key` | `primary_key` |
| Auto-increment | `auto_increment` | `auto_increment` |
| Unique | `unique` | `unique` |
| Defaults / generated | `default`, `default_sql` | `generated`, `has_default` |
| Table scope / position | _(implicit single table)_ | `database`, `table_name`, `ordinal` |

See [retrieval and change processing](RETRIEVAL.md) for request schemas and result semantics.

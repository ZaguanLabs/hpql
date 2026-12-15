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
| `i32` | Signed 32-bit integer | `INT` / `SMALLINT` / `MEDIUMINT` |
| `i64` | Signed 64-bit integer | `BIGINT` |
| `f64` | IEEE 754 64-bit float | `DOUBLE` / `FLOAT` |
| `decimal(p, s)` | Exact fixed-point decimal | `DECIMAL(p, s)` |
| `str` | Valid UTF-8 string (optional max len `str(N)`) | `VARCHAR`, `CHAR`, `TEXT`, `MEDIUMTEXT`, `LONGTEXT` |
| `bytes` | Arbitrary byte slice | `VARBINARY`, `BINARY`, `BLOB` |
| `uuid` | 16-byte UUID (RFC 9562) | `CHAR(36)` / `VARCHAR(36)` / `BINARY(16)` |
| `uuid7` | 16-byte time-sortable UUIDv7 (auto-defaulting) | `CHAR(36)` |
| `timestamp` | UTC microsecond epoch (`i64`) | `DATETIME`, `TIMESTAMP` |
| `date` | Calendar date (`YYYY-MM-DD`, days since epoch) | `DATE` |
| `enum('a', 'b', ...)` | Compact 1–2 byte discriminated enum | `ENUM(...)` |
| `json` | Validated JSON document (stored compactly) | `JSON` / `LONGTEXT` (JSON) |
| `vec<f32, N>` | Fixed-dimension `N` float32 embedding | *(Native Vector DB)* |
| `vec<f16, N>` | Fixed-dimension `N` float16 embedding | *(Native Vector DB)* |

---

## 3. EBNF Grammar

```ebnf
program         = { statement [ ";" ] } EOF ;

statement       = admin_stmt
                | ddl_stmt
                | dml_stmt
                | tx_stmt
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

type_spec       = "bool" | "i32" | "i64" | "f64" | "bytes" | "uuid" | "uuid7"
                | "timestamp" | "date" | "json"
                | "str" [ "(" int_lit ")" ]
                | "decimal" "(" int_lit "," int_lit ")"
                | "enum" "(" string_lit { "," string_lit } ")"
                | "vec" "<" ( "f32" | "f16" ) "," int_lit ">" ;

col_constraint  = "PRIMARY" "KEY"
                | "UNIQUE"
                | "DEFAULT" expr
                | "CHECK" "(" expr ")"
                | "REFERENCES" ident "(" ident ")" { fk_action } ;

fk_action       = "ON" ( "DELETE" | "UPDATE" ) ( "RESTRICT" | "CASCADE" | "SET" "NULL" ) ;

index_def       = "INDEX" ident "(" index_col { "," index_col } ")" ;
unique_def      = "UNIQUE" [ ident ] "(" index_col { "," index_col } ")" ;
index_col       = ident [ "ASC" | "DESC" ] ;

vector_index_def= "VECTOR" "INDEX" ident "(" ident ")" "USING" "HNSW" "METRIC" ( "cosine" | "l2" | "dot" ) ;
ttl_def         = "TTL" ident ;

alter_table_stmt= "ALTER" "TABLE" ident alter_action { "," alter_action } ;
alter_action    = "ADD" ( column_def | index_def | vector_index_def | unique_def )
                | "DROP" ( "COLUMN" ident | "INDEX" ident ) ;

drop_table_stmt = "DROP" "TABLE" [ "IF" "EXISTS" ] ident ;

(* --- Queries & Mutations (DML) --- *)

dml_stmt        = get_stmt | put_stmt | update_stmt | delete_stmt ;

get_stmt        = "GET" ident [ ident ] [ "SCAN" ]
                  { join_clause }
                  [ "WHERE" expr ]
                  [ near_clause ]
                  [ "GROUP" "BY" col_ref { "," col_ref } ]
                  [ "ORDER" "BY" order_item { "," order_item } ]
                  [ "AFTER" param ]
                  [ "LIMIT" ( int_lit | param ) ]
                  [ "FOR" "UPDATE" ]
                  [ "SELECT" select_item { "," select_item } ] ;

join_clause     = ( "INNER" | "LEFT" ) "JOIN" ident [ ident ] "ON" expr ;
near_clause     = "NEAR" "(" ident "," ( param | vec_lit ) "," "LIMIT" ( int_lit | param ) ")" ;
order_item      = col_ref [ "ASC" | "DESC" ] ;

select_item     = "*"
                | nested_select
                | expr [ "AS" ident ] ;

nested_select   = ident [ "(" nested_opts ")" ] "{" select_item { "," select_item } [ "," ] "}" ;
nested_opts     = [ "WHERE" expr ] [ "ORDER" "BY" order_item { "," order_item } ] [ "LIMIT" ( int_lit | param ) ] ;

put_stmt        = "PUT" ident "{" field_assign { "," field_assign } [ "," ] "}"
                  [ on_conflict_clause ]
                  [ return_clause ] ;

on_conflict_clause = "ON" "CONFLICT" "(" ident { "," ident } ")"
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
explain_stmt    = "EXPLAIN" dml_stmt ;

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

#![forbid(unsafe_code)]

//! `SQLite`-SQL compatibility translator producing native HPQL statements and
//! structured execution plans for `PRAGMA`, `VACUUM`, `sqlite_schema` / `sqlite_master`,
//! `FTS5` virtual tables, and session scalar functions (`changes()`, `last_insert_rowid()`).

use std::cell::Cell;
use std::fmt::Write as _;

use hpql_core::{FulltextTokenizer, HpqlError};

const MAX_SQLITE_DEPTH: usize = 32;
const MAX_SQLITE_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

thread_local! {
    static SQLITE_TRANSLATE_DEPTH: Cell<usize> = const { Cell::new(0) };
}

struct SqliteDepthGuard;

impl Drop for SqliteDepthGuard {
    fn drop(&mut self) {
        SQLITE_TRANSLATE_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

fn enter_sqlite_depth() -> Result<SqliteDepthGuard, HpqlError> {
    hpql_core::budget::check_interrupt()?;
    let next = SQLITE_TRANSLATE_DEPTH.with(|d| {
        let cur = d.get();
        d.set(cur.saturating_add(1));
        cur.saturating_add(1)
    });
    if next > MAX_SQLITE_DEPTH {
        SQLITE_TRANSLATE_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        return Err(HpqlError::ResourceLimit(
            "SQLite translation nesting limit exceeded".into(),
        ));
    }
    Ok(SqliteDepthGuard)
}

/// Precomputes matching `)` byte offsets for every `(` outside quotes in a single O(N) pass.
/// Unmatched `(` entries store `u32::MAX`.
fn compute_paren_matches(s: &str) -> Vec<u32> {
    let bytes = s.as_bytes();
    let mut matches = vec![u32::MAX; bytes.len()];
    let mut stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = scan_quoted_end(bytes, i);
                continue;
            }
            b'(' => stack.push(i),
            b')' => {
                if let Some(open) = stack.pop()
                    && let Ok(close_u32) = u32::try_from(i)
                {
                    matches[open] = close_u32;
                }
            }
            _ => {}
        }
        i += 1;
    }
    matches
}

#[inline]
fn lookup_paren_match(table: &[u32], open_pos: usize) -> Option<usize> {
    table
        .get(open_pos)
        .copied()
        .filter(|&v| v != u32::MAX)
        .map(|v| v as usize)
}

/// Session scalar function recognized in `SQLite` compatibility mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionScalarKind {
    Changes,
    TotalChanges,
    LastInsertRowid,
}

/// Special maintenance command issued via `INSERT INTO <fts>(<fts>) VALUES ('<cmd>')`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fts5Command {
    DeleteAll,
    Rebuild,
}

/// Table-valued `pragma_*` reference extracted from a `SQLite` `SELECT` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PragmaTableSpec {
    pub virtual_table: String,
    pub pragma: String,
    pub arg_expr: Option<String>,
}

/// Execution plan produced by [`translate_sqlite`] / [`translate_sqlite_with_schema`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SqlitePlan {
    /// Native HPQL statement ready for `parse_statement` and `CompiledGet` fast-path caching.
    Hpql(String),
    /// Multiple sequential HPQL statements.
    HpqlMany(Vec<String>),
    /// `CREATE [UNIQUE] INDEX [IF NOT EXISTS]` requiring optional existence check before `ALTER TABLE ADD INDEX`.
    CreateIndex {
        table: String,
        index_name: String,
        if_not_exists: bool,
        hpql: String,
    },
    /// `DROP INDEX [IF EXISTS] <name>` requiring catalog lookup of the owning table.
    DropIndex { name: String, if_exists: bool },
    /// `PRAGMA <name>` / `PRAGMA <name> = <val>` / `PRAGMA <name>(<arg>)`.
    Pragma {
        name: String,
        arg: Option<String>,
        is_set: bool,
    },
    /// `VACUUM` -> storage compaction.
    Vacuum,
    /// `BEGIN [DEFERRED | IMMEDIATE | EXCLUSIVE] [TRANSACTION]`.
    Begin,
    /// `COMMIT [TRANSACTION]` / `END [TRANSACTION]`.
    Commit,
    /// `ROLLBACK [TRANSACTION]`.
    Rollback,
    /// `SAVEPOINT <name>`.
    Savepoint(String),
    /// `RELEASE [SAVEPOINT] <name>`.
    ReleaseSavepoint(String),
    /// `ROLLBACK [TRANSACTION] TO [SAVEPOINT] <name>`.
    RollbackToSavepoint(String),
    /// Query reading `sqlite_schema` or `sqlite_master` translated to HPQL over virtual catalog rows.
    SqliteSchemaQuery { hpql: String },
    /// Query referencing `pragma_*` table-valued functions (and optionally `sqlite_schema`).
    VirtualMetaQuery {
        hpql: String,
        include_sqlite_schema: bool,
        pragmas: Vec<PragmaTableSpec>,
    },
    /// `SELECT changes()` or `SELECT last_insert_rowid()`.
    SessionScalar {
        kind: SessionScalarKind,
        alias: String,
    },
    /// `CREATE VIRTUAL TABLE [IF NOT EXISTS] <name> USING fts5(...)`.
    CreateFts5 {
        table: String,
        if_not_exists: bool,
        columns: Vec<String>,
        tokenizer: FulltextTokenizer,
        content_table: Option<String>,
        content_rowid: Option<String>,
    },
    /// `INSERT INTO <fts>(<fts>) VALUES ('delete-all' | 'rebuild')`.
    Fts5Command { table: String, command: Fts5Command },
    /// `SELECT ... FROM <fts> WHERE <fts> MATCH <expr> [AND ...] [ORDER BY ...] [LIMIT n|$p]`.
    Fts5MatchQuery {
        table: String,
        query_expr: String,
        select_cols: Vec<String>,
        extra_filter_sql: Option<String>,
        limit: usize,
        limit_expr: Option<String>,
    },
    /// No-op statement (e.g., `ANALYZE`, `FTS5 rebuild`, or comment-only input).
    NoOp,
}

/// Splits a multi-statement `SQLite` script into individual SQL statement slices,
/// preserving semicolons inside `CREATE TRIGGER ... BEGIN ... END` blocks and literals.
#[allow(clippy::too_many_lines)]
pub fn split_sqlite_statements(input: &str) -> Result<Vec<&str>, HpqlError> {
    if input.len() > crate::MAX_PROGRAM_BYTES {
        return Err(HpqlError::ResourceLimit(
            "SQLite script exceeds 64 MiB limit".into(),
        ));
    }
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = 0usize;
    let mut saw_create = false;
    let mut in_trigger_header = false;
    let mut in_trigger_body = false;
    let mut case_depth = 0usize;

    while i < bytes.len() {
        hpql_core::budget::check_interrupt()?;
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment `-- ...`
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b';' {
            if in_trigger_body {
                i += 1;
                continue;
            }
            if let Some(s) = start.take() {
                let slice = input[s..i].trim();
                if !slice.is_empty() {
                    out.push(slice);
                }
            }
            saw_create = false;
            in_trigger_header = false;
            case_depth = 0;
            i += 1;
            continue;
        }
        if start.is_none() {
            start = Some(i);
            saw_create = false;
            in_trigger_header = false;
            in_trigger_body = false;
            case_depth = 0;
        }
        // Quoted literal or identifier
        if matches!(b, b'\'' | b'"' | b'`') {
            i = scan_quoted_end(bytes, i);
            continue;
        }
        if b == b'[' {
            i += 1;
            while i < bytes.len() && bytes[i] != b']' {
                i += 1;
            }
            i = (i + 1).min(bytes.len());
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let w_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &input[w_start..i];
            if start == Some(w_start) && word.eq_ignore_ascii_case("CREATE") {
                saw_create = true;
            } else if saw_create {
                if word.eq_ignore_ascii_case("TEMP") || word.eq_ignore_ascii_case("TEMPORARY") {
                    continue;
                }
                saw_create = false;
                if word.eq_ignore_ascii_case("TRIGGER") {
                    in_trigger_header = true;
                }
            } else if in_trigger_header {
                if word.eq_ignore_ascii_case("BEGIN") {
                    in_trigger_header = false;
                    in_trigger_body = true;
                }
            } else if in_trigger_body {
                if word.eq_ignore_ascii_case("CASE") {
                    case_depth += 1;
                } else if word.eq_ignore_ascii_case("END") {
                    if case_depth > 0 {
                        case_depth -= 1;
                    } else {
                        in_trigger_body = false;
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    if let Some(s) = start {
        let slice = input[s..].trim();
        if !slice.is_empty() {
            out.push(slice);
        }
    }
    Ok(out)
}

/// Translates a single `SQLite` SQL statement into a [`SqlitePlan`] without catalog column lookup.
pub fn translate_sqlite(sql: &str) -> Result<SqlitePlan, HpqlError> {
    translate_sqlite_with_schema(sql, |_| None)
}

/// Translates a single `SQLite` SQL statement into a [`SqlitePlan`], using `table_columns` to
/// resolve column names for column-list-free `INSERT INTO t VALUES (...)` statements.
pub fn translate_sqlite_with_schema<F>(sql: &str, table_columns: F) -> Result<SqlitePlan, HpqlError>
where
    F: Fn(&str) -> Option<Vec<String>>,
{
    translate_sqlite_dyn(sql, &table_columns)
}

#[allow(clippy::too_many_lines)]
fn translate_sqlite_dyn(
    sql: &str,
    table_columns: &dyn Fn(&str) -> Option<Vec<String>>,
) -> Result<SqlitePlan, HpqlError> {
    let _depth = enter_sqlite_depth()?;
    if sql.len() > crate::parser::MAX_STATEMENT_BYTES {
        return Err(HpqlError::ResourceLimit(
            "SQLite statement exceeds 8 MiB limit".into(),
        ));
    }
    let scrubbed = crate::scrub_unicode_whitespace(sql);
    let stripped = strip_sql_comments(&scrubbed);
    let cleaned = stripped.trim();
    let cleaned = cleaned.strip_suffix(';').unwrap_or(cleaned).trim();
    if cleaned.is_empty() {
        return Ok(SqlitePlan::NoOp);
    }

    let first = first_keyword(cleaned).to_ascii_uppercase();
    match first.as_str() {
        "PRAGMA" => return Ok(parse_pragma(cleaned)),
        "VACUUM" => return Ok(SqlitePlan::Vacuum),
        "ANALYZE" => return Ok(SqlitePlan::NoOp),
        "BEGIN" => return Ok(SqlitePlan::Begin),
        "COMMIT" | "END" => return Ok(SqlitePlan::Commit),
        "SAVEPOINT" => {
            let rest = cleaned[first.len()..].trim();
            let name = unquote_ident(rest);
            return Ok(SqlitePlan::Savepoint(name));
        }
        "RELEASE" => {
            let mut rest = cleaned[first.len()..].trim();
            if let Some(after) = strip_kw_prefix(rest, "SAVEPOINT") {
                rest = after.trim();
            }
            return Ok(SqlitePlan::ReleaseSavepoint(unquote_ident(rest)));
        }
        "ROLLBACK" => {
            let mut rest = cleaned[first.len()..].trim();
            if let Some(after) = strip_kw_prefix(rest, "TRANSACTION") {
                rest = after.trim();
            }
            if let Some(after_to) = strip_kw_prefix(rest, "TO") {
                let mut sp = after_to.trim();
                if let Some(after_sp) = strip_kw_prefix(sp, "SAVEPOINT") {
                    sp = after_sp.trim();
                }
                return Ok(SqlitePlan::RollbackToSavepoint(unquote_ident(sp)));
            }
            return Ok(SqlitePlan::Rollback);
        }
        "EXPLAIN" => {
            let rest = cleaned[first.len()..].trim();
            let rest = strip_kw_prefix(rest, "QUERY")
                .and_then(|r| strip_kw_prefix(r.trim(), "PLAN"))
                .map_or(rest, str::trim);
            if let SqlitePlan::Hpql(inner) = translate_sqlite_dyn(rest, table_columns)? {
                return Ok(SqlitePlan::Hpql(format!("EXPLAIN {inner}")));
            }
            return Ok(SqlitePlan::NoOp);
        }
        "CREATE" => return translate_create(cleaned, table_columns),
        "DROP" => return translate_drop(cleaned),
        "ALTER" => return translate_alter(cleaned),
        _ => {}
    }

    // Normalize SQLite parameter placeholders (`?`, `?N`, `:name`, `@name`, `$name`),
    // `X'...'` hex literals, double-quoted identifiers, `CURRENT_TIMESTAMP`, `->`/`->>`, etc.
    let mut param_counter = 0usize;
    let norm = normalize_sqlite_tokens(cleaned, &mut param_counter)?;

    match first.as_str() {
        "SELECT" | "WITH" | "VALUES" => translate_select_or_with(&norm, table_columns),
        "INSERT" | "REPLACE" => translate_insert(&norm, table_columns),
        "UPDATE" => translate_update(&norm),
        "DELETE" => translate_delete(&norm),
        // Allow native HPQL statements seamlessly through execute_sql too!
        "GET" | "PUT" | "TABLE" | "SHOW" | "SET" => Ok(SqlitePlan::Hpql(format!("{norm};"))),
        _ => Err(HpqlError::Syntax {
            offset: 0,
            message: format!("unsupported SQLite statement starting with `{first}`"),
        }),
    }
}

fn scan_quoted_end(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

/// Strips `-- ...` line comments and `/* ... */` block comments outside quoted strings/identifiers.
fn strip_sql_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'\'' | b'"' | b'`') {
            let end = scan_quoted_end(bytes, i);
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        if b == b'[' {
            let mut end = i + 1;
            while end < bytes.len() && bytes[end] != b']' {
                end += 1;
            }
            end = (end + 1).min(bytes.len());
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Emits a `SQLite` single-quoted string literal (`'...'` where `\` is literal and only `''`
/// escapes a quote) escaped for HPQL's lexer (which treats `\` as an escape introducer).
fn push_escaped_sqlite_string(out: &mut String, quoted: &str) {
    if !quoted.contains('\\') {
        out.push_str(quoted);
        return;
    }
    for ch in quoted.chars() {
        if ch == '\\' {
            out.push_str("\\\\");
        } else {
            out.push(ch);
        }
    }
}

fn escape_sqlite_string(quoted: &str) -> String {
    let mut out = String::with_capacity(quoted.len());
    push_escaped_sqlite_string(&mut out, quoted);
    out
}

fn first_keyword(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    &s[..i]
}

fn strip_kw_prefix<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let s = s.trim_start();
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
    if bytes.len() < kw_bytes.len() || !bytes[..kw_bytes.len()].eq_ignore_ascii_case(kw_bytes) {
        return None;
    }
    let rest = &s[kw_bytes.len()..];
    if rest
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return None;
    }
    Some(rest)
}

fn unquote_ident(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"'))
            || (s.starts_with('`') && s.ends_with('`'))
            || (s.starts_with('[') && s.ends_with(']')))
    {
        s[1..s.len() - 1].replace("\"\"", "\"")
    } else {
        s.to_owned()
    }
}

fn quote_hpql_ident(ident: &str) -> String {
    let clean = unquote_ident(ident);
    if clean
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !clean.is_empty()
        && !is_reserved_hpql_ident(&clean)
    {
        clean
    } else {
        format!("`{}`", clean.replace('`', ""))
    }
}

fn is_reserved_hpql_ident(s: &str) -> bool {
    const RESERVED: &[&str] = &[
        "GET", "PUT", "UPDATE", "DELETE", "SELECT", "WHERE", "ORDER", "GROUP", "LIMIT", "OFFSET",
        "JOIN", "INNER", "LEFT", "ON", "AS", "AND", "OR", "NOT", "NULL", "TRUE", "FALSE", "TABLE",
        "INDEX", "UNIQUE", "PRIMARY", "KEY", "DEFAULT", "VALUES", "SET", "CASE", "WHEN", "THEN",
        "ELSE", "END", "BEGIN", "COMMIT", "ROLLBACK", "TRIGGER", "AFTER",
    ];
    RESERVED.iter().any(|k| s.eq_ignore_ascii_case(k))
}

fn parse_pragma(sql: &str) -> SqlitePlan {
    let rest = sql["PRAGMA".len()..].trim();
    // Optional schema prefix `main.foo` (ASCII case-insensitive)
    let rest = if rest.len() > 5 && rest.as_bytes()[..5].eq_ignore_ascii_case(b"main.") {
        rest[5..].trim()
    } else {
        rest
    };
    if let Some(eq_pos) = rest.find('=') {
        let name = unquote_ident(&rest[..eq_pos]).to_ascii_lowercase();
        let val = rest[eq_pos + 1..]
            .trim()
            .trim_matches('\'')
            .trim_matches('"')
            .to_owned();
        return SqlitePlan::Pragma {
            name,
            arg: Some(val),
            is_set: true,
        };
    }
    if let Some(lp) = rest.find('(')
        && let Some(rp) = rest.rfind(')')
        && rp > lp
    {
        let name = unquote_ident(&rest[..lp]).to_ascii_lowercase();
        let raw_arg = rest[lp + 1..rp].trim();
        let arg = if raw_arg.is_empty() {
            None
        } else {
            Some(unquote_ident(raw_arg.trim_matches('\'')))
        };
        let is_set = arg.is_some()
            && matches!(
                name.as_str(),
                "foreign_keys"
                    | "recursive_triggers"
                    | "synchronous"
                    | "busy_timeout"
                    | "auto_vacuum"
                    | "journal_mode"
                    | "cache_size"
                    | "temp_store"
                    | "user_version"
                    | "application_id"
                    | "page_size"
            );
        return SqlitePlan::Pragma { name, arg, is_set };
    }
    let name = unquote_ident(rest).to_ascii_lowercase();
    SqlitePlan::Pragma {
        name,
        arg: None,
        is_set: false,
    }
}

/// Normalizes `SQLite` expressions/tokens into HPQL-compatible syntax:
/// - `?` -> `$1`, `$2`, ...; `?N` -> `$N`; `:name` / `@name` / `$name` -> `$name`
/// - `"ident"` -> `` `ident` ``, `[ident]` -> `` `ident` ``
/// - `X'hex'` -> `unhex('hex')`
/// - `CURRENT_TIMESTAMP` -> `strftime('%Y-%m-%d %H:%M:%S', 'now')`
/// - `a ->> '$.p'` / `a -> '$.p'` -> `json_extract(a, '$.p')`
#[allow(clippy::too_many_lines)]
fn normalize_sqlite_tokens(input: &str, param_counter: &mut usize) -> Result<String, HpqlError> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len() + 16);
    let mut i = 0usize;

    while i < bytes.len() {
        hpql_core::budget::check_interrupt()?;
        let b = bytes[i];
        // Line comment
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // Block comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        // Single-quoted string literal: escape `\` as `\\` so HPQL preserves ANSI/SQLite literal backslashes.
        if b == b'\'' {
            let end = scan_quoted_end(bytes, i);
            push_escaped_sqlite_string(&mut out, &input[i..end]);
            i = end;
            continue;
        }
        // Backtick-quoted identifier
        if b == b'`' {
            let end = scan_quoted_end(bytes, i);
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        // Double-quoted SQLite identifier -> HPQL backticked identifier
        if b == b'"' {
            let end = scan_quoted_end(bytes, i);
            let inner_end = if end > i + 1 && bytes[end - 1] == b'"' {
                end - 1
            } else {
                end
            };
            let inner = input
                .get(i + 1..inner_end)
                .unwrap_or("")
                .replace("\"\"", "\"");
            out.push('`');
            out.push_str(&inner.replace('`', ""));
            out.push('`');
            i = end;
            continue;
        }
        // Bracketed SQLite identifier `[col]` -> `` `col` ``
        if b == b'[' {
            let mut end = i + 1;
            while end < bytes.len() && bytes[end] != b']' {
                end += 1;
            }
            if end < bytes.len() {
                let inner = &input[i + 1..end];
                out.push('`');
                out.push_str(inner);
                out.push('`');
                i = end + 1;
                continue;
            }
        }
        // Hex blob literal `X'...'` / `x'...'` -> `unhex('...')`
        if matches!(b, b'x' | b'X') && bytes.get(i + 1) == Some(&b'\'') {
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident {
                let end = scan_quoted_end(bytes, i + 1);
                out.push_str("unhex(");
                out.push_str(&input[i + 1..end]);
                out.push(')');
                i = end;
                continue;
            }
        }
        // Positional `?` or `?N`
        if b == b'?' {
            i += 1;
            let num_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i > num_start {
                let n: usize = input[num_start..i].parse().unwrap_or(1);
                if n > *param_counter {
                    *param_counter = n;
                }
                let _ = write!(out, "${n}");
            } else {
                *param_counter += 1;
                let _ = write!(out, "${}", *param_counter);
            }
            continue;
        }
        // Named `:name` or `@name` -> `$name`
        if matches!(b, b':' | b'@')
            && bytes
                .get(i + 1)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        {
            let prev_is_colon = i > 0 && bytes[i - 1] == b':';
            if !prev_is_colon {
                i += 1;
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                out.push('$');
                out.push_str(&input[start..i]);
                continue;
            }
        }
        // Keyword substitutions
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &input[start..i];
            if word.eq_ignore_ascii_case("CURRENT_TIMESTAMP") {
                out.push_str("strftime('%Y-%m-%d %H:%M:%S', 'now')");
                continue;
            }
            if word.eq_ignore_ascii_case("CURRENT_DATE") {
                out.push_str("date('now')");
                continue;
            }
            if word.eq_ignore_ascii_case("CURRENT_TIME") {
                out.push_str("time('now')");
                continue;
            }
            out.push_str(word);
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    let arrows = rewrite_json_arrows(&out)?;
    rewrite_sqlite_group_concat(&arrows)
}

/// Rewrites `SQLite` JSON arrow operators:
/// - `expr -> path` -> `json_arrow(expr, path)` (returns JSON-encoded text)
/// - `expr ->> '$...'` -> `json_extract(expr, '$...')` (preserves expression-index matching)
/// - `expr ->> path` -> `json_arrow_text(expr, path)` (unquoted SQL scalar with shorthand/int support)
#[allow(clippy::too_many_lines)]
fn rewrite_json_arrows(s: &str) -> Result<String, HpqlError> {
    if !s.contains("->") {
        return Ok(s.to_owned());
    }
    let mut cur = s.to_owned();
    for _ in 0..64 {
        hpql_core::budget::check_interrupt()?;
        let cb = cur.as_bytes();
        let paren_matches = compute_paren_matches(&cur);
        let mut i = 0usize;
        let mut last_atom: Option<(usize, usize)> = None;
        let mut prev_was_ident = false;
        let mut found: Option<(usize, usize, usize, usize)> = None;

        while i < cb.len() {
            let b = cb[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if b == b'-' && cb.get(i + 1) == Some(&b'>') {
                if let Some((ls, le)) = last_atom {
                    let alen = if cb.get(i + 2) == Some(&b'>') { 3 } else { 2 };
                    found = Some((ls, le, i, alen));
                }
                break;
            }
            if b == b'\'' {
                let end = scan_quoted_end(cb, i);
                last_atom = Some((i, end));
                prev_was_ident = false;
                i = end;
                continue;
            }
            if matches!(b, b'"' | b'`') {
                let end = scan_quoted_end(cb, i);
                if let Some((ls, le)) = last_atom
                    && cur[le..i].trim() == "."
                {
                    last_atom = Some((ls, end));
                } else {
                    last_atom = Some((i, end));
                }
                prev_was_ident = true;
                i = end;
                continue;
            }
            if b == b'('
                && let Some(close) = lookup_paren_match(&paren_matches, i)
            {
                if cur[i + 1..close].contains("->") {
                    // Step inside parenthesized expressions / function calls so nested `->`/`->>`
                    // arrows are rewritten innermost-first!
                    last_atom = None;
                    prev_was_ident = false;
                    i += 1;
                    continue;
                }
                let end = close + 1;
                if prev_was_ident
                    && let Some((ls, le)) = last_atom
                    && cur[le..i].trim().is_empty()
                {
                    last_atom = Some((ls, end));
                } else {
                    last_atom = Some((i, end));
                }
                prev_was_ident = false;
                i = end;
                continue;
            }
            if b == b'.' && last_atom.is_some() {
                i += 1;
                continue;
            }
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') {
                let start = i;
                while i < cb.len()
                    && (cb[i].is_ascii_alphanumeric() || matches!(cb[i], b'_' | b'$'))
                {
                    i += 1;
                }
                let word = &cur[start..i];
                let is_kw = [
                    "SELECT",
                    "FROM",
                    "WHERE",
                    "AND",
                    "OR",
                    "NOT",
                    "AS",
                    "ON",
                    "WHEN",
                    "THEN",
                    "ELSE",
                    "CASE",
                    "IN",
                    "IS",
                    "SET",
                    "BY",
                    "HAVING",
                    "VALUES",
                    "RETURNING",
                    "DISTINCT",
                ]
                .iter()
                .any(|k| word.eq_ignore_ascii_case(k));
                if is_kw {
                    last_atom = None;
                    prev_was_ident = false;
                } else if let Some((ls, le)) = last_atom
                    && cur[le..start].trim() == "."
                {
                    last_atom = Some((ls, i));
                    prev_was_ident = true;
                } else {
                    last_atom = Some((start, i));
                    prev_was_ident = !word.starts_with('$') && !b.is_ascii_digit();
                }
                continue;
            }
            last_atom = None;
            prev_was_ident = false;
            i += 1;
        }

        let Some((lhs_start, lhs_end, pos, alen)) = found else {
            break;
        };

        let mut rhs_start = pos + alen;
        while rhs_start < cb.len() && cb[rhs_start].is_ascii_whitespace() {
            rhs_start += 1;
        }
        let rhs_end = if rhs_start < cb.len() && matches!(cb[rhs_start], b'\'' | b'"' | b'`') {
            scan_quoted_end(cb, rhs_start)
        } else if rhs_start < cb.len() && cb[rhs_start] == b'(' {
            lookup_paren_match(&paren_matches, rhs_start).map_or(rhs_start, |c| c + 1)
        } else {
            let mut e = rhs_start;
            if e < cb.len() && matches!(cb[e], b'-' | b'+') {
                e += 1;
                while e < cb.len() && cb[e].is_ascii_whitespace() {
                    e += 1;
                }
            }
            while e < cb.len()
                && (cb[e].is_ascii_alphanumeric() || matches!(cb[e], b'_' | b'$' | b'.'))
            {
                e += 1;
            }
            if e < cb.len()
                && cb[e] == b'('
                && let Some(c) = lookup_paren_match(&paren_matches, e)
            {
                e = c + 1;
            }
            e
        };
        if lhs_start == lhs_end || rhs_start == rhs_end {
            break;
        }
        let lhs = &cur[lhs_start..lhs_end];
        let rhs = &cur[rhs_start..rhs_end];
        let func_name = if alen == 3 {
            if rhs.len() >= 3 && rhs.starts_with("'$") && rhs.ends_with('\'') {
                "json_extract"
            } else {
                "json_arrow_text"
            }
        } else {
            "json_arrow"
        };
        let mut next = String::with_capacity(cur.len() + 20);
        next.push_str(&cur[..lhs_start]);
        let _ = write!(next, "{func_name}({lhs}, {rhs})");
        next.push_str(&cur[rhs_end..]);
        if next.len() > MAX_SQLITE_OUTPUT_BYTES {
            return Err(HpqlError::ResourceLimit(
                "SQLite translation output limit exceeded".into(),
            ));
        }
        cur = next;
    }
    Ok(cur)
}

/// Rewrites `SQLite` 2-argument `GROUP_CONCAT([DISTINCT] expr, sep [ORDER BY ...])` and
/// `STRING_AGG([DISTINCT] expr, sep [ORDER BY ...])` into HPQL's
/// `GROUP_CONCAT([DISTINCT] expr [ORDER BY ...] SEPARATOR sep)`.
fn rewrite_sqlite_group_concat(s: &str) -> Result<String, HpqlError> {
    let _depth = enter_sqlite_depth()?;
    let lower_check = s.to_ascii_lowercase();
    if !lower_check.contains("group_concat") && !lower_check.contains("string_agg") {
        return Ok(s.to_owned());
    }
    let bytes = s.as_bytes();
    let paren_matches = compute_paren_matches(s);
    let mut out = String::with_capacity(s.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        hpql_core::budget::check_interrupt()?;
        let b = bytes[i];
        if matches!(b, b'\'' | b'"' | b'`') {
            let end = scan_quoted_end(bytes, i);
            out.push_str(&s[i..end]);
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            let is_gc = word.eq_ignore_ascii_case("group_concat");
            let is_sa = word.eq_ignore_ascii_case("string_agg");
            if is_gc || is_sa {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len()
                    && bytes[j] == b'('
                    && let Some(close) = lookup_paren_match(&paren_matches, j)
                {
                    let inner_raw = &s[j + 1..close];
                    let inner = rewrite_sqlite_group_concat(inner_raw)?;
                    if find_top_level_kw(&inner, "SEPARATOR").is_none() {
                        let (distinct_kw, rest) =
                            if let Some(after) = strip_kw_prefix(&inner, "DISTINCT") {
                                ("DISTINCT ", after.trim_start())
                            } else {
                                ("", inner.trim())
                            };
                        let order_pos = find_top_level_kw_pair(rest, "ORDER", "BY");
                        let (args_part, order_part) = match order_pos {
                            Some(op) => (rest[..op].trim(), Some(rest[op..].trim())),
                            None => (rest, None),
                        };
                        let parts = split_top_level_commas(args_part);
                        if parts.len() == 2 {
                            out.push_str("GROUP_CONCAT(");
                            out.push_str(distinct_kw);
                            out.push_str(parts[0].trim());
                            if let Some(ord) = order_part {
                                out.push(' ');
                                out.push_str(ord);
                            }
                            out.push_str(" SEPARATOR ");
                            out.push_str(parts[1].trim());
                            out.push(')');
                            i = close + 1;
                            continue;
                        }
                    }
                    if is_sa {
                        out.push_str("GROUP_CONCAT(");
                    } else {
                        out.push_str(word);
                        out.push('(');
                    }
                    out.push_str(&inner);
                    out.push(')');
                    i = close + 1;
                    continue;
                }
            }
            out.push_str(word);
            continue;
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

// ---------- Top-level helpers for balanced scanning & clause splitting ----------

fn find_matching_paren(s: &str, open_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_pos) != Some(&b'(') {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_pos + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = scan_quoted_end(bytes, i);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = scan_quoted_end(bytes, i);
                continue;
            }
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

/// Finds the byte offset of a top-level (depth 0, outside quotes) keyword `kw` in `s`.
fn find_top_level_kw(s: &str, kw: &str) -> Option<usize> {
    find_top_level_kw_from(s, kw, 0)
}

fn find_top_level_kw_from(s: &str, kw: &str, from: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = from;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'\'' | b'"' | b'`') {
            i = scan_quoted_end(bytes, i);
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && (b.is_ascii_alphabetic() || b == b'_') {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if s[start..i].eq_ignore_ascii_case(kw) {
                return Some(start);
            }
            continue;
        }
        i += 1;
    }
    None
}

/// Finds the first top-level occurrence of two adjacent keywords `kw1 kw2` (outside quotes and
/// parentheses), returning the byte offset of `kw1`.
fn find_top_level_kw_pair(s: &str, kw1: &str, kw2: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(pos) = find_top_level_kw_from(s, kw1, from) {
        let after = pos + kw1.len();
        if strip_kw_prefix(&s[after..], kw2).is_some() {
            return Some(pos);
        }
        from = after;
    }
    None
}

/// Recursively rewrites any nested `(SELECT ...)` or `(WITH ... SELECT ...)` subqueries
/// inside expressions into HPQL `(GET ...)` or `(WITH ... GET ...)`.
fn rewrite_subqueries_in_expr(expr: &str) -> Result<String, HpqlError> {
    let _depth = enter_sqlite_depth()?;
    let bytes = expr.as_bytes();
    let mut paren_matches: Option<Vec<u32>> = None;
    let mut out = String::with_capacity(expr.len());
    let mut i = 0usize;
    while i < bytes.len() {
        hpql_core::budget::check_interrupt()?;
        let b = bytes[i];
        if matches!(b, b'\'' | b'"' | b'`') {
            let end = scan_quoted_end(bytes, i);
            out.push_str(&expr[i..end]);
            i = end;
            continue;
        }
        if b == b'(' {
            // Check leading keyword immediately after `(` in O(1) BEFORE scanning to `)`!
            let kw = first_keyword(expr[i + 1..].trim_start());
            if kw.eq_ignore_ascii_case("SELECT")
                || kw.eq_ignore_ascii_case("WITH")
                || kw.eq_ignore_ascii_case("VALUES")
            {
                let table = paren_matches.get_or_insert_with(|| compute_paren_matches(expr));
                if let Some(close) = lookup_paren_match(table, i) {
                    let inner = expr[i + 1..close].trim();
                    if kw.eq_ignore_ascii_case("SELECT")
                        || kw.eq_ignore_ascii_case("WITH")
                        || (kw.eq_ignore_ascii_case("VALUES")
                            && is_subquery_paren_prefix(&expr[..i])
                            && is_values_query_arm(inner))
                    {
                        let translated = translate_select_to_hpql_body(inner)?;
                        out.push('(');
                        out.push_str(&translated);
                        out.push(')');
                        if out.len() > MAX_SQLITE_OUTPUT_BYTES {
                            return Err(HpqlError::ResourceLimit(
                                "SQLite translation output limit exceeded".into(),
                            ));
                        }
                        i = close + 1;
                        continue;
                    }
                }
            }
        }
        let ch = expr[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

// ---------- SELECT / WITH translation ----------

fn translate_select_or_with(
    sql: &str,
    table_columns: &dyn Fn(&str) -> Option<Vec<String>>,
) -> Result<SqlitePlan, HpqlError> {
    // Check writable CTE (`WITH [RECURSIVE] ... UPDATE/INSERT/REPLACE/DELETE ...`)
    if let Some((cte_prefix, tail)) = split_sqlite_with_prefix(sql)? {
        let tail_kw = first_keyword(tail).to_ascii_uppercase();
        if matches!(tail_kw.as_str(), "INSERT" | "REPLACE" | "UPDATE" | "DELETE") {
            let plan = match tail_kw.as_str() {
                "INSERT" | "REPLACE" => translate_insert(tail, table_columns)?,
                "UPDATE" => translate_update(tail)?,
                _ => translate_delete(tail)?,
            };
            return match plan {
                SqlitePlan::Hpql(hpql) => Ok(SqlitePlan::Hpql(format!("{cte_prefix} {hpql}"))),
                other => Ok(other),
            };
        }
    }

    // Check session scalar shortcuts (`SELECT changes()`, `SELECT last_insert_rowid()`)
    if let Some(scalar) = try_match_session_scalar(sql) {
        return Ok(scalar);
    }

    let (rewritten_sql, pragmas) = extract_pragma_table_funcs(sql);
    let is_sqlite_schema = references_sqlite_schema(&rewritten_sql);
    let hpql_body = translate_select_to_hpql_body(&rewritten_sql)?;
    if !pragmas.is_empty() {
        Ok(SqlitePlan::VirtualMetaQuery {
            hpql: format!("{hpql_body};"),
            include_sqlite_schema: is_sqlite_schema,
            pragmas,
        })
    } else if is_sqlite_schema {
        Ok(SqlitePlan::SqliteSchemaQuery {
            hpql: format!("{hpql_body};"),
        })
    } else {
        Ok(SqlitePlan::Hpql(format!("{hpql_body};")))
    }
}

/// Scans `sql` outside quoted literals for `SQLite` table-valued `pragma_*` functions
/// (`pragma_table_info('t')`, `pragma_table_xinfo('t')`, `pragma_database_list`,
/// `pragma_page_size`, `pragma_page_count`, `pragma_freelist_count`), rewriting them
/// into virtual table identifiers and returning their specs for materialization.
#[allow(clippy::too_many_lines)]
fn extract_pragma_table_funcs(sql: &str) -> (String, Vec<PragmaTableSpec>) {
    let bytes = sql.as_bytes();
    let mut paren_matches: Option<Vec<u32>> = None;
    let mut out = String::with_capacity(sql.len());
    let mut specs: Vec<PragmaTableSpec> = Vec::new();
    let mut seen_noarg: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'\'' | b'"' | b'`') {
            let end = scan_quoted_end(bytes, i);
            out.push_str(&sql[i..end]);
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[start..i];
            let lower = word.to_ascii_lowercase();
            let prev_dot = start > 0 && bytes[start - 1] == b'.';
            if !prev_dot {
                match lower.as_str() {
                    "pragma_table_info"
                    | "pragma_table_xinfo"
                    | "pragma_index_list"
                    | "pragma_index_info"
                    | "pragma_foreign_key_list" => {
                        let after = sql[i..].trim_start();
                        if after.starts_with('(') {
                            let paren_off = sql.len() - after.len();
                            let table =
                                paren_matches.get_or_insert_with(|| compute_paren_matches(sql));
                            if let Some(close) = lookup_paren_match(table, paren_off) {
                                let arg_expr = sql[paren_off + 1..close].trim().to_owned();
                                let vtbl = format!("__pragma_ti_{}", specs.len());
                                let pragma_name = lower.strip_prefix("pragma_").unwrap_or(&lower);
                                specs.push(PragmaTableSpec {
                                    virtual_table: vtbl.clone(),
                                    pragma: pragma_name.to_owned(),
                                    arg_expr: Some(arg_expr),
                                });
                                out.push_str(&vtbl);
                                i = close + 1;
                                continue;
                            }
                        }
                    }
                    "pragma_database_list"
                    | "pragma_page_size"
                    | "pragma_page_count"
                    | "pragma_freelist_count"
                    | "pragma_data_version"
                    | "pragma_user_version"
                    | "pragma_application_id"
                    | "pragma_foreign_keys"
                    | "pragma_synchronous"
                    | "pragma_journal_mode" => {
                        let (vtbl, pragma_name) = match lower.as_str() {
                            "pragma_database_list" => ("pragma_database_list", "database_list"),
                            "pragma_page_size" => ("pragma_page_size", "page_size"),
                            "pragma_page_count" => ("pragma_page_count", "page_count"),
                            "pragma_data_version" => ("pragma_data_version", "data_version"),
                            "pragma_user_version" => ("pragma_user_version", "user_version"),
                            "pragma_application_id" => ("pragma_application_id", "application_id"),
                            "pragma_foreign_keys" => ("pragma_foreign_keys", "foreign_keys"),
                            "pragma_synchronous" => ("pragma_synchronous", "synchronous"),
                            "pragma_journal_mode" => ("pragma_journal_mode", "journal_mode"),
                            _ => ("pragma_freelist_count", "freelist_count"),
                        };
                        // Consume optional empty `()` after no-arg pragma TVF
                        let after = sql[i..].trim_start();
                        if after.starts_with('(') {
                            let paren_off = sql.len() - after.len();
                            let table =
                                paren_matches.get_or_insert_with(|| compute_paren_matches(sql));
                            if let Some(close) = lookup_paren_match(table, paren_off)
                                && sql[paren_off + 1..close].trim().is_empty()
                            {
                                i = close + 1;
                            }
                        }
                        if seen_noarg.insert(vtbl) {
                            specs.push(PragmaTableSpec {
                                virtual_table: vtbl.to_owned(),
                                pragma: pragma_name.to_owned(),
                                arg_expr: None,
                            });
                        }
                        out.push_str(vtbl);
                        continue;
                    }
                    _ => {}
                }
            }
            out.push_str(word);
            continue;
        }
        let ch = sql[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, specs)
}

/// If `sql` starts with `WITH [RECURSIVE] ...`, translates the CTE header into HPQL
/// `WITH [RECURSIVE] name [(cols)] AS (...), ...` and returns `(cte_prefix, trailing_stmt)`.
fn split_sqlite_with_prefix(sql: &str) -> Result<Option<(String, &str)>, HpqlError> {
    let Some(after_with) = strip_kw_prefix(sql.trim(), "WITH") else {
        return Ok(None);
    };
    let mut rest = after_with.trim_start();
    let recursive = if let Some(after_rec) = strip_kw_prefix(rest, "RECURSIVE") {
        rest = after_rec.trim_start();
        true
    } else {
        false
    };
    let mut out = String::from("WITH ");
    if recursive {
        out.push_str("RECURSIVE ");
    }
    let mut cte_parts = Vec::new();
    loop {
        let as_pos = find_top_level_kw(rest, "AS").ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "expected AS in WITH CTE definition".to_owned(),
        })?;
        let header = rest[..as_pos].trim();
        let after_as = rest[as_pos + 2..].trim_start();
        let (mat_kw, after_as) = if let Some(after_not) = strip_kw_prefix(after_as, "NOT")
            && let Some(after_mat) = strip_kw_prefix(after_not.trim_start(), "MATERIALIZED")
        {
            ("NOT MATERIALIZED ", after_mat.trim_start())
        } else if let Some(after_mat) = strip_kw_prefix(after_as, "MATERIALIZED") {
            ("MATERIALIZED ", after_mat.trim_start())
        } else {
            ("", after_as)
        };
        if !after_as.starts_with('(') {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: "expected `(` after CTE AS".to_owned(),
            });
        }
        let close = find_matching_paren(after_as, 0).ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "unterminated CTE subquery".to_owned(),
        })?;
        let cte_body = translate_select_to_hpql_body(&after_as[1..close])?;
        cte_parts.push(format!("{header} AS {mat_kw}({cte_body})"));
        rest = after_as[close + 1..].trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
        } else {
            break;
        }
    }
    out.push_str(&cte_parts.join(", "));
    Ok(Some((out, rest)))
}

fn try_match_session_scalar(sql: &str) -> Option<SqlitePlan> {
    let after_sel = strip_kw_prefix(sql, "SELECT")?.trim();
    if find_top_level_kw(after_sel, "FROM").is_some() {
        return None;
    }
    let items = split_top_level_commas(after_sel);
    if items.len() != 1 {
        return None;
    }
    let item = items[0].trim();
    let (expr_part, alias) = if let Some(as_pos) = find_top_level_kw(item, "AS") {
        (
            item[..as_pos].trim(),
            Some(unquote_ident(item[as_pos + 2..].trim())),
        )
    } else {
        (item, None)
    };
    let compact: String = expr_part.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.eq_ignore_ascii_case("changes()") {
        Some(SqlitePlan::SessionScalar {
            kind: SessionScalarKind::Changes,
            alias: alias.unwrap_or_else(|| "changes()".to_owned()),
        })
    } else if compact.eq_ignore_ascii_case("total_changes()") {
        Some(SqlitePlan::SessionScalar {
            kind: SessionScalarKind::TotalChanges,
            alias: alias.unwrap_or_else(|| "total_changes()".to_owned()),
        })
    } else if compact.eq_ignore_ascii_case("last_insert_rowid()") {
        Some(SqlitePlan::SessionScalar {
            kind: SessionScalarKind::LastInsertRowid,
            alias: alias.unwrap_or_else(|| "last_insert_rowid()".to_owned()),
        })
    } else {
        None
    }
}

fn references_sqlite_schema(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' {
            i = scan_quoted_end(bytes, i);
            continue;
        }
        if matches!(b, b'"' | b'`') {
            let end = scan_quoted_end(bytes, i);
            let inner_end = if end > i + 1 && bytes[end - 1] == b {
                end - 1
            } else {
                end
            };
            let inner = sql.get(i + 1..inner_end).unwrap_or("");
            if inner.eq_ignore_ascii_case("sqlite_master")
                || inner.eq_ignore_ascii_case("sqlite_schema")
            {
                return true;
            }
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[start..i];
            if word.eq_ignore_ascii_case("sqlite_master")
                || word.eq_ignore_ascii_case("sqlite_schema")
            {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
}

/// Rewrites `bm25(...)` calls (outside quoted literals) into the hidden `rank` column produced
/// by `fts_match(...)`.
fn rewrite_bm25_to_rank(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut paren_matches: Option<Vec<u32>> = None;
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let end = scan_quoted_end(bytes, i);
            out.push_str(&s[i..end]);
            i = end;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            if word.eq_ignore_ascii_case("bm25") {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    let table = paren_matches.get_or_insert_with(|| compute_paren_matches(s));
                    if let Some(close) = lookup_paren_match(table, j) {
                        out.push_str("rank");
                        i = close + 1;
                        continue;
                    }
                }
            }
            out.push_str(word);
            continue;
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Attempts to rewrite a translated `FROM` clause by replacing the FTS5 table referenced by
/// `match_lhs` with `fts_match('<table_name>', <query_expr>[, <limit_arg>]) AS <alias>`.
fn rewrite_from_for_fts_match(
    from_clause: &str,
    match_lhs: &str,
    query_expr: &str,
    limit_arg: Option<&str>,
) -> Option<String> {
    let join_pos = [
        find_top_level_kw(from_clause, "INNER"),
        find_top_level_kw(from_clause, "LEFT"),
        find_top_level_kw(from_clause, "CROSS"),
        find_top_level_kw(from_clause, "JOIN"),
    ]
    .into_iter()
    .flatten()
    .min();

    let first_spec = join_pos.map_or(from_clause, |p| &from_clause[..p]).trim();
    let rest_joins = join_pos.map_or("", |p| from_clause[p..].trim());
    let (tbl_tok, after_tbl) = take_ident_token(first_spec).ok()?;
    let base_table = unquote_ident(tbl_tok);
    let after_as = strip_kw_prefix(after_tbl.trim_start(), "AS")
        .unwrap_or(after_tbl)
        .trim_start();
    let alias = if after_as.is_empty() {
        base_table.clone()
    } else {
        take_ident_token(after_as).map_or_else(|_| base_table.clone(), |(t, _)| unquote_ident(t))
    };
    let escaped_tbl = base_table.replace('\'', "''");
    let tf_call = match limit_arg {
        Some(lim) if rest_joins.is_empty() => format!(
            "fts_match('{escaped_tbl}', {query_expr}, {lim}) AS {}",
            quote_hpql_ident(&alias)
        ),
        _ => format!(
            "fts_match('{escaped_tbl}', {query_expr}) AS {}",
            quote_hpql_ident(&alias)
        ),
    };
    if match_lhs.eq_ignore_ascii_case(&base_table) || match_lhs.eq_ignore_ascii_case(&alias) {
        return Some(if rest_joins.is_empty() {
            tf_call
        } else {
            format!("{tf_call} {rest_joins}")
        });
    }

    // Also support FTS5 table on the right side of a JOIN (e.g. `FROM m JOIN ms ON ... WHERE ms MATCH ?`).
    let mut scan_from = join_pos?;
    while let Some(jpos) = find_top_level_kw_from(from_clause, "JOIN", scan_from) {
        let after_join = from_clause[jpos + 4..].trim_start();
        let after_join_offset = from_clause.len() - after_join.len();
        if let Ok((jtbl_tok, after_jtbl)) = take_ident_token(after_join) {
            let jtable = unquote_ident(jtbl_tok);
            let after_jtbl_trim = after_jtbl.trim_start();
            let (jalias, spec_end_slice) =
                if let Some(after_as) = strip_kw_prefix(after_jtbl_trim, "AS") {
                    let (at, rem) = take_ident_token(after_as.trim_start()).ok()?;
                    (unquote_ident(at), rem)
                } else if !after_jtbl_trim.is_empty()
                    && !matches!(
                        first_keyword(after_jtbl_trim).to_ascii_uppercase().as_str(),
                        "ON" | "INNER" | "LEFT" | "CROSS" | "JOIN"
                    )
                {
                    let (at, rem) = take_ident_token(after_jtbl_trim).ok()?;
                    (unquote_ident(at), rem)
                } else {
                    (jtable.clone(), after_jtbl)
                };
            if match_lhs.eq_ignore_ascii_case(&jtable) || match_lhs.eq_ignore_ascii_case(&jalias) {
                let spec_end = from_clause.len() - spec_end_slice.len();
                let escaped = jtable.replace('\'', "''");
                let replacement = format!(
                    "fts_match('{escaped}', {query_expr}) AS {}",
                    quote_hpql_ident(&jalias)
                );
                let mut rebuilt = String::with_capacity(from_clause.len() + replacement.len());
                rebuilt.push_str(&from_clause[..after_join_offset]);
                rebuilt.push_str(&replacement);
                rebuilt.push_str(&from_clause[spec_end..]);
                return Some(rebuilt);
            }
        }
        scan_from = jpos + 4;
    }
    None
}

fn split_top_level_and(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            i = scan_quoted_end(bytes, i);
            continue;
        }
        if bytes[i] == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            let w_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if s[w_start..i].eq_ignore_ascii_case("AND") {
                out.push(s[start..w_start].trim());
                start = i;
            }
            continue;
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

#[allow(clippy::too_many_lines)]
fn translate_select_to_hpql_body(sql: &str) -> Result<String, HpqlError> {
    let _depth = enter_sqlite_depth()?;
    let trimmed = sql.trim();
    // Handle `WITH [RECURSIVE] name [(cols)] AS (SELECT ...), ... SELECT ...`
    if let Some(after_with) = strip_kw_prefix(trimmed, "WITH") {
        let mut rest = after_with.trim_start();
        let recursive = if let Some(after_rec) = strip_kw_prefix(rest, "RECURSIVE") {
            rest = after_rec.trim_start();
            true
        } else {
            false
        };
        let mut out = String::from("WITH ");
        if recursive {
            out.push_str("RECURSIVE ");
        }
        let mut cte_parts = Vec::new();
        loop {
            let as_pos = find_top_level_kw(rest, "AS").ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: "expected AS in WITH CTE definition".to_owned(),
            })?;
            let header = rest[..as_pos].trim();
            let after_as = rest[as_pos + 2..].trim_start();
            // Optional `MATERIALIZED` / `NOT MATERIALIZED`
            let (mat_kw, after_as) = if let Some(after_not) = strip_kw_prefix(after_as, "NOT")
                && let Some(after_mat) = strip_kw_prefix(after_not.trim_start(), "MATERIALIZED")
            {
                ("NOT MATERIALIZED ", after_mat.trim_start())
            } else if let Some(after_mat) = strip_kw_prefix(after_as, "MATERIALIZED") {
                ("MATERIALIZED ", after_mat.trim_start())
            } else {
                ("", after_as)
            };
            if !after_as.starts_with('(') {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "expected `(` after CTE AS".to_owned(),
                });
            }
            let close = find_matching_paren(after_as, 0).ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: "unterminated CTE subquery".to_owned(),
            })?;
            let cte_body = translate_select_to_hpql_body(&after_as[1..close])?;
            cte_parts.push(format!("{header} AS {mat_kw}({cte_body})"));
            rest = after_as[close + 1..].trim_start();
            if let Some(after_comma) = rest.strip_prefix(',') {
                rest = after_comma.trim_start();
            } else {
                break;
            }
        }
        out.push_str(&cte_parts.join(", "));
        out.push(' ');
        out.push_str(&translate_select_to_hpql_body(rest)?);
        return Ok(out);
    }

    // Handle top-level compound set operations (`UNION [ALL]`, `EXCEPT`, `INTERSECT`).
    let compound_branches = split_top_level_compound(trimmed);
    if compound_branches.len() > 1 {
        let last_idx = compound_branches.len() - 1;
        let mut out = String::new();
        let mut trailing_compound_order: Option<String> = None;
        let mut trailing_compound_limit: Option<String> = None;

        for (idx, (op, branch)) in compound_branches.iter().enumerate() {
            if idx > 0 {
                let _ = write!(out, " {op} ");
            }
            let b_trim = branch.trim();
            let (b_body, order_raw, limit_raw) = if idx == last_idx {
                split_trailing_compound_modifiers(b_trim)
            } else {
                (b_trim, None, None)
            };
            if let Some(o) = order_raw {
                trailing_compound_order = Some(rewrite_subqueries_in_expr(o)?);
            }
            if let Some(l) = limit_raw {
                trailing_compound_limit = Some(translate_limit_clause(l)?);
            }

            if b_body.starts_with('(') && find_matching_paren(b_body, 0) == Some(b_body.len() - 1) {
                let inner = translate_select_to_hpql_body(&b_body[1..b_body.len() - 1])?;
                let _ = write!(out, "({inner})");
            } else if strip_kw_prefix(b_body, "VALUES").is_some() {
                let (translated, is_multi) = translate_values_arm(b_body)?;
                if idx > 0 && is_multi {
                    let _ = write!(out, "({translated})");
                } else {
                    out.push_str(&translated);
                }
            } else {
                out.push_str(&translate_single_select(b_body)?);
            }
        }
        if let Some(o) = trailing_compound_order {
            let _ = write!(out, " {o}");
        }
        if let Some(l) = trailing_compound_limit {
            let _ = write!(out, " {l}");
        }
        return Ok(out);
    }

    if strip_kw_prefix(trimmed, "VALUES").is_some() {
        let (body, order_raw, limit_raw) = split_trailing_compound_modifiers(trimmed);
        let (mut out, is_multi) = translate_values_arm(body)?;
        let order_hpql = order_raw.map(rewrite_subqueries_in_expr).transpose()?;
        let limit_hpql = limit_raw.map(translate_limit_clause).transpose()?;
        if is_multi {
            if let Some(o) = order_hpql {
                let _ = write!(out, " {o}");
            }
            if let Some(l) = limit_hpql {
                let _ = write!(out, " {l}");
            }
        } else if order_hpql.is_some() || limit_hpql.is_some() {
            // Single-tuple `VALUES (...) ORDER BY ... LIMIT ...`: place modifiers before `SELECT`.
            if let Some(sel_pos) = find_top_level_kw(&out, "SELECT") {
                let head = out[..sel_pos].trim_end();
                let tail = &out[sel_pos..];
                let mut rebuilt = head.to_owned();
                if let Some(o) = order_hpql {
                    let _ = write!(rebuilt, " {o}");
                }
                if let Some(l) = limit_hpql {
                    let _ = write!(rebuilt, " {l}");
                }
                let _ = write!(rebuilt, " {tail}");
                out = rebuilt;
            }
        }
        return Ok(out);
    }

    translate_single_select(trimmed)
}

fn is_subquery_paren_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim_end();
    let Some(&last) = trimmed.as_bytes().last() else {
        return true;
    };
    if !(last.is_ascii_alphanumeric() || last == b'_') {
        return true;
    }
    let mut start = trimmed.len();
    let bytes = trimmed.as_bytes();
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    let kw = &trimmed[start..];
    [
        "IN",
        "EXISTS",
        "FROM",
        "JOIN",
        "AND",
        "OR",
        "NOT",
        "WHERE",
        "HAVING",
        "ON",
        "WHEN",
        "THEN",
        "ELSE",
        "CASE",
        "SELECT",
        "SET",
        "UNION",
        "EXCEPT",
        "INTERSECT",
        "AS",
        "RETURNING",
    ]
    .iter()
    .any(|k| kw.eq_ignore_ascii_case(k))
}

fn is_values_query_arm(sql: &str) -> bool {
    let (body, _, _) = split_trailing_compound_modifiers(sql.trim());
    let Some(after) = strip_kw_prefix(body, "VALUES") else {
        return false;
    };
    let rest = after.trim();
    if !rest.starts_with('(') {
        return false;
    }
    let tuples = split_top_level_commas(rest);
    !tuples.is_empty()
        && tuples.iter().all(|t| {
            let tt = t.trim();
            tt.starts_with('(') && find_matching_paren(tt, 0) == Some(tt.len() - 1)
        })
}

fn split_trailing_compound_modifiers(branch: &str) -> (&str, Option<&str>, Option<&str>) {
    let trimmed = branch.trim();
    // If the entire branch is wrapped in matching parens `(SELECT ... ORDER BY ... LIMIT ...)`,
    // those modifiers belong inside the parenthesized branch, not to the outer compound.
    if trimmed.starts_with('(') && find_matching_paren(trimmed, 0) == Some(trimmed.len() - 1) {
        return (trimmed, None, None);
    }
    let order_pos = find_top_level_kw(trimmed, "ORDER")
        .filter(|&op| strip_kw_prefix(&trimmed[op + 5..], "BY").is_some());
    let limit_pos = find_top_level_kw(trimmed, "LIMIT");
    let end = [order_pos, limit_pos]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(trimmed.len());
    let body = trimmed[..end].trim();
    let order_raw = order_pos.map(|op| {
        let o_end = limit_pos.filter(|&p| p > op).unwrap_or(trimmed.len());
        trimmed[op..o_end].trim()
    });
    let limit_raw = limit_pos.map(|lp| trimmed[lp + 5..].trim());
    (body, order_raw, limit_raw)
}

/// Translates a `VALUES (e1, e2), (e3, e4)` query arm into tableless `GET json_each('[null]')`
/// branches combined with `UNION ALL`. Returns `(hpql, is_multi_tuple)`.
fn translate_values_arm(sql: &str) -> Result<(String, bool), HpqlError> {
    let rest = strip_kw_prefix(sql, "VALUES")
        .ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: format!("expected VALUES in `{sql}`"),
        })?
        .trim();
    let raw_tuples = split_top_level_commas(rest);
    if raw_tuples.is_empty() {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "VALUES clause requires at least one row tuple".to_owned(),
        });
    }
    let mut expected_arity: Option<usize> = None;
    let mut out = String::new();
    for (row_idx, raw_tuple) in raw_tuples.iter().enumerate() {
        let tt = raw_tuple.trim();
        if !tt.starts_with('(') || find_matching_paren(tt, 0) != Some(tt.len() - 1) {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: format!("expected parenthesized row tuple in VALUES near `{tt}`"),
            });
        }
        let inner = tt[1..tt.len() - 1].trim();
        let cells = split_top_level_commas(inner);
        if cells.is_empty() || (cells.len() == 1 && cells[0].trim().is_empty()) {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: "empty tuple in VALUES clause".to_owned(),
            });
        }
        if let Some(arity) = expected_arity {
            if cells.len() != arity {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!(
                        "all VALUES must have the same number of terms: expected {arity}, got {}",
                        cells.len()
                    ),
                });
            }
        } else {
            expected_arity = Some(cells.len());
        }
        if row_idx > 0 {
            out.push_str(" UNION ALL ");
        }
        out.push_str("GET json_each('[null]') SELECT ");
        for (col_idx, cell) in cells.iter().enumerate() {
            if col_idx > 0 {
                out.push_str(", ");
            }
            let rewritten = rewrite_subqueries_in_expr(cell.trim())?;
            if row_idx == 0 {
                let _ = write!(out, "{rewritten} AS column{}", col_idx + 1);
            } else {
                out.push_str(&rewritten);
            }
        }
    }
    Ok((out, raw_tuples.len() > 1))
}

fn split_top_level_compound(s: &str) -> Vec<(&'static str, &str)> {
    let bytes = s.as_bytes();
    let mut parts: Vec<(&'static str, &str)> = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut pending_op = "";
    let mut i = 0usize;
    while i < bytes.len() {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            i = scan_quoted_end(bytes, i);
            continue;
        }
        if bytes[i] == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            let w_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[w_start..i];
            if word.eq_ignore_ascii_case("UNION") {
                parts.push((pending_op, s[start..w_start].trim()));
                let rest = &s[i..];
                if let Some(after_all) = strip_kw_prefix(rest, "ALL") {
                    pending_op = "UNION ALL";
                    i = s.len() - after_all.len();
                } else {
                    pending_op = "UNION";
                }
                start = i;
            } else if word.eq_ignore_ascii_case("EXCEPT") {
                parts.push((pending_op, s[start..w_start].trim()));
                pending_op = "EXCEPT";
                start = i;
            } else if word.eq_ignore_ascii_case("INTERSECT") {
                parts.push((pending_op, s[start..w_start].trim()));
                pending_op = "INTERSECT";
                start = i;
            }
            continue;
        }
        i += 1;
    }
    parts.push((pending_op, s[start..].trim()));
    parts
}

#[allow(clippy::too_many_lines)]
fn translate_single_select(sql: &str) -> Result<String, HpqlError> {
    let mut rest = strip_kw_prefix(sql, "SELECT").ok_or_else(|| HpqlError::Syntax {
        offset: 0,
        message: format!("expected SELECT in `{sql}`"),
    })?;
    rest = rest.trim_start();
    let distinct = if let Some(after) = strip_kw_prefix(rest, "DISTINCT") {
        rest = after.trim_start();
        true
    } else if let Some(after) = strip_kw_prefix(rest, "ALL") {
        rest = after.trim_start();
        false
    } else {
        false
    };

    let Some(from_pos) = find_top_level_kw(rest, "FROM") else {
        // Table-less SELECT (e.g., `SELECT 1`, `SELECT 1, 2 WHERE NOT EXISTS (...) LIMIT 1`)
        let where_pos = find_top_level_kw(rest, "WHERE");
        let limit_pos = find_top_level_kw(rest, "LIMIT");
        let proj_end = [where_pos, limit_pos]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(rest.len());
        let proj = rewrite_subqueries_in_expr(rest[..proj_end].trim())?;
        let mut out = String::from("GET ");
        if distinct {
            out.push_str("DISTINCT ");
        }
        out.push_str("json_each('[null]')");
        if let Some(wp) = where_pos {
            let w_end = limit_pos.filter(|&p| p > wp).unwrap_or(rest.len());
            let w_body = rewrite_subqueries_in_expr(rest[wp + 5..w_end].trim())?;
            let _ = write!(out, " WHERE {w_body}");
        }
        if let Some(lp) = limit_pos {
            let lim_raw = rest[lp + 5..].trim();
            let lim_clause = translate_limit_clause(lim_raw)?;
            let _ = write!(out, " {lim_clause}");
        }
        let _ = write!(out, " SELECT {proj}");
        return Ok(out);
    };

    let mut select_list = rewrite_subqueries_in_expr(rest[..from_pos].trim())?;
    let after_from = rest[from_pos + 4..].trim();

    // Locate clause boundaries in `after_from`
    let where_pos = find_top_level_kw(after_from, "WHERE");
    let group_pos = find_top_level_kw(after_from, "GROUP");
    let having_pos = find_top_level_kw(after_from, "HAVING");
    let order_pos = find_top_level_kw(after_from, "ORDER");
    let limit_pos = find_top_level_kw(after_from, "LIMIT");

    let from_end = [where_pos, group_pos, having_pos, order_pos, limit_pos]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(after_from.len());
    let mut from_clause = translate_from_clause(after_from[..from_end].trim())?;

    let mut where_clause_hpql: Option<String> = None;
    let mut used_fts_match = false;
    if let Some(wp) = where_pos {
        let w_end = [group_pos, having_pos, order_pos, limit_pos]
            .into_iter()
            .flatten()
            .filter(|&p| p > wp)
            .min()
            .unwrap_or(after_from.len());
        let w_raw = after_from[wp + 5..w_end].trim();
        if find_top_level_kw(w_raw, "MATCH").is_some() {
            let conjuncts = split_top_level_and(w_raw);
            let mut match_lhs: Option<String> = None;
            let mut match_query: Option<String> = None;
            let mut remaining = Vec::new();
            for c in conjuncts {
                if match_query.is_none()
                    && let Some(mpos) = find_top_level_kw(c, "MATCH")
                {
                    let lhs_clean = unquote_ident(c[..mpos].trim());
                    match_lhs = Some(lhs_clean);
                    match_query = Some(rewrite_subqueries_in_expr(c[mpos + 5..].trim())?);
                } else {
                    remaining.push(c);
                }
            }
            if let (Some(lhs), Some(qexpr)) = (match_lhs, match_query) {
                let order_is_rank_only = order_pos.is_none_or(|op| {
                    let o_end = limit_pos.filter(|&p| p > op).unwrap_or(after_from.len());
                    let ob =
                        rewrite_bm25_to_rank(after_from[op..o_end].trim()).to_ascii_lowercase();
                    let ob_body = ob
                        .strip_prefix("order")
                        .and_then(|s| s.trim_start().strip_prefix("by"))
                        .map_or("", str::trim);
                    matches!(ob_body, "rank" | "rank asc")
                });
                let push_limit = if remaining.is_empty()
                    && group_pos.is_none()
                    && having_pos.is_none()
                    && order_is_rank_only
                    && let Some(lp) = limit_pos
                {
                    let lim_raw = after_from[lp + 5..].trim();
                    if find_top_level_kw(lim_raw, "OFFSET").is_none()
                        && split_top_level_commas(lim_raw).len() == 1
                        && !lim_raw.is_empty()
                    {
                        Some(lim_raw)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(rewritten_from) =
                    rewrite_from_for_fts_match(&from_clause, &lhs, &qexpr, push_limit)
                {
                    from_clause = rewritten_from;
                    used_fts_match = true;
                    select_list = rewrite_bm25_to_rank(&select_list);
                    if !remaining.is_empty() {
                        where_clause_hpql = Some(rewrite_subqueries_in_expr(
                            &rewrite_bm25_to_rank(&remaining.join(" AND ")),
                        )?);
                    }
                } else {
                    where_clause_hpql = Some(rewrite_subqueries_in_expr(w_raw)?);
                }
            } else {
                where_clause_hpql = Some(rewrite_subqueries_in_expr(w_raw)?);
            }
        } else {
            where_clause_hpql = Some(rewrite_subqueries_in_expr(w_raw)?);
        }
    }

    let mut out = String::from("GET ");
    if distinct {
        out.push_str("DISTINCT ");
    }
    out.push_str(&from_clause);

    if let Some(w_body) = where_clause_hpql {
        let _ = write!(out, " WHERE {w_body}");
    }

    if let Some(gp) = group_pos {
        let g_end = [having_pos, order_pos, limit_pos]
            .into_iter()
            .flatten()
            .filter(|&p| p > gp)
            .min()
            .unwrap_or(after_from.len());
        let g_body = rewrite_subqueries_in_expr(after_from[gp..g_end].trim())?;
        let _ = write!(out, " {g_body}");
    }

    if let Some(hp) = having_pos {
        let h_end = [order_pos, limit_pos]
            .into_iter()
            .flatten()
            .filter(|&p| p > hp)
            .min()
            .unwrap_or(after_from.len());
        let h_body = rewrite_subqueries_in_expr(after_from[hp..h_end].trim())?;
        let _ = write!(out, " {h_body}");
    }

    if let Some(op) = order_pos {
        let o_end = limit_pos.filter(|&p| p > op).unwrap_or(after_from.len());
        let o_raw = if used_fts_match {
            rewrite_bm25_to_rank(after_from[op..o_end].trim())
        } else {
            after_from[op..o_end].trim().to_owned()
        };
        let o_body = rewrite_subqueries_in_expr(&o_raw)?;
        let _ = write!(out, " {o_body}");
    }

    if let Some(lp) = limit_pos {
        let lim_raw = after_from[lp + 5..].trim();
        let lim_clause = translate_limit_clause(lim_raw)?;
        let _ = write!(out, " {lim_clause}");
    }

    let _ = write!(out, " SELECT {select_list}");
    Ok(out)
}

fn translate_limit_clause(lim_raw: &str) -> Result<String, HpqlError> {
    // Handle `LIMIT offset, count` vs `LIMIT count [OFFSET offset]`
    let parts = split_top_level_commas(lim_raw);
    if parts.len() == 2 {
        let count = rewrite_subqueries_in_expr(parts[1].trim())?;
        let offset = rewrite_subqueries_in_expr(parts[0].trim())?;
        Ok(format!("LIMIT {count} OFFSET {offset}"))
    } else {
        let rewritten = rewrite_subqueries_in_expr(lim_raw)?;
        Ok(format!("LIMIT {rewritten}"))
    }
}

/// Translates `FROM` target + `JOIN`s (including `LEFT OUTER JOIN`, `CROSS JOIN`, derived
/// `(SELECT ...)`, and comma-joins like `FROM t, json_each(t.json, '$.tags') AS tag`).
fn translate_from_clause(from_raw: &str) -> Result<String, HpqlError> {
    // Rewrite any derived subqueries `(SELECT ...)` inside FROM/JOINs first.
    let mut s = rewrite_subqueries_in_expr(from_raw)?;
    // Normalize `LEFT OUTER JOIN` -> `LEFT JOIN`; `CROSS JOIN` is supported natively in HPQL.
    s = replace_keyword_pair(&s, "LEFT", "OUTER", "LEFT");

    // Rewrite top-level comma joins (`FROM a, b` or `FROM a, json_each(...) AS j`) into `INNER JOIN`
    let comma_parts = split_top_level_commas(&s);
    if comma_parts.len() <= 1 {
        return Ok(normalize_sqlite_schema_name(&s));
    }
    let mut out = normalize_sqlite_schema_name(comma_parts[0]);
    for part in &comma_parts[1..] {
        let trimmed = normalize_sqlite_schema_name(part.trim());
        if trimmed.contains('(') {
            // Table-valued function like `json_each(...) AS tag` (HPQL accepts JOIN json_each without ON)
            let _ = write!(out, " INNER JOIN {trimmed}");
        } else {
            let _ = write!(out, " INNER JOIN {trimmed} ON true");
        }
    }
    Ok(out)
}

fn normalize_sqlite_schema_name(s: &str) -> String {
    // Replace unquoted `sqlite_master` with `sqlite_schema` so virtual table name is uniform.
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let end = scan_quoted_end(bytes, i);
            let tok = &s[i..end];
            if tok.eq_ignore_ascii_case("`sqlite_master`") {
                out.push_str("sqlite_schema");
            } else {
                out.push_str(tok);
            }
            i = end;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            if word.eq_ignore_ascii_case("sqlite_master")
                || word.eq_ignore_ascii_case("sqlite_schema")
            {
                out.push_str("sqlite_schema");
            } else {
                out.push_str(word);
            }
            continue;
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_keyword_pair(s: &str, kw1: &str, kw2: &str, replacement: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let end = scan_quoted_end(bytes, i);
            out.push_str(&s[i..end]);
            i = end;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            if word.eq_ignore_ascii_case(kw1)
                && let Some(after) = strip_kw_prefix(&s[i..], kw2)
            {
                out.push_str(replacement);
                i = s.len() - after.len();
                continue;
            }
            out.push_str(word);
            continue;
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

// ---------- INSERT / UPDATE / DELETE translation ----------

#[allow(clippy::too_many_lines)]
fn translate_insert(
    sql: &str,
    table_columns: &dyn Fn(&str) -> Option<Vec<String>>,
) -> Result<SqlitePlan, HpqlError> {
    let mut or_policy: Option<&'static str> = None;
    let mut rest = if let Some(after) = strip_kw_prefix(sql, "REPLACE") {
        or_policy = Some("REPLACE");
        after.trim_start()
    } else if let Some(after) = strip_kw_prefix(sql, "INSERT") {
        let mut r = after.trim_start();
        if let Some(after_or) = strip_kw_prefix(r, "OR") {
            let r2 = after_or.trim_start();
            if let Some(a) = strip_kw_prefix(r2, "REPLACE") {
                or_policy = Some("REPLACE");
                r = a.trim_start();
            } else if let Some(a) = strip_kw_prefix(r2, "IGNORE") {
                or_policy = Some("IGNORE");
                r = a.trim_start();
            } else if let Some(a) = strip_kw_prefix(r2, "ABORT") {
                or_policy = Some("ABORT");
                r = a.trim_start();
            } else if let Some(a) = strip_kw_prefix(r2, "ROLLBACK") {
                or_policy = Some("ROLLBACK");
                r = a.trim_start();
            } else if let Some(a) = strip_kw_prefix(r2, "FAIL") {
                or_policy = Some("FAIL");
                r = a.trim_start();
            }
        }
        r
    } else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "expected INSERT or REPLACE".to_owned(),
        });
    };

    if let Some(after_into) = strip_kw_prefix(rest, "INTO") {
        rest = after_into.trim_start();
    }

    // Parse table name
    let (table_raw, after_tbl) = take_ident_token(rest)?;
    let table_name = unquote_ident(table_raw);
    rest = after_tbl.trim_start();

    // Optional column list `(c1, c2, ...)`
    let mut explicit_cols: Option<Vec<String>> = None;
    if rest.starts_with('(') {
        let close = find_matching_paren(rest, 0).ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "unterminated INSERT column list".to_owned(),
        })?;
        let cols: Vec<String> = split_top_level_commas(&rest[1..close])
            .into_iter()
            .map(unquote_ident)
            .collect();
        let after_cols = rest[close + 1..].trim_start();
        // Recognize FTS5 special maintenance commands:
        // - `INSERT INTO fts(fts) VALUES ('delete-all')` / `('rebuild')` / `('optimize')`
        // - `INSERT INTO fts(fts, rowid, ...) VALUES ('delete', old.rowid, ...)`
        if cols
            .first()
            .is_some_and(|c| c.eq_ignore_ascii_case(&table_name))
            && let Some(after_vals) = strip_kw_prefix(after_cols, "VALUES")
            && let Ok(tuples) = split_value_tuples(after_vals.trim())
            && tuples.len() == 1
        {
            let first_val = tuples[0]
                .first()
                .map(|s| s.trim().trim_matches('\'').to_ascii_lowercase())
                .unwrap_or_default();
            if cols.len() == 1 {
                match first_val.as_str() {
                    "delete-all" => {
                        return Ok(SqlitePlan::Fts5Command {
                            table: table_name,
                            command: Fts5Command::DeleteAll,
                        });
                    }
                    "rebuild" => {
                        return Ok(SqlitePlan::Fts5Command {
                            table: table_name,
                            command: Fts5Command::Rebuild,
                        });
                    }
                    "optimize" | "integrity-check" | "merge" | "automerge" | "crisismerge" => {
                        return Ok(SqlitePlan::NoOp);
                    }
                    _ => {}
                }
            } else if first_val == "delete"
                && cols.len() >= 2
                && cols[1].eq_ignore_ascii_case("rowid")
                && let Some(rowid_expr) = tuples[0].get(1)
            {
                let rowid_hpql = rewrite_subqueries_in_expr(rowid_expr.trim())?;
                return Ok(SqlitePlan::Hpql(format!(
                    "DELETE {} WHERE rowid = {rowid_hpql};",
                    quote_hpql_ident(&table_name)
                )));
            }
        }
        explicit_cols = Some(cols);
        rest = after_cols;
    }

    // Split off trailing `RETURNING ...` and `ON CONFLICT ...`
    let returning_pos = find_top_level_kw(rest, "RETURNING");
    let returning_clause = returning_pos.map(|p| rest[p + 9..].trim());
    let before_ret = returning_pos.map_or(rest, |p| rest[..p].trim());

    let conflict_pos = find_top_level_kw_pair(before_ret, "ON", "CONFLICT");
    let conflict_clause = conflict_pos.map(|p| before_ret[p..].trim());
    let source_part = conflict_pos.map_or(before_ret, |p| before_ret[..p].trim());

    let policy_prefix = or_policy.map_or_else(String::new, |p| format!("OR {p} "));
    let mut out = format!("PUT {policy_prefix}{} ", quote_hpql_ident(&table_name));

    if let Some(after_vals) = strip_kw_prefix(source_part, "VALUES") {
        let vals_str = after_vals.trim();
        let row_tuples = split_value_tuples(vals_str)?;
        let cols: Vec<String> = if let Some(ec) = explicit_cols {
            ec
        } else {
            let mut schema_cols = table_columns(&table_name).ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!(
                    "INSERT INTO `{table_name}` VALUES (...) without column list requires known table schema"
                ),
            })?;
            let first_len = row_tuples.first().map_or(0, Vec::len);
            if schema_cols.len() == first_len + 1
                && schema_cols.first().is_some_and(|c| c == "rowid")
            {
                schema_cols.remove(0);
            }
            schema_cols
        };
        let col_name_overhead: usize = cols.iter().map(|c| c.len() + 6).sum();
        if col_name_overhead.saturating_mul(row_tuples.len()) > MAX_SQLITE_OUTPUT_BYTES {
            return Err(HpqlError::ResourceLimit(
                "SQLite INSERT output amplification exceeds limit".into(),
            ));
        }
        let mut hpql_rows = Vec::with_capacity(row_tuples.len());
        let mut total_out_bytes = out.len();
        for tup in row_tuples {
            hpql_core::budget::check_interrupt()?;
            if tup.len() != cols.len() {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!(
                        "INSERT INTO `{table_name}` has {} columns but {} values",
                        cols.len(),
                        tup.len()
                    ),
                });
            }
            let mut fields = Vec::with_capacity(cols.len());
            for (c, v) in cols.iter().zip(tup) {
                let expr = rewrite_subqueries_in_expr(&v)?;
                fields.push(format!("{}: {expr}", quote_hpql_ident(c)));
            }
            let row_str = format!("{{ {} }}", fields.join(", "));
            total_out_bytes = total_out_bytes.saturating_add(row_str.len() + 2);
            if total_out_bytes > MAX_SQLITE_OUTPUT_BYTES {
                return Err(HpqlError::ResourceLimit(
                    "SQLite INSERT output amplification exceeds limit".into(),
                ));
            }
            hpql_rows.push(row_str);
        }
        out.push_str(&hpql_rows.join(", "));
    } else if strip_kw_prefix(source_part, "SELECT").is_some()
        || strip_kw_prefix(source_part, "WITH").is_some()
    {
        let cols: Vec<String> = if let Some(ec) = explicit_cols {
            ec
        } else {
            let mut schema_cols = table_columns(&table_name).ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!(
                    "INSERT INTO `{table_name}` SELECT requires column list or schema"
                ),
            })?;
            if let Some(after_sel) = strip_kw_prefix(source_part, "SELECT") {
                let proj_end = [
                    find_top_level_kw(after_sel, "FROM"),
                    find_top_level_kw(after_sel, "WHERE"),
                    find_top_level_kw(after_sel, "LIMIT"),
                ]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(after_sel.len());
                let proj = after_sel[..proj_end].trim();
                let proj_items = split_top_level_commas(proj);
                if proj != "*"
                    && schema_cols.len() == proj_items.len() + 1
                    && schema_cols.first().is_some_and(|c| c == "rowid")
                {
                    schema_cols.remove(0);
                }
            }
            schema_cols
        };
        let col_list = cols
            .iter()
            .map(|c| quote_hpql_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        let sel_hpql = translate_select_to_hpql_body(source_part)?;
        let _ = write!(out, "({col_list}) FROM {sel_hpql}");
    } else if strip_kw_prefix(source_part, "DEFAULT").is_some() {
        out.push_str("{}");
    } else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: format!("expected VALUES or SELECT in INSERT: `{source_part}`"),
        });
    }

    if let Some(cc) = conflict_clause {
        let translated_oc = translate_on_conflict(cc)?;
        let _ = write!(out, " {translated_oc}");
    }

    if let Some(ret) = returning_clause {
        let ret_hpql = rewrite_subqueries_in_expr(ret)?;
        let _ = write!(out, " RETURN {ret_hpql}");
    }
    out.push(';');
    Ok(SqlitePlan::Hpql(out))
}

fn translate_on_conflict(clause: &str) -> Result<String, HpqlError> {
    let mut rest = strip_kw_prefix(clause, "ON")
        .and_then(|r| strip_kw_prefix(r.trim_start(), "CONFLICT"))
        .ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "invalid ON CONFLICT clause".to_owned(),
        })?
        .trim_start();

    let target = if rest.starts_with('(') {
        let close = find_matching_paren(rest, 0).ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "unterminated ON CONFLICT target".to_owned(),
        })?;
        let t = rest[..=close].trim();
        rest = rest[close + 1..].trim_start();
        format!(" {t}")
    } else {
        String::new()
    };

    // Preserve optional `WHERE <target_where>` predicate on partial unique index targets
    let mut target_where = String::new();
    if let Some(do_pos) = find_top_level_kw(rest, "DO") {
        let before_do = rest[..do_pos].trim();
        if let Some(after_where) = strip_kw_prefix(before_do, "WHERE") {
            let tw_raw = after_where.trim();
            if !tw_raw.is_empty() {
                let tw = rewrite_subqueries_in_expr(tw_raw)?;
                let _ = write!(target_where, " WHERE {tw}");
            }
        }
        rest = rest[do_pos + 2..].trim_start();
    }
    if strip_kw_prefix(rest, "NOTHING").is_some() {
        return Ok(format!("ON CONFLICT{target}{target_where} NOTHING"));
    }
    if let Some(after_upd) = strip_kw_prefix(rest, "UPDATE") {
        let after_set =
            strip_kw_prefix(after_upd.trim_start(), "SET").ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: "expected SET after ON CONFLICT DO UPDATE".to_owned(),
            })?;
        // Preserve optional trailing `WHERE ...` guard on DO UPDATE if present
        let (set_body, where_clause) = match find_top_level_kw(after_set, "WHERE") {
            Some(wp) => (after_set[..wp].trim(), Some(after_set[wp + 5..].trim())),
            None => (after_set.trim(), None),
        };
        let assignments = split_top_level_commas(set_body);
        let mut fields = Vec::with_capacity(assignments.len());
        for assign in assignments {
            let eq = find_top_level_eq(assign).ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!("expected `col = expr` in DO UPDATE SET: `{assign}`"),
            })?;
            let col = quote_hpql_ident(assign[..eq].trim());
            let rhs = rewrite_excluded_refs(assign[eq + 1..].trim());
            let rhs = rewrite_subqueries_in_expr(&rhs)?;
            fields.push(format!("{col}: {rhs}"));
        }
        let mut hpql = format!(
            "ON CONFLICT{target}{target_where} UPDATE {{ {} }}",
            fields.join(", ")
        );
        if let Some(w_raw) = where_clause
            && !w_raw.is_empty()
        {
            let w = rewrite_excluded_refs(w_raw);
            let w = rewrite_subqueries_in_expr(&w)?;
            let _ = write!(hpql, " WHERE {w}");
        }
        return Ok(hpql);
    }
    Err(HpqlError::Syntax {
        offset: 0,
        message: format!("unsupported ON CONFLICT action: `{clause}`"),
    })
}

/// Rewrites `SQLite` `excluded.<col>` references in `ON CONFLICT DO UPDATE SET` into HPQL `VALUES(<col>)`.
fn rewrite_excluded_refs(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let end = scan_quoted_end(bytes, i);
            out.push_str(&s[i..end]);
            i = end;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            if word.eq_ignore_ascii_case("excluded") && bytes.get(i) == Some(&b'.') {
                i += 1;
                if let Ok((col_tok, rest)) = take_ident_token(&s[i..]) {
                    let col = quote_hpql_ident(col_tok);
                    let _ = write!(out, "VALUES({col})");
                    i = s.len() - rest.len();
                    continue;
                }
            }
            out.push_str(word);
            continue;
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_dml_index_hint(s: &str) -> &str {
    let trimmed = s.trim_start();
    if let Some(after_indexed) = strip_kw_prefix(trimmed, "INDEXED")
        && let Some(after_by) = strip_kw_prefix(after_indexed.trim_start(), "BY")
        && let Ok((_, rest)) = take_ident_token(after_by.trim_start())
    {
        return rest.trim_start();
    }
    if let Some(after_not) = strip_kw_prefix(trimmed, "NOT")
        && let Some(after_indexed) = strip_kw_prefix(after_not.trim_start(), "INDEXED")
    {
        return after_indexed.trim_start();
    }
    trimmed
}

fn split_dml_table_and_alias(spec: &str) -> Result<(String, Option<String>), HpqlError> {
    let trimmed = spec.trim();
    let (table_tok, rem) = take_ident_token(trimmed)?;
    let table = quote_hpql_ident(table_tok);
    let rem = strip_dml_index_hint(rem);
    let rem = strip_kw_prefix(rem, "AS").map_or(rem, str::trim_start);
    let rem = strip_dml_index_hint(rem);
    let alias = if rem.is_empty() {
        None
    } else {
        let (alias_tok, _) = take_ident_token(rem)?;
        Some(quote_hpql_ident(alias_tok))
    };
    Ok((table, alias))
}

fn translate_update(sql: &str) -> Result<SqlitePlan, HpqlError> {
    let mut rest = strip_kw_prefix(sql, "UPDATE")
        .ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "expected UPDATE".to_owned(),
        })?
        .trim_start();
    // Optional `OR IGNORE | REPLACE | ABORT | ROLLBACK | FAIL`
    let mut or_policy: Option<&'static str> = None;
    if let Some(after_or) = strip_kw_prefix(rest, "OR") {
        let r2 = after_or.trim_start();
        if let Some(a) = strip_kw_prefix(r2, "IGNORE") {
            or_policy = Some("IGNORE");
            rest = a.trim_start();
        } else if let Some(a) = strip_kw_prefix(r2, "REPLACE") {
            or_policy = Some("REPLACE");
            rest = a.trim_start();
        } else if let Some(a) = strip_kw_prefix(r2, "ABORT") {
            or_policy = Some("ABORT");
            rest = a.trim_start();
        } else if let Some(a) = strip_kw_prefix(r2, "ROLLBACK") {
            or_policy = Some("ROLLBACK");
            rest = a.trim_start();
        } else if let Some(a) = strip_kw_prefix(r2, "FAIL") {
            or_policy = Some("FAIL");
            rest = a.trim_start();
        } else {
            let kw = first_keyword(r2);
            rest = r2[kw.len()..].trim_start();
        }
    }
    let set_pos = find_top_level_kw(rest, "SET").ok_or_else(|| HpqlError::Syntax {
        offset: 0,
        message: "expected SET in UPDATE".to_owned(),
    })?;
    let (table, alias) = split_dml_table_and_alias(&rest[..set_pos])?;

    let after_set = rest[set_pos + 3..].trim();
    let returning_pos = find_top_level_kw(after_set, "RETURNING");
    let returning_clause = returning_pos.map(|p| after_set[p + 9..].trim());
    let before_ret = returning_pos.map_or(after_set, |p| after_set[..p].trim());

    let where_pos = find_top_level_kw(before_ret, "WHERE");
    let (set_clause, where_clause) = match where_pos {
        Some(wp) => (before_ret[..wp].trim(), before_ret[wp + 5..].trim()),
        None => (before_ret.trim(), "true"),
    };

    let set_hpql = rewrite_subqueries_in_expr(set_clause)?;
    let where_hpql = rewrite_subqueries_in_expr(where_clause)?;
    let alias_sql = alias.map_or_else(String::new, |a| format!(" AS {a}"));
    let policy_prefix = or_policy.map_or_else(String::new, |p| format!("OR {p} "));
    let mut out =
        format!("UPDATE {policy_prefix}{table}{alias_sql} SCAN WHERE {where_hpql} SET {set_hpql}");
    if let Some(ret) = returning_clause {
        let ret_hpql = rewrite_subqueries_in_expr(ret)?;
        let _ = write!(out, " RETURN {ret_hpql}");
    }
    out.push(';');
    Ok(SqlitePlan::Hpql(out))
}

fn translate_delete(sql: &str) -> Result<SqlitePlan, HpqlError> {
    let mut rest = strip_kw_prefix(sql, "DELETE")
        .ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "expected DELETE".to_owned(),
        })?
        .trim_start();
    if let Some(after_from) = strip_kw_prefix(rest, "FROM") {
        rest = after_from.trim_start();
    }
    let returning_pos = find_top_level_kw(rest, "RETURNING");
    let returning_clause = returning_pos.map(|p| rest[p + 9..].trim());
    let before_ret = returning_pos.map_or(rest, |p| rest[..p].trim());

    let where_pos = find_top_level_kw(before_ret, "WHERE");
    let (table_spec, where_clause) = match where_pos {
        Some(wp) => (before_ret[..wp].trim(), before_ret[wp + 5..].trim()),
        None => (before_ret.trim(), "true"),
    };
    let (table, alias) = split_dml_table_and_alias(table_spec)?;
    let where_hpql = rewrite_subqueries_in_expr(where_clause)?;
    let alias_sql = alias.map_or_else(String::new, |a| format!(" AS {a}"));
    let mut out = format!("DELETE {table}{alias_sql} SCAN WHERE {where_hpql}");
    if let Some(ret) = returning_clause {
        let ret_hpql = rewrite_subqueries_in_expr(ret)?;
        let _ = write!(out, " RETURN {ret_hpql}");
    }
    out.push(';');
    Ok(SqlitePlan::Hpql(out))
}

// ---------- DDL translation (CREATE TABLE / INDEX / TRIGGER / VIRTUAL TABLE, ALTER, DROP) ----------

fn translate_create(
    sql: &str,
    table_columns: &dyn Fn(&str) -> Option<Vec<String>>,
) -> Result<SqlitePlan, HpqlError> {
    let mut rest = strip_kw_prefix(sql, "CREATE")
        .ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "expected CREATE".to_owned(),
        })?
        .trim_start();
    // Optional `TEMP` / `TEMPORARY`
    let is_temp = if let Some(after) =
        strip_kw_prefix(rest, "TEMPORARY").or_else(|| strip_kw_prefix(rest, "TEMP"))
    {
        rest = after.trim_start();
        true
    } else {
        false
    };
    if let Some(after) = strip_kw_prefix(rest, "VIRTUAL") {
        return translate_create_virtual_table(after.trim_start());
    }
    if let Some(after) = strip_kw_prefix(rest, "TABLE") {
        return translate_create_table(after.trim_start(), is_temp);
    }
    if let Some(after) = strip_kw_prefix(rest, "UNIQUE") {
        let after_idx =
            strip_kw_prefix(after.trim_start(), "INDEX").ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: "expected INDEX after CREATE UNIQUE".to_owned(),
            })?;
        return translate_create_index(after_idx.trim_start(), true);
    }
    if let Some(after) = strip_kw_prefix(rest, "INDEX") {
        return translate_create_index(after.trim_start(), false);
    }
    if let Some(after) = strip_kw_prefix(rest, "TRIGGER") {
        return translate_create_trigger(after.trim_start(), table_columns);
    }
    Err(HpqlError::Syntax {
        offset: 0,
        message: format!("unsupported CREATE statement: `{sql}`"),
    })
}

#[allow(clippy::struct_excessive_bools)]
struct ParsedSqliteCol {
    name: String,
    hpql_type: String,
    is_exact_integer: bool,
    nullable: bool,
    primary_key: bool,
    pk_desc: bool,
    auto_increment: bool,
    explicit_autoincrement: bool,
    unique: bool,
    collate_nocase: bool,
    default_sql: Option<String>,
    generated_sql: Option<String>,
    fk_sql: Option<String>,
}

#[allow(clippy::too_many_lines)]
fn translate_create_table(rest: &str, is_temp: bool) -> Result<SqlitePlan, HpqlError> {
    let mut s = rest.trim_start();
    let if_not_exists = if let Some(after) = strip_kw_prefix(s, "IF")
        .and_then(|r| strip_kw_prefix(r.trim_start(), "NOT"))
        .and_then(|r| strip_kw_prefix(r.trim_start(), "EXISTS"))
    {
        s = after.trim_start();
        true
    } else {
        false
    };
    let (tbl_tok, after_tbl) = take_ident_token(s)?;
    let table_name = unquote_ident(tbl_tok);
    let after_tbl = after_tbl.trim_start();

    let temp_kw = if is_temp { "TEMP " } else { "" };

    // Already native HPQL `CREATE [TEMP] TABLE t { ... }`?
    if after_tbl.starts_with('{') {
        let ine = if if_not_exists { "IF NOT EXISTS " } else { "" };
        return Ok(SqlitePlan::Hpql(format!(
            "CREATE {temp_kw}TABLE {ine}{} {after_tbl};",
            quote_hpql_ident(&table_name)
        )));
    }

    if !after_tbl.starts_with('(') {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: format!("expected `(` in CREATE TABLE `{table_name}`"),
        });
    }
    let close = find_matching_paren(after_tbl, 0).ok_or_else(|| HpqlError::Syntax {
        offset: 0,
        message: format!("unterminated CREATE TABLE `{table_name}`"),
    })?;
    let body = &after_tbl[1..close];
    let trailing = after_tbl[close + 1..].to_ascii_uppercase();
    let without_rowid = trailing.contains("WITHOUT") && trailing.contains("ROWID");

    let mut cols: Vec<ParsedSqliteCol> = Vec::new();
    let mut table_pk: Vec<String> = Vec::new();
    let mut extra_indexes: Vec<String> = Vec::new();
    let mut table_checks: Vec<(Option<String>, String)> = Vec::new();
    let mut table_fks: Vec<(String, String)> = Vec::new();

    for item in split_top_level_commas(body) {
        let mut it = item.trim();
        if it.is_empty() {
            continue;
        }
        // Optional `CONSTRAINT <name>`
        let mut table_constraint_name: Option<String> = None;
        if let Some(after_c) = strip_kw_prefix(it, "CONSTRAINT") {
            let (cname, after_name) = take_ident_token(after_c.trim_start())?;
            table_constraint_name = Some(unquote_ident(cname));
            it = after_name.trim_start();
        }
        if let Some(after_pk) =
            strip_kw_prefix(it, "PRIMARY").and_then(|r| strip_kw_prefix(r.trim_start(), "KEY"))
        {
            let r = after_pk.trim_start();
            if let Some(end) = find_matching_paren(r, 0) {
                for pk_item in split_top_level_commas(&r[1..end]) {
                    let cname = unquote_ident(pk_item.split_whitespace().next().unwrap_or(""));
                    if !cname.is_empty() {
                        table_pk.push(cname);
                    }
                }
            }
            continue;
        }
        if let Some(after_uq) = strip_kw_prefix(it, "UNIQUE") {
            let r = after_uq.trim_start();
            if let Some(end) = find_matching_paren(r, 0) {
                let uq_cols: Vec<String> = split_top_level_commas(&r[1..end])
                    .into_iter()
                    .map(|c| {
                        let c_trim = c.trim();
                        let Ok((tok, rem)) = take_ident_token(c_trim) else {
                            return quote_hpql_ident(c_trim);
                        };
                        let ident = quote_hpql_ident(tok);
                        let mut rem_s = rem.trim_start();
                        let mut has_nocase = false;
                        let mut is_desc = false;
                        while !rem_s.is_empty() {
                            if let Some(a) = strip_kw_prefix(rem_s, "COLLATE")
                                && let Ok((cname, after_c)) = take_ident_token(a.trim_start())
                            {
                                has_nocase = unquote_ident(cname).eq_ignore_ascii_case("NOCASE");
                                rem_s = after_c.trim_start();
                                continue;
                            }
                            if let Some(a) = strip_kw_prefix(rem_s, "DESC") {
                                is_desc = true;
                                rem_s = a.trim_start();
                                continue;
                            }
                            if let Some(a) = strip_kw_prefix(rem_s, "ASC") {
                                rem_s = a.trim_start();
                                continue;
                            }
                            let (_, next) = take_any_token(rem_s);
                            rem_s = next.trim_start();
                        }
                        let mut expr = if has_nocase {
                            format!("{ident} COLLATE NOCASE")
                        } else {
                            ident
                        };
                        if is_desc {
                            expr.push_str(" DESC");
                        }
                        expr
                    })
                    .collect();
                let idx_name = format!("uq_{table_name}_{}", extra_indexes.len() + 1);
                extra_indexes.push(format!("UNIQUE INDEX {idx_name} ({})", uq_cols.join(", ")));
            }
            continue;
        }
        if let Some(after_fk) =
            strip_kw_prefix(it, "FOREIGN").and_then(|r| strip_kw_prefix(r.trim_start(), "KEY"))
        {
            let r = after_fk.trim_start();
            if let Some(end) = find_matching_paren(r, 0) {
                let fk_col = unquote_ident(r[1..end].trim());
                let fk_rest = r[end + 1..].trim();
                if let Some(fk_sql) = translate_fk_references(fk_rest) {
                    table_fks.push((fk_col, fk_sql));
                }
            }
            continue;
        }
        if let Some(after_chk) = strip_kw_prefix(it, "CHECK") {
            let r = after_chk.trim_start();
            if let Some(end) = find_matching_paren(r, 0) {
                let expr = normalize_sqlite_tokens(r[1..end].trim(), &mut 0)?;
                table_checks.push((table_constraint_name, expr));
            }
            continue;
        }

        // Column definition
        let (col_tok, after_col) = take_ident_token(it)?;
        let col_name = unquote_ident(col_tok);
        let mut rem = after_col.trim_start();

        // Parse optional SQLite column type (may be multi-word like `DOUBLE PRECISION` or `VARCHAR(255)`)
        let (raw_type, after_type) = take_sqlite_col_type(rem);
        rem = after_type.trim_start();
        let (hpql_type, _is_integer_type) = map_sqlite_type(&raw_type);
        let is_exact_integer = raw_type.eq_ignore_ascii_case("INTEGER");

        let mut not_null = false;
        let mut primary_key = false;
        let mut pk_desc = false;
        let mut auto_increment = false;
        let mut explicit_autoincrement = false;
        let mut unique = false;
        let mut collate_nocase = false;
        let mut default_sql: Option<String> = None;
        let mut generated_sql: Option<String> = None;
        let mut fk_sql: Option<String> = None;

        while !rem.is_empty() {
            let mut col_constraint_name: Option<String> = None;
            if let Some(a) = strip_kw_prefix(rem, "CONSTRAINT") {
                let (cname, after_n) = take_ident_token(a.trim_start())?;
                col_constraint_name = Some(unquote_ident(cname));
                rem = after_n.trim_start();
            }
            if let Some(a) =
                strip_kw_prefix(rem, "PRIMARY").and_then(|r| strip_kw_prefix(r.trim_start(), "KEY"))
            {
                primary_key = true;
                not_null = true;
                rem = a.trim_start();
                if let Some(d) = strip_kw_prefix(rem, "ASC") {
                    rem = d.trim_start();
                } else if let Some(d) = strip_kw_prefix(rem, "DESC") {
                    pk_desc = true;
                    rem = d.trim_start();
                }
                if let Some(ai) = strip_kw_prefix(rem, "AUTOINCREMENT") {
                    auto_increment = true;
                    explicit_autoincrement = true;
                    rem = ai.trim_start();
                } else if is_exact_integer && !pk_desc && !without_rowid {
                    // SQLite exact `INTEGER PRIMARY KEY` (non-DESC, non-WITHOUT ROWID) auto-generates rowids.
                    auto_increment = true;
                }
                continue;
            }
            if let Some(a) = strip_kw_prefix(rem, "AUTOINCREMENT") {
                auto_increment = true;
                explicit_autoincrement = true;
                rem = a.trim_start();
                continue;
            }
            if let Some(a) =
                strip_kw_prefix(rem, "NOT").and_then(|r| strip_kw_prefix(r.trim_start(), "NULL"))
            {
                not_null = true;
                rem = a.trim_start();
                continue;
            }
            if let Some(a) = strip_kw_prefix(rem, "NULL") {
                rem = a.trim_start();
                continue;
            }
            if let Some(a) = strip_kw_prefix(rem, "UNIQUE") {
                unique = true;
                rem = a.trim_start();
                continue;
            }
            if let Some(a) = strip_kw_prefix(rem, "COLLATE") {
                let (cname, after_c) = take_ident_token(a.trim_start())?;
                if unquote_ident(cname).eq_ignore_ascii_case("NOCASE") {
                    collate_nocase = true;
                } else if unquote_ident(cname).eq_ignore_ascii_case("BINARY") {
                    collate_nocase = false;
                }
                rem = after_c.trim_start();
                continue;
            }
            if let Some(a) = strip_kw_prefix(rem, "CHECK") {
                let r = a.trim_start();
                if let Some(end) = find_matching_paren(r, 0) {
                    let expr = normalize_sqlite_tokens(r[1..end].trim(), &mut 0)?;
                    table_checks.push((col_constraint_name, expr));
                    rem = r[end + 1..].trim_start();
                    continue;
                }
            }
            if let Some(after_gen) = strip_kw_prefix(rem, "GENERATED")
                .map(|r| {
                    strip_kw_prefix(r.trim_start(), "ALWAYS")
                        .unwrap_or(r)
                        .trim_start()
                })
                .and_then(|r| strip_kw_prefix(r, "AS"))
                .or_else(|| strip_kw_prefix(rem, "AS"))
            {
                let r = after_gen.trim_start();
                if let Some(end) = find_matching_paren(r, 0) {
                    let expr = normalize_sqlite_tokens(r[1..end].trim(), &mut 0)?;
                    let mut after_p = r[end + 1..].trim_start();
                    let mode = if let Some(rest_s) = strip_kw_prefix(after_p, "STORED") {
                        after_p = rest_s.trim_start();
                        "STORED"
                    } else {
                        if let Some(rest_v) = strip_kw_prefix(after_p, "VIRTUAL") {
                            after_p = rest_v.trim_start();
                        }
                        "VIRTUAL"
                    };
                    generated_sql = Some(format!("GENERATED ALWAYS AS ({expr}) {mode}"));
                    rem = after_p;
                    continue;
                }
            }
            if let Some(a) = strip_kw_prefix(rem, "DEFAULT") {
                let (def_val, after_def) = take_default_literal(a.trim_start())?;
                default_sql = def_val;
                rem = after_def.trim_start();
                continue;
            }
            if strip_kw_prefix(rem, "REFERENCES").is_some() {
                fk_sql = translate_fk_references(rem);
                break;
            }
            // Skip unknown trailing constraint token
            let (_, next) = take_any_token(rem);
            rem = next.trim_start();
        }

        cols.push(ParsedSqliteCol {
            name: col_name,
            hpql_type,
            is_exact_integer,
            nullable: !not_null && !primary_key,
            primary_key,
            pk_desc,
            auto_increment,
            explicit_autoincrement,
            unique,
            collate_nocase,
            default_sql,
            generated_sql,
            fk_sql,
        });
    }

    if without_rowid && cols.iter().any(|c| c.explicit_autoincrement) {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "AUTOINCREMENT not allowed on WITHOUT ROWID tables".to_owned(),
        });
    }

    // Attach table-level FKs to matching columns
    for (fk_col, fk_str) in table_fks {
        if let Some(c) = cols
            .iter_mut()
            .find(|c| c.name.eq_ignore_ascii_case(&fk_col))
        {
            c.fk_sql = Some(fk_str);
        }
    }

    let has_any_pk = !table_pk.is_empty() || cols.iter().any(|c| c.primary_key);
    let has_rowid_alias_pk = if without_rowid {
        false
    } else if table_pk.is_empty() {
        let pk_cols: Vec<&ParsedSqliteCol> = cols.iter().filter(|c| c.primary_key).collect();
        pk_cols.len() == 1 && pk_cols[0].is_exact_integer && !pk_cols[0].pk_desc
    } else {
        table_pk.len() == 1
            && cols
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(&table_pk[0]))
                .is_some_and(|c| c.is_exact_integer)
    };
    let mut hpql_items: Vec<String> = Vec::new();
    if !has_any_pk && !without_rowid {
        hpql_items.push("rowid i64 PRIMARY KEY AUTO_INCREMENT HIDDEN".to_owned());
    }

    let single_table_pk_rowid = !without_rowid && table_pk.len() == 1 && has_rowid_alias_pk;
    for c in &cols {
        let is_tbl_pk = table_pk.iter().any(|p| p.eq_ignore_ascii_case(&c.name));
        let nullable = c.nullable && !is_tbl_pk;
        let mut line = format!(
            "{} {}{}",
            quote_hpql_ident(&c.name),
            c.hpql_type,
            if nullable { "?" } else { "" }
        );
        if c.primary_key && table_pk.is_empty() {
            line.push_str(" PRIMARY KEY");
            if c.auto_increment && !without_rowid {
                line.push_str(" AUTO_INCREMENT");
            }
        } else if single_table_pk_rowid && is_tbl_pk {
            line.push_str(" PRIMARY KEY AUTO_INCREMENT");
        }
        if c.unique && !c.primary_key && !is_tbl_pk {
            line.push_str(" UNIQUE");
        }
        if c.collate_nocase {
            line.push_str(" COLLATE NOCASE");
        }
        if let Some(def) = &c.default_sql {
            let _ = write!(line, " DEFAULT {def}");
        }
        if let Some(gen_sql) = &c.generated_sql {
            let _ = write!(line, " {gen_sql}");
        }
        if let Some(fk) = &c.fk_sql {
            let _ = write!(line, " {fk}");
        }
        hpql_items.push(line);
    }

    if !without_rowid && has_any_pk && !has_rowid_alias_pk {
        hpql_items.push(format!(
            "{} i64 UNIQUE AUTO_INCREMENT HIDDEN",
            quote_hpql_ident(hpql_core::HIDDEN_ROWID_COLUMN)
        ));
    }

    if !table_pk.is_empty() && !single_table_pk_rowid {
        let pk_list = table_pk
            .iter()
            .map(|p| quote_hpql_ident(p))
            .collect::<Vec<_>>()
            .join(", ");
        hpql_items.push(format!("PRIMARY KEY ({pk_list})"));
    }
    for (cname, expr) in table_checks {
        if let Some(n) = cname {
            hpql_items.push(format!(
                "CONSTRAINT {} CHECK ({expr})",
                quote_hpql_ident(&n)
            ));
        } else {
            hpql_items.push(format!("CHECK ({expr})"));
        }
    }
    hpql_items.extend(extra_indexes);

    let ine = if if_not_exists { "IF NOT EXISTS " } else { "" };
    let wr_suffix = if without_rowid { " WITHOUT ROWID" } else { "" };
    Ok(SqlitePlan::Hpql(format!(
        "CREATE {temp_kw}TABLE {ine}{} {{ {} }}{wr_suffix};",
        quote_hpql_ident(&table_name),
        hpql_items.join(", ")
    )))
}

fn translate_create_index(rest: &str, unique: bool) -> Result<SqlitePlan, HpqlError> {
    let mut s = rest.trim_start();
    let if_not_exists = if let Some(after) = strip_kw_prefix(s, "IF")
        .and_then(|r| strip_kw_prefix(r.trim_start(), "NOT"))
        .and_then(|r| strip_kw_prefix(r.trim_start(), "EXISTS"))
    {
        s = after.trim_start();
        true
    } else {
        false
    };
    let (idx_tok, after_idx) = take_ident_token(s)?;
    let index_name = unquote_ident(idx_tok);
    let after_on =
        strip_kw_prefix(after_idx.trim_start(), "ON").ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: format!("expected ON after index name `{index_name}`"),
        })?;
    let (tbl_tok, after_tbl) = take_ident_token(after_on.trim_start())?;
    let table_name = unquote_ident(tbl_tok);
    let mut dummy_counter = 0;
    let tail_norm = normalize_sqlite_tokens(after_tbl.trim(), &mut dummy_counter)?;
    let kw = if unique { "UNIQUE INDEX" } else { "INDEX" };
    let hpql = format!(
        "ALTER TABLE {} ADD {kw} {} {tail_norm};",
        quote_hpql_ident(&table_name),
        quote_hpql_ident(&index_name)
    );
    Ok(SqlitePlan::CreateIndex {
        table: table_name,
        index_name,
        if_not_exists,
        hpql,
    })
}

fn translate_create_virtual_table(rest: &str) -> Result<SqlitePlan, HpqlError> {
    let mut s = strip_kw_prefix(rest, "TABLE")
        .ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "expected TABLE after CREATE VIRTUAL".to_owned(),
        })?
        .trim_start();
    let if_not_exists = if let Some(after) = strip_kw_prefix(s, "IF")
        .and_then(|r| strip_kw_prefix(r.trim_start(), "NOT"))
        .and_then(|r| strip_kw_prefix(r.trim_start(), "EXISTS"))
    {
        s = after.trim_start();
        true
    } else {
        false
    };
    let (tbl_tok, after_tbl) = take_ident_token(s)?;
    let table = unquote_ident(tbl_tok);
    let after_using =
        strip_kw_prefix(after_tbl.trim_start(), "USING").ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "expected USING in CREATE VIRTUAL TABLE".to_owned(),
        })?;
    let (mod_tok, after_mod) = take_ident_token(after_using.trim_start())?;
    if !unquote_ident(mod_tok).eq_ignore_ascii_case("fts5") {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: format!("unsupported virtual table module `{mod_tok}` (only fts5 supported)"),
        });
    }
    let after_mod = after_mod.trim_start();
    let close = find_matching_paren(after_mod, 0).ok_or_else(|| HpqlError::Syntax {
        offset: 0,
        message: "expected `(...)` after USING fts5".to_owned(),
    })?;
    let body = &after_mod[1..close];
    let mut columns = Vec::new();
    let mut tokenizer = FulltextTokenizer::Code;
    let mut content_table = None;
    let mut content_rowid = None;

    for arg in split_top_level_commas(body) {
        let arg = arg.trim();
        if arg.is_empty() {
            continue;
        }
        if let Some(eq) = arg.find('=') {
            let key = arg[..eq].trim().to_ascii_lowercase();
            let val = arg[eq + 1..]
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .to_owned();
            match key.as_str() {
                "tokenize" => {
                    let low = val.to_ascii_lowercase();
                    if low.contains("trigram") {
                        tokenizer = FulltextTokenizer::Trigram;
                    } else if low.contains("unicode61") || low.contains("cjk") {
                        tokenizer = FulltextTokenizer::UnicodeCjk;
                    } else {
                        tokenizer = FulltextTokenizer::Code;
                    }
                }
                "content" if !val.is_empty() => {
                    content_table = Some(val);
                }
                "content_rowid" if !val.is_empty() => {
                    content_rowid = Some(val);
                }
                _ => {}
            }
        } else {
            let col_tok = arg.split_whitespace().next().unwrap_or("");
            let cname = unquote_ident(col_tok);
            if !cname.is_empty() {
                columns.push(cname);
            }
        }
    }
    if columns.is_empty() {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "FTS5 virtual table must declare at least one column".to_owned(),
        });
    }
    Ok(SqlitePlan::CreateFts5 {
        table,
        if_not_exists,
        columns,
        tokenizer,
        content_table,
        content_rowid,
    })
}

fn translate_create_trigger(
    rest: &str,
    table_columns: &dyn Fn(&str) -> Option<Vec<String>>,
) -> Result<SqlitePlan, HpqlError> {
    let begin_pos = find_top_level_kw(rest, "BEGIN").ok_or_else(|| HpqlError::Syntax {
        offset: 0,
        message: "expected BEGIN in CREATE TRIGGER".to_owned(),
    })?;
    let header_raw = rest[..begin_pos].trim();
    let after_begin = rest[begin_pos + 5..].trim();
    // Strip trailing `END`
    let body_raw = if after_begin.len() >= 3
        && after_begin.as_bytes()[after_begin.len() - 3..].eq_ignore_ascii_case(b"END")
    {
        after_begin[..after_begin.len() - 3].trim()
    } else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "expected END closing CREATE TRIGGER body".to_owned(),
        });
    };

    let mut dummy = 0;
    let header_norm = normalize_sqlite_tokens(header_raw, &mut dummy)?;
    let header_norm = rewrite_subqueries_in_expr(&header_norm)?;
    let body_stmts = split_sqlite_statements(body_raw)?;
    let mut hpql_body = Vec::with_capacity(body_stmts.len());
    for raw_stmt in body_stmts {
        match translate_sqlite_dyn(raw_stmt, table_columns)? {
            SqlitePlan::Hpql(h) => hpql_body.push(h),
            SqlitePlan::NoOp => {}
            other => {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!("unsupported trigger body statement: {other:?}"),
                });
            }
        }
    }
    Ok(SqlitePlan::Hpql(format!(
        "CREATE TRIGGER {header_norm} BEGIN {} END;",
        hpql_body.join(" ")
    )))
}

fn translate_drop(sql: &str) -> Result<SqlitePlan, HpqlError> {
    let rest = strip_kw_prefix(sql, "DROP")
        .ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "expected DROP".to_owned(),
        })?
        .trim_start();
    if let Some(after_idx) = strip_kw_prefix(rest, "INDEX") {
        let mut s = after_idx.trim_start();
        let if_exists = if let Some(a) =
            strip_kw_prefix(s, "IF").and_then(|r| strip_kw_prefix(r.trim_start(), "EXISTS"))
        {
            s = a.trim_start();
            true
        } else {
            false
        };
        let (tok, _) = take_ident_token(s)?;
        return Ok(SqlitePlan::DropIndex {
            name: unquote_ident(tok),
            if_exists,
        });
    }
    let mut dummy = 0;
    let norm = normalize_sqlite_tokens(sql, &mut dummy)?;
    Ok(SqlitePlan::Hpql(format!("{norm};")))
}

fn translate_alter(sql: &str) -> Result<SqlitePlan, HpqlError> {
    let rest = strip_kw_prefix(sql, "ALTER")
        .and_then(|r| strip_kw_prefix(r.trim_start(), "TABLE"))
        .ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "expected ALTER TABLE".to_owned(),
        })?
        .trim_start();
    let (tbl_tok, after_tbl) = take_ident_token(rest)?;
    let table = quote_hpql_ident(tbl_tok);
    let action = after_tbl.trim_start();
    if let Some(after_add) = strip_kw_prefix(action, "ADD") {
        let col_spec = strip_kw_prefix(after_add.trim_start(), "COLUMN")
            .unwrap_or(after_add)
            .trim_start();
        let (col_tok, after_col) = take_ident_token(col_spec)?;
        let col_name = quote_hpql_ident(col_tok);
        let (raw_type, after_t) = take_sqlite_col_type(after_col.trim_start());
        let (hpql_type, _) = map_sqlite_type(&raw_type);
        let not_null = after_t.to_ascii_uppercase().contains("NOT NULL");
        let mut def_clause = String::new();
        if let Some(dp) = find_top_level_kw(after_t, "DEFAULT")
            && let (Some(dv), _) = take_default_literal(after_t[dp + 7..].trim_start())?
        {
            let _ = write!(def_clause, " DEFAULT {dv}");
        }
        return Ok(SqlitePlan::Hpql(format!(
            "ALTER TABLE {table} ADD COLUMN {col_name} {hpql_type}{}{def_clause};",
            if not_null { "" } else { "?" }
        )));
    }
    if let Some(after_drop) = strip_kw_prefix(action, "DROP") {
        let col_spec = strip_kw_prefix(after_drop.trim_start(), "COLUMN")
            .unwrap_or(after_drop)
            .trim_start();
        let (col_tok, _) = take_ident_token(col_spec)?;
        return Ok(SqlitePlan::Hpql(format!(
            "ALTER TABLE {table} DROP COLUMN {};",
            quote_hpql_ident(col_tok)
        )));
    }
    if let Some(after_rename) = strip_kw_prefix(action, "RENAME") {
        let r = after_rename.trim_start();
        if let Some(after_to) = strip_kw_prefix(r, "TO") {
            let (new_tok, _) = take_ident_token(after_to.trim_start())?;
            return Ok(SqlitePlan::Hpql(format!(
                "ALTER TABLE {table} RENAME TO {};",
                quote_hpql_ident(new_tok)
            )));
        }
        let col_spec = strip_kw_prefix(r, "COLUMN").unwrap_or(r).trim_start();
        let (old_col, after_old) = take_ident_token(col_spec)?;
        if let Some(after_to) = strip_kw_prefix(after_old.trim_start(), "TO") {
            let (new_col, _) = take_ident_token(after_to.trim_start())?;
            return Ok(SqlitePlan::Hpql(format!(
                "ALTER TABLE {table} RENAME COLUMN {} TO {};",
                quote_hpql_ident(old_col),
                quote_hpql_ident(new_col)
            )));
        }
    }
    Err(HpqlError::Syntax {
        offset: 0,
        message: format!("unsupported ALTER TABLE action: `{sql}`"),
    })
}

// ---------- Low-level lexical helpers ----------

fn take_ident_token(s: &str) -> Result<(&str, &str), HpqlError> {
    let s = s.trim_start();
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "expected identifier".to_owned(),
        });
    }
    if matches!(bytes[0], b'"' | b'`') {
        let end = scan_quoted_end(bytes, 0);
        return Ok((&s[..end], &s[end..]));
    }
    if bytes[0] == b'[' {
        let mut end = 1;
        while end < bytes.len() && bytes[end] != b']' {
            end += 1;
        }
        let end = (end + 1).min(bytes.len());
        return Ok((&s[..end], &s[end..]));
    }
    let mut i = 0;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == 0 {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: format!("expected identifier near `{s}`"),
        });
    }
    Ok((&s[..i], &s[i..]))
}

fn take_any_token(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return ("", "");
    }
    if matches!(bytes[0], b'\'' | b'"' | b'`') {
        let end = scan_quoted_end(bytes, 0);
        return (&s[..end], &s[end..]);
    }
    if bytes[0] == b'('
        && let Some(end) = find_matching_paren(s, 0)
    {
        return (&s[..=end], &s[end + 1..]);
    }
    let mut i = 0;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    (&s[..i], &s[i..])
}

fn take_sqlite_col_type(s: &str) -> (String, &str) {
    let mut rem = s.trim_start();
    let mut words = Vec::new();
    while !rem.is_empty() {
        let kw = first_keyword(rem);
        if kw.is_empty() {
            break;
        }
        let up = kw.to_ascii_uppercase();
        if matches!(
            up.as_str(),
            "PRIMARY"
                | "NOT"
                | "NULL"
                | "UNIQUE"
                | "DEFAULT"
                | "CHECK"
                | "REFERENCES"
                | "COLLATE"
                | "CONSTRAINT"
                | "AUTOINCREMENT"
                | "GENERATED"
        ) {
            break;
        }
        words.push(up);
        rem = rem[kw.len()..].trim_start();
        if rem.starts_with('(')
            && let Some(end) = find_matching_paren(rem, 0)
        {
            rem = rem[end + 1..].trim_start();
            break;
        }
    }
    (words.join(" "), rem)
}

fn map_sqlite_type(raw_upper: &str) -> (String, bool) {
    if raw_upper.contains("INT") {
        ("i64".to_owned(), true)
    } else if raw_upper.contains("BOOL") {
        ("bool".to_owned(), false)
    } else if raw_upper.contains("JSON") {
        ("json".to_owned(), false)
    } else if raw_upper.contains("BLOB") || raw_upper.contains("BIN") {
        ("bytes".to_owned(), false)
    } else if raw_upper.contains("REAL")
        || raw_upper.contains("FLOA")
        || raw_upper.contains("DOUB")
        || raw_upper.contains("NUM")
        || raw_upper.contains("DEC")
    {
        ("f64".to_owned(), false)
    } else {
        ("str".to_owned(), false)
    }
}

fn take_default_literal(s: &str) -> Result<(Option<String>, &str), HpqlError> {
    let _depth = enter_sqlite_depth()?;
    let s = s.trim_start();
    if s.is_empty() {
        return Ok((None, ""));
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'\'' {
        let end = scan_quoted_end(bytes, 0);
        return Ok((Some(escape_sqlite_string(&s[..end])), &s[end..]));
    }
    if bytes[0] == b'('
        && let Some(end) = find_matching_paren(s, 0)
    {
        let inner = s[1..end].trim();
        if let (Some(lit), rest) = take_default_literal(inner)?
            && rest.trim().is_empty()
        {
            return Ok((Some(lit), &s[end + 1..]));
        }
        let mut dummy = 0;
        let norm = normalize_sqlite_tokens(inner, &mut dummy)?;
        if norm.is_empty() {
            return Ok((None, &s[end + 1..]));
        }
        return Ok((Some(format!("({norm})")), &s[end + 1..]));
    }
    // Support optional leading `-` or `+` before a numeric literal (`DEFAULT -1`)
    if matches!(bytes[0], b'-' | b'+') {
        let rest_num = s[1..].trim_start();
        let (num_tok, after_num) = take_any_token(rest_num);
        if num_tok.parse::<i64>().is_ok() || num_tok.parse::<f64>().is_ok() {
            let sign = if bytes[0] == b'-' { "-" } else { "" };
            return Ok((Some(format!("{sign}{num_tok}")), after_num));
        }
    }
    let (tok, rest) = take_any_token(s);
    let up = tok.to_ascii_uppercase();
    if matches!(
        up.as_str(),
        "NULL" | "TRUE" | "FALSE" | "CURRENT_TIMESTAMP" | "CURRENT_DATE" | "CURRENT_TIME"
    ) || tok.parse::<i64>().is_ok()
        || tok.parse::<f64>().is_ok()
    {
        Ok((Some(tok.to_owned()), rest))
    } else {
        Ok((None, rest))
    }
}

fn translate_fk_references(s: &str) -> Option<String> {
    let after = strip_kw_prefix(s, "REFERENCES")?.trim_start();
    let (tbl_tok, after_tbl) = take_ident_token(after).ok()?;
    let target_tbl = quote_hpql_ident(tbl_tok);
    let after_tbl = after_tbl.trim_start();
    let close = find_matching_paren(after_tbl, 0)?;
    let target_col = quote_hpql_ident(after_tbl[1..close].trim());
    let tail = after_tbl[close + 1..].to_ascii_uppercase();
    let mut out = format!("REFERENCES {target_tbl}({target_col})");
    if tail.contains("ON DELETE CASCADE") {
        out.push_str(" ON DELETE CASCADE");
    } else if tail.contains("ON DELETE SET NULL") {
        out.push_str(" ON DELETE SET NULL");
    } else if tail.contains("ON DELETE RESTRICT") {
        out.push_str(" ON DELETE RESTRICT");
    } else {
        out.push_str(" ON DELETE NO ACTION");
    }
    if tail.contains("ON UPDATE CASCADE") {
        out.push_str(" ON UPDATE CASCADE");
    } else if tail.contains("ON UPDATE SET NULL") {
        out.push_str(" ON UPDATE SET NULL");
    } else if tail.contains("ON UPDATE RESTRICT") {
        out.push_str(" ON UPDATE RESTRICT");
    } else {
        out.push_str(" ON UPDATE NO ACTION");
    }
    Some(out)
}

fn split_value_tuples(s: &str) -> Result<Vec<Vec<String>>, HpqlError> {
    let mut out = Vec::new();
    let mut rem = s.trim();
    while !rem.is_empty() {
        if !rem.starts_with('(') {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: format!("expected `(` in VALUES list near `{rem}`"),
            });
        }
        let close = find_matching_paren(rem, 0).ok_or_else(|| HpqlError::Syntax {
            offset: 0,
            message: "unterminated VALUES tuple".to_owned(),
        })?;
        let items: Vec<String> = split_top_level_commas(&rem[1..close])
            .into_iter()
            .map(str::to_owned)
            .collect();
        out.push(items);
        rem = rem[close + 1..].trim_start();
        if let Some(after) = rem.strip_prefix(',') {
            rem = after.trim_start();
        } else {
            break;
        }
    }
    Ok(out)
}

fn find_top_level_eq(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            i = scan_quoted_end(bytes, i);
            continue;
        }
        if bytes[i] == b'(' {
            depth += 1;
        } else if bytes[i] == b')' {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && bytes[i] == b'=' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#![forbid(unsafe_code)]

//! Translates `MySQL` / `MariaDB` / XORM SQL statements into native HPQL statements
//! and classifies metadata / system queries (`INFORMATION_SCHEMA`, `SHOW`, `SET`, `@@vars`).

use std::fmt::Write as _;

/// Execution plan produced from an incoming `MySQL` SQL statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SqlPlan {
    NamedLock(Vec<crate::named_locks::LockCall>),
    TooComplex,
    /// No-op session/metadata command (`SET NAMES`, `SET AUTOCOMMIT=1`, table charset/engine hints).
    OkNoOp,
    /// `USE <database>`.
    UseDatabase(String),
    /// Single-row synthetic system query (`SELECT VERSION()`, `SELECT DATABASE()`, `SELECT 1`, `SELECT @@...`).
    SystemSelect {
        columns: Vec<String>,
        values: Vec<SystemValue>,
    },
    /// `SHOW VARIABLES [LIKE ...]`.
    ShowVariables(Option<String>),
    /// `SHOW COLLATION ...` (returns `utf8mb4_bin` for Gitea).
    ShowCollation,
    /// `SHOW [FULL] TABLES [LIKE ...]`.
    ShowTables {
        full: bool,
        like_pattern: Option<String>,
    },
    /// `SHOW [FULL] COLUMNS FROM <table>` / `DESCRIBE <table>`.
    ShowColumns {
        table: String,
        full: bool,
    },
    /// `SHOW INDEX[ES] FROM <table>`.
    ShowIndexes {
        table: String,
    },
    /// `SELECT ... FROM INFORMATION_SCHEMA.SCHEMATA ...`.
    InfoSchemata,
    /// `SELECT ... FROM INFORMATION_SCHEMA.TABLES ...`.
    InfoTables {
        select_cols: Vec<String>,
        table_filter: Option<String>,
    },
    /// `SELECT ... FROM INFORMATION_SCHEMA.COLUMNS ...`.
    InfoColumns {
        select_cols: Vec<String>,
        table_filter: Option<String>,
    },
    /// `SELECT ... FROM INFORMATION_SCHEMA.STATISTICS ...`.
    InfoStatistics {
        select_cols: Vec<String>,
        table_filter: Option<String>,
        index_filter: Option<String>,
    },
    /// Each translated statement executes as a single unit on `hpqld`.
    Hpql(String),
    UnsupportedTransaction,
    /// Fail-closed rejection for unsupported or malformed SQL constructs.
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SystemValue {
    Literal(String),
    CurrentDatabase,
    LastInsertId,
    ConnectionId,
}

pub(crate) const MAX_SQL_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_ALLOWED_PACKET_STR: &str = "8388608";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SegmentKind {
    Code,
    SingleQuoted,
    DoubleQuoted,
    BacktickIdent,
    Comment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Segment {
    pub kind: SegmentKind,
    pub start: usize,
    pub end: usize,
}

/// Validates an unquoted SQL identifier before interpolating it inside backticks.
#[must_use]
pub(crate) fn validate_ident(ident: &str) -> Option<&str> {
    if ident.is_empty()
        || ident.len() > 128
        || ident.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '`' | '.' | ':' | ';' | '\\' | '\'' | '"' | '(' | ')')
        })
    {
        return None;
    }
    Some(ident)
}

fn parse_single_ident(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let ident = s
        .strip_prefix('`')
        .and_then(|r| r.strip_suffix('`'))
        .unwrap_or(s);
    validate_ident(ident).map(str::to_owned)
}

fn scan_quoted(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i < bytes.len() {
                i += 1;
            }
        } else if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    i
}

fn scan_backtick(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            if bytes.get(i + 1) == Some(&b'`') {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    i
}

fn scan_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    if i < bytes.len() { i + 1 } else { i }
}

/// Tokenizes `sql` into contiguous non-overlapping UTF-8 byte ranges so quotes and comments
/// are never misinterpreted as SQL syntax.
fn scan_sql_segments(sql: &str) -> Vec<Segment> {
    scan_bytes(sql.as_bytes())
}

pub(crate) fn scan_bytes(bytes: &[u8]) -> Vec<Segment> {
    let mut segs = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let start = i;
        let kind = match bytes[i] {
            b'\'' => {
                i = scan_quoted(bytes, start);
                SegmentKind::SingleQuoted
            }
            b'"' => {
                i = scan_quoted(bytes, start);
                SegmentKind::DoubleQuoted
            }
            b'`' => {
                i = scan_backtick(bytes, start);
                SegmentKind::BacktickIdent
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = if i + 1 < bytes.len() {
                    i + 2
                } else {
                    bytes.len()
                };
                SegmentKind::Comment
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                i = scan_line_comment(bytes, i + 2);
                SegmentKind::Comment
            }
            b'#' => {
                i = scan_line_comment(bytes, i + 1);
                SegmentKind::Comment
            }
            _ => {
                i += 1;
                while i < bytes.len() {
                    let b = bytes[i];
                    if matches!(b, b'\'' | b'"' | b'`' | b'#')
                        || (b == b'/' && bytes.get(i + 1) == Some(&b'*'))
                        || (b == b'-' && bytes.get(i + 1) == Some(&b'-'))
                    {
                        break;
                    }
                    i += 1;
                }
                SegmentKind::Code
            }
        };
        segs.push(Segment {
            kind,
            start,
            end: i,
        });
    }
    segs
}

/// Counts unquoted, uncommented `?` parameter placeholders in a SQL string.
#[must_use]
pub(crate) fn count_placeholders(sql: &str) -> u16 {
    u16::try_from(unquoted_positions(sql, '?').len()).unwrap_or(u16::MAX)
}

fn unquoted_positions(sql: &str, target: char) -> Vec<usize> {
    let mut positions = Vec::new();
    for seg in scan_sql_segments(sql) {
        if seg.kind != SegmentKind::Code {
            continue;
        }
        for (rel, ch) in sql[seg.start..seg.end].char_indices() {
            if ch == target {
                positions.push(seg.start + rel);
            }
        }
    }
    positions
}

fn has_unquoted_dollar_param(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    for seg in scan_sql_segments(sql) {
        if seg.kind != SegmentKind::Code {
            continue;
        }
        for i in seg.start..seg.end {
            if bytes[i] == b'$'
                && bytes
                    .get(i + 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return true;
            }
        }
    }
    false
}

/// Replaces unquoted placeholders while preserving the original UTF-8 bytes.
#[must_use]
pub(crate) fn replace_placeholders(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut start = 0;
    for (idx, offset) in unquoted_positions(sql, '?').into_iter().enumerate() {
        out.push_str(&sql[start..offset]);
        let _ = write!(out, "$p{}", idx + 1);
        start = offset + 1;
    }
    out.push_str(&sql[start..]);
    out
}

fn strip_kw_prefix<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.get(kw.len()..)?;
    if s.get(..kw.len())?.eq_ignore_ascii_case(kw) && rest.starts_with(char::is_whitespace) {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn plan_transaction(trimmed: &str, upper: &str) -> Option<SqlPlan> {
    match upper {
        "BEGIN" | "BEGIN WORK" | "START TRANSACTION" | "START TRANSACTION READ WRITE" => {
            return Some(SqlPlan::Hpql("BEGIN;".to_owned()));
        }
        "COMMIT" | "COMMIT WORK" => return Some(SqlPlan::Hpql("COMMIT;".to_owned())),
        "ROLLBACK" | "ROLLBACK WORK" => return Some(SqlPlan::Hpql("ROLLBACK;".to_owned())),
        _ => {}
    }
    if upper.starts_with("SET ") && contains_top_level_kw(trimmed, "AUTOCOMMIT") {
        let setting = upper
            .split_whitespace()
            .collect::<String>()
            .replace('`', "");
        return Some(match setting.as_str() {
            "SETAUTOCOMMIT=1"
            | "SETAUTOCOMMIT=ON"
            | "SETSESSIONAUTOCOMMIT=1"
            | "SETSESSIONAUTOCOMMIT=ON"
            | "SET@@AUTOCOMMIT=1"
            | "SET@@AUTOCOMMIT=ON"
            | "SET@@SESSION.AUTOCOMMIT=1"
            | "SET@@SESSION.AUTOCOMMIT=ON" => SqlPlan::OkNoOp,
            _ => SqlPlan::UnsupportedTransaction,
        });
    }
    if upper.starts_with("SET ") && contains_top_level_kw(trimmed, "TRANSACTION") {
        let normalized = upper.split_whitespace().collect::<Vec<_>>().join(" ");
        // HPQL runs every transaction under MVCC snapshot isolation with read-set
        // validation, satisfying all standard SQL isolation levels in read-write mode.
        return Some(match normalized.as_str() {
            "SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED"
            | "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"
            | "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"
            | "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"
            | "SET SESSION TRANSACTION ISOLATION LEVEL READ UNCOMMITTED"
            | "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED"
            | "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ"
            | "SET SESSION TRANSACTION ISOLATION LEVEL SERIALIZABLE"
            | "SET TRANSACTION READ WRITE"
            | "SET SESSION TRANSACTION READ WRITE" => SqlPlan::OkNoOp,
            _ => SqlPlan::UnsupportedTransaction,
        });
    }
    if upper.starts_with("LOCK TABLES")
        || upper == "UNLOCK TABLES"
        || upper.starts_with("UNLOCK TABLES ")
    {
        return Some(SqlPlan::Unsupported(
            "LOCK TABLES / UNLOCK TABLES is not supported".to_owned(),
        ));
    }
    if let Some(rest) = strip_kw_prefix(trimmed, "SAVEPOINT") {
        return Some(
            parse_single_ident(rest).map_or(SqlPlan::UnsupportedTransaction, |name| {
                SqlPlan::Hpql(format!("SAVEPOINT `{name}`;"))
            }),
        );
    }
    if let Some(rest) = strip_kw_prefix(trimmed, "RELEASE") {
        let raw_name = strip_kw_prefix(rest, "SAVEPOINT").unwrap_or(rest);
        return Some(
            parse_single_ident(raw_name).map_or(SqlPlan::UnsupportedTransaction, |name| {
                SqlPlan::Hpql(format!("RELEASE SAVEPOINT `{name}`;"))
            }),
        );
    }
    if let Some(rest) = strip_kw_prefix(trimmed, "ROLLBACK") {
        let rest = strip_kw_prefix(rest, "WORK").unwrap_or(rest);
        if let Some(after_to) = strip_kw_prefix(rest, "TO") {
            let raw_name = strip_kw_prefix(after_to, "SAVEPOINT").unwrap_or(after_to);
            if let Some(name) = parse_single_ident(raw_name) {
                return Some(SqlPlan::Hpql(format!("ROLLBACK TO SAVEPOINT `{name}`;")));
            }
        }
        return Some(SqlPlan::UnsupportedTransaction);
    }
    if ["BEGIN ", "START TRANSACTION ", "COMMIT ", "XA "]
        .iter()
        .any(|prefix| upper.starts_with(prefix))
    {
        return Some(SqlPlan::UnsupportedTransaction);
    }
    None
}

/// Translates an incoming `MySQL` SQL statement into a [`SqlPlan`].
#[must_use]
pub(crate) fn plan_sql(raw_sql: &str) -> SqlPlan {
    if raw_sql.len() > MAX_SQL_BYTES
        || count_placeholders(raw_sql) > 4096
        || unquoted_positions(raw_sql, ',').len() > 16_384
    {
        return SqlPlan::TooComplex;
    }
    plan_checked_sql(raw_sql)
}

fn plan_checked_sql(raw_sql: &str) -> SqlPlan {
    let trimmed = trim_sql_statement(raw_sql);
    if trimmed.is_empty() {
        return SqlPlan::OkNoOp;
    }
    if !unquoted_positions(trimmed, ';').is_empty() {
        return SqlPlan::Unsupported("multiple statements are not supported".to_owned());
    }
    if has_unquoted_dollar_param(trimmed) {
        return SqlPlan::Unsupported(
            "unquoted `$` parameter syntax is not supported in MySQL mode".to_owned(),
        );
    }

    // The first keyword can be followed by a line break or a tab. Normalize
    // only that boundary so literal data, comments and offsets stay intact.
    let normalized;
    let trimmed = if let Some((verb, tail)) = trimmed.split_once(['\n', '\t', '\r'])
        && !verb.contains(' ')
        && verb.bytes().all(|b| b.is_ascii_alphabetic())
    {
        normalized = format!("{verb} {tail}");
        normalized.as_str()
    } else {
        trimmed
    };
    let upper = trimmed.to_ascii_uppercase();

    // 1. Transaction control & session no-ops
    if let Some(plan) = plan_transaction(trimmed, &upper) {
        return plan;
    }
    if upper.starts_with("SET ") || upper.starts_with("FLUSH ") {
        return SqlPlan::OkNoOp;
    }
    if upper.starts_with("USE ") {
        return match parse_single_ident(trimmed.get(4..).unwrap_or("")) {
            Some(db) => SqlPlan::UseDatabase(db),
            None => SqlPlan::Unsupported("invalid database identifier in USE".to_owned()),
        };
    }

    // 2. SHOW / DESCRIBE commands
    if let Some(plan) = plan_show_or_describe(trimmed, &upper) {
        return plan;
    }

    // 3. INFORMATION_SCHEMA metadata queries (only when SELECT ... FROM INFORMATION_SCHEMA.<tbl>)
    if upper.starts_with("SELECT ")
        && let Some(plan) = match_info_schema(trimmed)
    {
        return plan;
    }

    if upper.starts_with("ALTER TABLE ") {
        return translate_alter_table(trimmed);
    }
    if upper.starts_with("DROP INDEX ") {
        return translate_drop_index(trimmed);
    }

    // 4. Table-less system SELECTs (`SELECT 1`, `SELECT VERSION()`, `SELECT DATABASE()`, `SELECT @@...`)
    if upper.starts_with("SELECT ")
        && !contains_top_level_kw(trimmed, "FROM")
        && let Some(sys) = try_plan_system_select(trimmed)
    {
        return sys;
    }

    // 5. Translate DML / DDL into native HPQL
    let with_params = replace_placeholders(trimmed);
    let Some(rewritten) = translate_inline_subqueries(&with_params, 0, &mut 64) else {
        return SqlPlan::TooComplex;
    };
    translate_dml_or_ddl(&rewritten)
}

fn plan_show_or_describe(trimmed: &str, upper: &str) -> Option<SqlPlan> {
    if upper == "SHOW DATABASES" || upper.starts_with("SHOW DATABASES ") {
        return Some(SqlPlan::Hpql("SHOW DATABASES;".to_owned()));
    }
    if upper.starts_with("SHOW COLLATION") {
        return Some(SqlPlan::ShowCollation);
    }
    if upper.starts_with("SHOW VARIABLES")
        || upper.starts_with("SHOW SESSION VARIABLES")
        || upper.starts_with("SHOW GLOBAL VARIABLES")
    {
        return Some(SqlPlan::ShowVariables(extract_like_literal(trimmed)));
    }
    if upper.starts_with("SHOW TABLES") || upper.starts_with("SHOW FULL TABLES") {
        let full = upper.starts_with("SHOW FULL TABLES");
        return Some(SqlPlan::ShowTables {
            full,
            like_pattern: extract_like_literal(trimmed),
        });
    }
    if upper.starts_with("SHOW COLUMNS") || upper.starts_with("SHOW FULL COLUMNS") {
        let full = upper.starts_with("SHOW FULL COLUMNS");
        return Some(match extract_table_after_kw(trimmed, "FROM") {
            Some(table) => SqlPlan::ShowColumns { table, full },
            None => SqlPlan::Unsupported("invalid table identifier in SHOW COLUMNS".to_owned()),
        });
    }
    if upper.starts_with("DESCRIBE ") || upper.starts_with("DESC ") {
        let rest = trimmed.split_whitespace().nth(1).unwrap_or("");
        return Some(match parse_single_ident(rest) {
            Some(table) => SqlPlan::ShowColumns { table, full: false },
            None => SqlPlan::Unsupported("invalid table identifier in DESCRIBE".to_owned()),
        });
    }
    if upper.starts_with("SHOW INDEX") || upper.starts_with("SHOW KEYS") {
        return Some(match extract_table_after_kw(trimmed, "FROM") {
            Some(table) => SqlPlan::ShowIndexes { table },
            None => SqlPlan::Unsupported("invalid table identifier in SHOW INDEXES".to_owned()),
        });
    }
    None
}

fn match_info_schema(trimmed: &str) -> Option<SqlPlan> {
    let from_pos = find_top_level_kw(trimmed, "FROM")?;
    let after_from = trimmed.get(from_pos + 4..)?;
    let (schema, after_schema) = next_ident_token(after_from)?;
    if !schema.eq_ignore_ascii_case("INFORMATION_SCHEMA") {
        return None;
    }
    let after_dot = strip_leading_comments(after_schema).strip_prefix('.')?;
    let (table, tail) = next_ident_token(after_dot)?;
    if let Some(first) = tail.chars().next()
        && (first.is_ascii_alphanumeric() || first == '_' || first == '.')
    {
        return None;
    }

    match table.to_ascii_uppercase().as_str() {
        "SCHEMATA" => Some(SqlPlan::InfoSchemata),
        "TABLES" => Some(SqlPlan::InfoTables {
            select_cols: extract_select_col_names(trimmed),
            table_filter: extract_eq_literal(trimmed, "TABLE_NAME"),
        }),
        "COLUMNS" => Some(SqlPlan::InfoColumns {
            select_cols: extract_select_col_names(trimmed),
            table_filter: extract_eq_literal(trimmed, "TABLE_NAME"),
        }),
        "STATISTICS" | "KEY_COLUMN_USAGE" => Some(SqlPlan::InfoStatistics {
            select_cols: extract_select_col_names(trimmed),
            table_filter: extract_eq_literal(trimmed, "TABLE_NAME"),
            index_filter: extract_eq_literal(trimmed, "INDEX_NAME"),
        }),
        _ => None,
    }
}

fn try_plan_system_select(sql: &str) -> Option<SqlPlan> {
    let body = sql.get(6..)?.trim();
    if let Some(calls) = crate::named_locks::LockCall::parse_list(body) {
        return Some(SqlPlan::NamedLock(calls));
    }
    let items = split_top_level_csv(body);
    let mut columns = Vec::with_capacity(items.len());
    let mut values = Vec::with_capacity(items.len());

    for raw in items {
        let item = raw.trim();
        let u = item.to_ascii_uppercase();
        let col_name = item.to_owned();
        if u == "1" || u.starts_with("1 ") {
            columns.push(col_name);
            values.push(SystemValue::Literal("1".to_owned()));
        } else if u.starts_with("VERSION()") || u.contains("@@VERSION") {
            columns.push(col_name);
            values.push(SystemValue::Literal(
                crate::protocol::SERVER_VERSION.to_owned(),
            ));
        } else if u.starts_with("DATABASE()") || u.starts_with("SCHEMA()") {
            columns.push(col_name);
            values.push(SystemValue::CurrentDatabase);
        } else if u.starts_with("LAST_INSERT_ID()") {
            columns.push(col_name);
            values.push(SystemValue::LastInsertId);
        } else if u.starts_with("CONNECTION_ID()") {
            columns.push(col_name);
            values.push(SystemValue::ConnectionId);
        } else if u.contains("@@MAX_ALLOWED_PACKET") {
            columns.push(col_name);
            values.push(SystemValue::Literal(MAX_ALLOWED_PACKET_STR.to_owned()));
        } else if u.contains("@@TX_ISOLATION") || u.contains("@@TRANSACTION_ISOLATION") {
            columns.push(col_name);
            values.push(SystemValue::Literal("REPEATABLE-READ".to_owned()));
        } else if u.contains("@@AUTO_INCREMENT_INCREMENT") {
            columns.push(col_name);
            values.push(SystemValue::Literal("1".to_owned()));
        } else if u.contains("@@") {
            columns.push(col_name);
            values.push(SystemValue::Literal(String::new()));
        } else {
            return None;
        }
    }

    Some(SqlPlan::SystemSelect { columns, values })
}

fn translate_dml_or_ddl(q: &str) -> SqlPlan {
    let upper = q.to_ascii_uppercase();

    if upper.starts_with("SELECT ") {
        if let Some(hpql) = translate_select_or_union(q, 0) {
            return SqlPlan::Hpql(hpql);
        }
    } else if upper.starts_with("WITH ") {
        if let Some(hpql) = translate_with(q, 0) {
            return SqlPlan::Hpql(hpql);
        }
    } else if upper.starts_with("INSERT ") {
        if let Some(hpql) = translate_insert(q) {
            return SqlPlan::Hpql(hpql);
        }
    } else if upper.starts_with("UPDATE ") {
        if let Some(hpql) = translate_update(q) {
            return SqlPlan::Hpql(hpql);
        }
    } else if upper.starts_with("DELETE ") {
        if let Some(hpql) = translate_delete(q) {
            return SqlPlan::Hpql(hpql);
        }
    } else if upper.starts_with("CREATE TABLE ") {
        return translate_create_table(q);
    } else if upper.starts_with("CREATE INDEX ") || upper.starts_with("CREATE UNIQUE INDEX ") {
        return translate_create_index(q);
    } else if upper.starts_with("CREATE DATABASE ") || upper.starts_with("CREATE SCHEMA ") {
        // Strip MySQL-only `DEFAULT CHARACTER SET ... COLLATE ...` tails.
        let mut cut = q.len();
        for kw in ["DEFAULT", "CHARACTER", "CHARSET", "COLLATE"] {
            if let Some(p) = find_top_level_kw(q, kw) {
                cut = cut.min(p);
            }
        }
        let cleaned = q[..cut].trim();
        let normalized = if upper.starts_with("CREATE SCHEMA ") {
            let tail = cleaned.get(14..).unwrap_or("").trim();
            format!("CREATE DATABASE {tail}")
        } else {
            cleaned.to_owned()
        };
        return SqlPlan::Hpql(format!("{normalized};"));
    } else if upper.starts_with("GRANT ") {
        let cut = find_top_level_kw(q, "WITH").unwrap_or(q.len());
        return SqlPlan::Hpql(format!("{};", q[..cut].trim()));
    } else if upper.starts_with("DROP TABLE ") {
        return SqlPlan::Hpql(format!("{q};"));
    }

    SqlPlan::Hpql(format!("{q};"))
}

fn split_top_level_unions(q: &str) -> Vec<(&str, Option<bool>)> {
    // Returns `(branch_sql, union_all_before_this_branch)`.
    let bytes = q.as_bytes();
    let mut parts = Vec::new();
    let mut branch_start = 0usize;
    let mut pending_op: Option<bool> = None;
    let mut depth = 0usize;

    for seg in scan_sql_segments(q) {
        if seg.kind != SegmentKind::Code {
            continue;
        }
        let mut i = seg.start;
        while i < seg.end {
            match bytes[i] {
                b'(' => {
                    depth += 1;
                    i += 1;
                }
                b')' => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                }
                _ if depth == 0 && i + 5 <= seg.end => {
                    let prev_ok =
                        i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                    let next_ok = i + 5 == bytes.len()
                        || !(bytes[i + 5].is_ascii_alphanumeric() || bytes[i + 5] == b'_');
                    if prev_ok && next_ok && q[i..i + 5].eq_ignore_ascii_case("UNION") {
                        parts.push((q[branch_start..i].trim(), pending_op));
                        let mut j = i + 5;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        let is_all = j + 3 <= bytes.len()
                            && q[j..j + 3].eq_ignore_ascii_case("ALL")
                            && (j + 3 == bytes.len()
                                || !(bytes[j + 3].is_ascii_alphanumeric() || bytes[j + 3] == b'_'));
                        if is_all {
                            pending_op = Some(true);
                            branch_start = j + 3;
                            i = (j + 3).min(seg.end);
                        } else {
                            pending_op = Some(false);
                            branch_start = i + 5;
                            i += 5;
                        }
                        continue;
                    }
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            }
        }
    }
    parts.push((q[branch_start..].trim(), pending_op));
    parts
}

fn peel_union_outer_tail(branch: &str) -> (&str, Option<String>) {
    let trimmed = branch.trim();
    if trimmed.starts_with('(') {
        return (trimmed, None);
    }
    let from_pos = find_top_level_kw(trimmed, "FROM").unwrap_or(0);
    let after_from = &trimmed[from_pos..];
    let mut cut: Option<usize> = None;
    for kw in ["ORDER", "LIMIT", "OFFSET"] {
        if let Some(rel) = find_top_level_kw(after_from, kw) {
            if kw == "ORDER" {
                let tail = after_from.get(rel + 5..).unwrap_or("").trim_start();
                if !tail.get(..2).is_some_and(|w| w.eq_ignore_ascii_case("BY")) {
                    continue;
                }
            }
            let abs = from_pos + rel;
            cut = Some(cut.map_or(abs, |c| c.min(abs)));
        }
    }
    match cut {
        Some(pos) => {
            let tail = rewrite_mysql_limit_comma(trimmed[pos..].trim());
            (trimmed[..pos].trim(), Some(tail))
        }
        None => (trimmed, None),
    }
}

fn translate_select_or_union(q: &str, depth: usize) -> Option<String> {
    if depth > 16 || q.len() > MAX_SQL_BYTES || hpql_core::budget::check_interrupt().is_err() {
        return None;
    }
    let trimmed = q.trim();
    let parts = split_top_level_unions(trimmed);
    if parts.len() <= 1 {
        return translate_select(trimmed);
    }
    let mut out = String::new();
    let mut outer_tail: Option<String> = None;
    let last_idx = parts.len() - 1;
    for (idx, (raw_branch, op_before)) in parts.into_iter().enumerate() {
        if hpql_core::budget::check_interrupt().is_err() {
            return None;
        }
        if let Some(is_all) = op_before {
            out.push_str(if is_all { " UNION ALL " } else { " UNION " });
        }
        let branch_sql = if idx == last_idx {
            let (head, tail) = peel_union_outer_tail(raw_branch);
            outer_tail = tail;
            head
        } else {
            raw_branch
        };
        let hpql_branch = if let Some(inner_rest) = branch_sql.strip_prefix('(')
            && let Some((inner, after)) = extract_balanced_parens(inner_rest)
            && after.trim().is_empty()
        {
            let trimmed_inner = inner.trim();
            let translated = if trimmed_inner
                .get(..4)
                .is_some_and(|w| w.eq_ignore_ascii_case("GET "))
            {
                trimmed_inner.trim_end_matches(';').to_owned()
            } else {
                translate_select_or_union(trimmed_inner, depth + 1)?
                    .trim_end_matches(';')
                    .to_owned()
            };
            format!("({translated})")
        } else if branch_sql
            .get(..4)
            .is_some_and(|w| w.eq_ignore_ascii_case("GET "))
        {
            branch_sql.trim_end_matches(';').to_owned()
        } else {
            translate_select(branch_sql)?
                .trim_end_matches(';')
                .to_owned()
        };
        out.push_str(&hpql_branch);
        if out.len() > MAX_SQL_BYTES {
            return None;
        }
    }
    if let Some(tail) = outer_tail {
        out.push(' ');
        out.push_str(&tail);
    }
    out.push(';');
    Some(out)
}

fn translate_with(q: &str, depth: usize) -> Option<String> {
    if depth > 16 || q.len() > MAX_SQL_BYTES || hpql_core::budget::check_interrupt().is_err() {
        return None;
    }
    let mut rest = strip_kw_prefix(q.trim(), "WITH")?;
    let recursive = if let Some(after_rec) = strip_kw_prefix(rest, "RECURSIVE") {
        rest = after_rec;
        true
    } else {
        false
    };

    let mut out = String::from(if recursive {
        "WITH RECURSIVE "
    } else {
        "WITH "
    });
    let mut first = true;
    let mut cte_count = 0usize;
    loop {
        if hpql_core::budget::check_interrupt().is_err() {
            return None;
        }
        cte_count += 1;
        if cte_count > 128 {
            return None;
        }
        if !first {
            out.push_str(", ");
        }
        first = false;
        let (cte_name, after_name) = next_ident_token(rest)?;
        out.push_str(&cte_name);
        rest = after_name.trim_start();
        if let Some(after_open) = rest.strip_prefix('(') {
            let (cols, after_close) = extract_balanced_parens(after_open)?;
            out.push('(');
            out.push_str(cols.trim());
            out.push(')');
            rest = after_close.trim_start();
        }
        rest = strip_kw_prefix(rest, "AS")?;
        let after_open = rest.strip_prefix('(')?;
        let (body, after_close) = extract_balanced_parens(after_open)?;
        let body_trimmed = body.trim();
        let body_hpql = if body_trimmed
            .get(..4)
            .is_some_and(|w| w.eq_ignore_ascii_case("GET "))
            || body_trimmed
                .get(..5)
                .is_some_and(|w| w.eq_ignore_ascii_case("WITH "))
        {
            body_trimmed.trim_end_matches(';').to_owned()
        } else {
            translate_select_or_union(body_trimmed, depth + 1)?
                .trim_end_matches(';')
                .to_owned()
        };
        out.push_str(" AS (");
        out.push_str(&body_hpql);
        out.push(')');
        if out.len() > MAX_SQL_BYTES {
            return None;
        }
        rest = after_close.trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
        } else {
            break;
        }
    }

    let main_hpql = if rest
        .get(..4)
        .is_some_and(|w| w.eq_ignore_ascii_case("GET "))
    {
        format!("{};", rest.trim_end_matches(';'))
    } else {
        translate_select_or_union(rest, depth + 1)?
    };
    out.push(' ');
    out.push_str(&main_hpql);
    Some(out)
}

fn translate_select(q: &str) -> Option<String> {
    let after_select = q.get(6..)?.trim();
    // SQL_NO_CACHE only controls the MariaDB result cache.
    let after_select = match after_select.split_once(char::is_whitespace) {
        Some((word, rest)) if word.eq_ignore_ascii_case("SQL_NO_CACHE") => rest.trim_start(),
        _ => after_select,
    };
    let (distinct, after_distinct) = if after_select
        .get(..9)
        .is_some_and(|s| s.eq_ignore_ascii_case("DISTINCT "))
    {
        (true, after_select.get(9..)?.trim())
    } else {
        (false, after_select)
    };

    let from_pos = find_top_level_kw(after_distinct, "FROM")?;
    let raw_cols = after_distinct[..from_pos].trim();
    let raw_rest = after_distinct.get(from_pos + 4..)?.trim();

    let cols = normalize_select_cols(raw_cols);
    let rest = normalize_from_rest(raw_rest);
    let (rest, cols) = strip_self_table_qualifier(&rest, &cols);

    if distinct {
        Some(format!("GET DISTINCT {rest} SELECT {cols};"))
    } else {
        Some(format!("GET {rest} SELECT {cols};"))
    }
}

fn normalize_select_cols(cols: &str) -> String {
    // Replace MySQL `COUNT(1)` -> `COUNT(*)` cleanly outside quotes/comments.
    let normalized = replace_case_insensitive_code(cols, "COUNT(1)", "COUNT(*)");
    // SQL division of two integer metrics retains the fractional part.
    if !normalized.contains('/') {
        return normalized;
    }
    let mut out = String::new();
    for segment in scan_sql_segments(&normalized) {
        let part = &normalized[segment.start..segment.end];
        if segment.kind == SegmentKind::Code {
            out.push_str(&part.replace('/', " FDIV "));
        } else {
            out.push_str(part);
        }
    }
    out
}

fn normalize_from_rest(rest: &str) -> String {
    // Normalize `LEFT OUTER JOIN` -> `LEFT JOIN`,
    // implicit comma-joins `tbl1, tbl2` -> `tbl1 INNER JOIN tbl2 ON true`,
    // and MySQL `LIMIT offset, count` -> `LIMIT count OFFSET offset`.
    let mut s = replace_case_insensitive_code(rest, "LEFT OUTER JOIN", "LEFT JOIN");
    if let Some(unhinted) = without_index_hint(&s) {
        s = unhinted;
    }
    if let Some(expanded) = rewrite_using(&s) {
        s = expanded;
    }
    if !s.starts_with('(') {
        s = rewrite_implicit_comma_join(&s);
    }
    s = rewrite_mysql_limit_comma(&s);
    reduce_right_join(&s).unwrap_or(s)
}

/// A mandatory comparison on the left input discards every unmatched
/// right-hand row. Keep the original table order and indexed lookups.
fn reduce_right_join(rest: &str) -> Option<String> {
    use hpql_lang::ast::{BinOp, Expr};

    fn rejects_null(expr: &Expr, lhs: &str) -> bool {
        let Expr::Binary { left, op, right } = expr else {
            return false;
        };
        match op {
            BinOp::And => rejects_null(left, lhs) || rejects_null(right, lhs),
            BinOp::Eq | BinOp::NotEq | BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq => {
                matches!(left.as_ref(), Expr::Col(col) if col.qualifier.as_deref() == Some(lhs))
            }
            _ => false,
        }
    }

    let right = find_top_level_kw(rest, "RIGHT")?;
    let join = find_top_level_kw(rest, "JOIN")?;
    if !rest.get(right + 5..join)?.trim().is_empty() {
        return None;
    }
    let candidate = format!("{}INNER {}", &rest[..right], &rest[join..]);
    let hpql_lang::Statement::Get(q) =
        hpql_lang::parse_statement(&format!("GET {candidate} SELECT *;")).ok()?
    else {
        return None;
    };
    let lhs = q.alias.as_deref().unwrap_or(&q.table);
    if q.joins
        .iter()
        .any(|j| j.alias.as_deref().unwrap_or(&j.table) == lhs)
    {
        return None;
    }
    rejects_null(q.filter.as_ref()?, lhs).then_some(candidate)
}

/// Index hints only affect `MySQL`'s planner. HPQL chooses its own index.
fn without_index_hint(rest: &str) -> Option<String> {
    let (_, suffix) = next_ident_token(rest)?;
    let hint = suffix.trim_start();
    let (kind, tail) = hint.split_once(char::is_whitespace)?;
    if !["FORCE", "USE", "IGNORE"]
        .iter()
        .any(|k| kind.eq_ignore_ascii_case(k))
    {
        return None;
    }
    let (keyword, body) = tail.split_once('(')?;
    if !keyword.trim().eq_ignore_ascii_case("INDEX") && !keyword.trim().eq_ignore_ascii_case("KEY")
    {
        return None;
    }
    let (keys, after) = extract_balanced_parens(body)?;
    for key in split_top_level_csv(keys) {
        parse_single_ident(key)?;
    }
    Some(format!(
        "{} {}",
        rest[..rest.len() - suffix.len()].trim_end(),
        after.trim_start()
    ))
}

/// Expand a two-table USING clause without guessing the provenance of a
/// merged column in a chain of joins.
fn rewrite_using(rest: &str) -> Option<String> {
    fn qualifier(raw: &str) -> Option<String> {
        let words: Vec<_> = raw.split_whitespace().collect();
        match words.as_slice() {
            [name] | [_, name] => parse_single_ident(name),
            [_, kw, name] if kw.eq_ignore_ascii_case("AS") => parse_single_ident(name),
            _ => None,
        }
    }
    let using = find_top_level_kw(rest, "USING")?;
    let join = find_top_level_kw(&rest[..using], "JOIN")?;
    let mut lhs = rest[..join].trim_end();
    if let Some((table, word)) = lhs.rsplit_once(char::is_whitespace)
        && (word.eq_ignore_ascii_case("INNER") || word.eq_ignore_ascii_case("LEFT"))
    {
        lhs = table;
    }
    let left = qualifier(lhs)?;
    let right = qualifier(&rest[join + 4..using])?;
    let (keys, tail) = extract_balanced_parens(rest[using + 5..].trim_start().strip_prefix('(')?)?;
    let mut conditions = Vec::new();
    for key in split_top_level_csv(keys) {
        let col = parse_single_ident(key)?;
        conditions.push(format!("`{left}`.`{col}` = `{right}`.`{col}`"));
        if conditions.len() > 64 {
            return None;
        }
    }
    Some(format!(
        "{}ON {}{tail}",
        &rest[..using],
        conditions.join(" AND ")
    ))
}

/// Rewrites `FROM tbl1, tbl2 WHERE ...` into `tbl1 INNER JOIN tbl2 ON true WHERE ...`.
fn rewrite_implicit_comma_join(rest: &str) -> String {
    let stop = ["WHERE", "ORDER", "GROUP", "LIMIT", "INNER", "LEFT", "JOIN"]
        .iter()
        .filter_map(|kw| find_top_level_kw(rest, kw))
        .min()
        .unwrap_or(rest.len());
    let from_part = rest[..stop].trim();
    if unquoted_positions(from_part, ',').is_empty() {
        return rest.to_owned();
    }
    let tables: Vec<&str> = split_top_level_csv(from_part)
        .into_iter()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if tables.len() < 2 {
        return rest.to_owned();
    }
    let mut joined = tables[0].to_owned();
    for t in &tables[1..] {
        let _ = write!(joined, " INNER JOIN {t} ON true");
    }
    let tail = rest[stop..].trim();
    if tail.is_empty() {
        joined
    } else {
        format!("{joined} {tail}")
    }
}

/// Rewrites `LIMIT <offset>, <count>` into `LIMIT <count> OFFSET <offset>`.
fn rewrite_mysql_limit_comma(s: &str) -> String {
    let Some(pos) = find_top_level_kw(s, "LIMIT") else {
        return s.to_owned();
    };
    let before = &s[..pos];
    let after = s.get(pos + 5..).unwrap_or("").trim();
    let tail_split = find_top_level_kw(after, "FOR").unwrap_or(after.len());
    let limit_part = after[..tail_split].trim();
    let trailing = after[tail_split..].trim();

    if let Some((offset_expr, count_expr)) = limit_part.split_once(',') {
        let mut out = format!(
            "{}LIMIT {} OFFSET {}",
            before,
            count_expr.trim(),
            offset_expr.trim()
        );
        if !trailing.is_empty() {
            out.push(' ');
            out.push_str(trailing);
        }
        out
    } else {
        s.to_owned()
    }
}

/// For simple single-table SELECTs (no JOINs, no correlated subqueries), strips redundant
/// `` `table`. `` / `table.` prefixes outside string literals, comments, and longer identifiers.
fn strip_self_table_qualifier(rest: &str, cols: &str) -> (String, String) {
    if contains_top_level_kw(rest, "JOIN")
        || has_code_substring(rest, "(GET ")
        || has_code_substring(cols, ".*")
    {
        return (rest.to_owned(), cols.to_owned());
    }
    let Some((raw_tbl, _)) = next_ident_token(rest) else {
        return (rest.to_owned(), cols.to_owned());
    };
    if raw_tbl.is_empty() {
        return (rest.to_owned(), cols.to_owned());
    }
    let new_rest = strip_table_qualifier(rest, &raw_tbl, true);
    let new_cols = strip_table_qualifier(cols, &raw_tbl, true);
    (new_rest, new_cols)
}

fn strip_table_qualifier(sql: &str, raw_tbl: &str, strip_unquoted: bool) -> String {
    let segs = scan_sql_segments(sql);
    let mut out = String::with_capacity(sql.len());
    let mut skip_leading_dot = false;

    for (idx, seg) in segs.iter().enumerate() {
        match seg.kind {
            SegmentKind::BacktickIdent => {
                skip_leading_dot = false;
                let inner = sql
                    .get(seg.start + 1..seg.end.saturating_sub(1))
                    .unwrap_or("");
                let followed_by_dot = segs.get(idx + 1).is_some_and(|next| {
                    next.kind == SegmentKind::Code && sql[next.start..next.end].starts_with('.')
                });
                let followed_by_star = segs.get(idx + 1).is_some_and(|next| {
                    let tail = &sql[next.start..next.end];
                    tail.starts_with(".*")
                });
                if inner == raw_tbl && followed_by_dot && !followed_by_star && !out.ends_with('.') {
                    skip_leading_dot = true;
                } else {
                    out.push_str(&sql[seg.start..seg.end]);
                }
            }
            SegmentKind::Code => {
                let mut slice = &sql[seg.start..seg.end];
                if skip_leading_dot {
                    slice = slice.strip_prefix('.').unwrap_or(slice);
                    skip_leading_dot = false;
                }
                if strip_unquoted && !raw_tbl.is_empty() {
                    let next_starts_with_star = segs
                        .get(idx + 1)
                        .is_some_and(|n| sql[n.start..n.end].starts_with('*'));
                    append_code_without_unquoted_qualifier(
                        &mut out,
                        slice,
                        raw_tbl,
                        next_starts_with_star,
                    );
                } else {
                    out.push_str(slice);
                }
            }
            SegmentKind::SingleQuoted | SegmentKind::DoubleQuoted | SegmentKind::Comment => {
                skip_leading_dot = false;
                out.push_str(&sql[seg.start..seg.end]);
            }
        }
    }
    out
}

fn append_code_without_unquoted_qualifier(
    out: &mut String,
    slice: &str,
    raw_tbl: &str,
    next_starts_with_star: bool,
) {
    let needle = format!("{raw_tbl}.");
    let mut cursor = 0;
    while let Some(rel) = slice[cursor..].find(&needle) {
        let abs = cursor + rel;
        let prev_byte = if abs > 0 {
            slice.as_bytes().get(abs - 1).copied()
        } else {
            out.as_bytes().last().copied()
        };
        let prev_ok = prev_byte
            .is_none_or(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'`')));
        let after_dot = abs + needle.len();
        let next_is_star = slice
            .as_bytes()
            .get(after_dot)
            .map_or(next_starts_with_star, |&b| b == b'*');
        if prev_ok && !next_is_star {
            out.push_str(&slice[cursor..abs]);
            cursor = after_dot;
        } else {
            let advance = abs + 1;
            let step = slice[abs..].chars().next().map_or(1, char::len_utf8);
            let next_pos = abs + step.max(advance - abs);
            out.push_str(&slice[cursor..next_pos]);
            cursor = next_pos;
        }
    }
    out.push_str(&slice[cursor..]);
}

fn translate_insert(q: &str) -> Option<String> {
    let into_pos = find_top_level_kw(q, "INTO")?;
    let prefix = q[..into_pos].trim();
    let ignore = prefix.eq_ignore_ascii_case("INSERT IGNORE");
    if !ignore && !prefix.eq_ignore_ascii_case("INSERT") {
        return None;
    }
    let after_into = q.get(into_pos + 4..)?.trim();
    let open_cols = *unquoted_positions(after_into, '(').first()?;
    let table = after_into[..open_cols].trim();
    let (cols_body, after_cols) = extract_balanced_parens(after_into.get(open_cols + 1..)?)?;
    let tail = after_cols.trim_start();
    if !ignore && find_top_level_kw(tail, "SELECT") == Some(0) {
        parse_single_ident(table)?;
        for col in split_top_level_csv(cols_body) {
            parse_single_ident(col)?;
        }
        let source = translate_select(tail)?;
        return Some(format!("PUT {table} ({cols_body}) FROM {source}"));
    }
    let vals_pos = find_top_level_kw(after_cols, "VALUES")?;
    if !after_cols[..vals_pos].trim().is_empty() {
        return None;
    }
    let values_tail = after_cols.get(vals_pos + 6..)?.trim();

    let cols: Vec<&str> = split_top_level_csv(cols_body)
        .into_iter()
        .map(str::trim)
        .collect();

    // Parse one or more `(...)` value tuples for multi-row INSERTs.
    let mut tuples = Vec::new();
    let mut rem = values_tail;
    loop {
        let (tuple_body, rest) = extract_balanced_parens(rem.strip_prefix('(')?)?;
        tuples.push(tuple_body);
        rem = rest.trim();
        let Some(next) = rem.strip_prefix(',') else {
            break;
        };
        rem = next.trim_start();
    }

    // Keep the insert and increment in the same engine statement. A separate
    // existence check would race concurrent issue number allocations.
    let mut conflict = String::new();
    if !rem.is_empty() {
        for keyword in ["ON", "DUPLICATE", "KEY", "UPDATE"] {
            let (word, rest) = rem.split_once(char::is_whitespace)?;
            if !word.eq_ignore_ascii_case(keyword) {
                return None;
            }
            rem = rest.trim_start();
        }
        for assignment in split_top_level_csv(rem) {
            let (lhs, rhs) = assignment.split_once('=')?;
            if lhs.trim().is_empty() || rhs.trim().is_empty() {
                return None;
            }
            if let Some(pos) = find_top_level_kw(rhs, "VALUES") {
                let (name, tail) =
                    extract_balanced_parens(rhs[pos + 6..].trim_start().strip_prefix('(')?)?;
                let name = parse_single_ident(name)?;
                if !rhs[..pos].trim().is_empty()
                    || !tail.trim().is_empty()
                    || !cols.iter().any(|col| col.trim_matches('`') == name)
                {
                    return None;
                }
            }
        }
        conflict = format!(" ON CONFLICT UPDATE {{ {rem} }}");
    } else if ignore {
        conflict = " ON CONFLICT NOTHING".into();
    }

    if cols_body.len().saturating_mul(tuples.len()) > MAX_SQL_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(tuples.len());
    for tuple in tuples {
        let vals: Vec<&str> = split_top_level_csv(tuple)
            .into_iter()
            .map(str::trim)
            .collect();
        if vals.len() != cols.len() {
            return None;
        }
        let pairs: Vec<String> = cols
            .iter()
            .zip(vals.iter())
            .map(|(c, v)| format!("{c}: {v}"))
            .collect();
        out.push(format!("{{ {} }}", pairs.join(", ")));
    }
    Some(format!("PUT {table} {}{conflict};", out.join(", ")))
}

/// HPQL string equality already compares the exact bytes. Retain the single
/// conditional UPDATE used by session handlers for concurrent writes.
fn binary_equality(filter: &str) -> Option<String> {
    use hpql_lang::TokenKind::{Eq, Ident, LParen, Param, QuotedIdent, RParen, StringLit};

    if !filter
        .as_bytes()
        .windows(4)
        .any(|s| s.eq_ignore_ascii_case(b"cast"))
    {
        return None;
    }
    let tokens = hpql_lang::tokenize(filter).ok()?;
    let mut out = String::new();
    let mut copied = 0;
    for window in tokens.windows(8) {
        if matches!(&window[0].kind, Ident(s) if s.eq_ignore_ascii_case("CAST"))
            && window[1].kind == LParen
            && matches!(window[2].kind, Ident(_) | QuotedIdent(_))
            && matches!(&window[3].kind, Ident(s) if s.eq_ignore_ascii_case("AS"))
            && matches!(&window[4].kind, Ident(s) if s.eq_ignore_ascii_case("BINARY"))
            && window[5].kind == RParen
            && window[6].kind == Eq
            && matches!(window[7].kind, Param(_) | StringLit(_))
        {
            out.push_str(&filter[copied..window[0].span.start]);
            out.push_str(&filter[window[2].span.start..window[2].span.end]);
            copied = window[5].span.end;
        }
    }
    if copied == 0 {
        return None;
    }
    out.push_str(&filter[copied..]);
    Some(out)
}

fn translate_update(q: &str) -> Option<String> {
    let after_update = q.get(6..)?.trim();
    let set_pos = find_top_level_kw(after_update, "SET")?;
    let table = after_update[..set_pos].trim();
    let after_set = after_update.get(set_pos + 3..)?.trim();
    let raw_tbl = table.trim_matches('`');

    if let Some(where_pos) = find_top_level_kw(after_set, "WHERE") {
        let set_clause = strip_table_qualifier(after_set[..where_pos].trim(), raw_tbl, false);
        let where_clause =
            strip_table_qualifier(after_set.get(where_pos + 5..)?.trim(), raw_tbl, false);
        let where_clause = binary_equality(&where_clause).unwrap_or(where_clause);
        Some(format!(
            "UPDATE {table} WHERE {where_clause} SET {set_clause};"
        ))
    } else {
        let set_clause = strip_table_qualifier(after_set, raw_tbl, false);
        Some(format!("UPDATE {table} SCAN WHERE true SET {set_clause};"))
    }
}

fn translate_delete(q: &str) -> Option<String> {
    let from_pos = find_top_level_kw(q, "FROM")?;
    let after_from = q.get(from_pos + 4..)?.trim();
    if let Some(where_pos) = find_top_level_kw(after_from, "WHERE") {
        let table = after_from[..where_pos].trim();
        let raw_tbl = table.trim_matches('`');
        let where_clause =
            strip_table_qualifier(after_from.get(where_pos + 5..)?.trim(), raw_tbl, false);
        Some(format!("DELETE {table} WHERE {where_clause};"))
    } else {
        Some(format!("DELETE {after_from} SCAN WHERE true;"))
    }
}

/// Recursively rewrites any parenthesized `(SELECT ... FROM ...)` subquery anywhere in `q`
/// into `(GET ... SELECT ...)`, ignoring strings, backticks, and comments.
fn translate_inline_subqueries(q: &str, depth: usize, remaining: &mut usize) -> Option<String> {
    if depth > 16 || q.len() > MAX_SQL_BYTES {
        return None;
    }
    let mut current = q.to_owned();
    let mut scan_from = 0usize;
    loop {
        let mut found_open = None;
        for seg in scan_sql_segments(&current) {
            if seg.kind != SegmentKind::Code || seg.end <= scan_from {
                continue;
            }
            let start = seg.start.max(scan_from);
            for (rel, ch) in current[start..seg.end].char_indices() {
                let pos = start + rel;
                if ch == '('
                    && current
                        .get(pos + 1..)
                        .map(strip_leading_comments)
                        .is_some_and(|s| {
                            s.get(..6)
                                .is_some_and(|verb| verb.eq_ignore_ascii_case("SELECT"))
                                && s.as_bytes().get(6).is_some_and(|&b| {
                                    b.is_ascii_whitespace()
                                        || (b == b'/' && s.as_bytes().get(7) == Some(&b'*'))
                                        || (b == b'-' && s.as_bytes().get(7) == Some(&b'-'))
                                })
                        })
                {
                    found_open = Some(pos);
                    break;
                }
            }
            if found_open.is_some() {
                break;
            }
        }
        let Some(open_pos) = found_open else {
            break;
        };
        *remaining = remaining.checked_sub(1)?;
        if let Some((inner, after_close)) = extract_balanced_parens(current.get(open_pos + 1..)?) {
            let inner_recursed = translate_inline_subqueries(inner.trim(), depth + 1, remaining)?;
            if let Some(sub_hpql) = translate_select_or_union(&inner_recursed, depth + 1) {
                let sub = sub_hpql.trim_end_matches(';');
                if open_pos + sub.len() + 2 + after_close.len() > MAX_SQL_BYTES {
                    return None;
                }
                current = format!("{}({sub}){after_close}", &current[..open_pos]);
                scan_from = open_pos + sub.len() + 2;
                continue;
            }
        }
        scan_from = open_pos + 1;
    }
    Some(current)
}

fn translate_create_table(q: &str) -> SqlPlan {
    let Some(&open) = unquoted_positions(q, '(').first() else {
        return SqlPlan::Unsupported("malformed CREATE TABLE statement".to_owned());
    };
    let header = q[..open].trim();
    let header_upper = header.to_ascii_uppercase();
    let if_not_exists = header_upper.contains("IF NOT EXISTS");
    let Some(tbl) = header
        .split_whitespace()
        .last()
        .and_then(parse_single_ident)
    else {
        return SqlPlan::Unsupported("invalid table identifier in CREATE TABLE".to_owned());
    };
    let Some((body, _)) = q.get(open + 1..).and_then(extract_balanced_parens) else {
        return SqlPlan::Unsupported("unterminated CREATE TABLE column list".to_owned());
    };

    let mut pk_cols: Vec<String> = Vec::new();
    let mut cols = Vec::new();
    let mut indexes: Vec<(String, Vec<String>, bool)> = Vec::new();

    for raw in split_top_level_csv(body) {
        let item = strip_leading_comments(raw).trim();
        if item.is_empty() {
            continue;
        }
        if let Err(plan) = parse_create_table_item(item, &mut pk_cols, &mut cols, &mut indexes) {
            return plan;
        }
    }

    SqlPlan::Hpql(render_create_table_hpql(
        &tbl,
        if_not_exists,
        &pk_cols,
        &cols,
        &indexes,
    ))
}

fn parse_create_table_item<'a>(
    item: &'a str,
    pk_cols: &mut Vec<String>,
    cols: &mut Vec<(String, String, hpql_lang::mysql::ColumnOptions<'a>)>,
    indexes: &mut Vec<(String, Vec<String>, bool)>,
) -> Result<(), SqlPlan> {
    let u = item.to_ascii_uppercase();
    if u.starts_with("CONSTRAINT ") {
        let after_kw = item.get(11..).unwrap_or("").trim();
        let (constraint_name, rest) = match next_ident_token(after_kw) {
            Some((name, tail))
                if !matches!(
                    name.to_ascii_uppercase().as_str(),
                    "PRIMARY" | "UNIQUE" | "CHECK" | "FOREIGN"
                ) =>
            {
                (Some(name), strip_leading_comments(tail).trim())
            }
            _ => (None, after_kw),
        };
        let ru = rest.to_ascii_uppercase();
        if ru.starts_with("PRIMARY KEY") {
            *pk_cols = extract_validated_paren_cols(rest)?;
            return Ok(());
        }
        if ru.starts_with("UNIQUE") {
            let idx_cols = extract_validated_paren_cols(rest)?;
            let idx_name = extract_index_name(rest)
                .or_else(|| constraint_name.map(|n| n.replace('-', "_")))
                .unwrap_or_else(|| format!("uq_{}", idx_cols.join("_")));
            if validate_ident(&idx_name).is_none() {
                return Err(SqlPlan::Unsupported(
                    "invalid unique constraint identifier".to_owned(),
                ));
            }
            indexes.push((idx_name, idx_cols, true));
            return Ok(());
        }
        if ru.starts_with("CHECK") {
            return Err(SqlPlan::Unsupported(
                "CHECK constraints are not supported".to_owned(),
            ));
        }
        return Ok(());
    }
    if u.starts_with("PRIMARY KEY") {
        *pk_cols = extract_validated_paren_cols(item)?;
        return Ok(());
    }
    if u.starts_with("UNIQUE KEY")
        || u.starts_with("UNIQUE INDEX")
        || u.starts_with("UNIQUE ")
        || u.starts_with("UNIQUE(")
    {
        let idx_cols = extract_validated_paren_cols(item)?;
        let idx_name =
            extract_index_name(item).unwrap_or_else(|| format!("uq_{}", idx_cols.join("_")));
        if validate_ident(&idx_name).is_none() {
            return Err(SqlPlan::Unsupported(
                "invalid unique index identifier".to_owned(),
            ));
        }
        indexes.push((idx_name, idx_cols, true));
        return Ok(());
    }
    if u.starts_with("KEY ") || u.starts_with("INDEX ") {
        let idx_cols = extract_validated_paren_cols(item)?;
        let idx_name =
            extract_index_name(item).unwrap_or_else(|| format!("idx_{}", idx_cols.join("_")));
        if validate_ident(&idx_name).is_none() {
            return Err(SqlPlan::Unsupported("invalid index identifier".to_owned()));
        }
        indexes.push((idx_name, idx_cols, false));
        return Ok(());
    }
    if u.starts_with("CHECK ") || u.starts_with("CHECK(") {
        return Err(SqlPlan::Unsupported(
            "CHECK constraints are not supported".to_owned(),
        ));
    }
    if u.starts_with("FOREIGN KEY") || u.starts_with("FULLTEXT") || u.starts_with("SPATIAL") {
        return Ok(());
    }
    let mut parts = item.split_whitespace();
    let Some(cname) = parts.next().and_then(parse_single_ident) else {
        return Err(SqlPlan::Unsupported(
            "invalid column identifier in CREATE TABLE".to_owned(),
        ));
    };
    let Some(raw_ty) = parts.next().map(str::to_ascii_lowercase) else {
        return Err(SqlPlan::Unsupported(
            "missing column type in CREATE TABLE".to_owned(),
        ));
    };
    let Ok(options) = hpql_lang::mysql::column_options(item) else {
        return Err(SqlPlan::Unsupported(
            "unsupported column options in CREATE TABLE".to_owned(),
        ));
    };
    let hpql_ty = map_mysql_type(&raw_ty, options.unsigned);
    cols.push((cname, hpql_ty, options));
    Ok(())
}

fn render_create_table_hpql(
    tbl: &str,
    if_not_exists: bool,
    pk_cols: &[String],
    cols: &[(String, String, hpql_lang::mysql::ColumnOptions)],
    indexes: &[(String, Vec<String>, bool)],
) -> String {
    let is_composite_pk = pk_cols.len() > 1;
    let mut pk_emitted = false;
    let mut items = Vec::new();

    for (name, ty, options) in cols {
        let is_single_pk = !is_composite_pk
            && (options.primary_key || (!pk_emitted && pk_cols.first().is_some_and(|p| p == name)));
        let part_of_composite_pk = is_composite_pk && pk_cols.iter().any(|p| p == name);
        let null_mark = if !options.not_null && !is_single_pk && !part_of_composite_pk {
            "?"
        } else {
            ""
        };
        let mut line = format!("`{name}` {ty}{null_mark}");
        if is_single_pk {
            line.push_str(" PRIMARY KEY");
            pk_emitted = true;
        }
        if options.auto_increment && !is_composite_pk {
            line.push_str(" AUTO_INCREMENT");
        }
        if let Some(value) = &options.default {
            let _ = write!(line, " DEFAULT {value}");
        }
        if options.unique && !is_single_pk {
            line.push_str(" UNIQUE");
        }
        items.push(line);
    }

    if is_composite_pk {
        let qcols: Vec<String> = pk_cols.iter().map(|c| format!("`{c}`")).collect();
        items.push(format!("PRIMARY KEY ({})", qcols.join(", ")));
        pk_emitted = true;
    }

    if !pk_emitted {
        items.insert(0, "`_hpql_id` uuid7 PRIMARY KEY".to_owned());
    }

    for (idx_name, idx_cols, is_unique) in indexes {
        if idx_cols.is_empty() {
            continue;
        }
        let kw = if *is_unique { "UNIQUE" } else { "INDEX" };
        let qcols: Vec<String> = idx_cols.iter().map(|c| format!("`{c}`")).collect();
        items.push(format!("{kw} `{idx_name}` ({})", qcols.join(", ")));
    }

    let prefix = if if_not_exists {
        "TABLE IF NOT EXISTS"
    } else {
        "TABLE"
    };
    format!("{prefix} `{tbl}` {{ {} }};", items.join(", "))
}

fn translate_create_index(q: &str) -> SqlPlan {
    let upper = q.to_ascii_uppercase();
    let is_unique = upper.starts_with("CREATE UNIQUE");
    let Some(on_pos) = find_top_level_kw(q, "ON") else {
        return SqlPlan::Unsupported("malformed CREATE INDEX statement".to_owned());
    };
    let Some(raw_idx) = q[..on_pos]
        .split_whitespace()
        .last()
        .and_then(parse_single_ident)
    else {
        return SqlPlan::Unsupported("invalid index name in CREATE INDEX".to_owned());
    };
    let idx_name = raw_idx.replace('-', "_");
    if validate_ident(&idx_name).is_none() {
        return SqlPlan::Unsupported("invalid index name in CREATE INDEX".to_owned());
    }
    let after_on = q.get(on_pos + 2..).unwrap_or("").trim();
    let Some(&open) = unquoted_positions(after_on, '(').first() else {
        return SqlPlan::Unsupported("missing column list in CREATE INDEX".to_owned());
    };
    let Some(tbl) = parse_single_ident(&after_on[..open]) else {
        return SqlPlan::Unsupported("invalid table name in CREATE INDEX".to_owned());
    };
    let cols = match extract_validated_paren_cols(&after_on[open..]) {
        Ok(cols) if !cols.is_empty() => cols,
        Ok(_) => return SqlPlan::Unsupported("empty column list in CREATE INDEX".to_owned()),
        Err(plan) => return plan,
    };
    let qcols: Vec<String> = cols.iter().map(|c| format!("`{c}`")).collect();
    let kw = if is_unique { "UNIQUE" } else { "INDEX" };
    SqlPlan::Hpql(format!(
        "ALTER TABLE `{tbl}` ADD {kw} `{idx_name}` ({});",
        qcols.join(", ")
    ))
}

fn translate_drop_index(q: &str) -> SqlPlan {
    let Some(on_pos) = find_top_level_kw(q, "ON") else {
        return SqlPlan::Unsupported("malformed DROP INDEX statement".to_owned());
    };
    let Some(idx_name) = q.get(10..on_pos).and_then(parse_single_ident) else {
        return SqlPlan::Unsupported("invalid index name in DROP INDEX".to_owned());
    };
    let Some(tbl) = q
        .get(on_pos + 2..)
        .and_then(|s| s.split_whitespace().next())
        .and_then(parse_single_ident)
    else {
        return SqlPlan::Unsupported("invalid table name in DROP INDEX".to_owned());
    };
    if idx_name == "pk_composite" {
        return SqlPlan::OkNoOp;
    }
    SqlPlan::Hpql(format!("ALTER TABLE `{tbl}` DROP INDEX `{idx_name}`;"))
}

fn translate_alter_table(q: &str) -> SqlPlan {
    let after_alter = q.get(12..).unwrap_or("").trim();
    let mut parts = after_alter.splitn(2, char::is_whitespace);
    let Some(tbl) = parts.next().and_then(parse_single_ident) else {
        return SqlPlan::Unsupported("invalid table identifier in ALTER TABLE".to_owned());
    };
    let Some(rest) = parts.next().map(str::trim) else {
        return SqlPlan::Unsupported("missing action in ALTER TABLE".to_owned());
    };
    let u = rest.to_ascii_uppercase();

    if u.starts_with("ALTER ") {
        // Both dialects accept ALTER [COLUMN] name SET/DROP DEFAULT.
        return SqlPlan::Hpql(format!("{q};"));
    }

    // Fail closed on unsupported structural DDL alterations (renames, constraints, FKs).
    if u.starts_with("CHANGE ")
        || u.starts_with("ADD CONSTRAINT")
        || u.starts_with("DROP FOREIGN KEY")
        || u.starts_with("ADD FOREIGN KEY")
    {
        return SqlPlan::Unsupported(
            "unsupported ALTER TABLE structural alteration (CHANGE/CONSTRAINT/FOREIGN KEY)"
                .to_owned(),
        );
    }

    // XORM / Gitea emit `ALTER TABLE t MODIFY [COLUMN] c <type> [NULL|NOT NULL]` on startup
    // to reconcile MySQL display types. Accept pure type/nullability hints as no-ops while
    // failing closed if MODIFY tries to add constraints (UNIQUE / PRIMARY / FOREIGN / CHECK).
    if u.starts_with("MODIFY ") {
        let mut spec = rest.get(7..).unwrap_or("").trim();
        if spec
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("COLUMN "))
        {
            spec = spec.get(7..).unwrap_or("").trim();
        }
        let mut tokens = spec.splitn(2, char::is_whitespace);
        if tokens.next().and_then(parse_single_ident).is_none() {
            return SqlPlan::Unsupported(
                "invalid column identifier in ALTER TABLE MODIFY".to_owned(),
            );
        }
        let tail = tokens.next().unwrap_or("");
        if tail.trim().is_empty()
            || contains_top_level_kw(tail, "UNIQUE")
            || contains_top_level_kw(tail, "PRIMARY")
            || contains_top_level_kw(tail, "FOREIGN")
            || contains_top_level_kw(tail, "REFERENCES")
            || contains_top_level_kw(tail, "CHECK")
        {
            return SqlPlan::Unsupported("unsupported constraint in ALTER TABLE MODIFY".to_owned());
        }
        return SqlPlan::OkNoOp;
    }

    // MySQL table metadata/collation/engine/comment hints are safe no-ops on HPQL.
    if u.starts_with("CONVERT ")
        || u.starts_with("DEFAULT CHARACTER")
        || u.starts_with("DEFAULT CHARSET")
        || u.starts_with("DEFAULT COLLATE")
        || u.starts_with("CHARACTER ")
        || u.starts_with("CHARSET ")
        || u.starts_with("COLLATE ")
        || u.starts_with("ENGINE")
        || u.starts_with("COMMENT ")
        || u.starts_with("AUTO_INCREMENT")
    {
        return SqlPlan::OkNoOp;
    }

    if u.starts_with("ADD UNIQUE ")
        || u.starts_with("ADD UNIQUE(")
        || u.starts_with("ADD INDEX ")
        || u.starts_with("ADD KEY ")
    {
        return translate_alter_add_index(&tbl, rest, u.starts_with("ADD UNIQUE"));
    }

    if u.starts_with("ADD ") {
        return translate_alter_add_column(&tbl, rest);
    }

    if u.starts_with("DROP INDEX ") || u.starts_with("DROP KEY ") {
        let Some(idx_name) = rest.split_whitespace().nth(2).and_then(parse_single_ident) else {
            return SqlPlan::Unsupported("invalid index name in ALTER TABLE DROP INDEX".to_owned());
        };
        return SqlPlan::Hpql(format!("ALTER TABLE `{tbl}` DROP INDEX `{idx_name}`;"));
    }

    if u.starts_with("DROP ") {
        let mut col_rest = rest.get(5..).unwrap_or("").trim();
        if col_rest
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("COLUMN "))
        {
            col_rest = col_rest.get(7..).unwrap_or("").trim();
        }
        let Some(cname) = col_rest
            .split_whitespace()
            .next()
            .and_then(parse_single_ident)
        else {
            return SqlPlan::Unsupported(
                "invalid column name in ALTER TABLE DROP COLUMN".to_owned(),
            );
        };
        return SqlPlan::Hpql(format!("ALTER TABLE `{tbl}` DROP COLUMN `{cname}`;"));
    }

    SqlPlan::Unsupported("unsupported ALTER TABLE action".to_owned())
}

fn translate_alter_add_index(tbl: &str, rest: &str, is_unique: bool) -> SqlPlan {
    let cols = match extract_validated_paren_cols(rest) {
        Ok(cols) if !cols.is_empty() => cols,
        Ok(_) => return SqlPlan::Unsupported("empty index column list".to_owned()),
        Err(plan) => return plan,
    };
    let idx_name = extract_index_name(rest).unwrap_or_else(|| {
        let prefix = if is_unique { "uq" } else { "idx" };
        format!("{prefix}_{}", cols.join("_"))
    });
    if validate_ident(&idx_name).is_none() {
        return SqlPlan::Unsupported("invalid index name in ALTER TABLE".to_owned());
    }
    let kw = if is_unique { "UNIQUE" } else { "INDEX" };
    let qcols: Vec<String> = cols.iter().map(|c| format!("`{c}`")).collect();
    SqlPlan::Hpql(format!(
        "ALTER TABLE `{tbl}` ADD {kw} `{idx_name}` ({});",
        qcols.join(", ")
    ))
}

fn translate_alter_add_column(tbl: &str, rest: &str) -> SqlPlan {
    let mut col_spec = rest.get(4..).unwrap_or("").trim();
    if col_spec
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("COLUMN "))
    {
        col_spec = col_spec.get(7..).unwrap_or("").trim();
    }
    let mut tokens = col_spec.split_whitespace();
    let (Some(cname), Some(raw_ty)) = (tokens.next().and_then(parse_single_ident), tokens.next())
    else {
        return SqlPlan::Unsupported("invalid column definition in ALTER TABLE ADD".to_owned());
    };
    let Ok(options) = hpql_lang::mysql::column_options(col_spec) else {
        return SqlPlan::Unsupported("unsupported column options in ALTER TABLE ADD".to_owned());
    };
    // Additions without a default keep the historical nullable fallback.
    let mut ty = map_mysql_type(&raw_ty.to_ascii_lowercase(), options.unsigned);
    if !options.not_null || options.default.is_none() {
        ty.push('?');
    }
    if let Some(value) = options.default {
        let _ = write!(ty, " DEFAULT {value}");
    }
    SqlPlan::Hpql(format!("ALTER TABLE `{tbl}` ADD `{cname}` {ty};"))
}

fn map_mysql_type(raw: &str, unsigned: bool) -> String {
    if let Some(ty) = hpql_lang::mysql::precise_type(raw, unsigned) {
        return ty;
    }
    if raw.starts_with("tinyint(1)") || raw == "bool" || raw == "boolean" {
        "bool".to_owned()
    } else if raw.starts_with("bigint") {
        "i64".to_owned()
    } else if raw.starts_with("int")
        || raw.starts_with("smallint")
        || raw.starts_with("mediumint")
        || raw.starts_with("tinyint")
    {
        "i32".to_owned()
    } else if raw.starts_with("double") || raw.starts_with("float") {
        "f64".to_owned()
    } else if raw.starts_with("datetime") || raw.starts_with("timestamp") {
        "timestamp".to_owned()
    } else if raw == "date" {
        "date".to_owned()
    } else if raw.contains("blob") || raw.starts_with("varbinary") || raw.starts_with("binary") {
        "bytes".to_owned()
    } else {
        "str".to_owned()
    }
}

// --- Lexing / scanning helpers ---

fn strip_leading_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("/*") {
            if let Some(end) = rest.find("*/") {
                s = &rest[end + 2..];
                continue;
            }
            return "";
        }
        if let Some(rest) = s.strip_prefix("--") {
            if let Some(nl) = rest.find('\n') {
                s = &rest[nl + 1..];
                continue;
            }
            return "";
        }
        if let Some(rest) = s.strip_prefix('#') {
            if let Some(nl) = rest.find('\n') {
                s = &rest[nl + 1..];
                continue;
            }
            return "";
        }
        break;
    }
    s
}

fn trim_sql_statement(sql: &str) -> &str {
    let s = strip_leading_comments(sql).trim();
    if s.is_empty() {
        return "";
    }
    // Single-pass O(N) scan instead of rescanning from byte 0 per trailing comment/semicolon.
    let segs = scan_sql_segments(s);
    let mut end = s.len();
    for seg in segs.iter().rev() {
        if seg.start >= end {
            continue;
        }
        let seg_end = seg.end.min(end);
        match seg.kind {
            SegmentKind::Comment => {
                end = seg.start;
            }
            SegmentKind::Code => {
                let slice = &s[seg.start..seg_end];
                let trimmed = slice.trim_end_matches(|c: char| c.is_whitespace() || c == ';');
                if trimmed.is_empty() {
                    end = seg.start;
                } else {
                    end = seg.start + trimmed.len();
                    break;
                }
            }
            _ => {
                end = seg_end;
                break;
            }
        }
    }
    s[..end].trim_end()
}

fn next_ident_token(sql: &str) -> Option<(String, &str)> {
    let s = strip_leading_comments(sql);
    if let Some(rest) = s.strip_prefix('`') {
        let end = rest.find('`')?;
        let ident = &rest[..end];
        if ident.is_empty() {
            return None;
        }
        return Some((ident.to_owned(), &rest[end + 1..]));
    }
    let len = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if len == 0 {
        return None;
    }
    Some((s[..len].to_owned(), &s[len..]))
}

fn has_code_substring(sql: &str, needle: &str) -> bool {
    scan_sql_segments(sql)
        .into_iter()
        .filter(|seg| seg.kind == SegmentKind::Code)
        .any(|seg| sql[seg.start..seg.end].contains(needle))
}

fn contains_top_level_kw(s: &str, kw: &str) -> bool {
    find_top_level_kw(s, kw).is_some()
}

fn find_top_level_kw(s: &str, kw: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut depth = 0usize;

    for seg in scan_sql_segments(s) {
        if seg.kind != SegmentKind::Code {
            continue;
        }
        let mut i = seg.start;
        while i < seg.end {
            match bytes[i] {
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                _ if depth == 0 && i + kw_bytes.len() <= seg.end => {
                    let prev_ok = i == 0
                        || !(bytes[i - 1].is_ascii_alphanumeric()
                            || matches!(bytes[i - 1], b'_' | b'.'));
                    let next_ok = i + kw_bytes.len() == bytes.len()
                        || !(bytes[i + kw_bytes.len()].is_ascii_alphanumeric()
                            || bytes[i + kw_bytes.len()] == b'_');
                    if prev_ok
                        && next_ok
                        && bytes[i..i + kw_bytes.len()].eq_ignore_ascii_case(kw_bytes)
                    {
                        return Some(i);
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    None
}

fn extract_balanced_parens(after_open: &str) -> Option<(&str, &str)> {
    // Lazy single-pass scanner that stops immediately upon reaching depth == 0,
    // avoiding O(N^2) eager full-suffix segmentation across multi-row INSERT/WITH lists.
    let bytes = after_open.as_bytes();
    let mut depth = 1usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => {
                let quote = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        if bytes.get(i + 1) == Some(&quote) {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            b'`' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'`' {
                        if bytes.get(i + 1) == Some(&b'`') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            b'-' if bytes.get(i + 1) == Some(&b'-')
                && bytes
                    .get(i + 2)
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b'-') =>
            {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'#' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&after_open[..i], &after_open[i + 1..]));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_csv(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;

    for seg in scan_sql_segments(s) {
        if seg.kind != SegmentKind::Code {
            continue;
        }
        for (idx, &b) in bytes[seg.start..seg.end].iter().enumerate() {
            let pos = seg.start + idx;
            match b {
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    parts.push(&s[start..pos]);
                    start = pos + 1;
                }
                _ => {}
            }
        }
    }
    parts.push(&s[start..]);
    parts
}

fn extract_index_name(line: &str) -> Option<String> {
    let before_paren = line.split('(').next()?;
    let tokens: Vec<&str> = before_paren.split_whitespace().collect();
    let mut idx = tokens.len();
    // Skip trailing `USING BTREE` / `USING HASH` clauses before `(`.
    if idx >= 2 && tokens[idx - 2].eq_ignore_ascii_case("USING") {
        idx -= 2;
    }
    let raw = tokens.get(idx.checked_sub(1)?)?;
    let name = raw.trim_matches('`');
    if name.is_empty()
        || matches!(
            name.to_ascii_uppercase().as_str(),
            "UNIQUE" | "INDEX" | "KEY" | "ADD" | "CONSTRAINT" | "PRIMARY"
        )
    {
        None
    } else {
        Some(name.replace('-', "_"))
    }
}

fn extract_validated_paren_cols(line: &str) -> Result<Vec<String>, SqlPlan> {
    let Some(&open) = unquoted_positions(line, '(').first() else {
        return Ok(Vec::new());
    };
    let Some((inner, _)) = line.get(open + 1..).and_then(extract_balanced_parens) else {
        return Err(SqlPlan::Unsupported(
            "unterminated column list in index or constraint".to_owned(),
        ));
    };
    let mut cols = Vec::new();
    for raw in split_top_level_csv(inner) {
        let stripped = raw
            .split('(')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .next()
            .unwrap_or("");
        if stripped.is_empty() {
            continue;
        }
        let Some(col) = parse_single_ident(stripped) else {
            return Err(SqlPlan::Unsupported(
                "invalid column identifier in index or constraint".to_owned(),
            ));
        };
        cols.push(col);
    }
    Ok(cols)
}

fn extract_table_after_kw(sql: &str, kw: &str) -> Option<String> {
    let pos = find_top_level_kw(sql, kw)?;
    let tok = sql.get(pos + kw.len()..)?.split_whitespace().next()?;
    parse_single_ident(tok.trim_end_matches(';'))
}

fn extract_like_literal(sql: &str) -> Option<String> {
    let pos = find_top_level_kw(sql, "LIKE")?;
    let rest = sql.get(pos + 4..)?.trim();
    extract_first_quoted(rest)
}

fn extract_select_col_names(sql: &str) -> Vec<String> {
    let Some(after_sel) = sql.get(6..).map(str::trim) else {
        return Vec::new();
    };
    let Some(from_pos) = find_top_level_kw(after_sel, "FROM") else {
        return Vec::new();
    };
    let list = after_sel[..from_pos].trim();
    split_top_level_csv(list)
        .into_iter()
        .map(|item| {
            let t = item.trim();
            if let Some(as_pos) = find_top_level_kw(t, "AS") {
                t.get(as_pos + 2..)
                    .unwrap_or("")
                    .trim()
                    .trim_matches('`')
                    .to_owned()
            } else {
                t.rsplit('.')
                    .next()
                    .unwrap_or(t)
                    .trim()
                    .trim_matches('`')
                    .to_owned()
            }
        })
        .filter(|c| !c.is_empty())
        .collect()
}

fn extract_eq_literal(sql: &str, col_kw: &str) -> Option<String> {
    let where_pos = find_top_level_kw(sql, "WHERE")?;
    let where_sql = sql.get(where_pos + 5..)?;
    let segs = scan_sql_segments(where_sql);

    for (idx, seg) in segs.iter().enumerate() {
        let after_col = match seg.kind {
            SegmentKind::BacktickIdent => {
                let inner = where_sql
                    .get(seg.start + 1..seg.end.saturating_sub(1))
                    .unwrap_or("");
                if !inner.eq_ignore_ascii_case(col_kw) {
                    continue;
                }
                where_sql.get(seg.end..)?
            }
            SegmentKind::Code => {
                let slice = &where_sql[seg.start..seg.end];
                let Some(rel) = find_word_case_insensitive(slice, col_kw) else {
                    continue;
                };
                where_sql.get(seg.start + rel + col_kw.len()..)?
            }
            _ => continue,
        };
        let _ = idx;
        let rest = strip_leading_comments(after_col);
        let Some(after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        let rhs = strip_leading_comments(after_eq);
        if let Some(lit) = extract_first_quoted(rhs) {
            return Some(lit);
        }
    }
    None
}

fn find_word_case_insensitive(haystack: &str, word: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || wb.len() > hb.len() {
        return None;
    }
    for i in 0..=hb.len() - wb.len() {
        let prev_ok = i == 0 || !(hb[i - 1].is_ascii_alphanumeric() || hb[i - 1] == b'_');
        let next_ok = i + wb.len() == hb.len()
            || !(hb[i + wb.len()].is_ascii_alphanumeric() || hb[i + wb.len()] == b'_');
        if prev_ok && next_ok && hb[i..i + wb.len()].eq_ignore_ascii_case(wb) {
            return Some(i);
        }
    }
    None
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let rest = s.strip_prefix('\'')?;
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(escaped) = chars.next() {
                out.push(escaped);
            }
        } else if ch == '\'' {
            if chars.peek() == Some(&'\'') {
                chars.next();
                out.push('\'');
            } else {
                return Some(out);
            }
        } else {
            out.push(ch);
        }
    }
    None
}

fn replace_case_insensitive_code(haystack: &str, needle: &str, replacement: &str) -> String {
    let n_upper = needle.to_ascii_uppercase();
    let mut out = String::with_capacity(haystack.len());
    for seg in scan_sql_segments(haystack) {
        let slice = &haystack[seg.start..seg.end];
        if seg.kind != SegmentKind::Code {
            out.push_str(slice);
            continue;
        }
        let h_upper = slice.to_ascii_uppercase();
        let mut cursor = 0;
        while let Some(pos) = h_upper[cursor..].find(&n_upper) {
            let abs = cursor + pos;
            let prev_ok = abs == 0
                || !(slice.as_bytes()[abs - 1].is_ascii_alphanumeric()
                    || slice.as_bytes()[abs - 1] == b'_');
            let end = abs + needle.len();
            let next_ok = end == slice.len()
                || !(slice.as_bytes()[end].is_ascii_alphanumeric()
                    || slice.as_bytes()[end] == b'_');
            if prev_ok && next_ok {
                out.push_str(&slice[cursor..abs]);
                out.push_str(replacement);
                cursor = end;
            } else {
                let step = slice[abs..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&slice[cursor..abs + step]);
                cursor = abs + step;
            }
        }
        out.push_str(&slice[cursor..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_preserve_utf8_and_quoted_question_marks() {
        let sql = "INSERT INTO `blå?` (txt, n) VALUES ('Grüße? 🌍', ?), ('a''?b', ?)";
        assert_eq!(count_placeholders(sql), 2);
        assert_eq!(
            replace_placeholders(sql),
            "INSERT INTO `blå?` (txt, n) VALUES ('Grüße? 🌍', $p1), ('a''?b', $p2)"
        );
    }

    #[test]
    fn scanner_handles_comments_double_quotes_and_utf8_escapes() {
        let sql = "/* ? */ /* don't */ SELECT \"?\", ?, -- ?\n ?, '\\€'";
        assert_eq!(count_placeholders(sql), 2);
        assert_eq!(
            replace_placeholders(sql),
            "/* ? */ /* don't */ SELECT \"?\", $p1, -- ?\n $p2, '\\€'"
        );
    }

    #[test]
    fn rejects_unquoted_dollar_params_and_multi_statements() {
        assert!(matches!(
            plan_sql("SELECT * FROM users WHERE id = $p1"),
            SqlPlan::Unsupported(_)
        ));
        assert!(matches!(
            plan_sql("SELECT * FROM users WHERE id = 1; DROP TABLE users"),
            SqlPlan::Unsupported(_)
        ));
        // Dollar signs and semicolons inside string literals remain allowed.
        assert_eq!(
            plan_sql("SELECT * FROM users WHERE note = '$p1;ok'"),
            SqlPlan::Hpql("GET users WHERE note = '$p1;ok' SELECT *;".to_owned())
        );
    }

    #[test]
    fn unsupported_transaction_and_locking_controls_are_rejected() {
        for sql in [
            "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
            "SET SESSION TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            "SET TRANSACTION READ WRITE",
        ] {
            assert_eq!(plan_sql(sql), SqlPlan::OkNoOp, "{sql}");
        }
        for sql in [
            "SET autocommit=0",
            "SET GLOBAL TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            "SET TRANSACTION READ ONLY",
            "SET SESSION TRANSACTION READ ONLY",
            "ROLLBACK AND CHAIN",
            "START TRANSACTION READ ONLY",
        ] {
            assert_eq!(plan_sql(sql), SqlPlan::UnsupportedTransaction, "{sql}");
        }
        assert_eq!(
            plan_sql("SAVEPOINT sp1"),
            SqlPlan::Hpql("SAVEPOINT `sp1`;".to_owned())
        );
        assert_eq!(
            plan_sql("RELEASE SAVEPOINT `sp1`"),
            SqlPlan::Hpql("RELEASE SAVEPOINT `sp1`;".to_owned())
        );
        assert_eq!(
            plan_sql("RELEASE sp1"),
            SqlPlan::Hpql("RELEASE SAVEPOINT `sp1`;".to_owned())
        );
        assert_eq!(
            plan_sql("ROLLBACK TO SAVEPOINT x"),
            SqlPlan::Hpql("ROLLBACK TO SAVEPOINT `x`;".to_owned())
        );
        assert_eq!(
            plan_sql("ROLLBACK WORK TO x"),
            SqlPlan::Hpql("ROLLBACK TO SAVEPOINT `x`;".to_owned())
        );
        assert_eq!(
            plan_sql("ALTER TABLE `oauth2_application` MODIFY COLUMN `redirect_uris` TEXT NULL"),
            SqlPlan::OkNoOp
        );
        for sql in [
            "LOCK TABLES users WRITE",
            "UNLOCK TABLES",
            "ALTER TABLE users MODIFY COLUMN email VARCHAR(100) UNIQUE",
            "ALTER TABLE users CHANGE name full_name VARCHAR(100)",
            "ALTER TABLE users ADD CONSTRAINT uq UNIQUE (email)",
            "ALTER TABLE users DROP FOREIGN KEY fk_org",
            "CREATE TABLE t (id BIGINT PRIMARY KEY, age INT, CHECK (age >= 0))",
        ] {
            assert!(matches!(plan_sql(sql), SqlPlan::Unsupported(_)), "{sql}");
        }
    }

    #[test]
    fn translates_union_with_recursive_and_window_functions() {
        assert_eq!(
            plan_sql(
                "SELECT id, val FROM a WHERE org_id = ? UNION ALL SELECT id, val FROM b WHERE org_id = ? ORDER BY val DESC LIMIT 5 OFFSET 1"
            ),
            SqlPlan::Hpql(
                "GET a WHERE org_id = $p1 SELECT id, val UNION ALL GET b WHERE org_id = $p2 SELECT id, val ORDER BY val DESC LIMIT 5 OFFSET 1;".to_owned()
            )
        );
        assert_eq!(
            plan_sql(
                "WITH active AS (SELECT id, org_id FROM items WHERE status = ?) SELECT id FROM active ORDER BY id ASC"
            ),
            SqlPlan::Hpql(
                "WITH active AS (GET items WHERE status = $p1 SELECT id, org_id) GET active ORDER BY id ASC SELECT id;".to_owned()
            )
        );
        assert_eq!(
            plan_sql(
                "WITH RECURSIVE tree(id, parent_id) AS (SELECT id, parent_id FROM nodes WHERE id = ? UNION ALL SELECT n.id, n.parent_id FROM tree t INNER JOIN nodes n ON n.parent_id = t.id) SELECT id, parent_id FROM tree ORDER BY id ASC"
            ),
            SqlPlan::Hpql(
                "WITH RECURSIVE tree(id, parent_id) AS (GET nodes WHERE id = $p1 SELECT id, parent_id UNION ALL GET tree t INNER JOIN nodes n ON n.parent_id = t.id SELECT n.id, n.parent_id) GET tree ORDER BY id ASC SELECT id, parent_id;".to_owned()
            )
        );
        assert_eq!(
            plan_sql(
                "SELECT id, ROW_NUMBER() OVER (PARTITION BY org_id ORDER BY created_at DESC) AS rn FROM events WHERE org_id = ?"
            ),
            SqlPlan::Hpql(
                "GET events WHERE org_id = $p1 SELECT id, ROW_NUMBER() OVER (PARTITION BY org_id ORDER BY created_at DESC) AS rn;".to_owned()
            )
        );
    }

    #[test]
    fn translates_xorm_select_limit_comma_and_self_qualifier() {
        let sql = "SELECT `repository`.`id`, `repository`.`name` FROM `repository` WHERE `repository`.`owner_id` = ? ORDER BY `id` DESC LIMIT 10, 20";
        assert_eq!(
            plan_sql(sql),
            SqlPlan::Hpql("GET `repository` WHERE `owner_id` = $p1 ORDER BY `id` DESC LIMIT 20 OFFSET 10 SELECT `id`, `name`;".to_owned())
        );
    }

    #[test]
    fn qualifier_stripping_preserves_string_literals_and_prefix_identifiers() {
        let sel = "SELECT user.id, 'user.admin@x.com', super_user.tag FROM user WHERE user.email = 'user.admin@x.com' AND note = 'COUNT(1)'";
        assert_eq!(
            plan_sql(sel),
            SqlPlan::Hpql(
                "GET user WHERE email = 'user.admin@x.com' AND note = 'COUNT(1)' SELECT id, 'user.admin@x.com', super_user.tag;"
                    .to_owned()
            )
        );
        let upd = "UPDATE `user` SET `user`.`email` = '`user`.admin@x.com' WHERE `user`.`id` = ?";
        assert_eq!(
            plan_sql(upd),
            SqlPlan::Hpql(
                "UPDATE `user` WHERE `id` = $p1 SET `email` = '`user`.admin@x.com';".to_owned()
            )
        );
        let bare_upd = "UPDATE `user` SET active = 0";
        assert_eq!(
            plan_sql(bare_upd),
            SqlPlan::Hpql("UPDATE `user` SCAN WHERE true SET active = 0;".to_owned())
        );
        let bare_del = "DELETE FROM `user`";
        assert_eq!(
            plan_sql(bare_del),
            SqlPlan::Hpql("DELETE `user` SCAN WHERE true;".to_owned())
        );
    }

    #[test]
    fn information_schema_only_triggers_on_top_level_select_from() {
        assert_eq!(
            plan_sql("INSERT INTO logs (msg) VALUES ('INFORMATION_SCHEMA.TABLES')"),
            SqlPlan::Hpql("PUT logs { msg: 'INFORMATION_SCHEMA.TABLES' };".to_owned())
        );
        assert_eq!(
            plan_sql("SELECT 'INFORMATION_SCHEMA.COLUMNS' FROM logs"),
            SqlPlan::Hpql("GET logs SELECT 'INFORMATION_SCHEMA.COLUMNS';".to_owned())
        );
        assert_eq!(
            plan_sql(
                "SELECT `COLUMN_NAME` FROM `INFORMATION_SCHEMA`.`COLUMNS` WHERE `TABLE_NAME` = 'user'"
            ),
            SqlPlan::InfoColumns {
                select_cols: vec!["COLUMN_NAME".to_owned()],
                table_filter: Some("user".to_owned()),
            }
        );
    }

    #[test]
    fn rejects_identifier_injection_in_use_show_and_ddl() {
        for sql in [
            "USE `db`; DROP DATABASE prod`",
            "SHOW COLUMNS FROM `tbl`; DROP TABLE x`",
            "SHOW INDEXES FROM `a.b`",
            "ALTER TABLE `t`; DROP TABLE x` ADD COLUMN c INT",
            "CREATE TABLE `t`; DROP TABLE x` (id BIGINT PRIMARY KEY)",
            "DROP INDEX `idx`; DROP TABLE x` ON `t`",
        ] {
            assert!(matches!(plan_sql(sql), SqlPlan::Unsupported(_)), "{sql}");
        }
    }

    #[test]
    fn translates_table_level_unique_and_constraint_primary_key() {
        let sql = "CREATE TABLE `users` (`id` BIGINT, `email` VARCHAR(255), CONSTRAINT `pk_u` PRIMARY KEY (`id`), UNIQUE (`email`))";
        assert_eq!(
            plan_sql(sql),
            SqlPlan::Hpql(
                "TABLE `users` { `id` i64 PRIMARY KEY, `email` str?, UNIQUE `uq_email` (`email`) };"
                    .to_owned()
            )
        );
    }

    #[test]
    fn translates_composite_primary_key_natively() {
        let sql = "CREATE TABLE `user_roles` (`user_id` VARCHAR(64) NOT NULL, `role_id` VARCHAR(64) NOT NULL, `granted_at` BIGINT, PRIMARY KEY (`user_id`, `role_id`))";
        assert_eq!(
            plan_sql(sql),
            SqlPlan::Hpql(
                "TABLE `user_roles` { `user_id` str, `role_id` str, `granted_at` i64?, PRIMARY KEY (`user_id`, `role_id`) };"
                    .to_owned()
            )
        );
    }

    #[test]
    fn right_joins_require_a_null_rejecting_filter_before_reduction() {
        let from = "conversions c RIGHT JOIN visits v ON c.id=v.id";
        for filter in [
            "",
            " WHERE c.id IS NULL",
            " WHERE v.id=1",
            " WHERE c.id=1 OR v.id=2",
            " WHERE COALESCE(c.id, 0) = 0",
        ] {
            assert!(reduce_right_join(&format!("{from}{filter}")).is_none());
        }
        let SqlPlan::Hpql(stmt) = plan_sql(&format!(
            "SELECT ROUND(SUM(1 / c.n * c.revenue), 2) AS total, 'x/y' AS path
             FROM {from} WHERE c.ts>=? AND v.ts<=c.ts GROUP BY c.id"
        )) else {
            panic!("expected translated query")
        };
        assert!(
            stmt.contains("INNER JOIN") && stmt.contains("FDIV") && stmt.contains("'x/y'"),
            "{stmt}"
        );
        hpql_lang::parse_statement(&stmt).unwrap();
    }

    #[test]
    fn translates_nested_ranking_with_local_counter() {
        let SqlPlan::Hpql(stmt) = plan_sql(
            "SELECT pos, COUNT(*) FROM (
                SELECT CASE WHEN @c=5 THEN 5 ELSE @c:=@c+1 END AS pos
                FROM (SELECT @c:=0) init, (SELECT id FROM events ORDER BY id) actual
            ) ranked GROUP BY pos WITH ROLLUP",
        ) else {
            panic!("expected translated query")
        };
        hpql_lang::parse_statement(&stmt).unwrap_or_else(|e| panic!("{stmt}: {e}"));
    }

    #[test]
    fn translates_using_and_optimizer_hints_outside_literals() {
        assert_eq!(
            plan_sql(
                "SELECT SQL_NO_CACHE distinct `key` FROM locks WHERE UNIX_TIMESTAMP() <= expiry_time"
            ),
            SqlPlan::Hpql(
                "GET DISTINCT locks WHERE UNIX_TIMESTAMP() <= expiry_time SELECT `key`;".into()
            )
        );
        assert_eq!(plan_sql("SELECT access,t2.idsite FROM `access` as t1 JOIN `sites` as t2 USING (idsite) WHERE login = ?"),
            SqlPlan::Hpql("GET `access` as t1 JOIN `sites` as t2 ON `t1`.`idsite` = `t2`.`idsite` WHERE login = $p1 SELECT access,t2.idsite;".into()));
        assert_eq!(
            plan_sql("SELECT id FROM visits FORCE INDEX (by_time) WHERE name = 'USING (id)'"),
            SqlPlan::Hpql("GET visits WHERE name = 'USING (id)' SELECT id;".into())
        );
        assert_eq!(
            plan_sql("INSERT IGNORE INTO visits (id) VALUES (?)"),
            SqlPlan::Hpql("PUT visits { id: $p1 } ON CONFLICT NOTHING;".into())
        );
        assert_eq!(
            plan_sql("INSERT INTO visits (id,n) VALUES (?,?) ON DUPLICATE KEY UPDATE n=VALUES(n)"),
            SqlPlan::Hpql(
                "PUT visits { id: $p1, n: $p2 } ON CONFLICT UPDATE { n=VALUES(n) };".into()
            )
        );
    }

    #[test]
    fn session_compare_and_set_preserves_the_original_filter() {
        assert_eq!(
            plan_sql("UPDATE sessions SET data = ? WHERE id = ? AND CAST(`data` AS BINARY) = ?"),
            SqlPlan::Hpql("UPDATE sessions WHERE id = $p2 AND `data` = $p3 SET data = $p1;".into())
        );
        assert!(binary_equality("name='CAST(data AS BINARY) = 1'").is_none());
        assert!(binary_equality("CAST(data AS BINARY(1)) = $p1").is_none());
    }

    #[test]
    fn multiline_select_handles_table_alias_and_limit() {
        let SqlPlan::Hpql(stmt) = plan_sql(
            "\n\tSELECT\n v.* FROM visits AS v WHERE v.site IN (?) ORDER BY v.id DESC LIMIT 0, 6",
        ) else {
            panic!()
        };
        assert!(stmt.starts_with("GET visits AS v"));
        hpql_lang::parse_statement(&stmt).unwrap();
    }

    #[test]
    fn translates_counter_upsert_as_a_single_put() {
        assert_eq!(
            plan_sql("INSERT INTO issue_index (group_id, max_index) VALUES (?,1) ON DUPLICATE KEY UPDATE max_index = max_index+1"),
            SqlPlan::Hpql("PUT issue_index { group_id: $p1, max_index: 1 } ON CONFLICT UPDATE { max_index = max_index+1 };".into())
        );
        assert_eq!(
            plan_sql("insert into t (id, x) values (?, 'a,b'), (?, 'c') on duplicate key update x = 'VALUES?', n = n + ?"),
            SqlPlan::Hpql("PUT t { id: $p1, x: 'a,b' }, { id: $p2, x: 'c' } ON CONFLICT UPDATE { x = 'VALUES?', n = n + $p3 };".into())
        );
        for sql in [
            "INSERT INTO t (id) VALUES (1) ON DUPLICATE KEY UPDATE n=VALUES(n)",
            "INSERT INTO t (id) VALUES (1) ON DUPLICATE KEY UPDATE n=",
            "INSERT INTO t (id) VALUES (1) RETURNING id",
            "INSERT IGNORE INTO t (id) VALUES (1) RETURNING id",
        ] {
            assert!(translate_insert(sql).is_none());
        }
    }

    #[test]
    fn translates_insert_from_query_in_one_statement() {
        let SqlPlan::Hpql(stmt) = plan_sql(
            "INSERT INTO permissions (idsite, login, access) SELECT ?, login, ? FROM users WHERE login = ?",
        ) else {
            panic!("expected translated query")
        };
        assert_eq!(
            stmt,
            "PUT permissions (idsite, login, access) FROM GET users WHERE login = $p3 SELECT $p1, login, $p2;"
        );
        hpql_lang::parse_statement(&stmt).unwrap();
    }

    #[test]
    fn translates_multi_row_insert_and_update_and_in_subquery() {
        let ins = "INSERT INTO `action_run` (`repo_id`, `title`) VALUES (?, ?), (?, ?)";
        assert_eq!(
            plan_sql(ins),
            SqlPlan::Hpql("PUT `action_run` { `repo_id`: $p1, `title`: $p2 }, { `repo_id`: $p3, `title`: $p4 };".to_owned())
        );

        let upd = "UPDATE `action_task_step` SET `status` = ?, `log_length` = `log_length` + 1 WHERE `id` = ?";
        assert_eq!(
            plan_sql(upd),
            SqlPlan::Hpql("UPDATE `action_task_step` WHERE `id` = $p2 SET `status` = $p1, `log_length` = `log_length` + 1;".to_owned())
        );

        let sub = "SELECT name FROM `repository` WHERE id IN (SELECT repo_id FROM `action_run` WHERE status = ?)";
        assert_eq!(
            plan_sql(sub),
            SqlPlan::Hpql("GET `repository` WHERE id IN (GET `action_run` WHERE status = $p1 SELECT repo_id) SELECT name;".to_owned())
        );
    }

    #[test]
    fn classifies_gitea_startup_metadata_queries() {
        assert_eq!(
            plan_sql("SHOW COLLATION WHERE (Collation = 'utf8mb4_bin')"),
            SqlPlan::ShowCollation
        );
        assert_eq!(
            plan_sql(
                "SELECT DEFAULT_COLLATION_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = ?"
            ),
            SqlPlan::InfoSchemata
        );
        assert_eq!(plan_sql("SET NAMES utf8mb4"), SqlPlan::OkNoOp);
        assert_eq!(
            count_placeholders("SELECT * FROM t WHERE a = ? AND b = 'why?' AND c = ?"),
            2
        );
        assert_eq!(
            plan_sql("SELECT @@max_allowed_packet"),
            SqlPlan::SystemSelect {
                columns: vec!["@@max_allowed_packet".to_owned()],
                values: vec![SystemValue::Literal("8388608".to_owned())],
            }
        );
    }

    #[test]
    fn translates_gitea_actions_case_order_by_and_derived_table_join() {
        let actions_sql = "SELECT `id`, `name` FROM `action_runner` WHERE ((repo_id=?) OR owner_id=(SELECT owner_id FROM repository WHERE id=?)) AND last_online>? AND (`deleted`=? OR `deleted` IS NULL) ORDER BY CASE WHEN last_online <= 1797342841 THEN 2 WHEN last_active <= 1797342891 THEN 1 ELSE 0 END ASC, is_disabled ASC, last_online DESC, id ASC";
        assert_eq!(
            plan_sql(actions_sql),
            SqlPlan::Hpql("GET `action_runner` WHERE ((repo_id=$p1) OR owner_id=(GET repository WHERE id=$p2 SELECT owner_id)) AND last_online>$p3 AND (`deleted`=$p4 OR `deleted` IS NULL) ORDER BY CASE WHEN last_online <= 1797342841 THEN 2 WHEN last_active <= 1797342891 THEN 1 ELSE 0 END ASC, is_disabled ASC, last_online DESC, id ASC SELECT `id`, `name`;".to_owned())
        );

        let reviews_sql = "SELECT * FROM `review` AS `latest` INNER JOIN (SELECT max(id) as id FROM review WHERE issue_id IN (?,?) AND `type` IN (?,?) AND dismissed=? AND original_author_id=? AND reviewer_team_id=? GROUP BY issue_id, reviewer_id) `review` ON latest.id = review.id ORDER BY latest.updated_unix ASC";
        assert_eq!(
            plan_sql(reviews_sql),
            SqlPlan::Hpql("GET `review` AS `latest` INNER JOIN (GET review WHERE issue_id IN ($p1,$p2) AND `type` IN ($p3,$p4) AND dismissed=$p5 AND original_author_id=$p6 AND reviewer_team_id=$p7 GROUP BY issue_id, reviewer_id SELECT max(id) as id) `review` ON latest.id = review.id ORDER BY latest.updated_unix ASC SELECT *;".to_owned())
        );

        let activity_sql = "SELECT count(distinct `release`.publisher_id) as `count` FROM `release` WHERE (`release`.repo_id = ?) AND (`release`.is_draft = ?) AND (`release`.published_unix >= ?) LIMIT 1";
        assert_eq!(
            plan_sql(activity_sql),
            SqlPlan::Hpql("GET `release` WHERE (repo_id = $p1) AND (is_draft = $p2) AND (published_unix >= $p3) LIMIT 1 SELECT count(distinct publisher_id) as `count`;".to_owned())
        );
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn translation_depth_and_parameters_are_bounded() {
        let sql = format!(
            "SELECT * FROM t WHERE id IN {}1{}",
            "(SELECT id FROM t WHERE id IN ".repeat(17),
            ")".repeat(17)
        );
        assert_eq!(plan_sql(&sql), SqlPlan::TooComplex);
        assert_eq!(plan_sql(&"?, ".repeat(4097)), SqlPlan::TooComplex);
        assert_ne!(
            plan_sql(&format!("SELECT '{}' FROM t", "?, ".repeat(17000))),
            SqlPlan::TooComplex
        );
    }

    #[test]
    fn create_schema_with_missing_name_does_not_panic() {
        for sql in [
            "CREATE SCHEMA DEFAULT",
            "CREATE SCHEMA CHARACTER SET utf8mb4",
            "CREATE SCHEMA CHARSET utf8mb4",
            "CREATE SCHEMA COLLATE utf8mb4_bin",
        ] {
            let _ = plan_sql(sql);
        }
    }

    #[test]
    fn trim_sql_statement_and_extract_parens_stay_linear() {
        use std::time::{Duration, Instant};

        // Trailing /**/\n repeated 50,000 times used to be O(N^2) in trim_sql_statement.
        let trailing_comments = format!("SELECT 1 FROM t{}", "/**/\n".repeat(50_000));
        let t0 = Instant::now();
        assert_eq!(trim_sql_statement(&trailing_comments), "SELECT 1 FROM t");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "trim_sql_statement was superlinear: {:?}",
            t0.elapsed()
        );

        // Bulk INSERT with 8,000 tuples used to be O(N^2) in extract_balanced_parens.
        let tuples = vec!["(1, 'a')"; 8_000].join(", ");
        let bulk_ins = format!("INSERT INTO t (id, name) VALUES {tuples}");
        let t1 = Instant::now();
        let plan = plan_sql(&bulk_ins);
        assert!(matches!(plan, SqlPlan::Hpql(_)), "{plan:?}");
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "bulk INSERT extract_balanced_parens was superlinear: {:?}",
            t1.elapsed()
        );
    }

    #[test]
    fn deep_union_and_commented_select_recursion_are_bounded() {
        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let deep_union = format!(
                    "SELECT 1 FROM t{} UNION SELECT 1 FROM t{}",
                    " UNION (SELECT/*x*/ 1 FROM t".repeat(500),
                    ")".repeat(500)
                );
                let plan = plan_sql(&deep_union);
                assert!(
                    matches!(plan, SqlPlan::TooComplex | SqlPlan::Unsupported(_)),
                    "deep parenthesized UNION must not overflow or succeed: {plan:?}"
                );
            })
            .expect("spawn thread");
        handle.join().expect("thread panicked");
    }
}

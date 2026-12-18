#![forbid(unsafe_code)]

//! Translates `MySQL` / `MariaDB` / XORM SQL statements into native HPQL statements
//! and classifies metadata / system queries (`INFORMATION_SCHEMA`, `SHOW`, `SET`, `@@vars`).

use std::fmt::Write as _;

/// Execution plan produced from an incoming `MySQL` SQL statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SqlPlan {
    TooComplex,
    /// No-op session/config command (`SET NAMES`, `SET AUTOCOMMIT`, `LOCK TABLES`, etc.).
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SystemValue {
    Literal(String),
    CurrentDatabase,
    LastInsertId,
    ConnectionId,
}

pub(crate) const MAX_SQL_BYTES: usize = 1024 * 1024;

/// Counts unquoted `?` parameter placeholders in a SQL string.
#[must_use]
pub(crate) fn count_placeholders(sql: &str) -> u16 {
    u16::try_from(unquoted_positions(sql, '?').count()).unwrap_or(u16::MAX)
}

fn unquoted_positions(sql: &str, target: char) -> impl Iterator<Item = usize> + '_ {
    let mut quote = None;
    let mut escaped = false;
    sql.char_indices().filter_map(move |(offset, ch)| {
        if escaped {
            escaped = false;
        } else if let Some(delimiter) = quote {
            if ch == delimiter {
                quote = None;
            } else if ch == '\\' && delimiter != '`' {
                escaped = true;
            }
        } else if matches!(ch, '\'' | '`' | '"') {
            quote = Some(ch);
        } else if ch == target {
            return Some(offset);
        }
        None
    })
}

/// Replaces unquoted placeholders while preserving the original UTF-8 bytes.
#[must_use]
pub(crate) fn replace_placeholders(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut start = 0;
    for (idx, offset) in unquoted_positions(sql, '?').enumerate() {
        out.push_str(&sql[start..offset]);
        let _ = write!(out, "$p{}", idx + 1);
        start = offset + 1;
    }
    out.push_str(&sql[start..]);
    out
}

fn plan_transaction(upper: &str) -> Option<SqlPlan> {
    match upper {
        "BEGIN" | "BEGIN WORK" | "START TRANSACTION" | "START TRANSACTION READ WRITE" => {
            return Some(SqlPlan::Hpql("BEGIN;".to_owned()));
        }
        "COMMIT" | "COMMIT WORK" => return Some(SqlPlan::Hpql("COMMIT;".to_owned())),
        "ROLLBACK" | "ROLLBACK WORK" => return Some(SqlPlan::Hpql("ROLLBACK;".to_owned())),
        _ => {}
    }
    if upper.starts_with("SET ") && upper.contains("AUTOCOMMIT") {
        let setting = upper
            .split_whitespace()
            .collect::<String>()
            .replace('`', "");
        return Some(match setting.as_str() {
            "SETAUTOCOMMIT=1" | "SETAUTOCOMMIT=ON" => SqlPlan::OkNoOp,
            _ => SqlPlan::UnsupportedTransaction,
        });
    }
    if [
        "BEGIN ",
        "START TRANSACTION ",
        "COMMIT ",
        "ROLLBACK ",
        "SAVEPOINT ",
        "RELEASE SAVEPOINT ",
    ]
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
        || unquoted_positions(raw_sql, ',').nth(16_384).is_some()
    {
        return SqlPlan::TooComplex;
    }
    plan_checked_sql(raw_sql)
}

fn plan_checked_sql(raw_sql: &str) -> SqlPlan {
    let trimmed = strip_leading_comments(raw_sql)
        .trim()
        .trim_end_matches(';')
        .trim();
    if trimmed.is_empty() {
        return SqlPlan::OkNoOp;
    }

    let upper = trimmed.to_ascii_uppercase();

    // 1. Transaction control & session no-ops
    if let Some(plan) = plan_transaction(&upper) {
        return plan;
    }
    if upper.starts_with("SET ")
        || upper.starts_with("LOCK TABLES")
        || upper.starts_with("UNLOCK TABLES")
        || upper.starts_with("FLUSH ")
    {
        return SqlPlan::OkNoOp;
    }
    if upper.starts_with("USE ") {
        let db = trimmed[4..].trim().trim_matches('`').to_owned();
        return SqlPlan::UseDatabase(db);
    }

    // 2. SHOW / DESCRIBE commands
    if upper == "SHOW DATABASES" || upper.starts_with("SHOW DATABASES ") {
        return SqlPlan::Hpql("SHOW DATABASES;".to_owned());
    }
    if upper.starts_with("SHOW COLLATION") {
        return SqlPlan::ShowCollation;
    }
    if upper.starts_with("SHOW VARIABLES")
        || upper.starts_with("SHOW SESSION VARIABLES")
        || upper.starts_with("SHOW GLOBAL VARIABLES")
    {
        let like = extract_like_literal(trimmed);
        return SqlPlan::ShowVariables(like);
    }
    if upper.starts_with("SHOW TABLES") || upper.starts_with("SHOW FULL TABLES") {
        let full = upper.starts_with("SHOW FULL TABLES");
        let like_pattern = extract_like_literal(trimmed);
        return SqlPlan::ShowTables { full, like_pattern };
    }
    if upper.starts_with("SHOW COLUMNS") || upper.starts_with("SHOW FULL COLUMNS") {
        let full = upper.starts_with("SHOW FULL COLUMNS");
        if let Some(table) = extract_table_after_kw(trimmed, "FROM") {
            return SqlPlan::ShowColumns { table, full };
        }
    }
    if upper.starts_with("DESCRIBE ") || upper.starts_with("DESC ") {
        let rest = trimmed.split_whitespace().nth(1).unwrap_or("");
        let table = rest.trim_matches('`').to_owned();
        if !table.is_empty() {
            return SqlPlan::ShowColumns { table, full: false };
        }
    }
    if (upper.starts_with("SHOW INDEX") || upper.starts_with("SHOW KEYS"))
        && let Some(table) = extract_table_after_kw(trimmed, "FROM")
    {
        return SqlPlan::ShowIndexes { table };
    }

    // 3. INFORMATION_SCHEMA metadata queries (strip backticks so `` `INFORMATION_SCHEMA`.`TABLES` `` matches)
    let upper_no_bt = upper.replace('`', "");
    if upper_no_bt.contains("INFORMATION_SCHEMA.SCHEMATA") {
        return SqlPlan::InfoSchemata;
    }
    if upper_no_bt.contains("INFORMATION_SCHEMA.TABLES") {
        return SqlPlan::InfoTables {
            select_cols: extract_select_col_names(trimmed),
            table_filter: extract_eq_literal(trimmed, "TABLE_NAME"),
        };
    }
    if upper_no_bt.contains("INFORMATION_SCHEMA.COLUMNS") {
        return SqlPlan::InfoColumns {
            select_cols: extract_select_col_names(trimmed),
            table_filter: extract_eq_literal(trimmed, "TABLE_NAME"),
        };
    }
    if upper_no_bt.contains("INFORMATION_SCHEMA.STATISTICS")
        || upper_no_bt.contains("INFORMATION_SCHEMA.KEY_COLUMN_USAGE")
    {
        return SqlPlan::InfoStatistics {
            select_cols: extract_select_col_names(trimmed),
            table_filter: extract_eq_literal(trimmed, "TABLE_NAME"),
            index_filter: extract_eq_literal(trimmed, "INDEX_NAME"),
        };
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
    SqlPlan::Hpql(translate_dml_or_ddl(&rewritten))
}

fn try_plan_system_select(sql: &str) -> Option<SqlPlan> {
    let body = sql[6..].trim();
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
            values.push(SystemValue::Literal("67108864".to_owned()));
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

fn translate_dml_or_ddl(q: &str) -> String {
    let upper = q.to_ascii_uppercase();

    if upper.starts_with("SELECT ") {
        if let Some(hpql) = translate_select(q) {
            return hpql;
        }
    } else if upper.starts_with("INSERT ") {
        if let Some(hpql) = translate_insert(q) {
            return hpql;
        }
    } else if upper.starts_with("UPDATE ") {
        if let Some(hpql) = translate_update(q) {
            return hpql;
        }
    } else if upper.starts_with("DELETE ") {
        if let Some(hpql) = translate_delete(q) {
            return hpql;
        }
    } else if upper.starts_with("CREATE TABLE ") {
        if let Some(hpql) = translate_create_table(q) {
            return hpql;
        }
    } else if upper.starts_with("CREATE INDEX ") || upper.starts_with("CREATE UNIQUE INDEX ") {
        if let Some(hpql) = translate_create_index(q) {
            return hpql;
        }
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
        return format!("{normalized};");
    } else if upper.starts_with("GRANT ") {
        let cut = find_top_level_kw(q, "WITH").unwrap_or(q.len());
        return format!("{};", q[..cut].trim());
    } else if upper.starts_with("DROP TABLE ") {
        return format!("{q};");
    }

    format!("{q};")
}

fn translate_select(q: &str) -> Option<String> {
    let after_select = q[6..].trim();
    let (distinct, after_distinct) = if after_select
        .get(..9)
        .is_some_and(|s| s.eq_ignore_ascii_case("DISTINCT "))
    {
        (true, after_select[9..].trim())
    } else {
        (false, after_select)
    };

    let from_pos = find_top_level_kw(after_distinct, "FROM")?;
    let raw_cols = after_distinct[..from_pos].trim();
    let raw_rest = after_distinct[from_pos + 4..].trim();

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
    // Replace MySQL `COUNT(1)` -> `COUNT(*)` cleanly.
    replace_case_insensitive(cols, "COUNT(1)", "COUNT(*)")
}

fn normalize_from_rest(rest: &str) -> String {
    // Normalize `LEFT OUTER JOIN` -> `LEFT JOIN`, bare `JOIN` -> `INNER JOIN`,
    // implicit comma-joins `tbl1, tbl2` -> `tbl1 INNER JOIN tbl2 ON true`,
    // and MySQL `LIMIT offset, count` -> `LIMIT count OFFSET offset`.
    let mut s = replace_case_insensitive(rest, "LEFT OUTER JOIN", "LEFT JOIN");
    s = rewrite_implicit_comma_join(&s);
    s = rewrite_mysql_limit_comma(&s);
    s
}

/// Rewrites `FROM tbl1, tbl2 WHERE ...` into `tbl1 INNER JOIN tbl2 ON true WHERE ...`.
fn rewrite_implicit_comma_join(rest: &str) -> String {
    // Find first clause keyword (`WHERE`, `ORDER`, `GROUP`, `LIMIT`, `INNER`, `LEFT`, `JOIN`).
    let stop = ["WHERE", "ORDER", "GROUP", "LIMIT", "INNER", "LEFT", "JOIN"]
        .iter()
        .filter_map(|kw| find_top_level_kw(rest, kw))
        .min()
        .unwrap_or(rest.len());
    let from_part = rest[..stop].trim();
    if !from_part.contains(',') {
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
    let after = s[pos + 5..].trim();
    // Check if there is a comma before any trailing clause (`FOR UPDATE`, etc.).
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
/// `` `table`. `` prefixes that XORM emits.
fn strip_self_table_qualifier(rest: &str, cols: &str) -> (String, String) {
    if contains_top_level_kw(rest, "JOIN") || rest.contains("(GET ") || cols.contains(".*") {
        return (rest.to_owned(), cols.to_owned());
    }
    let first_tok = rest.split_whitespace().next().unwrap_or("");
    let raw_tbl = first_tok.trim_matches('`');
    if raw_tbl.is_empty() {
        return (rest.to_owned(), cols.to_owned());
    }
    let q1 = format!("`{raw_tbl}`.");
    let q2 = format!("{raw_tbl}.");
    let new_rest = rest.replace(&q1, "").replace(&q2, "");
    let new_cols = cols.replace(&q1, "").replace(&q2, "");
    (new_rest, new_cols)
}

fn translate_insert(q: &str) -> Option<String> {
    let into_pos = find_top_level_kw(q, "INTO")?;
    if !q[..into_pos].trim().eq_ignore_ascii_case("INSERT") {
        return None;
    }
    let after_into = q[into_pos + 4..].trim();
    let open_cols = after_into.find('(')?;
    let table = after_into[..open_cols].trim();
    let (cols_body, after_cols) = extract_balanced_parens(&after_into[open_cols + 1..])?;
    let vals_pos = find_top_level_kw(after_cols, "VALUES")?;
    if !after_cols[..vals_pos].trim().is_empty() {
        return None;
    }
    let values_tail = after_cols[vals_pos + 6..].trim();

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
        if find_top_level_kw(rem, "VALUES").is_some()
            || split_top_level_csv(rem).iter().any(|assignment| {
                !matches!(assignment.split_once('='), Some((lhs, rhs))
                    if !lhs.trim().is_empty() && !rhs.trim().is_empty())
            })
        {
            return None;
        }
        conflict = format!(" ON CONFLICT UPDATE {{ {rem} }}");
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

fn translate_update(q: &str) -> Option<String> {
    let after_update = q[6..].trim();
    let set_pos = find_top_level_kw(after_update, "SET")?;
    let table = after_update[..set_pos].trim();
    let after_set = after_update[set_pos + 3..].trim();
    let raw_tbl = table.trim_matches('`');
    let q1 = format!("`{raw_tbl}`.");

    if let Some(where_pos) = find_top_level_kw(after_set, "WHERE") {
        let set_clause = after_set[..where_pos].trim().replace(&q1, "");
        let where_clause = after_set[where_pos + 5..].trim().replace(&q1, "");
        Some(format!(
            "UPDATE {table} WHERE {where_clause} SET {set_clause};"
        ))
    } else {
        let set_clause = after_set.replace(&q1, "");
        Some(format!("UPDATE {table} SCAN SET {set_clause};"))
    }
}

fn translate_delete(q: &str) -> Option<String> {
    let from_pos = find_top_level_kw(q, "FROM")?;
    let after_from = q[from_pos + 4..].trim();
    if let Some(where_pos) = find_top_level_kw(after_from, "WHERE") {
        let table = after_from[..where_pos].trim();
        let raw_tbl = table.trim_matches('`');
        let where_clause = after_from[where_pos + 5..]
            .trim()
            .replace(&format!("`{raw_tbl}`."), "");
        Some(format!("DELETE {table} WHERE {where_clause};"))
    } else {
        Some(format!("DELETE {after_from} SCAN;"))
    }
}

/// Recursively rewrites any parenthesized `(SELECT ... FROM ...)` subquery anywhere in `q`
/// (covering `IN (SELECT ...)`, `!= (SELECT COUNT(*) ...)`, `EXISTS (SELECT ...)`, `NOT EXISTS (...)`)
/// into `(GET ... SELECT ...)`.
fn translate_inline_subqueries(q: &str, depth: usize, remaining: &mut usize) -> Option<String> {
    if depth > 16 || q.len() > MAX_SQL_BYTES {
        return None;
    }
    let mut current = q.to_owned();
    let mut i = 0usize;
    let mut in_single = false;
    while i < current.len() {
        let b = current.as_bytes()[i];
        if in_single {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'('
            && current[i + 1..]
                .trim_start()
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case("SELECT "))
        {
            *remaining = remaining.checked_sub(1)?;
            if let Some((inner, after_close)) = extract_balanced_parens(&current[i + 1..]) {
                let inner_recursed =
                    translate_inline_subqueries(inner.trim(), depth + 1, remaining)?;
                if let Some(sub_hpql) = translate_select(&inner_recursed) {
                    let sub = sub_hpql.trim_end_matches(';');
                    if i + sub.len() + 2 + after_close.len() > MAX_SQL_BYTES {
                        return None;
                    }
                    current = format!("{}({sub}){after_close}", &current[..i]);
                    i += sub.len() + 2;
                    continue;
                }
            }
        }
        i += 1;
    }
    Some(current)
}

fn translate_create_table(q: &str) -> Option<String> {
    let open = q.find('(')?;
    let header = q[..open].trim();
    let header_upper = header.to_ascii_uppercase();
    let if_not_exists = header_upper.contains("IF NOT EXISTS");
    let tbl = header.split_whitespace().last()?.trim_matches('`');
    let (body, _) = extract_balanced_parens(&q[open + 1..])?;

    let mut pk_cols: Vec<String> = Vec::new();
    let mut cols = Vec::new();
    let mut indexes: Vec<(String, Vec<String>, bool)> = Vec::new();

    for raw in split_top_level_csv(body) {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        let u = item.to_ascii_uppercase();
        if u.starts_with("PRIMARY KEY") {
            pk_cols = extract_paren_cols(item);
        } else if u.starts_with("UNIQUE KEY") || u.starts_with("UNIQUE INDEX") {
            let idx_name = extract_index_name(item).unwrap_or_else(|| "idx_uq".to_owned());
            indexes.push((idx_name, extract_paren_cols(item), true));
        } else if u.starts_with("KEY ") || u.starts_with("INDEX ") {
            let idx_name = extract_index_name(item).unwrap_or_else(|| "idx".to_owned());
            indexes.push((idx_name, extract_paren_cols(item), false));
        } else if u.starts_with("CONSTRAINT")
            || u.starts_with("FOREIGN KEY")
            || u.starts_with("CHECK")
            || u.starts_with("FULLTEXT")
            || u.starts_with("SPATIAL")
        {
            // Ignore MySQL-specific table constraints handled separately.
        } else {
            let mut parts = item.split_whitespace();
            let cname = parts.next()?.trim_matches('`').to_owned();
            let raw_ty = parts.next()?.to_ascii_lowercase();
            let options = hpql_lang::mysql::column_options(item).ok()?;
            let hpql_ty = map_mysql_type(&raw_ty, options.unsigned);
            cols.push((cname, hpql_ty, options));
        }
    }

    let is_composite_pk = pk_cols.len() > 1;
    let mut pk_emitted = false;
    let mut items = Vec::new();

    for (name, ty, options) in &cols {
        let is_pk = options.primary_key
            || (!is_composite_pk && !pk_emitted && pk_cols.first().is_some_and(|p| p == name));
        let null_mark = if !options.not_null && !is_pk { "?" } else { "" };
        let mut line = format!("`{name}` {ty}{null_mark}");
        if is_pk {
            line.push_str(" PRIMARY KEY");
            pk_emitted = true;
        }
        if options.auto_increment {
            line.push_str(" AUTO_INCREMENT");
        }
        if let Some(value) = options.default {
            let _ = write!(line, " DEFAULT {value}");
        }
        if options.unique && !is_pk {
            line.push_str(" UNIQUE");
        }
        items.push(line);
    }

    if !pk_emitted {
        items.insert(0, "`_hpql_id` uuid7 PRIMARY KEY".to_owned());
        if is_composite_pk {
            let qcols: Vec<String> = pk_cols.iter().map(|c| format!("`{c}`")).collect();
            items.push(format!("UNIQUE `pk_composite` ({})", qcols.join(", ")));
        }
    }

    for (idx_name, idx_cols, is_unique) in &indexes {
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
    Some(format!("{prefix} `{tbl}` {{ {} }};", items.join(", ")))
}

fn translate_create_index(q: &str) -> Option<String> {
    let upper = q.to_ascii_uppercase();
    let is_unique = upper.starts_with("CREATE UNIQUE");
    let on_pos = find_top_level_kw(q, "ON")?;
    let idx_name = q[..on_pos]
        .split_whitespace()
        .last()?
        .trim_matches('`')
        .replace('-', "_");
    let after_on = q[on_pos + 2..].trim();
    let open = after_on.find('(')?;
    let tbl = after_on[..open].trim().trim_matches('`');
    let cols = extract_paren_cols(&after_on[open..]);
    if cols.is_empty() {
        return None;
    }
    let qcols: Vec<String> = cols.iter().map(|c| format!("`{c}`")).collect();
    let kw = if is_unique { "UNIQUE" } else { "INDEX" };
    Some(format!(
        "ALTER TABLE `{tbl}` ADD {kw} `{idx_name}` ({});",
        qcols.join(", ")
    ))
}

fn translate_drop_index(q: &str) -> SqlPlan {
    // Format: DROP INDEX `idx` ON `tbl`
    let Some(on_pos) = find_top_level_kw(q, "ON") else {
        return SqlPlan::OkNoOp;
    };
    let idx_name = q[10..on_pos].trim().trim_matches('`').to_owned();
    let tbl = q[on_pos + 2..]
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches('`');
    if idx_name.is_empty() || tbl.is_empty() || idx_name == "pk_composite" {
        return SqlPlan::OkNoOp;
    }
    SqlPlan::Hpql(format!("ALTER TABLE `{tbl}` DROP INDEX `{idx_name}`;"))
}

fn translate_alter_table(q: &str) -> SqlPlan {
    // Format: ALTER TABLE `tbl` <action...>
    let after_alter = q[12..].trim();
    let mut parts = after_alter.splitn(2, char::is_whitespace);
    let Some(raw_tbl) = parts.next() else {
        return SqlPlan::OkNoOp;
    };
    let tbl = raw_tbl.trim_matches('`');
    let Some(rest) = parts.next().map(str::trim) else {
        return SqlPlan::OkNoOp;
    };
    let u = rest.to_ascii_uppercase();

    if u.starts_with("ALTER ") {
        // Both dialects accept ALTER [COLUMN] name SET/DROP DEFAULT.
        return SqlPlan::Hpql(format!("{q};"));
    }

    // MySQL-specific column-type / collation / engine / comment alterations are no-ops on HPQL.
    if u.starts_with("MODIFY ")
        || u.starts_with("CHANGE ")
        || u.starts_with("CONVERT ")
        || u.starts_with("DEFAULT ")
        || u.starts_with("CHARACTER ")
        || u.starts_with("CHARSET ")
        || u.starts_with("COLLATE ")
        || u.starts_with("ENGINE")
        || u.starts_with("COMMENT ")
        || u.starts_with("AUTO_INCREMENT")
        || u.starts_with("DROP FOREIGN KEY")
        || u.starts_with("ADD CONSTRAINT")
    {
        return SqlPlan::OkNoOp;
    }

    if u.starts_with("ADD UNIQUE ") || u.starts_with("ADD INDEX ") || u.starts_with("ADD KEY ") {
        let is_unique = u.starts_with("ADD UNIQUE ");
        let cols = extract_paren_cols(rest);
        if cols.is_empty() {
            return SqlPlan::OkNoOp;
        }
        let idx_name = extract_index_name(rest).unwrap_or_else(|| "idx_added".to_owned());
        let kw = if is_unique { "UNIQUE" } else { "INDEX" };
        let qcols: Vec<String> = cols.iter().map(|c| format!("`{c}`")).collect();
        return SqlPlan::Hpql(format!(
            "ALTER TABLE `{tbl}` ADD {kw} `{idx_name}` ({});",
            qcols.join(", ")
        ));
    }

    if u.starts_with("ADD ") {
        let mut col_spec = rest[4..].trim();
        if col_spec
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("COLUMN "))
        {
            col_spec = col_spec[7..].trim();
        }
        let mut tokens = col_spec.split_whitespace();
        let (Some(raw_col), Some(raw_ty)) = (tokens.next(), tokens.next()) else {
            return SqlPlan::OkNoOp;
        };
        let cname = raw_col.trim_matches('`');
        let Ok(options) = hpql_lang::mysql::column_options(col_spec) else {
            return SqlPlan::Hpql(format!("{q};"));
        };
        // Additions without a default keep the historical nullable fallback.
        let mut ty = map_mysql_type(&raw_ty.to_ascii_lowercase(), options.unsigned);
        if !options.not_null || options.default.is_none() {
            ty.push('?');
        }
        if let Some(value) = options.default {
            let _ = write!(ty, " DEFAULT {value}");
        }
        return SqlPlan::Hpql(format!("ALTER TABLE `{tbl}` ADD `{cname}` {ty};"));
    }

    if u.starts_with("DROP INDEX ") || u.starts_with("DROP KEY ") {
        let idx_name = rest
            .split_whitespace()
            .nth(2)
            .unwrap_or("")
            .trim_matches('`');
        if idx_name.is_empty() {
            return SqlPlan::OkNoOp;
        }
        return SqlPlan::Hpql(format!("ALTER TABLE `{tbl}` DROP INDEX `{idx_name}`;"));
    }

    if u.starts_with("DROP ") {
        let mut col_rest = rest[5..].trim();
        if col_rest
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("COLUMN "))
        {
            col_rest = col_rest[7..].trim();
        }
        let cname = col_rest
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('`');
        if cname.is_empty() {
            return SqlPlan::OkNoOp;
        }
        return SqlPlan::Hpql(format!("ALTER TABLE `{tbl}` DROP COLUMN `{cname}`;"));
    }

    SqlPlan::OkNoOp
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
        if let Some(rest) = s.strip_prefix("/*")
            && let Some(end) = rest.find("*/")
        {
            s = &rest[end + 2..];
            continue;
        }
        if let Some(rest) = s.strip_prefix("--") {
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

fn contains_top_level_kw(s: &str, kw: &str) -> bool {
    find_top_level_kw(s, kw).is_some()
}

fn find_top_level_kw(s: &str, kw: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_backtick = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
        } else if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'`' => in_backtick = true,
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                _ if depth == 0 && i + kw_bytes.len() <= bytes.len() => {
                    let prev_ok =
                        i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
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
        }
        i += 1;
    }
    None
}

fn extract_balanced_parens(after_open: &str) -> Option<(&str, &str)> {
    let bytes = after_open.as_bytes();
    let mut depth = 1usize;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((&after_open[..i], &after_open[i + 1..]));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn split_top_level_csv(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut start = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    parts.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn extract_index_name(line: &str) -> Option<String> {
    let before_paren = line.split('(').next()?;
    let name = before_paren.split_whitespace().last()?.trim_matches('`');
    if name.is_empty() {
        None
    } else {
        Some(name.replace('-', "_"))
    }
}

fn extract_paren_cols(line: &str) -> Vec<String> {
    let Some(open) = line.find('(') else {
        return Vec::new();
    };
    let Some((inner, _)) = extract_balanced_parens(&line[open + 1..]) else {
        return Vec::new();
    };
    split_top_level_csv(inner)
        .into_iter()
        .map(|c| {
            c.trim()
                .split('(')
                .next()
                .unwrap_or("")
                .trim_matches('`')
                .trim()
                .to_owned()
        })
        .filter(|c| !c.is_empty())
        .collect()
}

fn extract_table_after_kw(sql: &str, kw: &str) -> Option<String> {
    let pos = find_top_level_kw(sql, kw)?;
    let tok = sql[pos + kw.len()..].split_whitespace().next()?;
    let clean = tok.trim_matches('`').trim_end_matches(';');
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_owned())
    }
}

fn extract_like_literal(sql: &str) -> Option<String> {
    let pos = find_top_level_kw(sql, "LIKE")?;
    let rest = sql[pos + 4..].trim();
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
                t[as_pos + 2..].trim().trim_matches('`').to_owned()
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
    let upper = sql.to_ascii_uppercase();
    let pos = upper.find(col_kw)?;
    let rest = &sql[pos + col_kw.len()..];
    let eq = rest.find('=')?;
    extract_first_quoted(rest[eq + 1..].trim())
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let rest = s.strip_prefix('\'')?;
    let end = rest.find('\'')?;
    Some(rest[..end].to_owned())
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let h_upper = haystack.to_ascii_uppercase();
    let n_upper = needle.to_ascii_uppercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0;
    while let Some(pos) = h_upper[cursor..].find(&n_upper) {
        let abs = cursor + pos;
        out.push_str(&haystack[cursor..abs]);
        out.push_str(replacement);
        cursor = abs + needle.len();
    }
    out.push_str(&haystack[cursor..]);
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
    fn unsupported_transaction_controls_are_rejected() {
        for sql in [
            "SET autocommit=0",
            "ROLLBACK TO SAVEPOINT x",
            "START TRANSACTION READ ONLY",
        ] {
            assert_eq!(plan_sql(sql), SqlPlan::UnsupportedTransaction);
        }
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
            "INSERT IGNORE INTO t (id) VALUES (1)",
        ] {
            assert!(translate_insert(sql).is_none());
        }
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
}

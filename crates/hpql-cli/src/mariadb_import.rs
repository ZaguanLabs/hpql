#![forbid(unsafe_code)]

//! Translates `MariaDB` `CREATE TABLE` SQL dumps into HPQL DDL.

use std::fmt::Write as _;

/// Summary report of a `MariaDB` SQL dump translation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MariadbImportReport {
    pub tables: usize,
    pub indexes: usize,
    pub foreign_keys: usize,
    pub warnings: Vec<String>,
    pub ddl: String,
}

/// Translates `CREATE TABLE` blocks in a `MariaDB` `.sql` dump into HPQL DDL.
#[must_use]
pub(crate) fn translate_mariadb_dump(sql: &str) -> MariadbImportReport {
    let mut report = MariadbImportReport::default();

    for stmt in split_sql_statements(sql) {
        let trimmed = stmt.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.contains("CREATE TRIGGER") {
            report
                .warnings
                .push("skipped unsupported MariaDB TRIGGER".to_owned());
            continue;
        }
        if upper.contains("CREATE PROCEDURE") || upper.contains("CREATE FUNCTION") {
            report
                .warnings
                .push("skipped unsupported MariaDB ROUTINE".to_owned());
            continue;
        }
        if upper.contains("CREATE VIEW") {
            report
                .warnings
                .push("skipped unsupported MariaDB VIEW".to_owned());
            continue;
        }
        if let Some(pos) = upper.find("CREATE TABLE") {
            let block = &trimmed[pos..];
            if let Some((table_ddl, idx_count, fk_count)) =
                parse_create_table(block, &mut report.warnings)
            {
                report.tables += 1;
                report.indexes += idx_count;
                report.foreign_keys += fk_count;
                report.ddl.push_str(&table_ddl);
                report.ddl.push_str("\n\n");
            }
        }
    }

    report
}

fn is_valid_ident(ident: &str) -> bool {
    !ident.is_empty()
        && ident.len() <= 128
        && !ident
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '`' | '.' | ':' | ';'))
}

fn split_sql_statements(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            i += sql[i..].chars().next().map_or(1, char::len_utf8);
                        }
                    } else if bytes[i] == q {
                        if bytes.get(i + 1) == Some(&q) {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'`' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'`' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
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
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b';' => {
                out.push(&sql[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if start < sql.len() {
        out.push(&sql[start..]);
    }
    out
}

fn find_matching_paren(after_open: &str) -> Option<usize> {
    let bytes = after_open.as_bytes();
    let mut depth = 1usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            i += after_open[i..].chars().next().map_or(1, char::len_utf8);
                        }
                    } else if bytes[i] == q {
                        if bytes.get(i + 1) == Some(&q) {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'`' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'`' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_create_table(block: &str, warnings: &mut Vec<String>) -> Option<(String, usize, usize)> {
    let open = block.find('(')?;
    let close_rel = find_matching_paren(block.get(open + 1..)?)?;
    let header = &block[..open];
    let table_name = header
        .split_whitespace()
        .last()?
        .trim_matches('`')
        .to_owned();
    if !is_valid_ident(&table_name) {
        warnings.push(format!(
            "skipped table with unsafe identifier `{}`",
            table_name.escape_debug()
        ));
        return None;
    }
    let body = &block[open + 1..open + 1 + close_rel];

    let mut pk_cols: Vec<String> = Vec::new();
    let mut cols = Vec::new();
    let mut indexes: Vec<(String, Vec<String>, bool)> = Vec::new();
    let mut fks: Vec<(String, String, String, &'static str)> = Vec::new();

    for raw_line in body.lines() {
        let line = raw_line.trim().trim_end_matches(',');
        if line.is_empty() {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("PRIMARY KEY") {
            pk_cols = extract_paren_cols(line);
        } else if upper.starts_with("UNIQUE KEY") || upper.starts_with("UNIQUE INDEX") {
            let idx_name = extract_index_name(line).unwrap_or_else(|| "idx_uq".to_owned());
            indexes.push((idx_name, extract_paren_cols(line), true));
        } else if upper.starts_with("KEY ") || upper.starts_with("INDEX ") {
            let idx_name = extract_index_name(line).unwrap_or_else(|| "idx".to_owned());
            indexes.push((idx_name, extract_paren_cols(line), false));
        } else if upper.contains("FOREIGN KEY") && upper.contains("REFERENCES") {
            if let Some(fk) = parse_fk_line(line) {
                fks.push(fk);
            }
        } else if !upper.starts_with("CONSTRAINT")
            && !upper.starts_with("CHECK")
            && !upper.starts_with("FULLTEXT")
            && !upper.starts_with("SPATIAL")
            && let Some(col) = parse_column_line(line, &table_name, warnings)
        {
            cols.push(col);
        }
    }

    let mut out = String::new();
    let _ = writeln!(out, "TABLE `{table_name}` {{");
    let mut items = Vec::new();
    let mut pk_emitted = false;
    let is_composite_pk = pk_cols.len() > 1;

    for (name, ty, options) in &cols {
        let is_single_pk =
            !is_composite_pk && !pk_emitted && pk_cols.first().is_some_and(|pk| pk == name);
        let null_mark = if !options.not_null && !is_single_pk {
            "?"
        } else {
            ""
        };
        let mut line = format!("  `{name}` {ty}{null_mark}");
        if is_single_pk {
            line.push_str(" PRIMARY KEY");
            pk_emitted = true;
        }
        if let Some(value) = options.default {
            let _ = write!(line, " DEFAULT {value}");
        }
        if options.auto_increment {
            line.push_str(" AUTO_INCREMENT");
        }
        if let Some((_, tgt_tbl, tgt_col, on_del)) = fks.iter().find(|(c, _, _, _)| c == name) {
            let _ = write!(
                line,
                " REFERENCES `{tgt_tbl}`(`{tgt_col}`) ON DELETE {on_del}"
            );
        }
        items.push(line);
    }

    if !pk_emitted {
        items.insert(0, "  `_hpql_id` uuid7 PRIMARY KEY".to_owned());
        if is_composite_pk {
            let quoted: Vec<String> = pk_cols.iter().map(|c| format!("`{c}`")).collect();
            items.push(format!("  UNIQUE `pk_composite` ({})", quoted.join(", ")));
        }
    }

    let mut idx_count = 0;
    for (idx_name, idx_cols, is_unique) in &indexes {
        if idx_cols.is_empty() {
            continue;
        }
        let kw = if *is_unique { "UNIQUE" } else { "INDEX" };
        let quoted: Vec<String> = idx_cols.iter().map(|c| format!("`{c}`")).collect();
        items.push(format!("  {kw} `{idx_name}` ({})", quoted.join(", ")));
        idx_count += 1;
    }

    out.push_str(&items.join(",\n"));
    out.push_str("\n};");

    Some((out, idx_count, fks.len()))
}

fn parse_column_line<'a>(
    line: &'a str,
    table: &str,
    warnings: &mut Vec<String>,
) -> Option<(String, String, hpql_lang::mysql::ColumnOptions<'a>)> {
    let mut parts = line.split_whitespace();
    let name = parts.next()?.trim_matches('`').to_owned();
    if !is_valid_ident(&name) {
        warnings.push(format!(
            "skipped column with unsafe identifier on `{table}`"
        ));
        return None;
    }
    let raw_type = parts.next()?.to_ascii_lowercase();

    let hpql_ty = if raw_type.starts_with("tinyint(1)") {
        "bool".to_owned()
    } else if raw_type.starts_with("bigint") {
        "i64".to_owned()
    } else if raw_type.starts_with("int")
        || raw_type.starts_with("smallint")
        || raw_type.starts_with("mediumint")
        || raw_type.starts_with("tinyint")
    {
        "i32".to_owned()
    } else if raw_type.starts_with("double") || raw_type.starts_with("float") {
        "f64".to_owned()
    } else if raw_type.starts_with("decimal") {
        "decimal(18, 4)".to_owned()
    } else if raw_type.starts_with("datetime") || raw_type.starts_with("timestamp") {
        "timestamp".to_owned()
    } else if raw_type == "date" {
        "date".to_owned()
    } else if raw_type.starts_with("json") {
        "json".to_owned()
    } else if raw_type.starts_with("varbinary") || raw_type.contains("blob") {
        "bytes".to_owned()
    } else {
        "str".to_owned()
    };

    let opts = hpql_lang::mysql::column_options(line).unwrap_or_else(|_| {
        warnings.push(format!(
            "verify unsupported column attributes on {table}.{name}"
        ));
        let upper = line.to_ascii_uppercase();
        hpql_lang::mysql::ColumnOptions {
            not_null: upper.contains("NOT NULL"),
            auto_increment: upper.contains("AUTO_INCREMENT"),
            ..Default::default()
        }
    });
    let hpql_ty = hpql_lang::mysql::precise_type(&raw_type, opts.unsigned).unwrap_or(hpql_ty);
    Some((name, hpql_ty, opts))
}

fn extract_index_name(line: &str) -> Option<String> {
    let before_paren = line.split('(').next()?;
    let name = before_paren
        .split_whitespace()
        .last()?
        .trim_matches('`')
        .replace('-', "_");
    if is_valid_ident(&name) {
        Some(name)
    } else {
        None
    }
}

fn extract_paren_cols(line: &str) -> Vec<String> {
    let Some(start) = line.find('(') else {
        return Vec::new();
    };
    let rest = &line[start + 1..];
    let mut depth = 1usize;
    let mut end = None;
    for (i, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end else {
        return Vec::new();
    };
    rest[..end]
        .split(',')
        .map(|c| {
            c.trim()
                .split('(')
                .next()
                .unwrap_or("")
                .trim_matches('`')
                .trim()
                .to_owned()
        })
        .filter(|c| is_valid_ident(c))
        .collect()
}

fn parse_fk_line(line: &str) -> Option<(String, String, String, &'static str)> {
    let upper = line.to_ascii_uppercase();
    let fk_pos = upper.find("FOREIGN KEY")?;
    let ref_rel = upper[fk_pos..].find("REFERENCES")?;
    let ref_pos = fk_pos + ref_rel;
    let fk_col = extract_paren_cols(&line[fk_pos..ref_pos])
        .into_iter()
        .next()?;
    let after_ref = line[ref_pos + "REFERENCES".len()..].trim();
    let ref_open = after_ref.find('(')?;
    let target_table = after_ref[..ref_open].trim().trim_matches('`').to_owned();
    if !is_valid_ident(&target_table) {
        return None;
    }
    let target_col = extract_paren_cols(&after_ref[ref_open..])
        .into_iter()
        .next()?;
    let on_delete = if upper.contains("ON DELETE CASCADE") {
        "CASCADE"
    } else if upper.contains("ON DELETE SET NULL") {
        "SET NULL"
    } else {
        "RESTRICT"
    };
    Some((fk_col, target_table, target_col, on_delete))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_mariadb_create_table_to_parseable_hpql() -> Result<(), hpql_core::HpqlError> {
        let dump = r"
            CREATE TABLE `users` (
              `id` bigint NOT NULL,
              `email` varchar(191) NOT NULL,
              `active` tinyint(1) NOT NULL,
              PRIMARY KEY (`id`),
              UNIQUE KEY `idx_email` (`email`)
            );
            CREATE TABLE `orders` (
              `id` bigint NOT NULL,
              `user_id` bigint NOT NULL,
              PRIMARY KEY (`id`),
              KEY `idx_user` (`user_id`),
              CONSTRAINT `UserPreferences_user_id_fkey` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
            );
        ";
        let report = translate_mariadb_dump(dump);
        assert_eq!(report.tables, 2);
        assert_eq!(report.foreign_keys, 1);
        let stmts = hpql_lang::parse_program(&report.ddl)?;
        assert_eq!(stmts.len(), 2);
        Ok(())
    }

    #[test]
    fn malformed_parens_comments_and_unsafe_idents_never_panic_or_inject()
    -> Result<(), hpql_core::HpqlError> {
        let broken = "CREATE TABLE t ) ( ; CREATE TABLE `bad`id` (id INT);";
        let report = translate_mariadb_dump(broken);
        assert_eq!(report.tables, 0);

        let with_comment = r"
            CREATE TABLE `notes` (
              `id` bigint NOT NULL,
              `body` varchar(255) NOT NULL COMMENT 'a; b(c)',
              PRIMARY KEY (`id`)
            ) ENGINE=InnoDB COMMENT='trailing (paren); test';
        ";
        let ok = translate_mariadb_dump(with_comment);
        assert_eq!(ok.tables, 1);
        let stmts = hpql_lang::parse_program(&ok.ddl)?;
        assert_eq!(stmts.len(), 1);
        Ok(())
    }
}

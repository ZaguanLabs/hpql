//! Literal column attributes shared by the bridge and dump importer.

use crate::{Token, TokenKind, tokenize_limited};
use hpql_core::HpqlError;

#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct ColumnOptions<'a> {
    pub not_null: bool,
    pub unsigned: bool,
    pub primary_key: bool,
    pub auto_increment: bool,
    pub unique: bool,
    pub default: Option<&'a str>,
}

fn word(token: Option<&Token>, expected: &str) -> bool {
    matches!(token.map(|t| &t.kind), Some(TokenKind::Ident(s)) if s.eq_ignore_ascii_case(expected))
}

/// Parse one column specification, including its name and type. Never
/// interpret a quoted comment, default, parenthesized expression, or identifier as a constraint.
pub fn column_options(spec: &str) -> Result<ColumnOptions<'_>, HpqlError> {
    let tokens = tokenize_limited(spec, 32_768)?;
    let mut options = ColumnOptions::default();
    let mut paren_depth = 0usize;
    for (i, token) in tokens.iter().enumerate().skip(2) {
        match &token.kind {
            TokenKind::LParen => {
                paren_depth += 1;
                continue;
            }
            TokenKind::RParen => {
                paren_depth = paren_depth.saturating_sub(1);
                continue;
            }
            _ if paren_depth > 0 => continue,
            _ => {}
        }
        let TokenKind::Ident(name) = &token.kind else {
            continue;
        };
        let next = tokens.get(i + 1);
        match name.to_ascii_uppercase().as_str() {
            "UNSIGNED" => options.unsigned = true,
            "PRIMARY" if word(next, "key") => options.primary_key = true,
            "NOT" if word(next, "null") => options.not_null = true,
            "AUTO_INCREMENT" => options.auto_increment = true,
            "UNIQUE" => options.unique = true,
            "DEFAULT" => {
                let unsupported = || HpqlError::Syntax {
                    offset: token.span.start,
                    message: "expected a single literal column default".into(),
                };
                let first = next.ok_or_else(unsupported)?;
                let end = match &first.kind {
                    TokenKind::Minus | TokenKind::Plus
                        if matches!(
                            tokens.get(i + 2).map(|t| &t.kind),
                            Some(TokenKind::IntLit(_) | TokenKind::FloatLit(_))
                        ) =>
                    {
                        i + 2
                    }
                    TokenKind::StringLit(_) | TokenKind::IntLit(_) | TokenKind::FloatLit(_) => {
                        i + 1
                    }
                    _ if ["null", "true", "false"].iter().any(|kw| word(next, kw)) => i + 1,
                    _ => return Err(unsupported()),
                };
                if options.default.is_some()
                    || tokens
                        .get(end + 1)
                        .is_some_and(|t| !matches!(t.kind, TokenKind::Ident(_)))
                {
                    return Err(unsupported());
                }
                options.default = Some(&spec[first.span.start..tokens[end].span.end]);
            }
            _ => {}
        }
    }
    Ok(options)
}

/// Narrow types shared by the dump importer and live bridge. Never splice a
/// user-supplied type token into a translated statement.
pub fn precise_type(raw: &str, unsigned: bool) -> Option<String> {
    let raw_lower = raw.to_ascii_lowercase();
    let base = raw_lower.split('(').next()?;
    match base {
        "int" | "integer" if unsigned => Some("u32".into()),
        "smallint" if !unsigned => Some("i16".into()),
        "mediumtext" | "longtext" | "blob" if raw_lower == base => Some(base.into()),
        "char" => {
            let n = raw_lower
                .strip_prefix("char(")?
                .strip_suffix(')')?
                .parse::<u8>()
                .ok()?;
            (n > 0).then(|| format!("char({n})"))
        }
        "varbinary" => {
            let n = raw_lower
                .strip_prefix("varbinary(")?
                .strip_suffix(')')?
                .parse::<u16>()
                .ok()?;
            (n > 0).then(|| format!("varbinary({n})"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_constant_defaults_are_recognized() {
        let options = column_options(
            "`default` varchar(100) DEFAULT 'it''s NOT NULL, UNIQUE' COMMENT 'default 5'",
        )
        .unwrap();
        assert_eq!(options.default, Some("'it''s NOT NULL, UNIQUE'"));
        assert!(!options.not_null && !options.unique);
        assert!(column_options("n int DEFAULT 1+2").is_err());
        assert!(column_options("n int DEFAULT 1 DEFAULT 2").is_err());
        assert!(column_options("at timestamp DEFAULT CURRENT_TIMESTAMP").is_err());
        assert_eq!(
            column_options("n int DEFAULT -1 NOT NULL").unwrap().default,
            Some("-1")
        );
        let checked = column_options("n int CHECK (n IS NOT NULL AND n > 0)").unwrap();
        assert!(!checked.not_null);
        assert_eq!(
            column_options("r double DEFAULT +1.25").unwrap().default,
            Some("+1.25")
        );
    }
}

#[cfg(test)]
mod type_tests {
    use super::*;

    #[test]
    fn signedness_comes_from_the_column_specification() {
        for (spec, result) in [
            ("n int(10) UNSIGNED NOT NULL", Some("u32")),
            ("n int DEFAULT 0 COMMENT 'UNSIGNED'", None),
            ("n smallint(6)", Some("i16")),
            ("n smallint unsigned", None),
            ("n varbinary(1024)", Some("varbinary(1024)")),
            ("n CHAR(16)", Some("char(16)")),
            ("n char(0)", None),
            ("n char(256)", None),
            ("n varbinary(65536)", None),
            ("n char(16);DROP", None),
        ] {
            let options = column_options(spec).unwrap();
            let raw = spec.split_whitespace().nth(1).unwrap();
            assert_eq!(precise_type(raw, options.unsigned).as_deref(), result);
        }
    }
}

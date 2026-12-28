#![forbid(unsafe_code)]

//! Lexer, parser, and AST for the HPQL query language.

pub mod ast;
pub mod mysql;
pub mod parser;
pub mod sqlite;

use hpql_core::HpqlError;

pub use ast::{CursorSpec, Statement};
pub use parser::{parse_expr, parse_program, parse_statement};

const MAX_PROGRAM_BYTES: usize = 64 * 1024 * 1024;
const MAX_PROGRAM_TOKENS: usize = 2_000_000;

/// Splits an HPQL script into individual statement slices using lexer token spans.
/// Comments and semicolons inside string literals or quoted identifiers never split statements.
pub fn split_statements(input: &str) -> Result<Vec<&str>, HpqlError> {
    if input.len() > MAX_PROGRAM_BYTES {
        return Err(HpqlError::ResourceLimit(
            "program exceeds 64 MiB limit".into(),
        ));
    }
    let tokens = tokenize_limited(input, MAX_PROGRAM_TOKENS)?;
    let mut out = Vec::new();
    let mut stmt_start: Option<usize> = None;
    let mut stmt_end: usize = 0;
    let mut saw_create = false;
    let mut in_trigger_header = false;
    let mut in_trigger_body = false;
    let mut case_depth: usize = 0;

    for tok in &tokens {
        if tok.kind == TokenKind::Semicolon {
            if in_trigger_body {
                stmt_end = tok.span.end;
                continue;
            }
            if let Some(start) = stmt_start.take() {
                let slice = input[start..stmt_end].trim();
                if !slice.is_empty() {
                    out.push(slice);
                }
            }
            saw_create = false;
            in_trigger_header = false;
            case_depth = 0;
            continue;
        }

        if stmt_start.is_none() {
            stmt_start = Some(tok.span.start);
            saw_create =
                matches!(&tok.kind, TokenKind::Ident(s) if s.eq_ignore_ascii_case("CREATE"));
            in_trigger_header = false;
            in_trigger_body = false;
            case_depth = 0;
        } else if saw_create {
            saw_create = false;
            if matches!(&tok.kind, TokenKind::Ident(s) if s.eq_ignore_ascii_case("TRIGGER")) {
                in_trigger_header = true;
            }
        } else if in_trigger_header {
            if matches!(&tok.kind, TokenKind::Ident(s) if s.eq_ignore_ascii_case("BEGIN")) {
                in_trigger_header = false;
                in_trigger_body = true;
            }
        } else if in_trigger_body && let TokenKind::Ident(s) = &tok.kind {
            if s.eq_ignore_ascii_case("CASE") {
                case_depth += 1;
            } else if s.eq_ignore_ascii_case("END") {
                if case_depth > 0 {
                    case_depth -= 1;
                } else {
                    in_trigger_body = false;
                }
            }
        }
        stmt_end = tok.span.end;
    }
    if let Some(start) = stmt_start {
        let slice = input[start..stmt_end].trim();
        if !slice.is_empty() {
            out.push(slice);
        }
    }
    Ok(out)
}

/// Byte span in the source query text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// Lexical token kinds produced by [`tokenize`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenKind {
    Ident(String),
    QuotedIdent(String),
    Param(String),
    StringLit(String),
    IntLit(String),
    FloatLit(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Colon,
    Dot,
    Question,
    Star,
    Plus,
    Minus,
    Slash,
    Percent,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Shl,
    Shr,
    BitAnd,
    BitOr,
    Concat,
    At,
}

/// A single token paired with its source [`Span`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// Tokenizes an HPQL source string into a vector of [`Token`]s.
pub fn tokenize(input: &str) -> Result<Vec<Token>, HpqlError> {
    tokenize_limited(input, usize::MAX)
}

fn tokenize_limited(input: &str, limit: usize) -> Result<Vec<Token>, HpqlError> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(next_i) = skip_comment(bytes, i)? {
            i = next_i;
            continue;
        }

        if tokens.len() == limit {
            return Err(HpqlError::ResourceLimit(
                "statement token limit exceeded".into(),
            ));
        }
        let (token, next_i) = lex_next(input, bytes, i)?;
        tokens.push(token);
        i = next_i;
    }

    Ok(tokens)
}

fn skip_comment(bytes: &[u8], i: usize) -> Result<Option<usize>, HpqlError> {
    if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
        let mut pos = i + 2;
        while pos < bytes.len() && bytes[pos] != b'\n' {
            pos += 1;
        }
        return Ok(Some(pos));
    }
    if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
        let mut pos = i + 2;
        while pos + 1 < bytes.len() {
            if bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
                return Ok(Some(pos + 2));
            }
            pos += 1;
        }
        return Err(HpqlError::Syntax {
            offset: i,
            message: "unterminated block comment".to_owned(),
        });
    }
    Ok(None)
}

fn lex_next(input: &str, bytes: &[u8], start: usize) -> Result<(Token, usize), HpqlError> {
    match bytes[start] {
        b'$' => lex_param(input, bytes, start),
        b'\'' => lex_string(input, bytes, start),
        b'`' => lex_backtick_ident(input, bytes, start),
        b if b.is_ascii_alphabetic() || b == b'_' => Ok(lex_ident(input, bytes, start)),
        b if b.is_ascii_digit() => Ok(lex_number(input, bytes, start)),
        _ => lex_operator(input, bytes, start),
    }
}

fn lex_backtick_ident(
    input: &str,
    bytes: &[u8],
    start: usize,
) -> Result<(Token, usize), HpqlError> {
    let name_start = start + 1;
    let mut i = name_start;
    while i < bytes.len() && bytes[i] != b'`' {
        i += 1;
    }
    if i >= bytes.len() || i == name_start {
        return Err(HpqlError::Syntax {
            offset: start,
            message: "unterminated or empty backtick identifier".to_owned(),
        });
    }
    let ident = &input[name_start..i];
    if ident.len() > 256 || ident.chars().any(char::is_control) {
        return Err(HpqlError::Syntax {
            offset: start,
            message: "invalid backtick identifier (too long or contains control characters)"
                .to_owned(),
        });
    }
    let end = i + 1;
    Ok((
        Token {
            kind: TokenKind::QuotedIdent(ident.to_owned()),
            span: Span { start, end },
        },
        end,
    ))
}

fn lex_param(input: &str, bytes: &[u8], start: usize) -> Result<(Token, usize), HpqlError> {
    let name_start = start + 1;
    let mut i = name_start;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == name_start {
        return Err(HpqlError::Syntax {
            offset: start,
            message: "expected parameter name after `$`".to_owned(),
        });
    }
    Ok((
        Token {
            kind: TokenKind::Param(input[name_start..i].to_owned()),
            span: Span { start, end: i },
        },
        i,
    ))
}

fn lex_string(input: &str, bytes: &[u8], start: usize) -> Result<(Token, usize), HpqlError> {
    let mut i = start + 1;
    let mut value = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 1;
            let ch = input[i..].chars().next().expect("escaped character");
            let decoded = match ch {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                '0' => '\0',
                other => other,
            };
            value.push(decoded);
            i += ch.len_utf8();
        } else if bytes[i] == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
            value.push('\'');
            i += 2;
        } else if bytes[i] == b'\'' {
            let end = i + 1;
            return Ok((
                Token {
                    kind: TokenKind::StringLit(value),
                    span: Span { start, end },
                },
                end,
            ));
        } else {
            let ch = input[i..].chars().next().ok_or_else(|| HpqlError::Syntax {
                offset: i,
                message: "unexpected end of string".to_owned(),
            })?;
            value.push(ch);
            i += ch.len_utf8();
        }
    }
    Err(HpqlError::Syntax {
        offset: start,
        message: "unterminated string literal".to_owned(),
    })
}

fn lex_ident(input: &str, bytes: &[u8], start: usize) -> (Token, usize) {
    let mut i = start;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    (
        Token {
            kind: TokenKind::Ident(input[start..i].to_owned()),
            span: Span { start, end: i },
        },
        i,
    )
}

fn lex_number(input: &str, bytes: &[u8], start: usize) -> (Token, usize) {
    let mut i = start;
    let mut is_float = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
        is_float = true;
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        let mut exp = i + 1;
        if exp < bytes.len() && matches!(bytes[exp], b'+' | b'-') {
            exp += 1;
        }
        if exp < bytes.len() && bytes[exp].is_ascii_digit() {
            is_float = true;
            i = exp + 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
    }
    let text = input[start..i].to_owned();
    let kind = if is_float {
        TokenKind::FloatLit(text)
    } else {
        TokenKind::IntLit(text)
    };
    (
        Token {
            kind,
            span: Span { start, end: i },
        },
        i,
    )
}

fn lex_operator(input: &str, bytes: &[u8], start: usize) -> Result<(Token, usize), HpqlError> {
    if start + 1 < bytes.len() {
        let two = match (bytes[start], bytes[start + 1]) {
            (b'!', b'=') | (b'<', b'>') => Some(TokenKind::NotEq),
            (b'<', b'=') => Some(TokenKind::LtEq),
            (b'>', b'=') => Some(TokenKind::GtEq),
            (b'<', b'<') => Some(TokenKind::Shl),
            (b'>', b'>') => Some(TokenKind::Shr),
            (b'|', b'|') => Some(TokenKind::Concat),
            _ => None,
        };
        if let Some(kind) = two {
            let end = start + 2;
            return Ok((
                Token {
                    kind,
                    span: Span { start, end },
                },
                end,
            ));
        }
    }

    let kind = match bytes[start] {
        b'(' => TokenKind::LParen,
        b')' => TokenKind::RParen,
        b'{' => TokenKind::LBrace,
        b'}' => TokenKind::RBrace,
        b'[' => TokenKind::LBracket,
        b']' => TokenKind::RBracket,
        b',' => TokenKind::Comma,
        b';' => TokenKind::Semicolon,
        b':' => TokenKind::Colon,
        b'.' => TokenKind::Dot,
        b'?' => TokenKind::Question,
        b'*' => TokenKind::Star,
        b'+' => TokenKind::Plus,
        b'-' => TokenKind::Minus,
        b'/' => TokenKind::Slash,
        b'%' => TokenKind::Percent,
        b'=' => TokenKind::Eq,
        b'<' => TokenKind::Lt,
        b'>' => TokenKind::Gt,
        b'&' => TokenKind::BitAnd,
        b'|' => TokenKind::BitOr,
        b'@' => TokenKind::At,
        _ => {
            let ch = input[start..].chars().next().unwrap_or('\u{FFFD}');
            return Err(HpqlError::Syntax {
                offset: start,
                message: format!("unexpected character `{ch}`"),
            });
        }
    };
    let end = start + 1;
    Ok((
        Token {
            kind,
            span: Span { start, end },
        },
        end,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_nested_and_vector_query() -> Result<(), HpqlError> {
        let q = "GET products WHERE in_stock = true NEAR(embedding, $vec, LIMIT 10) SELECT id, category { name };";
        let tokens = tokenize(q)?;
        assert!(
            tokens
                .iter()
                .any(|t| t.kind == TokenKind::Param("vec".to_owned()))
        );
        assert!(tokens.iter().any(|t| t.kind == TokenKind::LBrace));
        assert!(tokens.iter().any(|t| t.kind == TokenKind::Semicolon));
        Ok(())
    }

    #[test]
    fn tokenize_mariadb_style_user() -> Result<(), HpqlError> {
        let q = "CREATE USER 'app'@'10.0.0.%' IDENTIFIED BY 'secret';";
        let tokens = tokenize(q)?;
        assert!(tokens.iter().any(|t| t.kind == TokenKind::At));
        assert!(
            tokens
                .iter()
                .any(|t| t.kind == TokenKind::StringLit("10.0.0.%".to_owned()))
        );
        Ok(())
    }

    #[test]
    fn parse_ddl_nested_join_and_vector_queries() -> Result<(), HpqlError> {
        let ddl = r"
            TABLE products {
                id uuid7 PRIMARY KEY,
                category_id uuid7 REFERENCES categories(id) ON DELETE RESTRICT,
                name str,
                embedding vec<f32, 3>,
                INDEX idx_cat (category_id),
                VECTOR INDEX idx_emb (embedding) USING HNSW METRIC cosine
            };
        ";
        let stmt = parse_statement(ddl)?;
        assert!(matches!(stmt, Statement::CreateTable { .. }));

        let nested = r"
            GET users
              WHERE email = $email
              SELECT id, name,
                orders(WHERE status = 'paid' ORDER BY created_at DESC LIMIT 5) {
                  id, total_cents
                }
              LIMIT 1;
        ";
        let stmt = parse_statement(nested)?;
        assert!(matches!(stmt, Statement::Get(_)));

        let hybrid = r"
            GET products
              WHERE in_stock = true
              NEAR(embedding, [0.1, 0.2, 0.3], LIMIT 5)
              SELECT id, name, _distance;
        ";
        let stmt = parse_statement(hybrid)?;
        assert!(matches!(stmt, Statement::Get(_)));

        let join = r"
            GET orders o
              INNER JOIN users u ON o.user_id = u.id
              WHERE o.status = 'paid'
              FOR UPDATE
              SELECT o.id, u.name;
        ";
        let stmt = parse_statement(join)?;
        assert!(matches!(stmt, Statement::Get(_)));
        Ok(())
    }

    #[test]
    fn lexer_splitter_escapes_and_fail_closed_check() {
        let script = "-- safe; DROP DATABASE prod;\n/* also; ignored */ PUT t { s: 'a;b\\nc\\0' }; GET t SCAN;";
        let parts = split_statements(script).unwrap();
        assert_eq!(parts.len(), 2);
        assert!(parts[0].starts_with("PUT t"));
        assert_eq!(parts[1], "GET t SCAN");

        let tokens = tokenize("'line1\\n\\r\\t\\0end'").unwrap();
        assert_eq!(
            tokens[0].kind,
            TokenKind::StringLit("line1\n\r\t\0end".to_owned())
        );

        assert!(tokenize("`bad\nid`").is_err());
        assert!(tokenize("`bad\0id`").is_err());
        let err = tokenize("€").unwrap_err().to_string();
        assert!(err.contains('€'), "{err}");

        assert!(parse_statement("TABLE t { id i64 PRIMARY KEY, x i64 CHECK (x > 0) };").is_err());
        assert!(parse_program("BEGIN COMMIT").is_err());
    }
}

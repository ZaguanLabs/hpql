#![forbid(unsafe_code)]

//! Lexer, parser, and AST for the HPQL query language.

pub mod ast;
pub mod mysql;
pub mod parser;

use hpql_core::HpqlError;

pub use ast::Statement;
pub use parser::{parse_program, parse_statement};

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
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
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
        _ => lex_operator(bytes, start),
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
    let end = i + 1;
    Ok((
        Token {
            kind: TokenKind::QuotedIdent(input[name_start..i].to_owned()),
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
            value.push(ch);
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

fn lex_operator(bytes: &[u8], start: usize) -> Result<(Token, usize), HpqlError> {
    if start + 1 < bytes.len() {
        let two = match (bytes[start], bytes[start + 1]) {
            (b'!', b'=') | (b'<', b'>') => Some(TokenKind::NotEq),
            (b'<', b'=') => Some(TokenKind::LtEq),
            (b'>', b'=') => Some(TokenKind::GtEq),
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
        b'=' => TokenKind::Eq,
        b'<' => TokenKind::Lt,
        b'>' => TokenKind::Gt,
        b'@' => TokenKind::At,
        other => {
            return Err(HpqlError::Syntax {
                offset: start,
                message: format!("unexpected character `{}`", other as char),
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
}

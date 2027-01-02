#![forbid(unsafe_code)]

//! Recursive-descent parser for HPQL statements.

use hpql_core::{
    CheckConstraintDef, ColumnDef, ColumnDefault, ColumnType, FkAction, ForeignKeyDef,
    FulltextIndexDef, FulltextTokenizer, GeneratedColumnDef, GeneratedStorage, HpqlError, IndexDef,
    SortOrder, TableDef, VectorIndexDef, VectorMetric,
};

use crate::ast::{
    AlterAction, BinOp, ColRef, ConflictAction, ConflictPolicy, CursorSpec, DeleteQuery, Expr,
    GetQuery, Grouping, JoinClause, JoinKind, NearClause, NestedSelect, NullsOrder, OnConflict,
    OrderItem, PutQuery, SelectItem, Statement, UpdateQuery,
};
use crate::{Token, TokenKind};

/// Maximum UTF-8 byte length accepted by [`parse_statement`].
pub const MAX_STATEMENT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum lexical tokens accepted by [`parse_statement`].
pub const MAX_STATEMENT_TOKENS: usize = 524_288;

/// Parses a single HPQL statement from source text.
pub fn parse_statement(input: &str) -> Result<Statement, HpqlError> {
    if input.len() > MAX_STATEMENT_BYTES {
        return Err(HpqlError::ResourceLimit("statement exceeds 8 MiB".into()));
    }
    let tokens = crate::tokenize_limited(input, MAX_STATEMENT_TOKENS)?;
    let mut parser = Parser::new(input, &tokens);
    let stmt = parser.parse_stmt()?;
    parser.eat_kind(&TokenKind::Semicolon);
    if !parser.is_eof() {
        return Err(parser.err("unexpected trailing tokens after statement"));
    }
    Ok(stmt)
}

/// Parses a standalone HPQL expression (e.g., partial-index `WHERE` predicates).
pub fn parse_expr(input: &str) -> Result<Expr, HpqlError> {
    if input.len() > 64 * 1024 {
        return Err(HpqlError::ResourceLimit("expression exceeds 64 KiB".into()));
    }
    let tokens = crate::tokenize_limited(input, 4_096)?;
    let mut parser = Parser::new(input, &tokens);
    let expr = parser.parse_expr()?;
    if !parser.is_eof() {
        return Err(parser.err("unexpected trailing tokens after expression"));
    }
    Ok(expr)
}

/// Parses one or more semicolon-separated HPQL statements.
pub fn parse_program(input: &str) -> Result<Vec<Statement>, HpqlError> {
    if input.len() > crate::MAX_PROGRAM_BYTES {
        return Err(HpqlError::ResourceLimit(
            "program exceeds 64 MiB limit".into(),
        ));
    }
    let tokens = crate::tokenize_limited(input, crate::MAX_PROGRAM_TOKENS)?;
    let mut parser = Parser::new(input, &tokens);
    let mut stmts = Vec::new();
    while !parser.is_eof() {
        hpql_core::budget::check_interrupt()?;
        while parser.eat_kind(&TokenKind::Semicolon) {}
        if parser.is_eof() {
            break;
        }
        if stmts.len() >= 100_000 {
            return Err(HpqlError::ResourceLimit(
                "program statement limit exceeded".into(),
            ));
        }
        // Reset per-statement operator counter so large dumps do not accumulate across statements.
        parser.operators = 0;
        parser.chain_height = 0;
        let stmt_start_tok = parser.pos;
        let stmt_start_byte = parser.peek().map_or(input.len(), |t| t.span.start);
        stmts.push(parser.parse_stmt()?);
        let stmt_end_byte = parser
            .tokens
            .get(parser.pos.saturating_sub(1))
            .map_or(stmt_start_byte, |t| t.span.end);
        if parser.pos.saturating_sub(stmt_start_tok) > MAX_STATEMENT_TOKENS
            || stmt_end_byte.saturating_sub(stmt_start_byte) > MAX_STATEMENT_BYTES
        {
            return Err(HpqlError::ResourceLimit(
                "statement exceeds per-statement size or token limit".into(),
            ));
        }
        if !parser.is_eof() {
            parser.expect_kind(&TokenKind::Semicolon)?;
        }
    }
    Ok(stmts)
}

struct Parser<'a> {
    input: &'a str,
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
    expr_depth: usize,
    operators: usize,
    chain_height: usize,
    counters: Vec<String>,
    tuple_lparens: Option<Vec<bool>>,
}

const MAX_STMT_NESTING: usize = 32;
const MAX_EXPR_NESTING: usize = 128;
const MAX_EXPRESSION_OPERATORS: usize = 16_384;
const MAX_CHAIN_HEIGHT: usize = 256;
const MAX_CTES: usize = 128;
const MAX_USING_COLS: usize = 256;

fn build_balanced_binary(terms: Vec<Expr>, op: BinOp) -> Expr {
    fn combine(terms: &mut std::vec::IntoIter<Expr>, n: usize, op: BinOp) -> Expr {
        if n == 1 {
            return terms.next().expect("counted operand");
        }
        let left = n.div_ceil(2);
        Expr::Binary {
            left: Box::new(combine(terms, left, op)),
            op,
            right: Box::new(combine(terms, n - left, op)),
        }
    }
    let n = terms.len();
    debug_assert!(n >= 1);
    combine(&mut terms.into_iter(), n, op)
}

fn expr_node_count_capped(root: &Expr, cap: usize) -> usize {
    let mut stack = vec![root];
    let mut count = 0usize;
    while let Some(node) = stack.pop() {
        count += 1;
        if count > cap {
            return count;
        }
        match node {
            Expr::Not(e) | Expr::Collate { expr: e, .. } | Expr::IsNull { expr: e, .. } => {
                stack.push(e);
            }
            Expr::Binary { left, right, .. } => {
                stack.push(left);
                stack.push(right);
            }
            Expr::InList { expr, list, .. } => {
                stack.push(expr);
                stack.extend(list.iter());
            }
            Expr::InSubquery { expr, .. } => stack.push(expr),
            Expr::TupleCmpSubquery { lhs, .. } | Expr::TupleInSubquery { lhs, .. } => {
                stack.extend(lhs.iter());
            }
            Expr::Case {
                subject,
                branches,
                else_expr,
            } => {
                if let Some(s) = subject {
                    stack.push(s);
                }
                for (w, t) in branches {
                    stack.push(w);
                    stack.push(t);
                }
                if let Some(e) = else_expr {
                    stack.push(e);
                }
            }
            Expr::FuncCall { args, .. } => stack.extend(args.iter()),
            Expr::Window { func, over } => {
                stack.push(func);
                stack.extend(over.partition_by.iter());
                stack.extend(over.order_by.iter().map(|o| &o.expr));
            }
            Expr::GroupConcat(gc) => stack.extend(gc.expressions()),
            Expr::OrderedAgg(oa) => stack.extend(oa.expressions()),
            Expr::FilteredAgg { agg, filter } => {
                stack.push(agg);
                stack.push(filter);
            }
            Expr::Exists {
                filter: Some(f), ..
            } => stack.push(f),
            _ => {}
        }
    }
    count
}

fn compute_tuple_lparens(tokens: &[Token]) -> Vec<bool> {
    let mut out = vec![false; tokens.len()];
    let mut stack: Vec<usize> = Vec::new();
    for (idx, tok) in tokens.iter().enumerate() {
        match tok.kind {
            TokenKind::LParen => stack.push(idx),
            TokenKind::RParen => {
                let _ = stack.pop();
            }
            TokenKind::Comma => {
                if let Some(&open_idx) = stack.last() {
                    out[open_idx] = true;
                }
            }
            _ => {}
        }
    }
    out
}

impl<'a> Parser<'a> {
    const fn new(input: &'a str, tokens: &'a [Token]) -> Self {
        Self {
            input,
            tokens,
            pos: 0,
            depth: 0,
            expr_depth: 0,
            operators: 0,
            chain_height: 0,
            counters: Vec::new(),
            tuple_lparens: None,
        }
    }

    fn nested<T>(
        &mut self,
        parse: impl FnOnce(&mut Self) -> Result<T, HpqlError>,
    ) -> Result<T, HpqlError> {
        if self.depth >= MAX_STMT_NESTING {
            return Err(HpqlError::ResourceLimit(
                "statement nesting limit exceeded".into(),
            ));
        }
        hpql_core::budget::check_interrupt()?;
        self.depth += 1;
        let result = parse(self);
        self.depth -= 1;
        result
    }

    // Bound the expression's total width independently from the recursive
    // paths walked by planning, evaluation, cloning and drop.
    fn count_operator(&mut self) -> Result<(), HpqlError> {
        self.add_operators(1)
    }

    fn add_operators(&mut self, n: usize) -> Result<(), HpqlError> {
        self.operators = self.operators.saturating_add(n);
        if self.operators > MAX_EXPRESSION_OPERATORS {
            return Err(HpqlError::ResourceLimit(
                "expression operator limit exceeded".into(),
            ));
        }
        Ok(())
    }

    fn extend_chain(&mut self, levels: usize) -> Result<(), HpqlError> {
        self.chain_height += levels;
        if self.chain_height > MAX_CHAIN_HEIGHT {
            return Err(HpqlError::ResourceLimit(
                "expression operator depth limit exceeded".into(),
            ));
        }
        Ok(())
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn peek_n(&self, n: usize) -> Option<&'a Token> {
        self.tokens.get(self.pos + n)
    }

    fn bump(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn current_offset(&self) -> usize {
        self.peek()
            .map(|t| t.span.start)
            .or_else(|| self.tokens.last().map(|t| t.span.end))
            .unwrap_or(0)
    }

    fn err(&self, message: impl Into<String>) -> HpqlError {
        HpqlError::Syntax {
            offset: self.current_offset(),
            message: message.into(),
        }
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Token { kind: TokenKind::Ident(s), .. }) if s.eq_ignore_ascii_case(kw))
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), HpqlError> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(self.err(format!("expected keyword `{kw}`")))
        }
    }

    fn eat_kind(&mut self, expected: &TokenKind) -> bool {
        if self.peek().is_some_and(|t| &t.kind == expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_kind(&mut self, expected: &TokenKind) -> Result<(), HpqlError> {
        if self.eat_kind(expected) {
            Ok(())
        } else {
            Err(self.err(format!("expected `{expected:?}`")))
        }
    }

    fn expect_ident(&mut self) -> Result<String, HpqlError> {
        match self.bump() {
            Some(Token {
                kind: TokenKind::Ident(s) | TokenKind::QuotedIdent(s),
                ..
            }) => Ok(s.clone()),
            _ => Err(self.err("expected identifier")),
        }
    }

    fn expect_string(&mut self) -> Result<String, HpqlError> {
        match self.bump() {
            Some(Token {
                kind: TokenKind::StringLit(s),
                ..
            }) => Ok(s.clone()),
            _ => Err(self.err("expected string literal")),
        }
    }

    fn expect_usize(&mut self) -> Result<usize, HpqlError> {
        match self.bump() {
            Some(Token {
                kind: TokenKind::IntLit(s),
                ..
            }) => s
                .parse::<usize>()
                .map_err(|_| self.err(format!("invalid unsigned integer `{s}`"))),
            _ => Err(self.err("expected integer literal")),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn parse_stmt(&mut self) -> Result<Statement, HpqlError> {
        if self.eat_kw("CREATE") {
            return self.parse_create();
        }
        if self.eat_kw("DROP") {
            return self.parse_drop();
        }
        if self.eat_kw("USE") {
            return Ok(Statement::UseDatabase {
                name: self.expect_ident()?,
            });
        }
        if self.eat_kw("SHOW") {
            return self.parse_show();
        }
        if self.eat_kw("GRANT") {
            return self.parse_grant_or_revoke(true);
        }
        if self.eat_kw("REVOKE") {
            return self.parse_grant_or_revoke(false);
        }
        if self.eat_kw("TEMPORARY") || self.eat_kw("TEMP") {
            self.expect_kw("TABLE")?;
            return self.parse_create_table(true);
        }
        if self.eat_kw("TABLE") {
            return self.parse_create_table(false);
        }
        if self.eat_kw("ALTER") {
            return self.parse_alter();
        }
        for keyword in ["SEARCH", "CHANGES", "TRACK", "TRAVERSE", "HISTORY"] {
            if self.eat_kw(keyword) {
                let table = self.expect_ident()?;
                let Some(Token {
                    kind: TokenKind::Param(request),
                    ..
                }) = self.bump()
                else {
                    return Err(self.err("expected bound request parameter"));
                };
                let request = request.clone();
                return Ok(match keyword {
                    "SEARCH" => Statement::Search { table, request },
                    "CHANGES" => Statement::Changes { table, request },
                    "TRACK" => Statement::Track { table, request },
                    "TRAVERSE" => Statement::Traverse { table, request },
                    _ => Statement::History { table, request },
                });
            }
        }
        if self.eat_kw("GET") {
            return Ok(Statement::Get(Box::new(self.parse_get()?)));
        }
        if self.eat_kw("WITH") {
            return self.parse_with_stmt();
        }
        if self.eat_kw("PUT") {
            return Ok(Statement::Put(self.parse_put()?));
        }
        if self.eat_kw("UPDATE") {
            return Ok(Statement::Update(self.parse_update()?));
        }
        if self.eat_kw("DELETE") {
            return Ok(Statement::Delete(self.parse_delete()?));
        }
        if self.eat_kw("BEGIN") {
            return Ok(Statement::Begin);
        }
        if self.eat_kw("COMMIT") {
            return Ok(Statement::Commit);
        }
        if self.eat_kw("SAVEPOINT") {
            let name = self.expect_ident()?;
            return Ok(Statement::Savepoint { name });
        }
        if self.eat_kw("RELEASE") {
            let _ = self.eat_kw("SAVEPOINT");
            let name = self.expect_ident()?;
            return Ok(Statement::ReleaseSavepoint { name });
        }
        if self.eat_kw("ROLLBACK") {
            let _ = self.eat_kw("WORK");
            if self.eat_kw("TO") {
                let _ = self.eat_kw("SAVEPOINT");
                let name = self.expect_ident()?;
                return Ok(Statement::RollbackToSavepoint { name });
            }
            return Ok(Statement::Rollback);
        }
        if self.eat_kw("SET") {
            let key = self.expect_ident()?;
            self.expect_kind(&TokenKind::Eq)?;
            let value = self.parse_expr()?;
            return Ok(Statement::SetOption { key, value });
        }
        if self.eat_kw("EXPLAIN") {
            if self.eat_kw("ANALYZE") {
                if self.eat_kw("WITH") {
                    return Ok(Statement::Analyze(Box::new(self.parse_with_get()?)));
                }
                self.expect_kw("GET")?;
                return Ok(Statement::Analyze(Box::new(self.parse_get()?)));
            }
            let inner = self.nested(Self::parse_stmt)?;
            return Ok(Statement::Explain(Box::new(inner)));
        }
        if self.is_kw("SELECT") {
            return Err(self.err(
                "unexpected `SELECT` at start of statement (hint: native HPQL is table-first: `GET <table> [WHERE ...] SELECT ...`, or use SQLite-SQL mode)",
            ));
        }
        if self.is_kw("INSERT") {
            return Err(self.err(
                "unexpected `INSERT` (hint: native HPQL uses `PUT <table> { col: val }` or `PUT <table> (cols) FROM GET ...`)",
            ));
        }
        if self.is_kw("PRAGMA") {
            return Err(self.err(
                "unexpected `PRAGMA` in native HPQL (hint: PRAGMA statements are supported in SQLite-SQL mode via `execute_sql`/`query_sql`)",
            ));
        }
        Err(self.err("expected statement keyword"))
    }

    fn parse_create(&mut self) -> Result<Statement, HpqlError> {
        let is_temp = self.eat_kw("TEMPORARY") || self.eat_kw("TEMP");
        if is_temp && !self.is_kw("TABLE") {
            return Err(self.err("TEMP / TEMPORARY is only supported with TABLE"));
        }
        if self.eat_kw("DATABASE") {
            let if_not_exists = self.eat_if_not_exists()?;
            let name = self.expect_ident()?;
            Ok(Statement::CreateDatabase {
                name,
                if_not_exists,
            })
        } else if self.eat_kw("USER") {
            let if_not_exists = self.eat_if_not_exists()?;
            let (username, host) = self.parse_user_spec()?;
            self.expect_kw("IDENTIFIED")?;
            self.expect_kw("BY")?;
            let password = self.expect_string()?;
            Ok(Statement::CreateUser {
                username,
                host,
                password,
                if_not_exists,
            })
        } else if self.eat_kw("TABLE") {
            self.parse_create_table(is_temp)
        } else if self.eat_kw("TRIGGER") {
            self.parse_create_trigger()
        } else {
            Err(self.err("expected DATABASE, USER, TABLE, or TRIGGER after CREATE"))
        }
    }

    fn parse_create_trigger(&mut self) -> Result<Statement, HpqlError> {
        let if_not_exists = self.eat_if_not_exists()?;
        let name = self.expect_ident()?;
        let timing = if self.eat_kw("BEFORE") {
            hpql_core::TriggerTiming::Before
        } else {
            self.expect_kw("AFTER")?;
            hpql_core::TriggerTiming::After
        };
        let event = if self.eat_kw("INSERT") {
            hpql_core::TriggerEvent::Insert
        } else if self.eat_kw("DELETE") {
            hpql_core::TriggerEvent::Delete
        } else if self.eat_kw("UPDATE") {
            let columns = if self.eat_kw("OF") {
                let mut cols = vec![self.expect_ident()?];
                while self.eat_kind(&TokenKind::Comma) {
                    cols.push(self.expect_ident()?);
                }
                Some(cols)
            } else {
                None
            };
            hpql_core::TriggerEvent::Update { columns }
        } else {
            return Err(self.err("expected INSERT, UPDATE, or DELETE after AFTER"));
        };
        self.expect_kw("ON")?;
        let table = self.expect_ident()?;
        if self.eat_kw("FOR") {
            self.expect_kw("EACH")?;
            self.expect_kw("ROW")?;
        }
        let when_expr = if self.eat_kw("WHEN") {
            let start_off = self.peek().map_or(self.input.len(), |t| t.span.start);
            let _ = self.parse_expr()?;
            let end_off = self
                .pos
                .checked_sub(1)
                .and_then(|i| self.tokens.get(i))
                .map_or(start_off, |t| t.span.end);
            Some(self.input[start_off..end_off].trim().to_owned())
        } else {
            None
        };
        self.expect_kw("BEGIN")?;
        let mut body_statements = Vec::new();
        while !self.eat_kw("END") {
            if self.peek().is_none() {
                return Err(self.err("expected END to close trigger body"));
            }
            let stmt_start = self.peek().map_or(self.input.len(), |t| t.span.start);
            let body_stmt = self.nested(Self::parse_stmt)?;
            if !matches!(
                body_stmt,
                Statement::Put(_) | Statement::Update(_) | Statement::Delete(_) | Statement::Get(_)
            ) {
                return Err(self.err("trigger body statements must be PUT, UPDATE, DELETE, or GET"));
            }
            let stmt_end = self
                .pos
                .checked_sub(1)
                .and_then(|i| self.tokens.get(i))
                .map_or(stmt_start, |t| t.span.end);
            let raw_stmt = self.input[stmt_start..stmt_end].trim().to_owned();
            if !raw_stmt.is_empty() {
                body_statements.push(raw_stmt);
            }
            if !self.eat_kind(&TokenKind::Semicolon) && !self.is_kw("END") {
                return Err(self.err("expected `;` after trigger body statement"));
            }
        }
        if body_statements.is_empty() {
            return Err(self.err("trigger body must contain at least one statement"));
        }
        Ok(Statement::CreateTrigger {
            trigger: hpql_core::TriggerDef {
                name,
                table,
                timing,
                event,
                when_expr,
                body_statements,
            },
            if_not_exists,
        })
    }

    fn parse_alter(&mut self) -> Result<Statement, HpqlError> {
        if self.eat_kw("USER") {
            let (username, host) = self.parse_user_spec()?;
            self.expect_kw("IDENTIFIED")?;
            self.expect_kw("BY")?;
            let password = self.expect_string()?;
            return Ok(Statement::AlterUser {
                username,
                host,
                password,
            });
        }
        self.expect_kw("TABLE")?;
        let table = self.expect_ident()?;
        let mut actions = Vec::new();
        loop {
            if self.eat_kw("ADD") {
                self.parse_alter_add(&mut actions)?;
            } else if self.eat_kw("SET") {
                self.expect_kw("TTL")?;
                actions.push(AlterAction::SetTtl(Some(self.expect_ident()?)));
            } else if self.eat_kw("DROP") {
                actions.push(self.parse_alter_drop()?);
            } else if self.eat_kw("ALTER") {
                actions.push(self.parse_alter_column()?);
            } else if self.eat_kw("MODIFY") {
                self.parse_alter_modify(&mut actions)?;
            } else if self.eat_kw("RENAME") {
                if self.eat_kw("TO") {
                    actions.push(AlterAction::RenameTable(self.expect_ident()?));
                } else {
                    let _ = self.eat_kw("COLUMN");
                    let old_col = self.expect_ident()?;
                    self.expect_kw("TO")?;
                    let new_col = self.expect_ident()?;
                    actions.push(AlterAction::RenameColumn(old_col, new_col));
                }
            } else {
                return Err(
                    self.err("expected ADD, SET, ALTER, MODIFY, RENAME or DROP in ALTER TABLE")
                );
            }
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(Statement::AlterTable { table, actions })
    }

    fn parse_alter_add(&mut self, actions: &mut Vec<AlterAction>) -> Result<(), HpqlError> {
        if self.eat_kw("INDEX") {
            actions.push(AlterAction::AddIndex(self.parse_index_def(false)?));
        } else if self.eat_kw("UNIQUE") {
            actions.push(AlterAction::AddIndex(self.parse_index_def(true)?));
        } else if self.eat_kw("VECTOR") {
            self.expect_kw("INDEX")?;
            actions.push(AlterAction::AddVectorIndex(self.parse_vector_index_def()?));
        } else if self.eat_kw("FULLTEXT") {
            self.expect_kw("INDEX")?;
            actions.push(AlterAction::AddFulltextIndex(
                self.parse_fulltext_index_def()?,
            ));
        } else if self.eat_kw("TTL") {
            actions.push(AlterAction::SetTtl(Some(self.expect_ident()?)));
        } else if self.eat_kw("CONSTRAINT") {
            let cname = self.expect_ident()?;
            if self.eat_kw("CHECK") {
                let expr_sql = self.parse_paren_expr_sql("CHECK")?;
                actions.push(AlterAction::AddCheck(CheckConstraintDef {
                    name: Some(cname),
                    expr_sql,
                }));
            } else if self.eat_kw("FOREIGN") {
                self.expect_kw("KEY")?;
                self.expect_kind(&TokenKind::LParen)?;
                let column = self.expect_ident()?;
                self.expect_kind(&TokenKind::RParen)?;
                self.expect_kw("REFERENCES")?;
                let fk = self.parse_fk_def()?;
                actions.push(AlterAction::AddForeignKey { column, fk });
            } else {
                return Err(self.err("expected CHECK or FOREIGN KEY after ADD CONSTRAINT <name>"));
            }
        } else if self.eat_kw("CHECK") {
            let expr_sql = self.parse_paren_expr_sql("CHECK")?;
            actions.push(AlterAction::AddCheck(CheckConstraintDef {
                name: None,
                expr_sql,
            }));
        } else if self.eat_kw("FOREIGN") {
            self.expect_kw("KEY")?;
            self.expect_kind(&TokenKind::LParen)?;
            let column = self.expect_ident()?;
            self.expect_kind(&TokenKind::RParen)?;
            self.expect_kw("REFERENCES")?;
            let fk = self.parse_fk_def()?;
            actions.push(AlterAction::AddForeignKey { column, fk });
        } else {
            let _ = self.eat_kw("COLUMN");
            let mut col_checks = Vec::new();
            let col = self.parse_column_def(&mut col_checks)?;
            actions.push(AlterAction::AddColumn(col));
            for ck in col_checks {
                actions.push(AlterAction::AddCheck(ck));
            }
        }
        Ok(())
    }

    fn parse_alter_drop(&mut self) -> Result<AlterAction, HpqlError> {
        if self.eat_kw("COLUMN") {
            Ok(AlterAction::DropColumn(self.expect_ident()?))
        } else if self.eat_kw("INDEX") {
            Ok(AlterAction::DropIndex(self.expect_ident()?))
        } else if self.eat_kw("VECTOR") {
            self.expect_kw("INDEX")?;
            Ok(AlterAction::DropVectorIndex(self.expect_ident()?))
        } else if self.eat_kw("FULLTEXT") {
            self.expect_kw("INDEX")?;
            Ok(AlterAction::DropFulltextIndex(self.expect_ident()?))
        } else if self.eat_kw("TTL") {
            Ok(AlterAction::SetTtl(None))
        } else if self.eat_kw("CONSTRAINT") {
            Ok(AlterAction::DropCheck(self.expect_ident()?))
        } else if self.eat_kw("CHECK") {
            if matches!(
                self.peek(),
                Some(Token {
                    kind: TokenKind::LParen,
                    ..
                })
            ) {
                Ok(AlterAction::DropCheckExpr(
                    self.parse_paren_expr_sql("CHECK")?,
                ))
            } else {
                Ok(AlterAction::DropCheck(self.expect_ident()?))
            }
        } else if self.eat_kw("FOREIGN") {
            self.expect_kw("KEY")?;
            let column = if self.eat_kind(&TokenKind::LParen) {
                let c = self.expect_ident()?;
                self.expect_kind(&TokenKind::RParen)?;
                c
            } else {
                self.expect_ident()?
            };
            Ok(AlterAction::DropForeignKey(column))
        } else {
            Err(self.err(
                "expected COLUMN, INDEX, VECTOR INDEX, FULLTEXT INDEX, TTL, CONSTRAINT, CHECK, or FOREIGN KEY after DROP",
            ))
        }
    }

    fn parse_alter_column(&mut self) -> Result<AlterAction, HpqlError> {
        let _ = self.eat_kw("COLUMN");
        let name = self.expect_ident()?;
        if self.eat_kw("SET") {
            if self.eat_kw("DEFAULT") {
                Ok(AlterAction::AlterDefault(name, Some(self.parse_default()?)))
            } else if self.eat_kw("NOT") {
                self.expect_kw("NULL")?;
                Ok(AlterAction::AlterColumnNullability {
                    column: name,
                    nullable: false,
                })
            } else {
                let _ = self.eat_kw("DATA");
                self.expect_kw("TYPE")?;
                let col_type = self.parse_type_spec()?;
                let nullable = self.eat_kind(&TokenKind::Question).then_some(true);
                Ok(AlterAction::AlterColumnType {
                    column: name,
                    col_type,
                    nullable,
                })
            }
        } else if self.eat_kw("DROP") {
            if self.eat_kw("DEFAULT") {
                Ok(AlterAction::AlterDefault(name, None))
            } else if self.eat_kw("NOT") {
                self.expect_kw("NULL")?;
                Ok(AlterAction::AlterColumnNullability {
                    column: name,
                    nullable: true,
                })
            } else {
                Err(self.err("expected DEFAULT or NOT NULL after ALTER COLUMN ... DROP"))
            }
        } else if self.eat_kw("TYPE") {
            let col_type = self.parse_type_spec()?;
            let nullable = self.eat_kind(&TokenKind::Question).then_some(true);
            Ok(AlterAction::AlterColumnType {
                column: name,
                col_type,
                nullable,
            })
        } else {
            Err(self.err(
                "expected SET DEFAULT, DROP DEFAULT, SET NOT NULL, DROP NOT NULL, or [SET DATA] TYPE after ALTER COLUMN",
            ))
        }
    }

    fn parse_alter_modify(&mut self, actions: &mut Vec<AlterAction>) -> Result<(), HpqlError> {
        let _ = self.eat_kw("COLUMN");
        let name = self.expect_ident()?;
        let col_type = self.parse_type_spec()?;
        let nullable = if self.eat_kind(&TokenKind::Question) {
            Some(true)
        } else if self.eat_kw("NOT") {
            self.expect_kw("NULL")?;
            Some(false)
        } else if self.eat_kw("NULL") {
            Some(true)
        } else {
            Some(false)
        };
        actions.push(AlterAction::AlterColumnType {
            column: name.clone(),
            col_type,
            nullable,
        });
        if self.eat_kw("DEFAULT") {
            actions.push(AlterAction::AlterDefault(name, Some(self.parse_default()?)));
        }
        Ok(())
    }

    fn parse_drop(&mut self) -> Result<Statement, HpqlError> {
        if self.eat_kw("DATABASE") {
            let if_exists = self.eat_if_exists()?;
            let name = self.expect_ident()?;
            Ok(Statement::DropDatabase { name, if_exists })
        } else if self.eat_kw("TABLE") {
            let if_exists = self.eat_if_exists()?;
            let name = self.expect_ident()?;
            Ok(Statement::DropTable { name, if_exists })
        } else if self.eat_kw("USER") {
            let if_exists = self.eat_if_exists()?;
            let (username, host) = self.parse_user_spec()?;
            Ok(Statement::DropUser {
                username,
                host,
                if_exists,
            })
        } else if self.eat_kw("TRIGGER") {
            let if_exists = self.eat_if_exists()?;
            let name = self.expect_ident()?;
            Ok(Statement::DropTrigger { name, if_exists })
        } else {
            Err(self.err("expected DATABASE, TABLE, USER, or TRIGGER after DROP"))
        }
    }

    fn parse_show(&mut self) -> Result<Statement, HpqlError> {
        if self.eat_kw("DATABASES") {
            Ok(Statement::ShowDatabases)
        } else if self.eat_kw("TABLES") {
            Ok(Statement::ShowTables)
        } else if self.eat_kw("USERS") {
            Ok(Statement::ShowUsers)
        } else if self.eat_kw("GRANTS") {
            let target = if self.eat_kw("FOR") {
                Some(self.parse_user_spec()?)
            } else {
                None
            };
            Ok(Statement::ShowGrants { target })
        } else if self.eat_kw("INDEXES") {
            self.expect_kw("ON")?;
            Ok(Statement::ShowIndexes {
                table: self.expect_ident()?,
            })
        } else if self.eat_kw("COLUMNS") {
            let _ = self.eat_kw("FROM") || self.eat_kw("ON");
            Ok(Statement::ShowColumns {
                table: self.expect_ident()?,
            })
        } else if self.eat_kw("TRIGGERS") {
            let table = if self.eat_kw("ON") || self.eat_kw("FROM") {
                Some(self.expect_ident()?)
            } else {
                None
            };
            Ok(Statement::ShowTriggers { table })
        } else if self.eat_kw("CREATE") {
            self.expect_kw("TABLE")?;
            Ok(Statement::ShowCreateTable {
                table: self.expect_ident()?,
            })
        } else {
            Err(self.err(
                "expected DATABASES, TABLES, USERS, GRANTS, INDEXES, COLUMNS, TRIGGERS, or CREATE TABLE after SHOW",
            ))
        }
    }

    fn parse_grant_or_revoke(&mut self, is_grant: bool) -> Result<Statement, HpqlError> {
        let mut privileges = vec![self.expect_ident()?.to_ascii_uppercase()];
        let _ = self.eat_kw("PRIVILEGES");
        while self.eat_kind(&TokenKind::Comma) {
            privileges.push(self.expect_ident()?.to_ascii_uppercase());
            let _ = self.eat_kw("PRIVILEGES");
        }
        self.expect_kw("ON")?;
        let database = if self.eat_kind(&TokenKind::Star) {
            "*".to_owned()
        } else {
            self.expect_ident()?
        };
        self.expect_kind(&TokenKind::Dot)?;
        let table = if self.eat_kind(&TokenKind::Star) {
            "*".to_owned()
        } else {
            self.expect_ident()?
        };
        if is_grant {
            self.expect_kw("TO")?;
        } else {
            self.expect_kw("FROM")?;
        }
        let (username, host) = self.parse_user_spec()?;
        if is_grant {
            Ok(Statement::Grant {
                privileges,
                database,
                table,
                username,
                host,
            })
        } else {
            Ok(Statement::Revoke {
                privileges,
                database,
                table,
                username,
                host,
            })
        }
    }

    fn parse_user_spec(&mut self) -> Result<(String, String), HpqlError> {
        let username = match self.peek() {
            Some(Token {
                kind: TokenKind::StringLit(_),
                ..
            }) => self.expect_string()?,
            _ => self.expect_ident()?,
        };
        let host = if self.eat_kind(&TokenKind::At) {
            match self.peek() {
                Some(Token {
                    kind: TokenKind::StringLit(_),
                    ..
                }) => self.expect_string()?,
                _ => self.expect_ident()?,
            }
        } else {
            "localhost".to_owned()
        };
        Ok((username, host))
    }

    fn eat_if_not_exists(&mut self) -> Result<bool, HpqlError> {
        if self.eat_kw("IF") {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn eat_if_exists(&mut self) -> Result<bool, HpqlError> {
        if self.eat_kw("IF") {
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn parse_create_table(&mut self, temporary: bool) -> Result<Statement, HpqlError> {
        let if_not_exists = self.eat_if_not_exists()?;
        let name = self.expect_ident()?;
        self.expect_kind(&TokenKind::LBrace)?;

        let mut columns = Vec::new();
        let mut primary_key_columns = Vec::new();
        let mut indexes = Vec::new();
        let mut vector_indexes = Vec::new();
        let mut fulltext_indexes = Vec::new();
        let mut check_constraints = Vec::new();
        let mut ttl_column = None;

        while !self.eat_kind(&TokenKind::RBrace) {
            if self.eat_kw("PRIMARY") {
                self.expect_kw("KEY")?;
                if !primary_key_columns.is_empty() {
                    return Err(self.err("duplicate table-level PRIMARY KEY clause"));
                }
                self.expect_kind(&TokenKind::LParen)?;
                loop {
                    primary_key_columns.push(self.expect_ident()?);
                    if !self.eat_kind(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect_kind(&TokenKind::RParen)?;
            } else if self.eat_kw("INDEX") {
                indexes.push(self.parse_index_def(false)?);
            } else if self.eat_kw("UNIQUE") {
                indexes.push(self.parse_index_def(true)?);
            } else if self.eat_kw("VECTOR") {
                self.expect_kw("INDEX")?;
                vector_indexes.push(self.parse_vector_index_def()?);
            } else if self.eat_kw("FULLTEXT") {
                self.expect_kw("INDEX")?;
                fulltext_indexes.push(self.parse_fulltext_index_def()?);
            } else if self.eat_kw("CONSTRAINT") {
                let cname = self.expect_ident()?;
                self.expect_kw("CHECK")?;
                let expr_sql = self.parse_paren_expr_sql("CHECK")?;
                check_constraints.push(CheckConstraintDef {
                    name: Some(cname),
                    expr_sql,
                });
            } else if self.eat_kw("CHECK") {
                let expr_sql = self.parse_paren_expr_sql("CHECK")?;
                check_constraints.push(CheckConstraintDef {
                    name: None,
                    expr_sql,
                });
            } else if self.eat_kw("TTL") {
                ttl_column = Some(self.expect_ident()?);
            } else {
                columns.push(self.parse_column_def(&mut check_constraints)?);
            }
            let _ = self.eat_kind(&TokenKind::Comma);
        }

        if primary_key_columns.is_empty() {
            let inline_pks: Vec<String> = columns
                .iter()
                .filter(|c| c.primary_key)
                .map(|c| c.name.clone())
                .collect();
            if inline_pks.len() == 1 {
                primary_key_columns = inline_pks;
            }
        } else {
            if columns.iter().any(|c| c.primary_key) {
                return Err(self.err(
                    "cannot combine column-level PRIMARY KEY with table-level PRIMARY KEY (...)",
                ));
            }
            for pk_name in &primary_key_columns {
                if let Some(col) = columns.iter_mut().find(|c| &c.name == pk_name) {
                    col.primary_key = true;
                }
            }
        }

        let without_rowid = if self.eat_kw("WITHOUT") {
            self.expect_kw("ROWID")?;
            true
        } else {
            false
        };

        Ok(Statement::CreateTable {
            table: TableDef {
                name,
                columns,
                primary_key_columns,
                indexes,
                vector_indexes,
                fulltext_indexes,
                ttl_column,
                triggers: Vec::new(),
                check_constraints,
                without_rowid,
                temporary,
            },
            if_not_exists,
        })
    }

    fn parse_paren_expr_sql(&mut self, context: &str) -> Result<String, HpqlError> {
        self.expect_kind(&TokenKind::LParen)?;
        let open_end = self
            .pos
            .checked_sub(1)
            .and_then(|i| self.tokens.get(i))
            .map_or(0, |t| t.span.end);
        let _ = self.parse_expr()?;
        let close_tok = self
            .peek()
            .ok_or_else(|| self.err(format!("unterminated {context} expression")))?;
        if close_tok.kind != TokenKind::RParen {
            return Err(self.err(format!("expected `)` closing {context} expression")));
        }
        let close_start = close_tok.span.start;
        self.pos += 1;
        let sql = self.input[open_end..close_start].trim().to_owned();
        if sql.is_empty() {
            return Err(self.err(format!("empty {context} expression")));
        }
        Ok(sql)
    }

    fn parse_default(&mut self) -> Result<ColumnDefault, HpqlError> {
        if self.eat_kw("CURRENT_TIMESTAMP") {
            return Ok(ColumnDefault::CurrentTimestamp);
        }
        if self.eat_kw("CURRENT_DATE") {
            return Ok(ColumnDefault::CurrentDate);
        }
        if self.eat_kw("CURRENT_TIME") {
            return Ok(ColumnDefault::CurrentTime);
        }
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen)) {
            let start_tok = self.bump().expect("checked LParen");
            let inner_start = start_tok.span.end;
            let expr = self.parse_expr()?;
            let end_tok = self
                .peek()
                .ok_or_else(|| self.err("unterminated DEFAULT expression"))?;
            if end_tok.kind != TokenKind::RParen {
                return Err(self.err("expected `)` closing DEFAULT expression"));
            }
            let inner_end = end_tok.span.start;
            self.pos += 1;
            return match expr {
                Expr::Null => Ok(ColumnDefault::Null),
                Expr::Bool(value) => Ok(ColumnDefault::Bool {
                    value,
                    uppercase: false,
                }),
                Expr::Int(n) => Ok(ColumnDefault::Integer(n)),
                Expr::Str(s) => Ok(ColumnDefault::Text(s)),
                _ => Ok(ColumnDefault::Expr(
                    self.input[inner_start..inner_end].trim().to_owned(),
                )),
            };
        }
        let uppercase = matches!(self.peek().map(|t| &t.kind),
            Some(TokenKind::Ident(s)) if s == "TRUE" || s == "FALSE");
        match self.parse_expr()? {
            Expr::Null => Ok(ColumnDefault::Null),
            Expr::Bool(value) => Ok(ColumnDefault::Bool { value, uppercase }),
            Expr::Int(n) => Ok(ColumnDefault::Integer(n)),
            Expr::Float(f) => Ok(ColumnDefault::Expr(f.to_string())),
            Expr::Str(s) => Ok(ColumnDefault::Text(s)),
            _ => Err(self.err(
                "DEFAULT requires a literal, CURRENT_TIMESTAMP/DATE/TIME, or parenthesized scalar expression",
            )),
        }
    }

    fn parse_column_def(
        &mut self,
        check_constraints: &mut Vec<CheckConstraintDef>,
    ) -> Result<ColumnDef, HpqlError> {
        let name = self.expect_ident()?;
        let col_type = self.parse_type_spec()?;
        let nullable = self.eat_kind(&TokenKind::Question);
        let mut primary_key = false;
        let mut auto_increment = false;
        let mut unique = false;
        let mut hidden = false;
        let mut foreign_key = None;
        let mut default_value = None;
        let mut generated = None;
        let mut collate_nocase = false;

        loop {
            let constraint_name = if self.eat_kw("CONSTRAINT") {
                Some(self.expect_ident()?)
            } else {
                None
            };
            if self.eat_kw("PRIMARY") {
                self.expect_kw("KEY")?;
                primary_key = true;
            } else if self.eat_kw("AUTO_INCREMENT") || self.eat_kw("AUTOINCR") {
                auto_increment = true;
            } else if self.eat_kw("UNIQUE") {
                unique = true;
            } else if self.eat_kw("HIDDEN") {
                hidden = true;
            } else if self.eat_kw("COLLATE") {
                let cname = self.expect_ident()?;
                if cname.eq_ignore_ascii_case("NOCASE") {
                    collate_nocase = true;
                } else if cname.eq_ignore_ascii_case("BINARY") {
                    collate_nocase = false;
                } else {
                    return Err(self.err(format!(
                        "unsupported collation `{cname}` (supported: NOCASE, BINARY)"
                    )));
                }
            } else if self.eat_kw("DEFAULT") {
                if default_value.is_some() {
                    return Err(self.err("duplicate DEFAULT"));
                }
                default_value = Some(self.parse_default()?);
            } else if self.eat_kw("GENERATED") {
                if generated.is_some() {
                    return Err(self.err("duplicate GENERATED column clause"));
                }
                let _ = self.eat_kw("ALWAYS");
                self.expect_kw("AS")?;
                let expr_sql = self.parse_paren_expr_sql("GENERATED AS")?;
                let storage = if self.eat_kw("STORED") {
                    GeneratedStorage::Stored
                } else {
                    let _ = self.eat_kw("VIRTUAL");
                    GeneratedStorage::Virtual
                };
                generated = Some(GeneratedColumnDef { expr_sql, storage });
            } else if self.eat_kw("AS") {
                if generated.is_some() {
                    return Err(self.err("duplicate GENERATED column clause"));
                }
                let expr_sql = self.parse_paren_expr_sql("GENERATED AS")?;
                let storage = if self.eat_kw("STORED") {
                    GeneratedStorage::Stored
                } else {
                    let _ = self.eat_kw("VIRTUAL");
                    GeneratedStorage::Virtual
                };
                generated = Some(GeneratedColumnDef { expr_sql, storage });
            } else if self.eat_kw("CHECK") {
                let expr_sql = self.parse_paren_expr_sql("CHECK")?;
                check_constraints.push(CheckConstraintDef {
                    name: constraint_name,
                    expr_sql,
                });
            } else if self.eat_kw("REFERENCES") {
                foreign_key = Some(self.parse_fk_def()?);
            } else if constraint_name.is_some() {
                return Err(self.err("expected constraint clause after CONSTRAINT name"));
            } else {
                break;
            }
        }

        Ok(ColumnDef {
            name,
            col_type,
            nullable,
            primary_key,
            auto_increment,
            unique,
            hidden,
            foreign_key,
            default_value,
            generated,
            collate_nocase,
        })
    }

    fn parse_type_spec(&mut self) -> Result<ColumnType, HpqlError> {
        let ty = self.expect_ident()?;
        match ty.to_ascii_lowercase().as_str() {
            "bool" => Ok(ColumnType::Bool),
            "i16" => Ok(ColumnType::I16),
            "u32" => Ok(ColumnType::U32),
            "blob" => Ok(ColumnType::Blob),
            "mediumtext" => Ok(ColumnType::MediumText),
            "longtext" => Ok(ColumnType::LongText),
            "char" | "varbinary" => {
                self.expect_kind(&TokenKind::LParen)?;
                let width = self.expect_usize()?;
                self.expect_kind(&TokenKind::RParen)?;
                if width == 0 {
                    return Err(self.err("expected positive column width"));
                }
                if ty.eq_ignore_ascii_case("char") {
                    Ok(ColumnType::Char(
                        u8::try_from(width).map_err(|_| self.err("char width exceeds 255"))?,
                    ))
                } else {
                    Ok(ColumnType::VarBinary(
                        u16::try_from(width)
                            .map_err(|_| self.err("varbinary width exceeds 65535"))?,
                    ))
                }
            }
            "i32" => Ok(ColumnType::I32),
            "i64" => Ok(ColumnType::I64),
            "f64" => Ok(ColumnType::F64),
            "bytes" => Ok(ColumnType::Bytes),
            "uuid" => Ok(ColumnType::Uuid),
            "uuid7" => Ok(ColumnType::Uuid7),
            "timestamp" => Ok(ColumnType::Timestamp),
            "date" => Ok(ColumnType::Date),
            "json" => Ok(ColumnType::Json),
            "str" => {
                let max_len = if self.eat_kind(&TokenKind::LParen) {
                    let n = u32::try_from(self.expect_usize()?)
                        .map_err(|_| self.err("string max length overflow"))?;
                    self.expect_kind(&TokenKind::RParen)?;
                    Some(n)
                } else {
                    None
                };
                Ok(ColumnType::Str { max_len })
            }
            "decimal" => {
                self.expect_kind(&TokenKind::LParen)?;
                let precision = u8::try_from(self.expect_usize()?)
                    .map_err(|_| self.err("decimal precision overflow"))?;
                self.expect_kind(&TokenKind::Comma)?;
                let scale = u8::try_from(self.expect_usize()?)
                    .map_err(|_| self.err("decimal scale overflow"))?;
                self.expect_kind(&TokenKind::RParen)?;
                if !(1..=38).contains(&precision) || scale > precision {
                    return Err(self.err(format!(
                        "invalid decimal({precision}, {scale}): precision must be 1..=38 and scale <= precision"
                    )));
                }
                Ok(ColumnType::Decimal { precision, scale })
            }
            "enum" => {
                self.expect_kind(&TokenKind::LParen)?;
                let mut variants = vec![self.expect_string()?];
                while self.eat_kind(&TokenKind::Comma) {
                    variants.push(self.expect_string()?);
                }
                self.expect_kind(&TokenKind::RParen)?;
                Ok(ColumnType::Enum(variants))
            }
            "vec" => {
                self.expect_kind(&TokenKind::Lt)?;
                let elem = self.expect_ident()?;
                self.expect_kind(&TokenKind::Comma)?;
                let dim = u32::try_from(self.expect_usize()?)
                    .map_err(|_| self.err("vector dimension overflow"))?;
                self.expect_kind(&TokenKind::Gt)?;
                match elem.to_ascii_lowercase().as_str() {
                    "f32" => Ok(ColumnType::VecF32(dim)),
                    "f16" => Ok(ColumnType::VecF16(dim)),
                    _ => Err(self.err(format!("unsupported vector element type `{elem}`"))),
                }
            }
            _ => Err(self.err(format!("unknown column type `{ty}`"))),
        }
    }

    fn parse_fk_def(&mut self) -> Result<ForeignKeyDef, HpqlError> {
        let target_table = self.expect_ident()?;
        self.expect_kind(&TokenKind::LParen)?;
        let target_column = self.expect_ident()?;
        self.expect_kind(&TokenKind::RParen)?;

        let mut on_delete = FkAction::Restrict;
        let mut on_update = FkAction::Restrict;

        while self.eat_kw("ON") {
            let is_delete = if self.eat_kw("DELETE") {
                true
            } else if self.eat_kw("UPDATE") {
                false
            } else {
                return Err(self.err("expected DELETE or UPDATE after ON"));
            };
            let action = if self.eat_kw("RESTRICT") {
                FkAction::Restrict
            } else if self.eat_kw("CASCADE") {
                FkAction::Cascade
            } else if self.eat_kw("SET") {
                self.expect_kw("NULL")?;
                FkAction::SetNull
            } else if self.eat_kw("NO") {
                self.expect_kw("ACTION")?;
                FkAction::NoAction
            } else {
                return Err(self.err("expected RESTRICT, CASCADE, SET NULL, or NO ACTION"));
            };
            if is_delete {
                on_delete = action;
            } else {
                on_update = action;
            }
        }

        Ok(ForeignKeyDef {
            target_table,
            target_column,
            on_delete,
            on_update,
        })
    }

    fn parse_index_def(&mut self, unique: bool) -> Result<IndexDef, HpqlError> {
        if unique {
            let _ = self.eat_kw("INDEX");
        }
        let name = if matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::LParen,
                ..
            })
        ) {
            String::new()
        } else {
            self.expect_ident()?
        };
        self.expect_kind(&TokenKind::LParen)?;
        let mut columns = Vec::new();
        let mut key_exprs = Vec::new();
        loop {
            let start_off = self.peek().map_or(self.input.len(), |t| t.span.start);
            let expr = self.parse_expr()?;
            let end_off = self
                .pos
                .checked_sub(1)
                .and_then(|i| self.tokens.get(i))
                .map_or(start_off, |t| t.span.end);
            let order = if self.eat_kw("DESC") {
                SortOrder::Desc
            } else {
                let _ = self.eat_kw("ASC");
                SortOrder::Asc
            };
            if let Expr::Col(col) = &expr
                && col.qualifier.is_none()
            {
                columns.push((col.name.clone(), order));
                key_exprs.push(None);
            } else {
                let raw = self.input[start_off..end_off].trim().to_owned();
                columns.push((raw.clone(), order));
                key_exprs.push(Some(raw));
            }
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        self.expect_kind(&TokenKind::RParen)?;
        if key_exprs.iter().all(Option::is_none) {
            key_exprs.clear();
        }
        let mut include = Vec::new();
        if self.eat_kw("INCLUDE") {
            self.expect_kind(&TokenKind::LParen)?;
            loop {
                include.push(self.expect_ident()?);
                if !self.eat_kind(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect_kind(&TokenKind::RParen)?;
        }
        let where_sql = if self.eat_kw("WHERE") {
            let start_off = self.peek().map_or(self.input.len(), |t| t.span.start);
            let _ = self.parse_expr()?;
            let end_off = self
                .pos
                .checked_sub(1)
                .and_then(|i| self.tokens.get(i))
                .map_or(start_off, |t| t.span.end);
            Some(self.input[start_off..end_off].trim().to_owned())
        } else {
            None
        };
        Ok(IndexDef {
            name,
            columns,
            unique,
            include,
            where_sql,
            key_exprs,
        })
    }

    fn parse_fulltext_index_def(&mut self) -> Result<FulltextIndexDef, HpqlError> {
        let name = self.expect_ident()?;
        self.expect_kind(&TokenKind::LParen)?;
        let mut columns = Vec::new();
        loop {
            let col = self.expect_ident()?;
            let weight_tenths = if self.eat_kw("WEIGHT") {
                match self.bump() {
                    Some(Token {
                        kind: TokenKind::IntLit(s),
                        ..
                    }) => {
                        let n: i64 = s.parse().map_err(|_| self.err("invalid integer WEIGHT"))?;
                        if n <= 0 {
                            return Err(self.err("WEIGHT must be positive"));
                        }
                        u16::try_from(n.saturating_mul(10)).unwrap_or(u16::MAX)
                    }
                    Some(Token {
                        kind: TokenKind::FloatLit(s),
                        ..
                    }) => {
                        let f: f64 = s.parse().map_err(|_| self.err("invalid float WEIGHT"))?;
                        if !f.is_finite() || f <= 0.0 {
                            return Err(self.err("WEIGHT must be positive"));
                        }
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let w = (f * 10.0).round().clamp(1.0, f64::from(u16::MAX)) as u16;
                        w
                    }
                    _ => return Err(self.err("expected positive numeric WEIGHT")),
                }
            } else {
                10
            };
            columns.push((col, weight_tenths));
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        self.expect_kind(&TokenKind::RParen)?;
        let tokenizer = if self.eat_kw("TOKENIZER") {
            let tok_kw = self.expect_ident()?;
            match tok_kw.to_ascii_lowercase().as_str() {
                "code" | "default" => FulltextTokenizer::Code,
                "trigram" => FulltextTokenizer::Trigram,
                "unicode_cjk" | "cjk" => FulltextTokenizer::UnicodeCjk,
                _ => {
                    return Err(self.err(
                        "expected tokenizer `code`, `trigram`, or `unicode_cjk` after TOKENIZER",
                    ));
                }
            }
        } else {
            FulltextTokenizer::Code
        };
        Ok(FulltextIndexDef {
            name,
            columns,
            tokenizer,
        })
    }

    fn parse_vector_index_def(&mut self) -> Result<VectorIndexDef, HpqlError> {
        let name = self.expect_ident()?;
        self.expect_kind(&TokenKind::LParen)?;
        let column = self.expect_ident()?;
        self.expect_kind(&TokenKind::RParen)?;
        self.expect_kw("USING")?;
        self.expect_kw("HNSW")?;
        self.expect_kw("METRIC")?;
        let metric_kw = self.expect_ident()?;
        let metric = match metric_kw.to_ascii_lowercase().as_str() {
            "cosine" => VectorMetric::Cosine,
            "l2" => VectorMetric::L2,
            "dot" => VectorMetric::Dot,
            _ => return Err(self.err(format!("unknown vector metric `{metric_kw}`"))),
        };
        Ok(VectorIndexDef {
            name,
            column,
            metric,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn parse_joins(&mut self) -> Result<Vec<JoinClause>, HpqlError> {
        let mut joins = Vec::new();
        while self.is_kw("INNER") || self.is_kw("LEFT") || self.is_kw("CROSS") || self.is_kw("JOIN")
        {
            let mut is_cross = false;
            let kind = if self.eat_kw("LEFT") {
                self.expect_kw("JOIN")?;
                JoinKind::Left
            } else if self.eat_kw("CROSS") {
                self.expect_kw("JOIN")?;
                is_cross = true;
                JoinKind::Inner
            } else {
                let _ = self.eat_kw("INNER");
                self.expect_kw("JOIN")?;
                JoinKind::Inner
            };
            let (join_table, subquery, table_func) = if self.eat_kind(&TokenKind::LParen) {
                let sub = if self.eat_kw("WITH") {
                    self.nested(Self::parse_with_get)?
                } else {
                    self.expect_kw("GET")?;
                    self.nested(Self::parse_get)?
                };
                self.expect_kind(&TokenKind::RParen)?;
                (String::new(), Some(Box::new(sub)), None)
            } else {
                let ident = self.expect_ident()?;
                if self.eat_kind(&TokenKind::LParen) {
                    let args = self.parse_table_func_args()?;
                    let tf = crate::ast::TableFunc {
                        name: ident.to_ascii_lowercase(),
                        args,
                    };
                    (ident, None, Some(tf))
                } else {
                    (ident, None, None)
                }
            };
            let has_as = self.eat_kw("AS");
            let join_alias = if has_as {
                Some(self.expect_ident()?)
            } else if self.is_kw("ON") || self.is_kw("USING") || !self.is_alias_candidate() {
                None
            } else {
                Some(self.expect_ident()?)
            };
            let index_hint = self.parse_index_hint()?;
            let mut using_cols = Vec::new();
            let on = if self.eat_kw("ON") {
                self.parse_expr()?
            } else if self.eat_kw("USING") {
                self.expect_kind(&TokenKind::LParen)?;
                loop {
                    hpql_core::budget::check_interrupt()?;
                    if using_cols.len() >= MAX_USING_COLS {
                        return Err(HpqlError::ResourceLimit(
                            "JOIN USING column limit exceeded".into(),
                        ));
                    }
                    using_cols.push(self.expect_ident()?);
                    if !self.eat_kind(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect_kind(&TokenKind::RParen)?;
                let right_qual = join_alias.as_deref().unwrap_or(&join_table).to_owned();
                let mut eqs = Vec::with_capacity(using_cols.len());
                for col in &using_cols {
                    eqs.push(Expr::Binary {
                        left: Box::new(Expr::Col(ColRef {
                            qualifier: None,
                            name: col.clone(),
                        })),
                        op: BinOp::Eq,
                        right: Box::new(Expr::Col(ColRef {
                            qualifier: Some(right_qual.clone()),
                            name: col.clone(),
                        })),
                    });
                }
                if eqs.is_empty() {
                    Expr::Bool(true)
                } else {
                    build_balanced_binary(eqs, BinOp::And)
                }
            } else if is_cross || kind == JoinKind::Left || table_func.is_some() {
                Expr::Bool(true)
            } else {
                return Err(self.err("expected keyword `ON`"));
            };
            joins.push(JoinClause {
                kind,
                table: join_table,
                subquery,
                table_func,
                alias: join_alias,
                index_hint,
                on,
                using_cols,
            });
        }
        Ok(joins)
    }

    fn parse_table_func_args(&mut self) -> Result<Vec<Expr>, HpqlError> {
        let mut args = Vec::new();
        if !self.eat_kind(&TokenKind::RParen) {
            loop {
                args.push(self.parse_expr()?);
                if !self.eat_kind(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect_kind(&TokenKind::RParen)?;
        }
        Ok(args)
    }

    fn parse_near(&mut self) -> Result<Option<NearClause>, HpqlError> {
        if !self.eat_kw("NEAR") {
            return Ok(None);
        }
        self.expect_kind(&TokenKind::LParen)?;
        let column = self.expect_ident()?;
        self.expect_kind(&TokenKind::Comma)?;
        let query_vec = self.parse_expr()?;
        self.expect_kind(&TokenKind::Comma)?;
        self.expect_kw("LIMIT")?;
        let limit = self.expect_usize()?;
        self.expect_kind(&TokenKind::RParen)?;
        Ok(Some(NearClause {
            column,
            query_vec,
            limit,
        }))
    }

    fn parse_after(&mut self) -> Result<Option<CursorSpec>, HpqlError> {
        if !self.eat_kw("AFTER") {
            return Ok(None);
        }
        match self.bump() {
            Some(Token {
                kind: TokenKind::Param(p),
                ..
            }) => Ok(Some(CursorSpec::Param(p.clone()))),
            Some(Token {
                kind: TokenKind::StringLit(s),
                ..
            }) => Ok(Some(CursorSpec::Literal(s.clone()))),
            _ => Err(self.err("expected cursor parameter or string after AFTER")),
        }
    }

    fn derived_source(&mut self) -> Result<crate::ast::DerivedSource, HpqlError> {
        let mut counters = Vec::new();
        // MariaDB ranking queries cross-join constant, single-row initializers.
        // Accept only local zero-initialized counters, never session state.
        while self.eat_kw("SELECT") {
            self.expect_kind(&TokenKind::At)?;
            let name = self.expect_ident()?.to_ascii_lowercase();
            self.expect_kind(&TokenKind::Colon)?;
            self.expect_kind(&TokenKind::Eq)?;
            if self.expect_usize()? != 0 || counters.contains(&name) || counters.len() >= 64 {
                return Err(self.err("expected unique zero-initialized counters (maximum 64)"));
            }
            counters.push(name);
            self.expect_kind(&TokenKind::RParen)?;
            self.eat_kw("AS");
            self.expect_ident()?;
            self.expect_kind(&TokenKind::Comma)?;
            self.expect_kind(&TokenKind::LParen)?;
        }
        let query = if self.eat_kw("WITH") {
            self.nested(Self::parse_with_get)?
        } else {
            self.expect_kw("GET")?;
            self.nested(Self::parse_get)?
        };
        self.expect_kind(&TokenKind::RParen)?;
        Ok(crate::ast::DerivedSource { query, counters })
    }

    fn parse_group_by(&mut self) -> Result<(Vec<Expr>, Grouping), HpqlError> {
        let group_by = if self.eat_kw("GROUP") {
            self.expect_kw("BY")?;
            let mut cols = vec![self.parse_expr()?];
            while self.eat_kind(&TokenKind::Comma) {
                cols.push(self.parse_expr()?);
            }
            cols
        } else {
            Vec::new()
        };

        let rollup = !group_by.is_empty() && self.eat_kw("WITH");
        if rollup {
            self.expect_kw("ROLLUP")?;
            if group_by.len() > 16 {
                return Err(HpqlError::ResourceLimit("rollup depth exceeded".into()));
            }
        }
        Ok((
            group_by,
            if rollup {
                Grouping::Rollup
            } else {
                Grouping::Ordinary
            },
        ))
    }

    fn parse_limit_or_offset(&mut self) -> Result<(Option<usize>, Option<Expr>), HpqlError> {
        let expr = self.parse_add()?;
        if let Expr::Int(n) = expr
            && n >= 0
            && let Ok(u) = usize::try_from(n)
        {
            return Ok((Some(u), None));
        }
        Ok((None, Some(expr)))
    }

    fn parse_cte_header(&mut self) -> Result<(bool, Vec<crate::ast::CteDef>), HpqlError> {
        let with_recursive = self.eat_kw("RECURSIVE");
        let mut ctes = Vec::new();
        loop {
            hpql_core::budget::check_interrupt()?;
            if ctes.len() >= MAX_CTES {
                return Err(HpqlError::ResourceLimit(
                    "WITH CTE count limit exceeded".into(),
                ));
            }
            let name = self.expect_ident()?;
            let mut columns = Vec::new();
            if self.eat_kind(&TokenKind::LParen) {
                loop {
                    columns.push(self.expect_ident()?);
                    if !self.eat_kind(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect_kind(&TokenKind::RParen)?;
            }
            self.expect_kw("AS")?;
            let materialized = if self.eat_kw("NOT") {
                self.expect_kw("MATERIALIZED")?;
                Some(false)
            } else if self.eat_kw("MATERIALIZED") {
                Some(true)
            } else {
                None
            };
            self.expect_kind(&TokenKind::LParen)?;
            let query = if self.eat_kw("WITH") {
                self.nested(Self::parse_with_get)?
            } else {
                self.expect_kw("GET")?;
                self.nested(Self::parse_get)?
            };
            self.expect_kind(&TokenKind::RParen)?;
            ctes.push(crate::ast::CteDef {
                name,
                columns,
                materialized,
                query,
            });
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok((with_recursive, ctes))
    }

    fn parse_with_stmt(&mut self) -> Result<Statement, HpqlError> {
        let (with_recursive, ctes) = self.parse_cte_header()?;
        if self.eat_kw("GET") {
            let mut main = self.parse_get()?;
            main.with_recursive = with_recursive;
            main.ctes = ctes;
            return Ok(Statement::Get(Box::new(main)));
        }
        if self.eat_kw("PUT") {
            let mut q = self.parse_put()?;
            q.with_recursive = with_recursive;
            q.ctes = ctes;
            return Ok(Statement::Put(q));
        }
        if self.eat_kw("UPDATE") {
            let mut q = self.parse_update()?;
            q.with_recursive = with_recursive;
            q.ctes = ctes;
            return Ok(Statement::Update(q));
        }
        if self.eat_kw("DELETE") {
            let mut q = self.parse_delete()?;
            q.with_recursive = with_recursive;
            q.ctes = ctes;
            return Ok(Statement::Delete(q));
        }
        Err(self.err("expected GET, PUT, UPDATE, or DELETE after WITH CTE"))
    }

    fn parse_with_get(&mut self) -> Result<GetQuery, HpqlError> {
        let (with_recursive, ctes) = self.parse_cte_header()?;
        self.expect_kw("GET")?;
        let mut main = self.parse_get()?;
        main.with_recursive = with_recursive;
        main.ctes = ctes;
        Ok(main)
    }

    fn parse_get(&mut self) -> Result<GetQuery, HpqlError> {
        let mut first = self.parse_get_branch(true)?;
        let mut set_ops = Vec::new();
        while let Some(op) = if self.eat_kw("UNION") {
            Some(if self.eat_kw("ALL") {
                crate::ast::SetOpKind::UnionAll
            } else {
                crate::ast::SetOpKind::Union
            })
        } else if self.eat_kw("EXCEPT") {
            Some(crate::ast::SetOpKind::Except)
        } else if self.eat_kw("INTERSECT") {
            Some(crate::ast::SetOpKind::Intersect)
        } else {
            None
        } {
            let branch = if self.eat_kind(&TokenKind::LParen) {
                let inner = if self.eat_kw("WITH") {
                    self.nested(Self::parse_with_get)?
                } else {
                    self.expect_kw("GET")?;
                    self.nested(Self::parse_get)?
                };
                self.expect_kind(&TokenKind::RParen)?;
                inner
            } else {
                self.expect_kw("GET")?;
                self.nested(|p| p.parse_get_branch(false))?
            };
            set_ops.push(crate::ast::SetOpBranch { op, query: branch });
        }
        if !set_ops.is_empty() {
            first.set_ops = set_ops;
            first.set_order_by = self.parse_order_by()?;
            if self.eat_kw("LIMIT") {
                let (lit, expr) = self.parse_limit_or_offset()?;
                first.set_limit = lit;
                first.set_limit_expr = expr;
            }
            if self.eat_kw("OFFSET") {
                let (lit, expr) = self.parse_limit_or_offset()?;
                first.set_offset = lit;
                first.set_offset_expr = expr;
            }
            if first.set_limit.is_none() && first.set_limit_expr.is_none() && self.eat_kw("LIMIT") {
                let (lit, expr) = self.parse_limit_or_offset()?;
                first.set_limit = lit;
                first.set_limit_expr = expr;
            }
        }
        Ok(first)
    }

    #[allow(clippy::too_many_lines)]
    fn parse_get_branch(&mut self, allow_trailing_modifiers: bool) -> Result<GetQuery, HpqlError> {
        let distinct = self.eat_kw("DISTINCT");
        let derived = self
            .eat_kind(&TokenKind::LParen)
            .then(|| self.derived_source().map(Box::new))
            .transpose()?;
        let (table, table_func) = if let Some(source) = &derived {
            (source.query.table.clone(), None)
        } else {
            let ident = self.expect_ident()?;
            if self.eat_kind(&TokenKind::LParen) {
                let args = self.parse_table_func_args()?;
                let tf = crate::ast::TableFunc {
                    name: ident.to_ascii_lowercase(),
                    args,
                };
                (ident, Some(tf))
            } else {
                (ident, None)
            }
        };
        let mut allow_scan = self.eat_kw("SCAN");
        let alias = if !allow_scan && (self.eat_kw("AS") || self.is_alias_candidate()) {
            Some(self.expect_ident()?)
        } else {
            None
        };
        if !allow_scan {
            allow_scan = self.eat_kw("SCAN");
        }
        let index_hint = self.parse_index_hint()?;
        if !allow_scan {
            allow_scan = self.eat_kw("SCAN");
        }

        let joins = self.parse_joins()?;
        let filter = if self.eat_kw("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };
        let near = self.parse_near()?;

        let (group_by, grouping) = self.parse_group_by()?;
        let having = if self.eat_kw("HAVING") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut order_by = self.parse_order_by()?;
        let mut after = self.parse_after()?;
        let (mut limit, mut limit_expr) = if self.eat_kw("LIMIT") {
            self.parse_limit_or_offset()?
        } else {
            (None, None)
        };
        let (mut offset, mut offset_expr) = if self.eat_kw("OFFSET") {
            self.parse_limit_or_offset()?
        } else {
            (None, None)
        };
        let mut for_update = if self.eat_kw("FOR") {
            self.expect_kw("UPDATE")?;
            true
        } else {
            false
        };

        let previous = std::mem::take(&mut self.counters);
        if let Some(source) = &derived {
            self.counters.clone_from(&source.counters);
        }
        let select = if self.eat_kw("SELECT") {
            self.parse_select_list()?
        } else {
            vec![SelectItem::Star]
        };
        self.counters = previous;

        // Detect common SQL-habit clause misordering right after SELECT.
        if self.is_kw("WHERE") {
            return Err(self.err(
                "unexpected `WHERE` after `SELECT` (hint: in native HPQL, `WHERE` comes before `SELECT`: `GET <table> WHERE ... SELECT ...`)",
            ));
        }
        if self.is_kw("FROM") {
            return Err(self.err(
                "unexpected `FROM` after `SELECT` (hint: native HPQL places the table right after `GET`: `GET <table> [WHERE ...] SELECT ...`)",
            ));
        }
        if self.is_kw("GROUP") {
            return Err(self.err(
                "unexpected `GROUP` after `SELECT` (hint: in native HPQL, `GROUP BY` comes before `SELECT`)",
            ));
        }
        if self.is_kw("JOIN") || self.is_kw("INNER") || self.is_kw("LEFT") || self.is_kw("CROSS") {
            return Err(self.err(
                "unexpected `JOIN` after `SELECT` (hint: in native HPQL, `JOIN` clauses come before `WHERE` and `SELECT`)",
            ));
        }

        if allow_trailing_modifiers {
            if order_by.is_empty() {
                order_by = self.parse_order_by()?;
            }
            if after.is_none() {
                after = self.parse_after()?;
            }
            if limit.is_none() && limit_expr.is_none() && self.eat_kw("LIMIT") {
                (limit, limit_expr) = self.parse_limit_or_offset()?;
            }
            if offset.is_none() && offset_expr.is_none() && self.eat_kw("OFFSET") {
                (offset, offset_expr) = self.parse_limit_or_offset()?;
            }
            if !for_update && self.eat_kw("FOR") {
                self.expect_kw("UPDATE")?;
                for_update = true;
            }
        }

        Ok(GetQuery {
            with_recursive: false,
            ctes: Vec::new(),
            derived,
            table_func,
            distinct,
            table,
            alias,
            index_hint,
            allow_scan,
            joins,
            filter,
            near,
            group_by,
            grouping,
            having,
            order_by,
            after,
            limit,
            limit_expr,
            offset,
            offset_expr,
            for_update,
            select,
            set_ops: Vec::new(),
            set_order_by: Vec::new(),
            set_limit: None,
            set_limit_expr: None,
            set_offset: None,
            set_offset_expr: None,
        })
    }

    fn parse_index_hint(&mut self) -> Result<Option<crate::ast::IndexHint>, HpqlError> {
        if self.is_kw("INDEXED")
            && matches!(
                self.peek_n(1),
                Some(Token {
                    kind: TokenKind::Ident(s),
                    ..
                }) if s.eq_ignore_ascii_case("BY")
            )
        {
            self.bump();
            self.bump();
            let idx_name = self.expect_ident()?;
            return Ok(Some(crate::ast::IndexHint::IndexedBy(idx_name)));
        }
        if self.is_kw("NOT")
            && matches!(
                self.peek_n(1),
                Some(Token {
                    kind: TokenKind::Ident(s),
                    ..
                }) if s.eq_ignore_ascii_case("INDEXED")
            )
        {
            self.bump();
            self.bump();
            return Ok(Some(crate::ast::IndexHint::NotIndexed));
        }
        Ok(None)
    }

    fn is_alias_candidate(&self) -> bool {
        let Some(tok) = self.peek() else {
            return false;
        };
        let s = match &tok.kind {
            TokenKind::QuotedIdent(_) => return true,
            TokenKind::Ident(s) => s,
            _ => return false,
        };
        if s.eq_ignore_ascii_case("NOT")
            && matches!(
                self.peek_n(1),
                Some(Token {
                    kind: TokenKind::Ident(next),
                    ..
                }) if next.eq_ignore_ascii_case("INDEXED")
            )
        {
            return false;
        }
        ![
            "SCAN",
            "INDEXED",
            "INNER",
            "LEFT",
            "CROSS",
            "JOIN",
            "WHERE",
            "NEAR",
            "GROUP",
            "HAVING",
            "ORDER",
            "AFTER",
            "LIMIT",
            "OFFSET",
            "FOR",
            "SELECT",
            "UNION",
            "EXCEPT",
            "INTERSECT",
            "USING",
        ]
        .iter()
        .any(|k| s.eq_ignore_ascii_case(k))
    }

    fn parse_order_by(&mut self) -> Result<Vec<OrderItem>, HpqlError> {
        if !self.eat_kw("ORDER") {
            return Ok(Vec::new());
        }
        self.expect_kw("BY")?;
        let mut items = Vec::new();
        loop {
            let expr = self.parse_expr()?;
            let order = if self.eat_kw("DESC") {
                SortOrder::Desc
            } else {
                let _ = self.eat_kw("ASC");
                SortOrder::Asc
            };
            let nulls = if self.eat_kw("NULLS") {
                if self.eat_kw("FIRST") {
                    Some(NullsOrder::First)
                } else if self.eat_kw("LAST") {
                    Some(NullsOrder::Last)
                } else {
                    return Err(self.err("expected FIRST or LAST after NULLS"));
                }
            } else {
                None
            };
            items.push(OrderItem { expr, order, nulls });
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(items)
    }

    fn parse_select_list(&mut self) -> Result<Vec<SelectItem>, HpqlError> {
        let mut items = Vec::new();
        loop {
            items.push(self.parse_select_item()?);
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
            if matches!(
                self.peek(),
                Some(Token {
                    kind: TokenKind::RBrace,
                    ..
                })
            ) {
                break;
            }
        }
        Ok(items)
    }

    fn parse_select_item(&mut self) -> Result<SelectItem, HpqlError> {
        if self.eat_kind(&TokenKind::Star) {
            return Ok(SelectItem::Star);
        }

        // Qualified wildcard: `table.*` or `alias.*`
        if matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::Ident(_) | TokenKind::QuotedIdent(_),
                ..
            })
        ) && matches!(
            self.peek_n(1),
            Some(Token {
                kind: TokenKind::Dot,
                ..
            })
        ) && matches!(
            self.peek_n(2),
            Some(Token {
                kind: TokenKind::Star,
                ..
            })
        ) {
            let qual = self.expect_ident()?;
            self.expect_kind(&TokenKind::Dot)?;
            self.expect_kind(&TokenKind::Star)?;
            return Ok(SelectItem::TableStar(qual));
        }

        // Detect nested relational projection: `rel { ... }` or `rel(WHERE ...) { ... }`
        if matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::Ident(_) | TokenKind::QuotedIdent(_),
                ..
            })
        ) && self.is_nested_select_ahead()
        {
            let relation = self.expect_ident()?;
            let mut filter = None;
            let mut order_by = Vec::new();
            let mut limit = None;
            if self.eat_kind(&TokenKind::LParen) {
                if self.eat_kw("WHERE") {
                    filter = Some(self.parse_expr()?);
                }
                order_by = self.parse_order_by()?;
                if self.eat_kw("LIMIT") {
                    limit = Some(self.expect_usize()?);
                }
                self.expect_kind(&TokenKind::RParen)?;
            }
            self.expect_kind(&TokenKind::LBrace)?;
            let items = self.nested(Self::parse_select_list)?;
            self.expect_kind(&TokenKind::RBrace)?;
            return Ok(SelectItem::Nested(NestedSelect {
                relation,
                filter,
                order_by,
                limit,
                items,
            }));
        }

        let expr = self.parse_expr()?;
        let alias = if self.eat_kw("AS") {
            Some(self.expect_ident()?)
        } else {
            None
        };
        Ok(SelectItem::Expr { expr, alias })
    }

    fn is_nested_select_ahead(&self) -> bool {
        match self.peek_n(1).map(|t| &t.kind) {
            Some(TokenKind::LBrace) => true,
            Some(TokenKind::LParen) => {
                // Scan balanced parens and check if immediately followed by `{`.
                let mut depth = 0usize;
                let mut idx = self.pos + 1;
                while let Some(tok) = self.tokens.get(idx) {
                    match tok.kind {
                        TokenKind::LParen => depth += 1,
                        TokenKind::RParen => {
                            depth -= 1;
                            if depth == 0 {
                                return matches!(
                                    self.tokens.get(idx + 1).map(|t| &t.kind),
                                    Some(TokenKind::LBrace)
                                );
                            }
                        }
                        _ => {}
                    }
                    idx += 1;
                }
                false
            }
            _ => false,
        }
    }

    fn parse_opt_conflict_policy(&mut self) -> Option<ConflictPolicy> {
        if !self.is_kw("OR") {
            return None;
        }
        let policy = match self.peek_n(1).map(|t| &t.kind) {
            Some(TokenKind::Ident(s)) if s.eq_ignore_ascii_case("IGNORE") => ConflictPolicy::Ignore,
            Some(TokenKind::Ident(s)) if s.eq_ignore_ascii_case("REPLACE") => {
                ConflictPolicy::Replace
            }
            Some(TokenKind::Ident(s)) if s.eq_ignore_ascii_case("ABORT") => ConflictPolicy::Abort,
            Some(TokenKind::Ident(s)) if s.eq_ignore_ascii_case("ROLLBACK") => {
                ConflictPolicy::Rollback
            }
            Some(TokenKind::Ident(s)) if s.eq_ignore_ascii_case("FAIL") => ConflictPolicy::Fail,
            _ => return None,
        };
        let _ = self.eat_kw("OR");
        self.pos += 1;
        Some(policy)
    }

    fn parse_put(&mut self) -> Result<PutQuery, HpqlError> {
        let conflict_policy = self.parse_opt_conflict_policy();
        if self.is_kw("INTO")
            && matches!(
                self.peek_n(1).map(|t| &t.kind),
                Some(TokenKind::Ident(_) | TokenKind::QuotedIdent(_))
            )
        {
            return Err(self.err(
                "unexpected `INTO` after `PUT` (hint: native HPQL omits `INTO`: `PUT <table> { col: val }`)",
            ));
        }
        let table = self.expect_ident()?;
        let (rows, source) = if self.eat_kind(&TokenKind::LParen) {
            let mut columns = vec![self.expect_ident()?];
            while self.eat_kind(&TokenKind::Comma) {
                columns.push(self.expect_ident()?);
            }
            self.expect_kind(&TokenKind::RParen)?;
            let _ = self.eat_kw("FROM");
            let source_query = if self.eat_kw("WITH") {
                self.nested(Self::parse_with_get)?
            } else {
                self.expect_kw("GET")?;
                self.nested(Self::parse_get)?
            };
            (Vec::new(), Some((columns, Box::new(source_query))))
        } else {
            let mut rows = vec![self.parse_field_block()?];
            while self.eat_kind(&TokenKind::Comma) {
                rows.push(self.parse_field_block()?);
            }
            (rows, None)
        };

        let on_conflict = if self.eat_kw("ON") {
            self.expect_kw("CONFLICT")?;
            let mut columns = Vec::new();
            if self.eat_kind(&TokenKind::LParen) {
                columns.push(self.expect_ident()?);
                while self.eat_kind(&TokenKind::Comma) {
                    columns.push(self.expect_ident()?);
                }
                self.expect_kind(&TokenKind::RParen)?;
            }
            let target_where = if !columns.is_empty() && self.eat_kw("WHERE") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            let action = if self.eat_kw("NOTHING") {
                ConflictAction::Nothing
            } else if self.eat_kw("REPLACE") {
                ConflictAction::Replace
            } else {
                self.expect_kw("UPDATE")?;
                ConflictAction::Update(self.parse_field_block()?)
            };
            let filter = if matches!(action, ConflictAction::Update(_)) && self.eat_kw("WHERE") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            Some(OnConflict {
                columns,
                target_where,
                action,
                filter,
            })
        } else {
            None
        };

        let returning = if self.eat_kw("RETURN") {
            self.parse_select_list()?
        } else if self.is_kw("RETURNING") {
            return Err(self.err(
                "unexpected `RETURNING` (hint: native HPQL uses `RETURN <cols>` instead of `RETURNING`)",
            ));
        } else {
            Vec::new()
        };

        Ok(PutQuery {
            with_recursive: false,
            ctes: Vec::new(),
            conflict_policy,
            table,
            rows,
            source,
            on_conflict,
            returning,
        })
    }

    fn parse_field_block(&mut self) -> Result<Vec<(String, Expr)>, HpqlError> {
        self.expect_kind(&TokenKind::LBrace)?;
        let mut fields = Vec::new();
        while !self.eat_kind(&TokenKind::RBrace) {
            let name = self.expect_ident()?;
            if !self.eat_kind(&TokenKind::Colon) {
                self.expect_kind(&TokenKind::Eq)?;
            }
            let expr = self.parse_expr()?;
            fields.push((name, expr));
            let _ = self.eat_kind(&TokenKind::Comma);
        }
        Ok(fields)
    }

    fn is_dml_alias_candidate(&self) -> bool {
        let Some(tok) = self.peek() else {
            return false;
        };
        let s = match &tok.kind {
            TokenKind::QuotedIdent(_) => return true,
            TokenKind::Ident(s) => s,
            _ => return false,
        };
        !["SCAN", "WHERE", "SET", "RETURN", "RETURNING"]
            .iter()
            .any(|k| s.eq_ignore_ascii_case(k))
    }

    fn parse_update(&mut self) -> Result<UpdateQuery, HpqlError> {
        let conflict_policy = self.parse_opt_conflict_policy();
        let table = self.expect_ident()?;
        let alias = if self.eat_kw("AS") || self.is_dml_alias_candidate() {
            Some(self.expect_ident()?)
        } else {
            None
        };
        let allow_scan = self.eat_kw("SCAN");
        if self.is_kw("SET") {
            return Err(self.err(
                "expected `WHERE` before `SET` in UPDATE (hint: native HPQL syntax is `UPDATE <table> WHERE <cond> SET col = val`)",
            ));
        }
        self.expect_kw("WHERE")?;
        let filter = self.parse_expr()?;
        self.expect_kw("SET")?;
        let mut assignments = Vec::new();
        loop {
            let col = self.expect_ident()?;
            self.expect_kind(&TokenKind::Eq)?;
            let expr = self.parse_expr()?;
            assignments.push((col, expr));
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        let returning = if self.eat_kw("RETURN") {
            self.parse_select_list()?
        } else if self.is_kw("RETURNING") {
            return Err(self.err(
                "unexpected `RETURNING` (hint: native HPQL uses `RETURN <cols>` instead of `RETURNING`)",
            ));
        } else {
            Vec::new()
        };
        Ok(UpdateQuery {
            with_recursive: false,
            ctes: Vec::new(),
            conflict_policy,
            table,
            alias,
            allow_scan,
            filter,
            assignments,
            returning,
        })
    }

    fn parse_delete(&mut self) -> Result<DeleteQuery, HpqlError> {
        if self.is_kw("FROM")
            && matches!(
                self.peek_n(1).map(|t| &t.kind),
                Some(TokenKind::Ident(s))
                    if !s.eq_ignore_ascii_case("WHERE")
                        && !s.eq_ignore_ascii_case("SCAN")
                        && !s.eq_ignore_ascii_case("AS")
            )
            || (self.is_kw("FROM")
                && matches!(
                    self.peek_n(1).map(|t| &t.kind),
                    Some(TokenKind::QuotedIdent(_))
                ))
        {
            return Err(self.err(
                "unexpected `FROM` after `DELETE` (hint: native HPQL omits `FROM`: `DELETE <table> WHERE <cond>`)",
            ));
        }
        let table = self.expect_ident()?;
        let alias = if self.eat_kw("AS") || self.is_dml_alias_candidate() {
            Some(self.expect_ident()?)
        } else {
            None
        };
        let allow_scan = self.eat_kw("SCAN");
        self.expect_kw("WHERE")?;
        let filter = self.parse_expr()?;
        let returning = if self.eat_kw("RETURN") {
            self.parse_select_list()?
        } else if self.is_kw("RETURNING") {
            return Err(self.err(
                "unexpected `RETURNING` (hint: native HPQL uses `RETURN <cols>` instead of `RETURNING`)",
            ));
        } else {
            Vec::new()
        };
        Ok(DeleteQuery {
            with_recursive: false,
            ctes: Vec::new(),
            table,
            alias,
            allow_scan,
            filter,
            returning,
        })
    }

    fn parse_expr(&mut self) -> Result<Expr, HpqlError> {
        if self.expr_depth == 0 {
            self.operators = 0;
            self.chain_height = 0;
        }
        if self.expr_depth >= MAX_EXPR_NESTING {
            return Err(HpqlError::ResourceLimit(
                "statement nesting limit exceeded".into(),
            ));
        }
        hpql_core::budget::check_interrupt()?;
        self.expr_depth += 1;
        let saved_chain = self.chain_height;
        let result = (|| {
            self.extend_chain(1)?;
            let first = self.parse_and()?;
            if self.is_kw("OR") {
                self.logical_chain_rest(saved_chain, first, "OR", BinOp::Or, Self::parse_and)
            } else {
                Ok(first)
            }
        })();
        self.chain_height = saved_chain;
        self.expr_depth -= 1;
        result
    }

    fn parse_and(&mut self) -> Result<Expr, HpqlError> {
        let saved_chain = self.chain_height;
        let first = self.parse_cmp()?;
        if !self.is_kw("AND") {
            self.chain_height = saved_chain;
            return Ok(first);
        }
        let res = self.logical_chain_rest(saved_chain, first, "AND", BinOp::And, Self::parse_cmp);
        self.chain_height = saved_chain;
        res
    }

    // AND and OR are associative under three-valued logic. Balance each
    // precedence level separately, preserving left-to-right short circuiting.
    #[inline(never)]
    fn logical_chain_rest(
        &mut self,
        outer: usize,
        first: Expr,
        keyword: &str,
        op: BinOp,
        operand: fn(&mut Self) -> Result<Expr, HpqlError>,
    ) -> Result<Expr, HpqlError> {
        let mut terms = vec![first];
        while self.eat_kw(keyword) {
            hpql_core::budget::check_interrupt()?;
            self.count_operator()?;
            self.chain_height = outer;
            terms.push(operand(self)?);
        }
        let n = terms.len();
        self.chain_height = outer;
        self.extend_chain(n.next_power_of_two().ilog2() as usize)?;
        self.chain_height = outer;
        Ok(build_balanced_binary(terms, op))
    }

    fn is_tuple_ahead(&mut self) -> bool {
        if !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen)) {
            return false;
        }
        if matches!(
            self.peek_n(1).map(|t| &t.kind),
            Some(TokenKind::Ident(s))
                if s.eq_ignore_ascii_case("GET")
                    || s.eq_ignore_ascii_case("SELECT")
                    || s.eq_ignore_ascii_case("WITH")
        ) {
            return false;
        }
        if let Some(ref cache) = self.tuple_lparens {
            return cache.get(self.pos).copied().unwrap_or(false);
        }
        let mut depth = 0usize;
        let mut idx = self.pos;
        let mut scanned = 0usize;
        while let Some(tok) = self.tokens.get(idx) {
            match tok.kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return false;
                    }
                }
                TokenKind::Comma if depth == 1 => return true,
                _ => {}
            }
            idx += 1;
            scanned += 1;
            if scanned >= 64 {
                let cache = compute_tuple_lparens(self.tokens);
                let ans = cache.get(self.pos).copied().unwrap_or(false);
                self.tuple_lparens = Some(cache);
                return ans;
            }
        }
        false
    }

    fn parse_tuple_exprs(&mut self) -> Result<Vec<Expr>, HpqlError> {
        self.expect_kind(&TokenKind::LParen)?;
        let mut items = vec![self.parse_expr()?];
        while self.eat_kind(&TokenKind::Comma) {
            items.push(self.parse_expr()?);
            if items.len() > 16 {
                return Err(self.err("row-value tuple exceeds maximum arity of 16"));
            }
        }
        self.expect_kind(&TokenKind::RParen)?;
        Ok(items)
    }

    fn desugar_tuple_cmp(
        &mut self,
        lhs: Vec<Expr>,
        op: BinOp,
        rhs: Vec<Expr>,
    ) -> Result<Expr, HpqlError> {
        if lhs.len() != rhs.len() || lhs.len() < 2 {
            return Err(self.err("row-value tuple comparison requires matching arity >= 2"));
        }
        let k = lhs.len();
        self.add_operators(k)?;
        match op {
            BinOp::Eq | BinOp::Is => {
                let mut eqs = Vec::with_capacity(k);
                for (l, r) in lhs.into_iter().zip(rhs) {
                    eqs.push(Expr::Binary {
                        left: Box::new(l),
                        op,
                        right: Box::new(r),
                    });
                }
                Ok(build_balanced_binary(eqs, BinOp::And))
            }
            BinOp::NotEq | BinOp::IsNot => {
                let mut neqs = Vec::with_capacity(k);
                for (l, r) in lhs.into_iter().zip(rhs) {
                    neqs.push(Expr::Binary {
                        left: Box::new(l),
                        op,
                        right: Box::new(r),
                    });
                }
                Ok(build_balanced_binary(neqs, BinOp::Or))
            }
            BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq => {
                let remaining = MAX_EXPRESSION_OPERATORS.saturating_sub(self.operators);
                // Charge every duplicated subtree BEFORE cloning to block 3^d exponential AST bombs.
                let mut dup_nodes = 0usize;
                for i in 0..k - 1 {
                    let copies = if i == 0 { 2 } else { 1 };
                    let ln = expr_node_count_capped(&lhs[i], remaining);
                    let rn = expr_node_count_capped(&rhs[i], remaining);
                    dup_nodes = dup_nodes
                        .saturating_add(ln.saturating_add(rn).saturating_mul(copies))
                        .saturating_add(3);
                    if dup_nodes > remaining {
                        return Err(HpqlError::ResourceLimit(
                            "expression operator limit exceeded".into(),
                        ));
                    }
                }
                self.add_operators(dup_nodes)?;
                self.extend_chain(k.saturating_mul(2))?;

                let (strict, loose) = match op {
                    BinOp::Lt | BinOp::LtEq => (BinOp::Lt, BinOp::LtEq),
                    _ => (BinOp::Gt, BinOp::GtEq),
                };
                let leading_bound = Expr::Binary {
                    left: Box::new(lhs[0].clone()),
                    op: loose,
                    right: Box::new(rhs[0].clone()),
                };
                let mut acc = Expr::Binary {
                    left: Box::new(lhs[k - 1].clone()),
                    op,
                    right: Box::new(rhs[k - 1].clone()),
                };
                for i in (0..k - 1).rev() {
                    let strict_cmp = Expr::Binary {
                        left: Box::new(lhs[i].clone()),
                        op: strict,
                        right: Box::new(rhs[i].clone()),
                    };
                    let eq_cmp = Expr::Binary {
                        left: Box::new(lhs[i].clone()),
                        op: BinOp::Eq,
                        right: Box::new(rhs[i].clone()),
                    };
                    acc = Expr::Binary {
                        left: Box::new(strict_cmp),
                        op: BinOp::Or,
                        right: Box::new(Expr::Binary {
                            left: Box::new(eq_cmp),
                            op: BinOp::And,
                            right: Box::new(acc),
                        }),
                    };
                }
                // Conjoin the implied leading bound (`l0 >= r0` or `l0 <= r0`), which is
                // 3VL-equivalent and immediately enables index range scanning on `(l0, ...)`.
                Ok(Expr::Binary {
                    left: Box::new(leading_bound),
                    op: BinOp::And,
                    right: Box::new(acc),
                })
            }
            _ => Err(self.err("unsupported operator for row-value tuple comparison")),
        }
    }

    fn try_parse_paren_subquery(&mut self) -> Result<Option<GetQuery>, HpqlError> {
        if !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen)) {
            return Ok(None);
        }
        let starts_subq = matches!(
            self.peek_n(1),
            Some(Token {
                kind: TokenKind::Ident(s),
                ..
            }) if s.eq_ignore_ascii_case("GET") || s.eq_ignore_ascii_case("WITH")
        );
        if !starts_subq {
            return Ok(None);
        }
        self.bump();
        let sub = if self.eat_kw("WITH") {
            self.nested(Self::parse_with_get)?
        } else {
            self.expect_kw("GET")?;
            self.nested(Self::parse_get)?
        };
        self.expect_kind(&TokenKind::RParen)?;
        Ok(Some(sub))
    }

    #[inline(never)]
    fn parse_tuple_cmp(&mut self) -> Result<Expr, HpqlError> {
        let lhs = self.parse_tuple_exprs()?;
        if self.eat_kw("IS") {
            let negated = self.eat_kw("NOT");
            let op = if negated { BinOp::IsNot } else { BinOp::Is };
            if let Some(sub) = self.try_parse_paren_subquery()? {
                return Ok(Expr::TupleCmpSubquery {
                    lhs,
                    op,
                    subquery: Box::new(sub),
                });
            }
            let rhs = self.parse_tuple_exprs()?;
            return self.desugar_tuple_cmp(lhs, op, rhs);
        }
        let negated_in = self.is_kw("NOT")
            && matches!(
                self.peek_n(1),
                Some(Token {
                    kind: TokenKind::Ident(s),
                    ..
                }) if s.eq_ignore_ascii_case("IN")
            );
        if negated_in {
            self.pos += 1;
        }
        if self.eat_kw("IN") {
            if let Some(sub) = self.try_parse_paren_subquery()? {
                return Ok(Expr::TupleInSubquery {
                    lhs,
                    subquery: Box::new(sub),
                    negated: negated_in,
                });
            }
            self.expect_kind(&TokenKind::LParen)?;
            let remaining = MAX_EXPRESSION_OPERATORS.saturating_sub(self.operators);
            let mut lhs_nodes = 0usize;
            for e in &lhs {
                lhs_nodes = lhs_nodes.saturating_add(expr_node_count_capped(e, remaining));
            }
            let first_rhs = self.parse_tuple_exprs()?;
            let mut terms = vec![self.desugar_tuple_cmp(lhs.clone(), BinOp::Eq, first_rhs)?];
            while self.eat_kind(&TokenKind::Comma) {
                hpql_core::budget::check_interrupt()?;
                // Charge full cloned LHS size on every additional RHS tuple to stop O(M*|lhs|) bombs.
                self.add_operators(lhs_nodes.max(1))?;
                let next_rhs = self.parse_tuple_exprs()?;
                terms.push(self.desugar_tuple_cmp(lhs.clone(), BinOp::Eq, next_rhs)?);
            }
            self.expect_kind(&TokenKind::RParen)?;
            let acc = build_balanced_binary(terms, BinOp::Or);
            return Ok(if negated_in {
                Expr::Not(Box::new(acc))
            } else {
                acc
            });
        }
        let op = if self.eat_kind(&TokenKind::Eq) {
            BinOp::Eq
        } else if self.eat_kind(&TokenKind::NotEq) {
            BinOp::NotEq
        } else if self.eat_kind(&TokenKind::Lt) {
            BinOp::Lt
        } else if self.eat_kind(&TokenKind::LtEq) {
            BinOp::LtEq
        } else if self.eat_kind(&TokenKind::Gt) {
            BinOp::Gt
        } else if self.eat_kind(&TokenKind::GtEq) {
            BinOp::GtEq
        } else {
            return Err(self.err("expected comparison operator after row-value tuple"));
        };
        if let Some(sub) = self.try_parse_paren_subquery()? {
            return Ok(Expr::TupleCmpSubquery {
                lhs,
                op,
                subquery: Box::new(sub),
            });
        }
        let rhs = self.parse_tuple_exprs()?;
        self.desugar_tuple_cmp(lhs, op, rhs)
    }

    #[inline(never)]
    fn parse_in_rhs(&mut self, left: Expr, negated_pred: bool) -> Result<Expr, HpqlError> {
        self.expect_kind(&TokenKind::LParen)?;
        if self.eat_kw("GET") {
            let sub = self.nested(Self::parse_get)?;
            self.expect_kind(&TokenKind::RParen)?;
            return Ok(Expr::InSubquery {
                expr: Box::new(left),
                subquery: Box::new(sub),
                negated: negated_pred,
            });
        }
        if self.eat_kw("WITH") {
            let sub = self.nested(Self::parse_with_get)?;
            self.expect_kind(&TokenKind::RParen)?;
            return Ok(Expr::InSubquery {
                expr: Box::new(left),
                subquery: Box::new(sub),
                negated: negated_pred,
            });
        }
        let mut list = Vec::new();
        if !matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::RParen,
                ..
            })
        ) {
            list.push(self.parse_expr()?);
            while self.eat_kind(&TokenKind::Comma) {
                hpql_core::budget::check_interrupt()?;
                list.push(self.parse_expr()?);
            }
        }
        self.expect_kind(&TokenKind::RParen)?;
        Ok(Expr::InList {
            expr: Box::new(left),
            list,
            negated: negated_pred,
        })
    }

    fn parse_cmp(&mut self) -> Result<Expr, HpqlError> {
        let mut not_count = 0usize;
        while self.eat_kw("NOT") {
            self.count_operator()?;
            self.extend_chain(1)?;
            not_count += 1;
        }
        let mut expr = if self.is_tuple_ahead() {
            self.parse_tuple_cmp()?
        } else {
            let left = self.parse_arith(1)?;
            if self.peek_starts_cmp_tail() {
                self.parse_cmp_tail(left)?
            } else {
                left
            }
        };
        for _ in 0..not_count {
            expr = Expr::Not(Box::new(expr));
        }
        Ok(expr)
    }

    fn peek_starts_cmp_tail(&self) -> bool {
        let Some(tok) = self.peek() else {
            return false;
        };
        match &tok.kind {
            TokenKind::Eq
            | TokenKind::NotEq
            | TokenKind::Lt
            | TokenKind::LtEq
            | TokenKind::Gt
            | TokenKind::GtEq => true,
            TokenKind::Ident(s) => {
                s.eq_ignore_ascii_case("IS")
                    || s.eq_ignore_ascii_case("NOT")
                    || s.eq_ignore_ascii_case("BETWEEN")
                    || s.eq_ignore_ascii_case("IN")
                    || s.eq_ignore_ascii_case("CONTAINS")
                    || s.eq_ignore_ascii_case("LIKE")
                    || s.eq_ignore_ascii_case("ILIKE")
                    || s.eq_ignore_ascii_case("GLOB")
                    || s.eq_ignore_ascii_case("STARTS")
            }
            _ => false,
        }
    }

    #[inline(never)]
    fn parse_cmp_tail(&mut self, left: Expr) -> Result<Expr, HpqlError> {
        if self.eat_kw("IS") {
            let negated = self.eat_kw("NOT");
            if self.eat_kw("NULL") {
                return Ok(Expr::IsNull {
                    expr: Box::new(left),
                    negated,
                });
            }
            let right = self.parse_arith(1)?;
            return Ok(Expr::Binary {
                left: Box::new(left),
                op: if negated { BinOp::IsNot } else { BinOp::Is },
                right: Box::new(right),
            });
        }
        let negated_pred = self.is_kw("NOT")
            && matches!(
                self.peek_n(1),
                Some(Token {
                    kind: TokenKind::Ident(s),
                    ..
                }) if s.eq_ignore_ascii_case("IN")
                    || s.eq_ignore_ascii_case("BETWEEN")
                    || s.eq_ignore_ascii_case("LIKE")
                    || s.eq_ignore_ascii_case("ILIKE")
                    || s.eq_ignore_ascii_case("GLOB")
            );
        if negated_pred {
            self.pos += 1;
        }
        if self.eat_kw("BETWEEN") {
            let lower = self.parse_arith(1)?;
            self.expect_kw("AND")?;
            let upper = self.parse_arith(1)?;
            self.count_operator()?;
            self.extend_chain(1)?;
            let range = Expr::FuncCall {
                name: "between".into(),
                distinct: false,
                args: vec![left, lower, upper],
            };
            return Ok(if negated_pred {
                Expr::Not(Box::new(range))
            } else {
                range
            });
        }
        if self.eat_kw("IN") {
            return self.parse_in_rhs(left, negated_pred);
        }

        let op = if self.eat_kind(&TokenKind::Eq) {
            Some(BinOp::Eq)
        } else if self.eat_kind(&TokenKind::NotEq) {
            Some(BinOp::NotEq)
        } else if self.eat_kind(&TokenKind::Lt) {
            Some(BinOp::Lt)
        } else if self.eat_kind(&TokenKind::LtEq) {
            Some(BinOp::LtEq)
        } else if self.eat_kind(&TokenKind::Gt) {
            Some(BinOp::Gt)
        } else if self.eat_kind(&TokenKind::GtEq) {
            Some(BinOp::GtEq)
        } else if self.eat_kw("CONTAINS") {
            Some(BinOp::Contains)
        } else if self.eat_kw("LIKE") {
            Some(BinOp::Like)
        } else if self.eat_kw("ILIKE") {
            Some(BinOp::ILike)
        } else if self.eat_kw("GLOB") {
            Some(BinOp::Glob)
        } else if self.eat_kw("STARTS") {
            self.expect_kw("WITH")?;
            Some(BinOp::StartsWith)
        } else {
            None
        };

        if let Some(op) = op {
            let right = self.parse_arith(1)?;
            let cmp = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
            Ok(if negated_pred {
                Expr::Not(Box::new(cmp))
            } else {
                cmp
            })
        } else {
            Ok(left)
        }
    }

    fn parse_add(&mut self) -> Result<Expr, HpqlError> {
        self.parse_arith(4)
    }

    /// Precedence-climbing arithmetic/bitwise parser collapsing `|`, `&`, `<<`/`>>`,
    /// `+`/`-`/`||`, `*`/`/`/`%`/`FDIV`, and `COLLATE` into a single stack frame.
    fn parse_arith(&mut self, min_prec: u8) -> Result<Expr, HpqlError> {
        let saved_chain = self.chain_height;
        let res = (|| {
            let mut left = self.parse_primary()?;
            while let Some(op_name) = if self.eat_kind(&TokenKind::ArrowText) {
                Some("json_arrow_text")
            } else if self.eat_kind(&TokenKind::Arrow) {
                Some("json_arrow")
            } else {
                None
            } {
                hpql_core::budget::check_interrupt()?;
                self.count_operator()?;
                self.extend_chain(1)?;
                let right = self.parse_primary()?;
                left = Expr::FuncCall {
                    name: op_name.into(),
                    distinct: false,
                    args: vec![left, right],
                };
            }
            while self.eat_kw("COLLATE") {
                self.count_operator()?;
                self.extend_chain(1)?;
                left = self.parse_collate_rhs(left)?;
            }
            while let Some((prec, op)) = self.peek_arith_op() {
                if prec < min_prec {
                    break;
                }
                hpql_core::budget::check_interrupt()?;
                self.pos += 1;
                let interval = matches!(op, BinOp::Add | BinOp::Sub) && self.eat_kw("INTERVAL");
                self.count_operator()?;
                self.extend_chain(1)?;
                let right = self.parse_arith(prec + 1)?;
                if interval {
                    self.expect_kw("SECOND")?;
                    left = Expr::FuncCall {
                        name: if op == BinOp::Add {
                            "add_seconds"
                        } else {
                            "sub_seconds"
                        }
                        .into(),
                        distinct: false,
                        args: vec![left, right],
                    };
                    continue;
                }
                left = Expr::Binary {
                    left: Box::new(left),
                    op,
                    right: Box::new(right),
                };
            }
            Ok(left)
        })();
        self.chain_height = saved_chain;
        res
    }

    fn peek_arith_op(&self) -> Option<(u8, BinOp)> {
        let tok = self.peek()?;
        match &tok.kind {
            TokenKind::BitOr => Some((1, BinOp::BitOr)),
            TokenKind::BitAnd => Some((2, BinOp::BitAnd)),
            TokenKind::Shl => Some((3, BinOp::Shl)),
            TokenKind::Shr => Some((3, BinOp::Shr)),
            TokenKind::Plus => Some((4, BinOp::Add)),
            TokenKind::Minus => Some((4, BinOp::Sub)),
            TokenKind::Concat => Some((4, BinOp::Concat)),
            TokenKind::Star => Some((5, BinOp::Mul)),
            TokenKind::Slash => Some((5, BinOp::Div)),
            TokenKind::Percent => Some((5, BinOp::Mod)),
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("FDIV") => Some((5, BinOp::FloatDiv)),
            _ => None,
        }
    }

    #[inline(never)]
    fn parse_collate_rhs(&mut self, expr: Expr) -> Result<Expr, HpqlError> {
        let name = self.expect_ident()?;
        let nocase = if name.eq_ignore_ascii_case("NOCASE") {
            true
        } else if name.eq_ignore_ascii_case("BINARY") {
            false
        } else {
            return Err(self.err(format!(
                "unsupported collation `{name}` (supported: NOCASE, BINARY)"
            )));
        };
        Ok(Expr::Collate {
            expr: Box::new(expr),
            nocase,
        })
    }

    fn counter(&mut self) -> Result<Expr, HpqlError> {
        let name = self.expect_ident()?.to_ascii_lowercase();
        if !self.counters.contains(&name) {
            return Err(self.err("undeclared query counter"));
        }
        let col = Expr::Col(ColRef {
            qualifier: None,
            name: format!("@{name}"),
        });
        if !self.eat_kind(&TokenKind::Colon) {
            return Ok(col);
        }
        self.expect_kind(&TokenKind::Eq)?;
        self.expect_kind(&TokenKind::At)?;
        if !self.expect_ident()?.eq_ignore_ascii_case(&name) {
            return Err(self.err("counter assignment must increment itself"));
        }
        self.expect_kind(&TokenKind::Plus)?;
        if self.expect_usize()? != 1 {
            return Err(self.err("expected increment by one"));
        }
        Ok(Expr::FuncCall {
            name: "increment_counter".into(),
            distinct: false,
            args: vec![col],
        })
    }

    #[inline(never)]
    fn parse_paren_subquery(&mut self) -> Result<Expr, HpqlError> {
        let sub = if self.eat_kw("WITH") {
            self.nested(Self::parse_with_get)?
        } else {
            self.expect_kw("GET")?;
            self.nested(Self::parse_get)?
        };
        self.expect_kind(&TokenKind::RParen)?;
        Ok(Expr::ScalarSubquery(Box::new(sub)))
    }

    #[inline(never)]
    fn parse_exists_expr(&mut self) -> Result<Expr, HpqlError> {
        if self.eat_kind(&TokenKind::LParen) {
            let sub = if self.eat_kw("WITH") {
                self.nested(Self::parse_with_get)?
            } else {
                self.expect_kw("GET")?;
                self.nested(Self::parse_get)?
            };
            self.expect_kind(&TokenKind::RParen)?;
            return Ok(Expr::ExistsSubquery {
                subquery: Box::new(sub),
                negated: false,
            });
        }
        let relation = self.expect_ident()?;
        self.expect_kind(&TokenKind::LParen)?;
        let filter = if self.eat_kw("WHERE") {
            Some(Box::new(self.parse_expr()?))
        } else {
            None
        };
        self.expect_kind(&TokenKind::RParen)?;
        Ok(Expr::Exists { relation, filter })
    }

    fn parse_primary(&mut self) -> Result<Expr, HpqlError> {
        if self.eat_kind(&TokenKind::At) {
            return self.counter();
        }
        if self.eat_kind(&TokenKind::LParen) {
            if self.is_kw("GET") || self.is_kw("WITH") {
                return self.parse_paren_subquery();
            }
            let expr = self.parse_expr()?;
            self.expect_kind(&TokenKind::RParen)?;
            return Ok(expr);
        }
        if self.eat_kind(&TokenKind::LBracket) {
            return self.parse_vec_literal();
        }
        if self.eat_kind(&TokenKind::Minus) {
            return self.parse_unary_minus();
        }
        if self.eat_kind(&TokenKind::Plus) {
            let inner = self.nested(Self::parse_primary)?;
            return Ok(match inner {
                Expr::Int(_) | Expr::Float(_) => inner,
                other => Expr::FuncCall {
                    name: "unary_plus".into(),
                    distinct: false,
                    args: vec![other],
                },
            });
        }
        if self.eat_kw("TRUE") {
            return Ok(Expr::Bool(true));
        }
        if self.eat_kw("FALSE") {
            return Ok(Expr::Bool(false));
        }
        if self.eat_kw("NULL") {
            return Ok(Expr::Null);
        }
        if self.eat_kw("CASE") {
            return self.parse_case();
        }
        if self.eat_kw("EXISTS") {
            return self.parse_exists_expr();
        }

        match self.bump() {
            Some(Token {
                kind: TokenKind::IntLit(s),
                ..
            }) => s
                .parse::<i64>()
                .map(Expr::Int)
                .map_err(|_| self.err(format!("invalid integer `{s}`"))),
            Some(Token {
                kind: TokenKind::FloatLit(s),
                ..
            }) => {
                let v = s
                    .parse::<f64>()
                    .map_err(|_| self.err(format!("invalid float `{s}`")))?;
                if !v.is_finite() {
                    return Err(self.err(format!("non-finite float literal `{s}`")));
                }
                Ok(Expr::Float(v))
            }
            Some(Token {
                kind: TokenKind::StringLit(s),
                ..
            }) => Ok(Expr::Str(s.clone())),
            Some(Token {
                kind: TokenKind::Param(p),
                ..
            }) => Ok(Expr::Param(p.clone())),
            Some(Token {
                kind: TokenKind::Ident(name) | TokenKind::QuotedIdent(name),
                ..
            }) => self.parse_ident_or_call(name.clone()),
            _ => Err(self.err("expected expression")),
        }
    }

    // Accept only a self-contained expression of the form
    // IF((@v := expr) < threshold, replacement, @v). The binding never
    // escapes this expression and the engine evaluates its value just once.
    fn parse_bound_if(&mut self) -> Result<Expr, HpqlError> {
        self.expect_kind(&TokenKind::LParen)?;
        self.expect_kind(&TokenKind::At)?;
        let binding = self.expect_ident()?;
        self.expect_kind(&TokenKind::Colon)?;
        self.expect_kind(&TokenKind::Eq)?;
        let value = self.parse_expr()?;
        self.expect_kind(&TokenKind::RParen)?;
        let name = if self.eat_kind(&TokenKind::Eq) {
            "if_eq_else_value"
        } else {
            self.expect_kind(&TokenKind::Lt)?;
            "if_lt_else_value"
        };
        let threshold = self.parse_expr()?;
        self.expect_kind(&TokenKind::Comma)?;
        let replacement = self.parse_expr()?;
        self.expect_kind(&TokenKind::Comma)?;
        self.expect_kind(&TokenKind::At)?;
        if !self.expect_ident()?.eq_ignore_ascii_case(&binding) {
            return Err(self.err("expected the variable bound inside IF"));
        }
        self.expect_kind(&TokenKind::RParen)?;
        Ok(Expr::FuncCall {
            name: name.into(),
            distinct: false,
            args: vec![value, threshold, replacement],
        })
    }

    #[inline(never)]
    fn parse_cast_call(&mut self) -> Result<Expr, HpqlError> {
        let arg = self.parse_expr()?;
        self.expect_kw("AS")?;
        let ty_raw = self.expect_ident()?;
        let cast_fn = match ty_raw.to_ascii_uppercase().as_str() {
            "SIGNED" => {
                let _ = self.eat_kw("INTEGER");
                "cast_signed"
            }
            "INTEGER" | "INT" | "BIGINT" | "SMALLINT" | "TINYINT" | "I64" | "I32" => "cast_int",
            "REAL" | "FLOAT" | "DOUBLE" | "F64" => {
                let _ = self.eat_kw("PRECISION");
                "cast_real"
            }
            "TEXT" | "STR" | "VARCHAR" | "CHAR" | "CHARACTER" | "CLOB" => "cast_text",
            "BLOB" | "BYTES" | "BINARY" | "VARBINARY" => "cast_blob",
            "NUMERIC" | "DECIMAL" => "cast_numeric",
            _ => {
                return Err(self.err(format!("unsupported CAST target type `{ty_raw}`")));
            }
        };
        if self.eat_kind(&TokenKind::LParen) {
            let _ = self.expect_usize()?;
            if self.eat_kind(&TokenKind::Comma) {
                let _ = self.expect_usize()?;
            }
            self.expect_kind(&TokenKind::RParen)?;
        }
        self.expect_kind(&TokenKind::RParen)?;
        Ok(Expr::FuncCall {
            name: cast_fn.into(),
            distinct: false,
            args: vec![arg],
        })
    }

    #[inline(never)]
    fn parse_group_concat_call(&mut self, distinct: bool) -> Result<Expr, HpqlError> {
        let mut args = vec![self.parse_expr()?];
        while self.eat_kind(&TokenKind::Comma) {
            args.push(self.parse_expr()?);
        }
        let order_by = self.parse_order_by()?;
        let separator = if self.eat_kw("SEPARATOR") {
            self.parse_expr()?
        } else {
            Expr::Str(",".into())
        };
        self.expect_kind(&TokenKind::RParen)?;
        let value = if args.len() == 1 {
            args.into_iter().next().expect("single arg")
        } else {
            Expr::FuncCall {
                name: "concat".into(),
                distinct: false,
                args,
            }
        };
        let gc = Expr::GroupConcat(Box::new(crate::ast::GroupConcat {
            distinct,
            value,
            order_by,
            separator,
        }));
        self.parse_optional_filter_and_over(gc)
    }

    fn parse_optional_filter_and_over(&mut self, mut call: Expr) -> Result<Expr, HpqlError> {
        if self.is_kw("FILTER")
            && matches!(self.peek_n(1).map(|t| &t.kind), Some(TokenKind::LParen))
        {
            self.bump();
            self.bump();
            self.expect_kw("WHERE")?;
            let cond = self.parse_expr()?;
            self.expect_kind(&TokenKind::RParen)?;
            call = Expr::FilteredAgg {
                agg: Box::new(call),
                filter: Box::new(cond),
            };
        }
        if self.eat_kw("OVER") {
            return self.parse_window_over(call);
        }
        Ok(call)
    }

    #[inline(never)]
    fn parse_window_over(&mut self, call: Expr) -> Result<Expr, HpqlError> {
        self.expect_kind(&TokenKind::LParen)?;
        let mut partition_by = Vec::new();
        if self.eat_kw("PARTITION") {
            self.expect_kw("BY")?;
            loop {
                partition_by.push(self.parse_expr()?);
                if !self.eat_kind(&TokenKind::Comma) {
                    break;
                }
            }
        }
        let order_by = self.parse_order_by()?;
        let frame = self.parse_window_frame()?;
        self.expect_kind(&TokenKind::RParen)?;
        Ok(Expr::Window {
            func: Box::new(call),
            over: crate::ast::WindowSpec {
                partition_by,
                order_by,
                frame,
            },
        })
    }

    fn parse_ident_or_call(&mut self, name: String) -> Result<Expr, HpqlError> {
        if self.eat_kind(&TokenKind::LParen) {
            if name.eq_ignore_ascii_case("if")
                && matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen))
                && matches!(self.peek_n(1).map(|t| &t.kind), Some(TokenKind::At))
            {
                return self.parse_bound_if();
            }
            if name.eq_ignore_ascii_case("cast") {
                return self.parse_cast_call();
            }
            let distinct = self.eat_kw("DISTINCT");
            if name.eq_ignore_ascii_case("group_concat") {
                return self.parse_group_concat_call(distinct);
            }
            let mut args = Vec::new();
            let mut order_by = Vec::new();
            if !self.eat_kind(&TokenKind::RParen) {
                loop {
                    if self.eat_kind(&TokenKind::Star) {
                        args.push(Expr::Str("*".to_owned()));
                    } else {
                        args.push(self.parse_expr()?);
                    }
                    if !self.eat_kind(&TokenKind::Comma) {
                        break;
                    }
                }
                if self.is_kw("ORDER") {
                    order_by = self.parse_order_by()?;
                }
                self.expect_kind(&TokenKind::RParen)?;
            }
            let call = if order_by.is_empty() {
                Expr::FuncCall {
                    name,
                    distinct,
                    args,
                }
            } else {
                Expr::OrderedAgg(Box::new(crate::ast::OrderedAgg {
                    name,
                    distinct,
                    args,
                    order_by,
                }))
            };
            self.parse_optional_filter_and_over(call)
        } else if self.eat_kind(&TokenKind::Dot) {
            let col = self.expect_ident()?;
            Ok(Expr::Col(ColRef {
                qualifier: Some(name),
                name: col,
            }))
        } else {
            Ok(Expr::Col(ColRef {
                qualifier: None,
                name,
            }))
        }
    }

    fn parse_window_frame(&mut self) -> Result<Option<crate::ast::WindowFrame>, HpqlError> {
        use crate::ast::{WindowFrame, WindowFrameBound};

        if !self.eat_kw("ROWS") {
            return Ok(None);
        }
        let (start, end) = if self.eat_kw("BETWEEN") {
            let start = self.parse_window_frame_bound()?;
            self.expect_kw("AND")?;
            let end = self.parse_window_frame_bound()?;
            (start, end)
        } else {
            let start = self.parse_window_frame_bound()?;
            if matches!(
                start,
                WindowFrameBound::Following(_) | WindowFrameBound::UnboundedFollowing
            ) {
                return Err(self.err(
                    "frame start cannot be FOLLOWING without BETWEEN ... AND ... in ROWS clause",
                ));
            }
            (start, WindowFrameBound::CurrentRow)
        };
        if start == WindowFrameBound::UnboundedFollowing {
            return Err(self.err("window frame start cannot be UNBOUNDED FOLLOWING"));
        }
        if end == WindowFrameBound::UnboundedPreceding {
            return Err(self.err("window frame end cannot be UNBOUNDED PRECEDING"));
        }
        if (start == WindowFrameBound::CurrentRow && matches!(end, WindowFrameBound::Preceding(_)))
            || (matches!(start, WindowFrameBound::Following(_))
                && matches!(
                    end,
                    WindowFrameBound::Preceding(_) | WindowFrameBound::CurrentRow
                ))
        {
            return Err(self.err("window frame start cannot be after frame end"));
        }
        Ok(Some(WindowFrame { start, end }))
    }

    fn parse_window_frame_bound(&mut self) -> Result<crate::ast::WindowFrameBound, HpqlError> {
        use crate::ast::WindowFrameBound;

        if self.eat_kw("UNBOUNDED") {
            if self.eat_kw("PRECEDING") {
                Ok(WindowFrameBound::UnboundedPreceding)
            } else if self.eat_kw("FOLLOWING") {
                Ok(WindowFrameBound::UnboundedFollowing)
            } else {
                Err(self.err("expected PRECEDING or FOLLOWING after UNBOUNDED"))
            }
        } else if self.eat_kw("CURRENT") {
            self.expect_kw("ROW")?;
            Ok(WindowFrameBound::CurrentRow)
        } else {
            let n = self.expect_usize()?;
            if self.eat_kw("PRECEDING") {
                Ok(WindowFrameBound::Preceding(n))
            } else if self.eat_kw("FOLLOWING") {
                Ok(WindowFrameBound::Following(n))
            } else {
                Err(self.err("expected PRECEDING or FOLLOWING after frame offset"))
            }
        }
    }

    fn parse_case(&mut self) -> Result<Expr, HpqlError> {
        // Desugar `CASE col WHEN v` into searched `CASE WHEN col = v` to preserve
        // column-predicate optimizations; keep arbitrary expressions (e.g. function calls)
        // in `subject` so they are evaluated exactly once per row.
        let (col_subject, expr_subject) = if self.is_kw("WHEN") {
            (None, None)
        } else {
            let expr = self.parse_expr()?;
            match expr {
                Expr::Col(col) => (Some(col), None),
                other => (None, Some(Box::new(other))),
            }
        };
        let mut branches = Vec::new();
        while self.eat_kw("WHEN") {
            let mut cond = self.parse_expr()?;
            if let Some(col) = &col_subject {
                cond = Expr::Binary {
                    left: Box::new(Expr::Col(col.clone())),
                    op: BinOp::Eq,
                    right: Box::new(cond),
                };
            }
            self.expect_kw("THEN")?;
            let result = self.parse_expr()?;
            branches.push((cond, result));
        }
        if branches.is_empty() {
            return Err(self.err("CASE requires WHEN"));
        }
        let else_expr = if self.eat_kw("ELSE") {
            Some(Box::new(self.parse_expr()?))
        } else {
            None
        };
        self.expect_kw("END")?;
        Ok(Expr::Case {
            subject: expr_subject,
            branches,
            else_expr,
        })
    }

    fn parse_unary_minus(&mut self) -> Result<Expr, HpqlError> {
        if let Some(Token {
            kind: TokenKind::IntLit(s),
            ..
        }) = self.peek().cloned()
        {
            self.bump();
            let signed = format!("-{s}");
            return signed
                .parse::<i64>()
                .map(Expr::Int)
                .map_err(|_| self.err(format!("invalid integer `-{s}`")));
        }
        match self.nested(Self::parse_primary)? {
            Expr::Int(v) => v
                .checked_neg()
                .map(Expr::Int)
                .ok_or_else(|| self.err("integer negation overflow")),
            Expr::Float(v) => Ok(Expr::Float(-v)),
            other => Ok(Expr::Binary {
                left: Box::new(Expr::Int(0)),
                op: BinOp::Sub,
                right: Box::new(other),
            }),
        }
    }

    fn parse_vec_literal(&mut self) -> Result<Expr, HpqlError> {
        let mut vals = Vec::new();
        if !self.eat_kind(&TokenKind::RBracket) {
            loop {
                let neg = self.eat_kind(&TokenKind::Minus);
                let val: f32 = match self.bump() {
                    Some(Token {
                        kind: TokenKind::IntLit(s) | TokenKind::FloatLit(s),
                        ..
                    }) => {
                        let parsed = s
                            .parse::<f32>()
                            .map_err(|_| self.err(format!("invalid vector element `{s}`")))?;
                        if !parsed.is_finite() {
                            return Err(self.err(format!("non-finite vector element `{s}`")));
                        }
                        parsed
                    }
                    _ => return Err(self.err("expected number in vector literal")),
                };
                vals.push(if neg { -val } else { val });
                if !self.eat_kind(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect_kind(&TokenKind::RBracket)?;
        }
        Ok(Expr::VecLit(vals))
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn bounded_recursion_and_operator_chains() {
        for text in [
            format!("{}SHOW TABLES;", "EXPLAIN ".repeat(MAX_STMT_NESTING + 4)),
            format!(
                "GET t SCAN WHERE {}true{};",
                "(".repeat(MAX_EXPR_NESTING + 3),
                ")".repeat(MAX_EXPR_NESTING + 3)
            ),
            format!("GET t SCAN SELECT {}1;", "- ".repeat(MAX_STMT_NESTING + 3)),
            format!(
                "GET t SCAN WHERE {}true;",
                "true AND ".repeat(MAX_EXPRESSION_OPERATORS + 1)
            ),
            format!(
                "GET t SCAN WHERE {}true;",
                "true OR ".repeat(MAX_EXPRESSION_OPERATORS + 1)
            ),
            format!(
                "GET t SCAN SELECT {}1;",
                "1 + ".repeat(MAX_CHAIN_HEIGHT + 1)
            ),
        ] {
            assert!(
                matches!(parse_statement(&text), Err(HpqlError::ResourceLimit(_))),
                "{text}"
            );
        }
        parse_statement("GET t SCAN WHERE name = '(((EXPLAIN' SELECT id;").unwrap();
    }

    #[test]
    fn wide_commit_status_filters_have_bounded_paths() {
        fn height(expr: &Expr) -> usize {
            match expr {
                Expr::Binary { left, right, .. } => 1 + height(left).max(height(right)),
                _ => 0,
            }
        }
        for n in [33, 50, 100, 1000] {
            let terms = vec!["(`index`=$i AND sha=$sha)"; n].join(" OR ");
            let sql = format!("(repo_id=$repo) AND ({terms})");
            let tokens = crate::tokenize_limited(&sql, 32_768).unwrap();
            let mut parser = Parser::new(&sql, &tokens);
            let expr = parser.parse_expr().unwrap();
            assert!(parser.is_eof());
            assert!(height(&expr) <= 13);
            assert_eq!(parser.operators, 2 * n);
        }
        let widest = format!("GET t SCAN WHERE {}true;", "true AND ".repeat(4096));
        parse_program(&widest.repeat(2)).unwrap();
        let deep = format!(
            "GET t SCAN WHERE ({}1 = 1) OR false;",
            "1 + ".repeat(MAX_CHAIN_HEIGHT)
        );
        assert!(matches!(
            parse_statement(&deep),
            Err(HpqlError::ResourceLimit(_))
        ));
    }

    #[test]
    fn large_single_statements_are_rejected_during_tokenization() {
        for text in [
            " ".repeat(MAX_STATEMENT_BYTES + 1),
            "a ".repeat(MAX_STATEMENT_TOKENS + 1),
        ] {
            assert!(matches!(
                parse_statement(&text),
                Err(HpqlError::ResourceLimit(_))
            ));
        }
    }
}

#![forbid(unsafe_code)]

//! Abstract Syntax Tree (AST) for HPQL statements and expressions.

use hpql_core::{
    CheckConstraintDef, ColumnDef, ColumnDefault, ColumnType, ForeignKeyDef, FulltextIndexDef,
    IndexDef, SortOrder, TableDef, TriggerDef, VectorIndexDef,
};

/// Top-level HPQL statement.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Statement {
    CreateDatabase {
        name: String,
        if_not_exists: bool,
    },
    DropDatabase {
        name: String,
        if_exists: bool,
    },
    UseDatabase {
        name: String,
    },
    ShowDatabases,
    ShowTables,
    ShowUsers,
    ShowGrants {
        target: Option<(String, String)>,
    },
    ShowIndexes {
        table: String,
    },
    ShowColumns {
        table: String,
    },
    ShowTriggers {
        table: Option<String>,
    },
    ShowCreateTable {
        table: String,
    },
    CreateUser {
        username: String,
        host: String,
        password: String,
        if_not_exists: bool,
    },
    AlterUser {
        username: String,
        host: String,
        password: String,
    },
    DropUser {
        username: String,
        host: String,
        if_exists: bool,
    },
    Grant {
        privileges: Vec<String>,
        database: String,
        table: String,
        username: String,
        host: String,
    },
    Revoke {
        privileges: Vec<String>,
        database: String,
        table: String,
        username: String,
        host: String,
    },
    CreateTable {
        table: TableDef,
        if_not_exists: bool,
    },
    AlterTable {
        table: String,
        actions: Vec<AlterAction>,
    },
    DropTable {
        name: String,
        if_exists: bool,
    },
    CreateTrigger {
        trigger: TriggerDef,
        if_not_exists: bool,
    },
    DropTrigger {
        name: String,
        if_exists: bool,
    },
    Get(Box<GetQuery>),
    Analyze(Box<GetQuery>),
    Search {
        table: String,
        request: String,
    },
    Changes {
        table: String,
        request: String,
    },
    Track {
        table: String,
        request: String,
    },
    Traverse {
        table: String,
        request: String,
    },
    History {
        table: String,
        request: String,
    },
    Put(PutQuery),
    Update(UpdateQuery),
    Delete(DeleteQuery),
    Begin,
    Commit,
    Rollback,
    Savepoint {
        name: String,
    },
    ReleaseSavepoint {
        name: String,
    },
    RollbackToSavepoint {
        name: String,
    },
    SetOption {
        key: String,
        value: Expr,
    },
    Explain(Box<Statement>),
}

/// Action performed by `ALTER TABLE`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlterAction {
    AddColumn(ColumnDef),
    AlterDefault(String, Option<ColumnDefault>),
    AddIndex(IndexDef),
    AddVectorIndex(VectorIndexDef),
    AddFulltextIndex(FulltextIndexDef),
    DropColumn(String),
    DropIndex(String),
    DropVectorIndex(String),
    DropFulltextIndex(String),
    SetTtl(Option<String>),
    AddCheck(CheckConstraintDef),
    DropCheck(String),
    DropCheckExpr(String),
    AddForeignKey {
        column: String,
        fk: ForeignKeyDef,
    },
    DropForeignKey(String),
    AlterColumnNullability {
        column: String,
        nullable: bool,
    },
    AlterColumnType {
        column: String,
        col_type: ColumnType,
        nullable: Option<bool>,
    },
    RenameTable(String),
    RenameColumn(String, String),
}

/// Column reference (`col` or `table_alias.col`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColRef {
    pub qualifier: Option<String>,
    pub name: String,
}

/// Join kind supported by HPQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
}

/// Table-valued function call used as a `GET` or `JOIN` source (e.g. `json_each(doc, '$.tags')`).
#[derive(Debug, Clone, PartialEq)]
pub struct TableFunc {
    pub name: String,
    pub args: Vec<Expr>,
}

/// Explicit SQLite-compatible index hint (`INDEXED BY <name>` or `NOT INDEXED`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexHint {
    /// Force the planner to use the named secondary/unique index (`INDEXED BY <name>`).
    IndexedBy(String),
    /// Suppress secondary index selection (`NOT INDEXED`).
    NotIndexed,
}

/// Explicit indexed join clause (supports physical tables, derived subqueries, and table functions).
#[derive(Debug, Clone, PartialEq)]
pub struct JoinClause {
    pub kind: JoinKind,
    pub table: String,
    pub subquery: Option<Box<GetQuery>>,
    pub table_func: Option<TableFunc>,
    pub alias: Option<String>,
    pub index_hint: Option<IndexHint>,
    pub on: Expr,
    /// Column names specified via `JOIN ... USING (c1, c2, ...)` (deduplicated in `SELECT *`).
    pub using_cols: Vec<String>,
}

/// Native vector similarity search clause: `NEAR(col, [..]/$p, LIMIT k)`.
#[derive(Debug, Clone, PartialEq)]
pub struct NearClause {
    pub column: String,
    pub query_vec: Expr,
    pub limit: usize,
}

/// Explicit `NULLS FIRST` / `NULLS LAST` ordering modifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NullsOrder {
    First,
    Last,
}

/// Ordering term in `ORDER BY` (supports columns and arbitrary expressions like `CASE WHEN`).
#[derive(Debug, Clone, PartialEq)]
pub struct OrderItem {
    pub expr: Expr,
    pub order: SortOrder,
    pub nulls: Option<NullsOrder>,
}

impl OrderItem {
    /// Returns `true` when explicit `NULLS FIRST`/`NULLS LAST` differs from the default
    /// NULL-smallest ordering (`ASC NULLS FIRST`, `DESC NULLS LAST`).
    #[must_use]
    pub const fn has_non_default_nulls(&self) -> bool {
        matches!(
            (self.order, self.nulls),
            (SortOrder::Asc, Some(NullsOrder::Last)) | (SortOrder::Desc, Some(NullsOrder::First))
        )
    }
}

/// Nested FK relational projection: `orders(WHERE ... ORDER BY ... LIMIT k) { ... }`.
#[derive(Debug, Clone, PartialEq)]
pub struct NestedSelect {
    pub relation: String,
    pub filter: Option<Expr>,
    pub order_by: Vec<OrderItem>,
    pub limit: Option<usize>,
    pub items: Vec<SelectItem>,
}

/// Item in a `SELECT` or `RETURN` list.
#[derive(Debug, Clone, PartialEq)]
pub enum SelectItem {
    Star,
    TableStar(String),
    Expr { expr: Expr, alias: Option<String> },
    Nested(NestedSelect),
}

/// Cursor target for `GET ... AFTER` pagination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorSpec {
    Param(String),
    Literal(String),
}

/// A materialized SELECT used in FROM. Any counters are private to the
/// projection of this source, initialized once per execution.
#[derive(Debug, Clone, PartialEq)]
pub struct DerivedSource {
    pub query: GetQuery,
    pub counters: Vec<String>,
}

/// Grouping levels emitted for GROUP BY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grouping {
    Ordinary,
    Rollup,
}

/// Common Table Expression definition (`WITH [RECURSIVE] name [(cols)] AS [[NOT] MATERIALIZED] (GET ...)`).
#[derive(Debug, Clone, PartialEq)]
pub struct CteDef {
    pub name: String,
    pub columns: Vec<String>,
    /// Explicit materialization hint (`Some(true)` = `AS MATERIALIZED`,
    /// `Some(false)` = `AS NOT MATERIALIZED`, `None` = planner default).
    pub materialized: Option<bool>,
    pub query: GetQuery,
}

/// Set operation combining `GET` branches (`UNION` / `UNION ALL` / `EXCEPT` / `INTERSECT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOpKind {
    Union,
    UnionAll,
    Except,
    Intersect,
}

/// Secondary branch combined into a `GET` query via `UNION [ALL]`, `EXCEPT`, or `INTERSECT`.
#[derive(Debug, Clone, PartialEq)]
pub struct SetOpBranch {
    pub op: SetOpKind,
    pub query: GetQuery,
}

/// Frame boundary in a row-based window specification (`ROWS ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFrameBound {
    UnboundedPreceding,
    Preceding(usize),
    CurrentRow,
    Following(usize),
    UnboundedFollowing,
}

/// Row-based window frame specification (`ROWS <start>` or `ROWS BETWEEN <start> AND <end>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowFrame {
    pub start: WindowFrameBound,
    pub end: WindowFrameBound,
}

/// Window specification for `OVER ([PARTITION BY ...] [ORDER BY ...] [ROWS ...])`.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowSpec {
    pub partition_by: Vec<Expr>,
    pub order_by: Vec<OrderItem>,
    pub frame: Option<WindowFrame>,
}

/// `GET` query statement.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct GetQuery {
    pub with_recursive: bool,
    pub ctes: Vec<CteDef>,
    pub derived: Option<Box<DerivedSource>>,
    pub table_func: Option<TableFunc>,
    pub distinct: bool,
    pub table: String,
    pub alias: Option<String>,
    pub index_hint: Option<IndexHint>,
    pub allow_scan: bool,
    pub joins: Vec<JoinClause>,
    pub filter: Option<Expr>,
    pub near: Option<NearClause>,
    pub group_by: Vec<Expr>,
    pub grouping: Grouping,
    pub having: Option<Expr>,
    pub order_by: Vec<OrderItem>,
    pub after: Option<CursorSpec>,
    pub limit: Option<usize>,
    pub limit_expr: Option<Expr>,
    pub offset: Option<usize>,
    pub offset_expr: Option<Expr>,
    pub for_update: bool,
    pub select: Vec<SelectItem>,
    pub set_ops: Vec<SetOpBranch>,
    pub set_order_by: Vec<OrderItem>,
    pub set_limit: Option<usize>,
    pub set_limit_expr: Option<Expr>,
    pub set_offset: Option<usize>,
    pub set_offset_expr: Option<Expr>,
}

/// Row-level conflict resolution policy (`PUT OR ...` / `UPDATE OR ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    Abort,
    Rollback,
    Fail,
    Ignore,
    Replace,
}

/// Conflict resolution strategy for `PUT ... ON CONFLICT`.
#[derive(Debug, Clone, PartialEq)]
pub enum ConflictAction {
    Nothing,
    Update(Vec<(String, Expr)>),
    Replace,
}

/// An omitted target means any primary or unique key conflict.
#[derive(Debug, Clone, PartialEq)]
pub struct OnConflict {
    pub columns: Vec<String>,
    /// Optional partial unique index target predicate (`ON CONFLICT (cols) WHERE <pred>`).
    pub target_where: Option<Expr>,
    pub action: ConflictAction,
    /// Optional `WHERE` guard evaluated against the conflicting existing row (with `VALUES(col)`
    /// referencing the incoming row) before applying `ConflictAction::Update`.
    pub filter: Option<Expr>,
}

/// `PUT` (insert / upsert) statement.
#[derive(Debug, Clone, PartialEq)]
pub struct PutQuery {
    pub with_recursive: bool,
    pub ctes: Vec<CteDef>,
    pub conflict_policy: Option<ConflictPolicy>,
    pub table: String,
    pub rows: Vec<Vec<(String, Expr)>>,
    /// An alternative to literal rows. The query runs in the write transaction.
    pub source: Option<(Vec<String>, Box<GetQuery>)>,
    pub on_conflict: Option<OnConflict>,
    pub returning: Vec<SelectItem>,
}

/// `UPDATE` statement.
#[derive(Debug, Clone, PartialEq)]
pub struct UpdateQuery {
    pub with_recursive: bool,
    pub ctes: Vec<CteDef>,
    pub conflict_policy: Option<ConflictPolicy>,
    pub table: String,
    pub alias: Option<String>,
    pub allow_scan: bool,
    pub filter: Expr,
    pub assignments: Vec<(String, Expr)>,
    pub returning: Vec<SelectItem>,
}

/// `DELETE` statement.
#[derive(Debug, Clone, PartialEq)]
pub struct DeleteQuery {
    pub with_recursive: bool,
    pub ctes: Vec<CteDef>,
    pub table: String,
    pub alias: Option<String>,
    pub allow_scan: bool,
    pub filter: Expr,
    pub returning: Vec<SelectItem>,
}

/// Binary operators in HPQL expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Or,
    And,
    Eq,
    NotEq,
    Is,
    IsNot,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Contains,
    StartsWith,
    Like,
    ILike,
    Glob,
    BitOr,
    BitAnd,
    Shl,
    Shr,
    Concat,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    FloatDiv,
}

/// The order within an aggregate is independent of the order of its groups.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupConcat {
    pub distinct: bool,
    pub value: Expr,
    pub order_by: Vec<OrderItem>,
    pub separator: Expr,
}

impl GroupConcat {
    pub fn expressions(&self) -> impl Iterator<Item = &Expr> {
        [&self.value, &self.separator]
            .into_iter()
            .chain(self.order_by.iter().map(|item| &item.expr))
    }
}

/// Ordered aggregate call such as `json_group_array(expr ORDER BY ...)` or
/// `json_group_object(k, v ORDER BY ...)`.
#[derive(Debug, Clone, PartialEq)]
pub struct OrderedAgg {
    pub name: String,
    pub distinct: bool,
    pub args: Vec<Expr>,
    pub order_by: Vec<OrderItem>,
}

impl OrderedAgg {
    pub fn expressions(&self) -> impl Iterator<Item = &Expr> {
        self.args
            .iter()
            .chain(self.order_by.iter().map(|item| &item.expr))
    }
}

/// Expression AST node.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Expr {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    VecLit(Vec<f32>),
    Param(String),
    Col(ColRef),
    Not(Box<Expr>),
    Collate {
        expr: Box<Expr>,
        nocase: bool,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
    InList {
        expr: Box<Expr>,
        list: Vec<Expr>,
        negated: bool,
    },
    InSubquery {
        expr: Box<Expr>,
        subquery: Box<GetQuery>,
        negated: bool,
    },
    /// Row-value tuple comparison against a single-row subquery, e.g. `(k1, id) < (GET ...)`.
    TupleCmpSubquery {
        lhs: Vec<Expr>,
        op: BinOp,
        subquery: Box<GetQuery>,
    },
    /// Row-value tuple membership against a subquery, e.g. `(a, b) [NOT] IN (GET ...)`.
    TupleInSubquery {
        lhs: Vec<Expr>,
        subquery: Box<GetQuery>,
        negated: bool,
    },
    ScalarSubquery(Box<GetQuery>),
    ExistsSubquery {
        subquery: Box<GetQuery>,
        negated: bool,
    },
    Case {
        subject: Option<Box<Expr>>,
        branches: Vec<(Expr, Expr)>,
        else_expr: Option<Box<Expr>>,
    },
    Binary {
        left: Box<Expr>,
        op: BinOp,
        right: Box<Expr>,
    },
    FuncCall {
        name: String,
        distinct: bool,
        args: Vec<Expr>,
    },
    Window {
        func: Box<Expr>,
        over: WindowSpec,
    },
    GroupConcat(Box<GroupConcat>),
    /// Aggregate call with an inline `ORDER BY ...` clause (e.g. `json_group_array(x ORDER BY y)`).
    OrderedAgg(Box<OrderedAgg>),
    /// Aggregate call with a SQL `FILTER (WHERE <filter>)` clause.
    FilteredAgg {
        agg: Box<Expr>,
        filter: Box<Expr>,
    },
    Exists {
        relation: String,
        filter: Option<Box<Expr>>,
    },
}

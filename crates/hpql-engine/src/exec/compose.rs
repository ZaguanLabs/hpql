//! Query composability: `UNION [ALL]`, `WITH` / `WITH RECURSIVE` CTEs, and Window Functions.
//!
//! Every operation stays strictly bounded by HPQL's query memory and work budgets
//! (`hpql_core::budget::charge`) and preserves index-first checks on every physical branch.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, Value};
use hpql_lang::ast::{
    BinOp, ColRef, CteDef, Expr, GetQuery, OrderItem, SelectItem, SetOpKind, WindowFrame,
    WindowFrameBound, WindowSpec,
};

use super::group::deduplicate;
use super::{
    Engine, Params, QueryResult, RowMap, Session, compare_keys, eval_expr, expr_has_subquery,
    has_aggregates, heap_bytes, qualify_base_rows, row_bytes, values_equal,
};

/// Hard maximum recursion depth for `WITH RECURSIVE` CTEs so runaway cycles fail closed
/// deterministically even under generous memory budgets.
const MAX_RECURSIVE_CTE_DEPTH: usize = 100_000;

/// Materialized result of a single CTE binding.
#[derive(Clone, Debug)]
pub(super) struct MaterializedCte {
    pub(super) columns: Vec<String>,
    pub(super) visible_cols: usize,
    pub(super) nocase_cols: Vec<bool>,
    pub(super) rows: Vec<Row>,
}

impl MaterializedCte {
    pub(super) fn new(columns: Vec<String>, rows: Vec<Row>) -> Self {
        let visible_cols = columns.len();
        Self {
            columns,
            visible_cols,
            nocase_cols: Vec::new(),
            rows,
        }
    }

    pub(super) fn with_nocase(
        columns: Vec<String>,
        rows: Vec<Row>,
        nocase_cols: Vec<bool>,
    ) -> Self {
        let visible_cols = columns.len();
        Self {
            columns,
            visible_cols,
            nocase_cols,
            rows,
        }
    }
}

/// Active CTE bindings in scope for a query and its joins/subqueries.
pub(super) type CteEnv = HashMap<String, Arc<MaterializedCte>>;

/// Returns `true` if `expr` contains any window function (`... OVER (...)`) outside subqueries.
pub(super) fn expr_has_window(expr: &Expr) -> bool {
    match expr {
        Expr::Window { .. } => true,
        Expr::Binary { left, right, .. } => expr_has_window(left) || expr_has_window(right),
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            expr_has_window(inner)
        }
        Expr::InList { expr, list, .. } => {
            expr_has_window(expr) || list.iter().any(expr_has_window)
        }
        Expr::FuncCall { args, .. } => args.iter().any(expr_has_window),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject.as_deref().is_some_and(expr_has_window)
                || branches
                    .iter()
                    .any(|(c, r)| expr_has_window(c) || expr_has_window(r))
                || else_expr.as_deref().is_some_and(expr_has_window)
        }
        _ => false,
    }
}

/// Returns `true` if any `SELECT` item uses a window function (`... OVER (...)`).
pub(super) fn has_window_functions(select: &[SelectItem]) -> bool {
    select
        .iter()
        .any(|item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_window(expr)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowKind {
    RowNumber,
    Rank,
    DenseRank,
    CountStar,
    CountExpr,
    Sum,
    Avg,
    Min,
    Max,
    Lag,
    Lead,
}

struct WindowPlan<'a> {
    synth_col: String,
    alias: Option<String>,
    kind: WindowKind,
    arg: Option<&'a Expr>,
    offset_expr: Option<&'a Expr>,
    default_expr: Option<&'a Expr>,
    over: &'a WindowSpec,
}

type ParsedWinFunc<'a> = (
    WindowKind,
    Option<&'a Expr>,
    Option<&'a Expr>,
    Option<&'a Expr>,
);

fn parse_window_func(expr: &Expr) -> Result<ParsedWinFunc<'_>, HpqlError> {
    let Expr::FuncCall {
        name,
        distinct,
        args,
    } = expr
    else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "OVER (...) requires a window function call".to_owned(),
        });
    };
    if *distinct {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: format!("DISTINCT is not supported in window function `{name}`"),
        });
    }
    match name.to_ascii_uppercase().as_str() {
        "ROW_NUMBER" => {
            if !args.is_empty() {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "ROW_NUMBER() takes no arguments".to_owned(),
                });
            }
            Ok((WindowKind::RowNumber, None, None, None))
        }
        "RANK" => {
            if !args.is_empty() {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "RANK() takes no arguments".to_owned(),
                });
            }
            Ok((WindowKind::Rank, None, None, None))
        }
        "DENSE_RANK" => {
            if !args.is_empty() {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "DENSE_RANK() takes no arguments".to_owned(),
                });
            }
            Ok((WindowKind::DenseRank, None, None, None))
        }
        "COUNT" => match args.as_slice() {
            [Expr::Str(s)] if s == "*" => Ok((WindowKind::CountStar, None, None, None)),
            [arg] => Ok((WindowKind::CountExpr, Some(arg), None, None)),
            _ => Err(HpqlError::Syntax {
                offset: 0,
                message: "COUNT(...) OVER (...) requires `*` or one expression".to_owned(),
            }),
        },
        op @ ("SUM" | "AVG" | "MIN" | "MAX") => match args.as_slice() {
            [arg] => {
                let kind = match op {
                    "SUM" => WindowKind::Sum,
                    "AVG" => WindowKind::Avg,
                    "MIN" => WindowKind::Min,
                    _ => WindowKind::Max,
                };
                Ok((kind, Some(arg), None, None))
            }
            _ => Err(HpqlError::Syntax {
                offset: 0,
                message: format!("{op}(...) OVER (...) requires one expression"),
            }),
        },
        "LAG" => match args.as_slice() {
            [arg] => Ok((WindowKind::Lag, Some(arg), None, None)),
            [arg, off] => Ok((WindowKind::Lag, Some(arg), Some(off), None)),
            [arg, off, def] => Ok((WindowKind::Lag, Some(arg), Some(off), Some(def))),
            _ => Err(HpqlError::Syntax {
                offset: 0,
                message: "LAG(...) OVER (...) requires 1 to 3 arguments".to_owned(),
            }),
        },
        "LEAD" => match args.as_slice() {
            [arg] => Ok((WindowKind::Lead, Some(arg), None, None)),
            [arg, off] => Ok((WindowKind::Lead, Some(arg), Some(off), None)),
            [arg, off, def] => Ok((WindowKind::Lead, Some(arg), Some(off), Some(def))),
            _ => Err(HpqlError::Syntax {
                offset: 0,
                message: "LEAD(...) OVER (...) requires 1 to 3 arguments".to_owned(),
            }),
        },
        _ => Err(HpqlError::Syntax {
            offset: 0,
            message: format!(
                "unsupported window function `{name}` (supported: ROW_NUMBER, RANK, DENSE_RANK, COUNT, SUM, AVG, MIN, MAX, LAG, LEAD)"
            ),
        }),
    }
}

fn collect_and_rewrite_expr<'a>(
    expr: &'a Expr,
    top_alias: Option<&str>,
    plans: &mut Vec<WindowPlan<'a>>,
) -> Result<Expr, HpqlError> {
    match expr {
        Expr::Window { func, over } => {
            let (kind, arg, offset_expr, default_expr) = parse_window_func(func)?;
            let idx = plans.len();
            let synth_col = format!("__hpql_win_{idx}");
            plans.push(WindowPlan {
                synth_col: synth_col.clone(),
                alias: top_alias.map(str::to_owned),
                kind,
                arg,
                offset_expr,
                default_expr,
                over,
            });
            Ok(Expr::Col(ColRef {
                qualifier: None,
                name: synth_col,
            }))
        }
        Expr::Collate {
            expr: inner,
            nocase,
        } => Ok(Expr::Collate {
            expr: Box::new(collect_and_rewrite_expr(inner, None, plans)?),
            nocase: *nocase,
        }),
        Expr::Binary { left, op, right } => Ok(Expr::Binary {
            left: Box::new(collect_and_rewrite_expr(left, None, plans)?),
            op: *op,
            right: Box::new(collect_and_rewrite_expr(right, None, plans)?),
        }),
        Expr::Not(inner) => Ok(Expr::Not(Box::new(collect_and_rewrite_expr(
            inner, None, plans,
        )?))),
        Expr::IsNull { expr, negated } => Ok(Expr::IsNull {
            expr: Box::new(collect_and_rewrite_expr(expr, None, plans)?),
            negated: *negated,
        }),
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let new_expr = collect_and_rewrite_expr(expr, None, plans)?;
            let mut new_list = Vec::with_capacity(list.len());
            for item in list {
                new_list.push(collect_and_rewrite_expr(item, None, plans)?);
            }
            Ok(Expr::InList {
                expr: Box::new(new_expr),
                list: new_list,
                negated: *negated,
            })
        }
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => {
            let mut new_args = Vec::with_capacity(args.len());
            for arg in args {
                new_args.push(collect_and_rewrite_expr(arg, None, plans)?);
            }
            Ok(Expr::FuncCall {
                name: name.clone(),
                distinct: *distinct,
                args: new_args,
            })
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            let new_subject = subject
                .as_deref()
                .map(|s| collect_and_rewrite_expr(s, None, plans).map(Box::new))
                .transpose()?;
            let mut new_branches = Vec::with_capacity(branches.len());
            for (c, r) in branches {
                new_branches.push((
                    collect_and_rewrite_expr(c, None, plans)?,
                    collect_and_rewrite_expr(r, None, plans)?,
                ));
            }
            let new_else = else_expr
                .as_deref()
                .map(|e| collect_and_rewrite_expr(e, None, plans).map(Box::new))
                .transpose()?;
            Ok(Expr::Case {
                subject: new_subject,
                branches: new_branches,
                else_expr: new_else,
            })
        }
        other => Ok(other.clone()),
    }
}

/// Partition / row deduplication key where `NULL == NULL` and numeric types unify cleanly.
#[derive(Clone, Debug)]
struct PartitionKey(Vec<Value>);

impl PartialEq for PartitionKey {
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        self.0.iter().zip(&other.0).all(|(a, b)| match (a, b) {
            (Value::Null, Value::Null) => true,
            (Value::Null, _) | (_, Value::Null) => false,
            (Value::F64(x), Value::F64(y)) if x.is_nan() && y.is_nan() => true,
            _ => values_equal(a, b),
        })
    }
}

impl Eq for PartitionKey {}

impl Hash for PartitionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.len().hash(state);
        for v in &self.0 {
            hash_partition_value(v, state);
        }
    }
}

fn hash_partition_value(v: &Value, state: &mut impl Hasher) {
    match v {
        Value::Null => 0_u8.hash(state),
        Value::Bool(b) => {
            2_u8.hash(state);
            f64::from(u8::from(*b)).to_bits().hash(state);
        }
        Value::I32(n) => {
            2_u8.hash(state);
            f64::from(*n).to_bits().hash(state);
        }
        Value::I64(n) => {
            2_u8.hash(state);
            #[allow(clippy::cast_precision_loss)]
            let bits = if *n == 0 {
                0.0_f64.to_bits()
            } else {
                (*n as f64).to_bits()
            };
            bits.hash(state);
        }
        Value::F64(f) => {
            2_u8.hash(state);
            let bits = if f.is_nan() {
                u64::MAX
            } else if *f == 0.0 {
                0.0_f64.to_bits()
            } else {
                f.to_bits()
            };
            bits.hash(state);
        }
        Value::Decimal { mantissa, scale } => {
            2_u8.hash(state);
            let f = super::group::decimal_to_f64_lossy(*mantissa, *scale);
            f.to_bits().hash(state);
        }
        Value::Str(s) => {
            3_u8.hash(state);
            s.hash(state);
        }
        Value::Bytes(b) => {
            4_u8.hash(state);
            b.hash(state);
        }
        Value::Uuid(u) => {
            5_u8.hash(state);
            u.hash(state);
        }
        Value::Timestamp(t) => {
            6_u8.hash(state);
            t.hash(state);
        }
        Value::Date(d) => {
            7_u8.hash(state);
            d.hash(state);
        }
        Value::Json(j) => {
            8_u8.hash(state);
            j.hash(state);
        }
        Value::VecF32(vec) => {
            9_u8.hash(state);
            vec.len().hash(state);
            for f in vec {
                f.to_bits().hash(state);
            }
        }
        other => {
            std::mem::discriminant(other).hash(state);
        }
    }
}

/// Detects safe top-N-per-partition filter pushdown from a derived-table wrapper:
/// `GET (GET ... SELECT ..., ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...) AS rn) t WHERE rn <= k SELECT ...`.
pub(super) fn extract_top_n_window_hint(
    outer_filter: Option<&Expr>,
    inner_select: &[SelectItem],
    params: &Params,
) -> Option<(String, usize)> {
    let filter = outer_filter?;
    let mut plans = Vec::new();
    for item in inner_select {
        if let SelectItem::Expr { expr, alias } = item
            && expr_has_window(expr)
        {
            let _ = collect_and_rewrite_expr(expr, alias.as_deref(), &mut plans).ok()?;
        }
    }
    if plans.is_empty() {
        return None;
    }
    // Only prune when all window functions share the same (PARTITION BY, ORDER BY) spec and
    // none depend on rows past the cutoff (whole-partition aggregates without ORDER BY).
    let first_over = plans[0].over;
    if !plans.iter().all(|p| {
        p.over == first_over
            && p.kind != WindowKind::Lead
            && !matches!(
                (p.kind, p.over.order_by.is_empty()),
                (
                    WindowKind::CountStar | WindowKind::CountExpr | WindowKind::Sum,
                    true
                )
            )
    }) {
        return None;
    }

    let mut conjuncts = Vec::new();
    super::collect_and_conjuncts(filter, &mut conjuncts);
    let mut best: Option<(String, usize)> = None;
    for c in conjuncts {
        let Expr::Binary { left, op, right } = c else {
            continue;
        };
        let (col_name, norm_op, rhs_expr) = match (left.as_ref(), right.as_ref()) {
            (Expr::Col(col), rhs) => (col.name.as_str(), *op, rhs),
            (lhs, Expr::Col(col)) => {
                let flipped = match op {
                    BinOp::Lt => BinOp::Gt,
                    BinOp::LtEq => BinOp::GtEq,
                    BinOp::Gt => BinOp::Lt,
                    BinOp::GtEq => BinOp::LtEq,
                    other => *other,
                };
                (col.name.as_str(), flipped, lhs)
            }
            _ => continue,
        };
        let matches_rank_alias = plans.iter().any(|p| {
            p.alias.as_deref() == Some(col_name)
                && matches!(
                    p.kind,
                    WindowKind::RowNumber | WindowKind::Rank | WindowKind::DenseRank
                )
        });
        if !matches_rank_alias {
            continue;
        }
        let Ok(val) = eval_expr(rhs_expr, None, params) else {
            continue;
        };
        let n = match val {
            Value::I64(n) => n,
            Value::I32(n) => i64::from(n),
            _ => continue,
        };
        let bound = match norm_op {
            BinOp::LtEq | BinOp::Eq if n >= 0 => usize::try_from(n).ok()?,
            BinOp::Lt if n >= 1 => usize::try_from(n - 1).ok()?,
            BinOp::LtEq | BinOp::Lt | BinOp::Eq => 0,
            _ => continue,
        };
        if best.as_ref().is_none_or(|(_, cur)| bound < *cur) {
            best = Some((col_name.to_owned(), bound));
        }
    }
    best
}

#[derive(Default)]
enum RunningSum {
    #[default]
    Empty,
    Int(i64),
    Float(f64),
}

impl RunningSum {
    fn add(&mut self, v: &Value) -> Result<(), HpqlError> {
        match v {
            Value::Null => Ok(()),
            Value::Bool(b) => {
                self.add_i64(i64::from(*b));
                Ok(())
            }
            Value::I32(n) => {
                self.add_i64(i64::from(*n));
                Ok(())
            }
            Value::I64(n) => {
                self.add_i64(*n);
                Ok(())
            }
            Value::F64(f) => {
                self.add_f64(*f);
                Ok(())
            }
            Value::Decimal { mantissa, scale } => {
                let f = super::group::decimal_to_f64_lossy(*mantissa, *scale);
                self.add_f64(f);
                Ok(())
            }
            other => Err(HpqlError::TypeMismatch {
                expected: "numeric".to_owned(),
                actual: format!("{other:?}"),
            }),
        }
    }

    fn add_i64(&mut self, n: i64) {
        match self {
            Self::Empty => *self = Self::Int(n),
            Self::Int(cur) => {
                if let Some(sum) = cur.checked_add(n) {
                    *cur = sum;
                } else {
                    #[allow(clippy::cast_precision_loss)]
                    {
                        *self = Self::Float(*cur as f64 + n as f64);
                    }
                }
            }
            Self::Float(cur) => {
                #[allow(clippy::cast_precision_loss)]
                {
                    *cur += n as f64;
                }
            }
        }
    }

    fn add_f64(&mut self, f: f64) {
        match self {
            Self::Empty => *self = Self::Float(f),
            Self::Int(cur) => {
                #[allow(clippy::cast_precision_loss)]
                {
                    *self = Self::Float(*cur as f64 + f);
                }
            }
            Self::Float(cur) => *cur += f,
        }
    }

    fn to_value(&self) -> Value {
        match self {
            Self::Empty => Value::Null,
            Self::Int(n) => Value::I64(*n),
            Self::Float(f) => Value::F64(*f),
        }
    }
}

#[derive(Default)]
struct RunningAvg {
    sum: RunningSum,
    count: u64,
}

impl RunningAvg {
    fn add(&mut self, v: &Value) -> Result<(), HpqlError> {
        if !matches!(v, Value::Null) {
            self.sum.add(v)?;
            self.count += 1;
        }
        Ok(())
    }

    fn to_value(&self) -> Value {
        if self.count == 0 {
            return Value::Null;
        }
        #[allow(clippy::cast_precision_loss)]
        let sum_f = match self.sum.to_value() {
            Value::I64(n) => n as f64,
            Value::F64(f) => f,
            _ => return Value::Null,
        };
        #[allow(clippy::cast_precision_loss)]
        Value::F64(sum_f / (self.count as f64))
    }
}

struct RunningExtremum {
    best: Option<Value>,
    is_max: bool,
}

impl RunningExtremum {
    const fn new(is_max: bool) -> Self {
        Self { best: None, is_max }
    }

    fn add(&mut self, v: &Value) {
        if matches!(v, Value::Null) {
            return;
        }
        match &self.best {
            None => self.best = Some(v.clone()),
            Some(cur) => {
                let ord = crate::eval::compare_values(v, cur);
                if (self.is_max && ord.is_gt()) || (!self.is_max && ord.is_lt()) {
                    self.best = Some(v.clone());
                }
            }
        }
    }

    fn to_value(&self) -> Value {
        self.best.clone().unwrap_or(Value::Null)
    }
}

fn eval_window_avg(
    rows: &[RowMap],
    entries: &[(usize, Vec<Value>)],
    arg: &Expr,
    over: &WindowSpec,
    params: &Params,
    computed: &mut Vec<(usize, Value)>,
) -> Result<(), HpqlError> {
    if let Some(frame) = over.frame {
        match (frame.start, frame.end) {
            (WindowFrameBound::UnboundedPreceding, WindowFrameBound::CurrentRow) => {
                let mut acc = RunningAvg::default();
                for (row_idx, _) in entries {
                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                    acc.add(&v)?;
                    computed.push((*row_idx, acc.to_value()));
                }
            }
            (WindowFrameBound::UnboundedPreceding, WindowFrameBound::UnboundedFollowing) => {
                let mut acc = RunningAvg::default();
                for (row_idx, _) in entries {
                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                    acc.add(&v)?;
                }
                let total = acc.to_value();
                for (row_idx, _) in entries {
                    computed.push((*row_idx, total.clone()));
                }
            }
            (WindowFrameBound::CurrentRow, WindowFrameBound::UnboundedFollowing) => {
                let mut acc = RunningAvg::default();
                let mut suffix = Vec::with_capacity(entries.len());
                for (row_idx, _) in entries.iter().rev() {
                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                    acc.add(&v)?;
                    suffix.push((*row_idx, acc.to_value()));
                }
                computed.extend(suffix.into_iter().rev());
            }
            _ => {
                let mut vals = Vec::with_capacity(entries.len());
                for (row_idx, _) in entries {
                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                    charge(size_of::<Value>() + heap_bytes(&v), 1)?;
                    vals.push(v);
                }
                for (pos, (row_idx, _)) in entries.iter().enumerate() {
                    let mut acc = RunningAvg::default();
                    if let Some(range) = resolve_rows_frame(pos, entries.len(), frame) {
                        for val in &vals[range] {
                            charge(0, 1)?;
                            acc.add(val)?;
                        }
                    }
                    computed.push((*row_idx, acc.to_value()));
                }
            }
        }
    } else if over.order_by.is_empty() {
        let mut acc = RunningAvg::default();
        for (row_idx, _) in entries {
            let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
            acc.add(&v)?;
        }
        let total = acc.to_value();
        for (row_idx, _) in entries {
            computed.push((*row_idx, total.clone()));
        }
    } else {
        let mut acc = RunningAvg::default();
        let mut i = 0usize;
        while i < entries.len() {
            let mut j = i + 1;
            while j < entries.len()
                && order_keys_equal(&entries[j].1, &entries[i].1, &over.order_by)
            {
                j += 1;
            }
            for (row_idx, _) in &entries[i..j] {
                let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                acc.add(&v)?;
            }
            let cur = acc.to_value();
            for (row_idx, _) in &entries[i..j] {
                computed.push((*row_idx, cur.clone()));
            }
            i = j;
        }
    }
    Ok(())
}

fn eval_window_extremum(
    rows: &[RowMap],
    entries: &[(usize, Vec<Value>)],
    arg: &Expr,
    over: &WindowSpec,
    is_max: bool,
    params: &Params,
    computed: &mut Vec<(usize, Value)>,
) -> Result<(), HpqlError> {
    if let Some(frame) = over.frame {
        match (frame.start, frame.end) {
            (WindowFrameBound::UnboundedPreceding, WindowFrameBound::CurrentRow) => {
                let mut acc = RunningExtremum::new(is_max);
                for (row_idx, _) in entries {
                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                    acc.add(&v);
                    computed.push((*row_idx, acc.to_value()));
                }
            }
            (WindowFrameBound::UnboundedPreceding, WindowFrameBound::UnboundedFollowing) => {
                let mut acc = RunningExtremum::new(is_max);
                for (row_idx, _) in entries {
                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                    acc.add(&v);
                }
                let best = acc.to_value();
                let best_bytes = size_of::<Value>() + heap_bytes(&best);
                for (row_idx, _) in entries {
                    charge(best_bytes, 1)?;
                    computed.push((*row_idx, best.clone()));
                }
            }
            (WindowFrameBound::CurrentRow, WindowFrameBound::UnboundedFollowing) => {
                let mut acc = RunningExtremum::new(is_max);
                let mut suffix = Vec::with_capacity(entries.len());
                for (row_idx, _) in entries.iter().rev() {
                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                    acc.add(&v);
                    let cur = acc.to_value();
                    charge(size_of::<Value>() + heap_bytes(&cur), 1)?;
                    suffix.push((*row_idx, cur));
                }
                computed.extend(suffix.into_iter().rev());
            }
            _ => {
                let mut vals = Vec::with_capacity(entries.len());
                for (row_idx, _) in entries {
                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                    charge(size_of::<Value>() + heap_bytes(&v), 1)?;
                    vals.push(v);
                }
                for (pos, (row_idx, _)) in entries.iter().enumerate() {
                    let mut acc = RunningExtremum::new(is_max);
                    if let Some(range) = resolve_rows_frame(pos, entries.len(), frame) {
                        for val in &vals[range] {
                            charge(0, 1)?;
                            acc.add(val);
                        }
                    }
                    let cur = acc.to_value();
                    charge(size_of::<Value>() + heap_bytes(&cur), 1)?;
                    computed.push((*row_idx, cur));
                }
            }
        }
    } else if over.order_by.is_empty() {
        let mut acc = RunningExtremum::new(is_max);
        for (row_idx, _) in entries {
            let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
            acc.add(&v);
        }
        let best = acc.to_value();
        let best_bytes = size_of::<Value>() + heap_bytes(&best);
        for (row_idx, _) in entries {
            charge(best_bytes, 1)?;
            computed.push((*row_idx, best.clone()));
        }
    } else {
        let mut acc = RunningExtremum::new(is_max);
        let mut i = 0usize;
        while i < entries.len() {
            let mut j = i + 1;
            while j < entries.len()
                && order_keys_equal(&entries[j].1, &entries[i].1, &over.order_by)
            {
                j += 1;
            }
            for (row_idx, _) in &entries[i..j] {
                let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                acc.add(&v);
            }
            let cur = acc.to_value();
            let cur_bytes = size_of::<Value>() + heap_bytes(&cur);
            for (row_idx, _) in &entries[i..j] {
                charge(cur_bytes, 1)?;
                computed.push((*row_idx, cur.clone()));
            }
            i = j;
        }
    }
    Ok(())
}

fn order_keys_equal(a: &[Value], b: &[Value], order: &[OrderItem]) -> bool {
    let sqlite_mode = crate::eval::is_sqlite_mode();
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .zip(order)
            .all(|((x, y), item)| match (x, y) {
                (Value::Null, Value::Null) => true,
                (Value::Null, _) | (_, Value::Null) => false,
                (Value::Str(ls), Value::Str(rs))
                    if matches!(item.expr, Expr::Collate { nocase: true, .. }) =>
                {
                    if sqlite_mode {
                        ls.eq_ignore_ascii_case(rs)
                    } else {
                        ls.to_lowercase() == rs.to_lowercase()
                    }
                }
                _ => values_equal(x, y),
            })
}

/// Resolves a `ROWS` window frame to an inclusive partition index range for row `pos`,
/// returning `None` when the resulting frame contains zero rows.
fn resolve_rows_frame(
    pos: usize,
    len: usize,
    frame: WindowFrame,
) -> Option<std::ops::RangeInclusive<usize>> {
    if len == 0 {
        return None;
    }
    let p = i128::try_from(pos).ok()?;
    let last = i128::try_from(len - 1).ok()?;
    let lo: i128 = match frame.start {
        WindowFrameBound::UnboundedPreceding => 0,
        WindowFrameBound::Preceding(n) => p - i128::try_from(n).unwrap_or(i128::MAX / 2),
        WindowFrameBound::CurrentRow => p,
        WindowFrameBound::Following(n) => p + i128::try_from(n).unwrap_or(i128::MAX / 2),
        WindowFrameBound::UnboundedFollowing => return None,
    };
    let hi: i128 = match frame.end {
        WindowFrameBound::UnboundedPreceding => return None,
        WindowFrameBound::Preceding(n) => p - i128::try_from(n).unwrap_or(i128::MAX / 2),
        WindowFrameBound::CurrentRow => p,
        WindowFrameBound::Following(n) => p + i128::try_from(n).unwrap_or(i128::MAX / 2),
        WindowFrameBound::UnboundedFollowing => last,
    };
    if lo > hi || hi < 0 || lo > last {
        return None;
    }
    let start = usize::try_from(lo.max(0)).ok()?;
    let end = usize::try_from(hi.min(last)).ok()?;
    (start <= end).then_some(start..=end)
}

/// Evaluates all window functions in `select` over `rows`, attaching synthetic `__hpql_win_N`
/// columns (and non-colliding select aliases) to each row, optionally pruning rows past a
/// pushed-down top-N-per-partition cutoff, and returning rewritten `SelectItem`s.
#[allow(clippy::too_many_lines)]
pub(super) fn evaluate_windows(
    rows: &mut Vec<RowMap>,
    select: &[SelectItem],
    params: &Params,
    top_n_hint: Option<(&str, usize)>,
) -> Result<Vec<SelectItem>, HpqlError> {
    let mut plans = Vec::new();
    let mut rewritten = Vec::with_capacity(select.len());
    for item in select {
        match item {
            SelectItem::Expr { expr, alias } if expr_has_window(expr) => {
                let top_alias = if matches!(expr, Expr::Window { .. }) {
                    alias.as_deref()
                } else {
                    None
                };
                let new_expr = collect_and_rewrite_expr(expr, top_alias, &mut plans)?;
                let final_alias = alias.clone().or_else(|| {
                    if let Expr::Window { func, .. } = expr
                        && let Expr::FuncCall { name, .. } = func.as_ref()
                    {
                        Some(name.to_ascii_lowercase())
                    } else {
                        None
                    }
                });
                rewritten.push(SelectItem::Expr {
                    expr: new_expr,
                    alias: final_alias,
                });
            }
            other => rewritten.push(other.clone()),
        }
    }
    if plans.is_empty() || rows.is_empty() {
        return Ok(rewritten);
    }

    // Track rows surviving optional top-N-per-partition pushdown.
    let mut keep_mask: Option<Vec<bool>> = None;

    for plan in &plans {
        let sqlite_mode = crate::eval::is_sqlite_mode();
        let partitions: Vec<Vec<usize>> = if plan.over.partition_by.is_empty() {
            vec![(0..rows.len()).collect()]
        } else {
            let mut map: HashMap<PartitionKey, Vec<usize>> = HashMap::new();
            for (row_idx, row) in rows.iter().enumerate() {
                let mut pkey = Vec::with_capacity(plan.over.partition_by.len());
                let mut key_bytes = 64usize;
                for expr in &plan.over.partition_by {
                    let mut v = eval_expr(expr, Some(row), params)?;
                    if matches!(expr, Expr::Collate { nocase: true, .. })
                        && let Value::Str(s) = v
                    {
                        v = Value::Str(if sqlite_mode {
                            s.to_ascii_lowercase()
                        } else {
                            s.to_lowercase()
                        });
                    }
                    key_bytes += heap_bytes(&v) + 24;
                    pkey.push(v);
                }
                charge(key_bytes, 1)?;
                map.entry(PartitionKey(pkey)).or_default().push(row_idx);
            }
            map.into_values().collect()
        };

        let is_top_n_target =
            top_n_hint.is_some_and(|(alias, _)| plan.alias.as_deref() == Some(alias));
        let top_n_limit = if is_top_n_target {
            top_n_hint.map(|(_, k)| k)
        } else {
            None
        };
        if top_n_limit.is_some() && keep_mask.is_none() {
            keep_mask = Some(vec![false; rows.len()]);
        }

        let mut computed: Vec<(usize, Value)> = Vec::with_capacity(rows.len());
        for indices in partitions {
            let mut entries: Vec<(usize, Vec<Value>)> = Vec::with_capacity(indices.len());
            for row_idx in indices {
                let mut okeys = Vec::with_capacity(plan.over.order_by.len());
                let mut ok_bytes = 32usize;
                for item in &plan.over.order_by {
                    let v = eval_expr(&item.expr, Some(&rows[row_idx]), params)?;
                    ok_bytes += heap_bytes(&v) + 24;
                    okeys.push(v);
                }
                charge(ok_bytes, 1)?;
                entries.push((row_idx, okeys));
            }
            if !plan.over.order_by.is_empty() {
                let order_spec = &plan.over.order_by;
                entries.sort_by(|a, b| compare_keys(&a.1, &b.1, order_spec));
            }

            match plan.kind {
                WindowKind::RowNumber => {
                    for (pos, (row_idx, _)) in entries.iter().enumerate() {
                        let rank = pos + 1;
                        if let Some(limit) = top_n_limit {
                            if rank > limit {
                                break;
                            }
                            if let Some(mask) = keep_mask.as_mut() {
                                mask[*row_idx] = true;
                            }
                        }
                        let val = i64::try_from(rank).unwrap_or(i64::MAX);
                        computed.push((*row_idx, Value::I64(val)));
                    }
                }
                WindowKind::Rank => {
                    let mut cur_rank = 1usize;
                    for (pos, (row_idx, okeys)) in entries.iter().enumerate() {
                        if pos > 0
                            && !plan.over.order_by.is_empty()
                            && !order_keys_equal(okeys, &entries[pos - 1].1, &plan.over.order_by)
                        {
                            cur_rank = pos + 1;
                        }
                        if let Some(limit) = top_n_limit {
                            if cur_rank > limit {
                                break;
                            }
                            if let Some(mask) = keep_mask.as_mut() {
                                mask[*row_idx] = true;
                            }
                        }
                        let val = i64::try_from(cur_rank).unwrap_or(i64::MAX);
                        computed.push((*row_idx, Value::I64(val)));
                    }
                }
                WindowKind::DenseRank => {
                    let mut cur_rank = 1usize;
                    for (pos, (row_idx, okeys)) in entries.iter().enumerate() {
                        if pos > 0
                            && !plan.over.order_by.is_empty()
                            && !order_keys_equal(okeys, &entries[pos - 1].1, &plan.over.order_by)
                        {
                            cur_rank += 1;
                        }
                        if let Some(limit) = top_n_limit {
                            if cur_rank > limit {
                                break;
                            }
                            if let Some(mask) = keep_mask.as_mut() {
                                mask[*row_idx] = true;
                            }
                        }
                        let val = i64::try_from(cur_rank).unwrap_or(i64::MAX);
                        computed.push((*row_idx, Value::I64(val)));
                    }
                }
                WindowKind::CountStar | WindowKind::CountExpr => {
                    if let Some(frame) = plan.over.frame {
                        if let Some(arg) = plan.arg {
                            charge(entries.len().saturating_mul(8), entries.len())?;
                            let mut prefix = Vec::with_capacity(entries.len() + 1);
                            prefix.push(0_i64);
                            let mut acc = 0_i64;
                            for (row_idx, _) in &entries {
                                let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                                if !matches!(v, Value::Null) {
                                    acc += 1;
                                }
                                prefix.push(acc);
                            }
                            for (pos, (row_idx, _)) in entries.iter().enumerate() {
                                let cnt = resolve_rows_frame(pos, entries.len(), frame)
                                    .map_or(0, |r| prefix[*r.end() + 1] - prefix[*r.start()]);
                                computed.push((*row_idx, Value::I64(cnt)));
                            }
                        } else {
                            for (pos, (row_idx, _)) in entries.iter().enumerate() {
                                let cnt = resolve_rows_frame(pos, entries.len(), frame)
                                    .map_or(0, |r| {
                                        i64::try_from(r.end() - r.start() + 1).unwrap_or(i64::MAX)
                                    });
                                computed.push((*row_idx, Value::I64(cnt)));
                            }
                        }
                    } else if plan.over.order_by.is_empty() {
                        let mut total = 0_i64;
                        for (row_idx, _) in &entries {
                            if let Some(arg) = plan.arg {
                                let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                                if !matches!(v, Value::Null) {
                                    total += 1;
                                }
                            } else {
                                total += 1;
                            }
                        }
                        for (row_idx, _) in &entries {
                            computed.push((*row_idx, Value::I64(total)));
                        }
                    } else {
                        let mut running = 0_i64;
                        let mut i = 0usize;
                        while i < entries.len() {
                            let mut j = i + 1;
                            while j < entries.len()
                                && order_keys_equal(
                                    &entries[j].1,
                                    &entries[i].1,
                                    &plan.over.order_by,
                                )
                            {
                                j += 1;
                            }
                            for (row_idx, _) in &entries[i..j] {
                                if let Some(arg) = plan.arg {
                                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                                    if !matches!(v, Value::Null) {
                                        running += 1;
                                    }
                                } else {
                                    running += 1;
                                }
                            }
                            for (row_idx, _) in &entries[i..j] {
                                computed.push((*row_idx, Value::I64(running)));
                            }
                            i = j;
                        }
                    }
                }
                WindowKind::Sum => {
                    let arg = plan.arg.expect("SUM requires arg");
                    if let Some(frame) = plan.over.frame {
                        match (frame.start, frame.end) {
                            (
                                WindowFrameBound::UnboundedPreceding,
                                WindowFrameBound::CurrentRow,
                            ) => {
                                let mut acc = RunningSum::default();
                                for (row_idx, _) in &entries {
                                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                                    acc.add(&v)?;
                                    computed.push((*row_idx, acc.to_value()));
                                }
                            }
                            (
                                WindowFrameBound::UnboundedPreceding,
                                WindowFrameBound::UnboundedFollowing,
                            ) => {
                                let mut acc = RunningSum::default();
                                for (row_idx, _) in &entries {
                                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                                    acc.add(&v)?;
                                }
                                let total = acc.to_value();
                                for (row_idx, _) in &entries {
                                    computed.push((*row_idx, total.clone()));
                                }
                            }
                            (
                                WindowFrameBound::CurrentRow,
                                WindowFrameBound::UnboundedFollowing,
                            ) => {
                                let mut acc = RunningSum::default();
                                let mut suffix = Vec::with_capacity(entries.len());
                                for (row_idx, _) in entries.iter().rev() {
                                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                                    acc.add(&v)?;
                                    suffix.push((*row_idx, acc.to_value()));
                                }
                                computed.extend(suffix.into_iter().rev());
                            }
                            _ => {
                                let mut vals = Vec::with_capacity(entries.len());
                                for (row_idx, _) in &entries {
                                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                                    charge(size_of::<Value>() + heap_bytes(&v), 1)?;
                                    vals.push(v);
                                }
                                for (pos, (row_idx, _)) in entries.iter().enumerate() {
                                    let mut acc = RunningSum::default();
                                    if let Some(range) =
                                        resolve_rows_frame(pos, entries.len(), frame)
                                    {
                                        for val in &vals[range] {
                                            charge(0, 1)?;
                                            acc.add(val)?;
                                        }
                                    }
                                    computed.push((*row_idx, acc.to_value()));
                                }
                            }
                        }
                    } else if plan.over.order_by.is_empty() {
                        let mut acc = RunningSum::default();
                        for (row_idx, _) in &entries {
                            let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                            acc.add(&v)?;
                        }
                        let total = acc.to_value();
                        for (row_idx, _) in &entries {
                            computed.push((*row_idx, total.clone()));
                        }
                    } else {
                        let mut acc = RunningSum::default();
                        let mut i = 0usize;
                        while i < entries.len() {
                            let mut j = i + 1;
                            while j < entries.len()
                                && order_keys_equal(
                                    &entries[j].1,
                                    &entries[i].1,
                                    &plan.over.order_by,
                                )
                            {
                                j += 1;
                            }
                            for (row_idx, _) in &entries[i..j] {
                                let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                                acc.add(&v)?;
                            }
                            let cur = acc.to_value();
                            for (row_idx, _) in &entries[i..j] {
                                computed.push((*row_idx, cur.clone()));
                            }
                            i = j;
                        }
                    }
                }
                WindowKind::Avg => {
                    let arg = plan.arg.expect("AVG requires arg");
                    eval_window_avg(rows, &entries, arg, plan.over, params, &mut computed)?;
                }
                WindowKind::Min | WindowKind::Max => {
                    let arg = plan.arg.expect("MIN/MAX requires arg");
                    eval_window_extremum(
                        rows,
                        &entries,
                        arg,
                        plan.over,
                        plan.kind == WindowKind::Max,
                        params,
                        &mut computed,
                    )?;
                }
                WindowKind::Lag | WindowKind::Lead => {
                    let arg = plan.arg.expect("LAG/LEAD requires arg");
                    for (pos, (row_idx, _)) in entries.iter().enumerate() {
                        let offset = match plan.offset_expr {
                            None => 1usize,
                            Some(off_e) => {
                                let v = eval_expr(off_e, Some(&rows[*row_idx]), params)?;
                                let n = match v {
                                    Value::I64(n) => n,
                                    Value::I32(n) => i64::from(n),
                                    Value::Null => {
                                        computed.push((*row_idx, Value::Null));
                                        continue;
                                    }
                                    other => {
                                        return Err(HpqlError::TypeMismatch {
                                            expected: "non-negative integer offset".to_owned(),
                                            actual: format!("{other:?}"),
                                        });
                                    }
                                };
                                if n < 0 {
                                    return Err(HpqlError::Syntax {
                                        offset: 0,
                                        message: "LAG/LEAD offset must be non-negative".to_owned(),
                                    });
                                }
                                usize::try_from(n).unwrap_or(usize::MAX)
                            }
                        };
                        let target = if plan.kind == WindowKind::Lag {
                            pos.checked_sub(offset)
                        } else {
                            pos.checked_add(offset).filter(|&t| t < entries.len())
                        };
                        let val = if let Some(t_pos) = target {
                            eval_expr(arg, Some(&rows[entries[t_pos].0]), params)?
                        } else if let Some(def_e) = plan.default_expr {
                            eval_expr(def_e, Some(&rows[*row_idx]), params)?
                        } else {
                            Value::Null
                        };
                        computed.push((*row_idx, val));
                    }
                }
            }
        }

        for (row_idx, val) in computed {
            charge(64 + plan.synth_col.len() + heap_bytes(&val), 1)?;
            rows[row_idx].insert(plan.synth_col.clone(), val.clone());
            if let Some(alias) = &plan.alias {
                rows[row_idx].entry(alias.clone()).or_insert(val);
            }
        }
    }

    if let Some(mask) = keep_mask {
        let mut idx = 0usize;
        rows.retain(|_| {
            let keep = mask[idx];
            idx += 1;
            keep
        });
    }

    Ok(rewritten)
}

fn expr_references_table(expr: &Expr, name: &str) -> bool {
    match expr {
        Expr::InSubquery { expr, subquery, .. } => {
            expr_references_table(expr, name) || query_references_table(subquery, name)
        }
        Expr::TupleCmpSubquery { lhs, subquery, .. }
        | Expr::TupleInSubquery { lhs, subquery, .. } => {
            lhs.iter().any(|e| expr_references_table(e, name))
                || query_references_table(subquery, name)
        }
        Expr::ScalarSubquery(q) | Expr::ExistsSubquery { subquery: q, .. } => {
            query_references_table(q, name)
        }
        Expr::Binary { left, right, .. } => {
            expr_references_table(left, name) || expr_references_table(right, name)
        }
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            expr_references_table(inner, name)
        }
        Expr::InList { expr, list, .. } => {
            expr_references_table(expr, name) || list.iter().any(|e| expr_references_table(e, name))
        }
        Expr::FuncCall { args, .. } => args.iter().any(|e| expr_references_table(e, name)),
        Expr::Window { func, over } => {
            expr_references_table(func, name)
                || over
                    .partition_by
                    .iter()
                    .any(|e| expr_references_table(e, name))
                || over
                    .order_by
                    .iter()
                    .any(|o| expr_references_table(&o.expr, name))
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject
                .as_deref()
                .is_some_and(|s| expr_references_table(s, name))
                || branches
                    .iter()
                    .any(|(c, r)| expr_references_table(c, name) || expr_references_table(r, name))
                || else_expr
                    .as_deref()
                    .is_some_and(|e| expr_references_table(e, name))
        }
        Expr::GroupConcat(gc) => gc.expressions().any(|e| expr_references_table(e, name)),
        Expr::OrderedAgg(oa) => oa.expressions().any(|e| expr_references_table(e, name)),
        Expr::FilteredAgg { agg, filter } => {
            expr_references_table(agg, name) || expr_references_table(filter, name)
        }
        Expr::Exists { filter, .. } => filter
            .as_deref()
            .is_some_and(|e| expr_references_table(e, name)),
        _ => false,
    }
}

fn select_items_reference_table(items: &[SelectItem], name: &str) -> bool {
    items.iter().any(|item| match item {
        SelectItem::Expr { expr, .. } => expr_references_table(expr, name),
        SelectItem::Nested(n) => {
            n.filter
                .as_ref()
                .is_some_and(|e| expr_references_table(e, name))
                || n.order_by
                    .iter()
                    .any(|o| expr_references_table(&o.expr, name))
                || select_items_reference_table(&n.items, name)
        }
        _ => false,
    })
}

pub(super) fn query_references_table(q: &GetQuery, name: &str) -> bool {
    if q.ctes
        .iter()
        .any(|c| query_references_table(&c.query, name))
    {
        return true;
    }
    if let Some(derived) = &q.derived {
        if query_references_table(&derived.query, name) {
            return true;
        }
    } else if let Some(tf) = &q.table_func {
        if tf.args.iter().any(|e| expr_references_table(e, name)) {
            return true;
        }
    } else if q.table == name {
        return true;
    }
    if q.joins.iter().any(|j| {
        j.subquery
            .as_deref()
            .map_or(j.table == name, |sub| query_references_table(sub, name))
            || j.table_func
                .as_ref()
                .is_some_and(|tf| tf.args.iter().any(|e| expr_references_table(e, name)))
            || expr_references_table(&j.on, name)
    }) {
        return true;
    }
    if q.filter
        .as_ref()
        .is_some_and(|e| expr_references_table(e, name))
        || q.group_by.iter().any(|e| expr_references_table(e, name))
        || q.having
            .as_ref()
            .is_some_and(|e| expr_references_table(e, name))
        || q.order_by
            .iter()
            .any(|o| expr_references_table(&o.expr, name))
        || q.limit_expr
            .as_ref()
            .is_some_and(|e| expr_references_table(e, name))
        || q.offset_expr
            .as_ref()
            .is_some_and(|e| expr_references_table(e, name))
        || q.set_order_by
            .iter()
            .any(|o| expr_references_table(&o.expr, name))
        || q.set_limit_expr
            .as_ref()
            .is_some_and(|e| expr_references_table(e, name))
        || q.set_offset_expr
            .as_ref()
            .is_some_and(|e| expr_references_table(e, name))
        || q.near
            .as_ref()
            .is_some_and(|n| expr_references_table(&n.query_vec, name))
        || select_items_reference_table(&q.select, name)
    {
        return true;
    }
    q.set_ops
        .iter()
        .any(|b| query_references_table(&b.query, name))
}

fn rename_cte_columns(cte: &CteDef, mut columns: Vec<String>) -> Result<Vec<String>, HpqlError> {
    if cte.columns.is_empty() {
        return Ok(columns);
    }
    if cte.columns.len() != columns.len() {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: format!(
                "CTE `{}` specifies {} column name(s), but its query returned {}",
                cte.name,
                cte.columns.len(),
                columns.len()
            ),
        });
    }
    columns.clone_from(&cte.columns);
    Ok(columns)
}

fn charge_row_values(row: &Row) -> Result<(), HpqlError> {
    let bytes: usize = 48
        + row
            .values
            .iter()
            .map(|v| size_of::<Value>() + heap_bytes(v))
            .sum::<usize>();
    charge(bytes, row.values.len().max(1))
}

impl Engine {
    /// Materializes `WITH` / `WITH RECURSIVE` CTEs into a scoped `CteEnv`.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(super) fn eval_ctes(
        &self,
        session: &Session,
        with_recursive: bool,
        ctes: &[hpql_lang::ast::CteDef],
        outer_row: Option<&RowMap>,
        params: &Params,
        allow_scan: bool,
        outer_ctes: &CteEnv,
    ) -> Result<CteEnv, HpqlError> {
        self.eval_ctes_filtered(
            session,
            with_recursive,
            ctes,
            None,
            outer_row,
            params,
            allow_scan,
            outer_ctes,
        )
    }

    /// Materializes only the transitive set of CTEs referenced by `consumer` (skipping unused CTEs).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn eval_ctes_for_query(
        &self,
        session: &Session,
        with_recursive: bool,
        ctes: &[hpql_lang::ast::CteDef],
        consumer: &GetQuery,
        outer_row: Option<&RowMap>,
        params: &Params,
        allow_scan: bool,
        outer_ctes: &CteEnv,
    ) -> Result<CteEnv, HpqlError> {
        self.eval_ctes_filtered(
            session,
            with_recursive,
            ctes,
            Some(consumer),
            outer_row,
            params,
            allow_scan,
            outer_ctes,
        )
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn eval_ctes_filtered(
        &self,
        session: &Session,
        with_recursive: bool,
        ctes: &[hpql_lang::ast::CteDef],
        consumer: Option<&GetQuery>,
        outer_row: Option<&RowMap>,
        params: &Params,
        allow_scan: bool,
        outer_ctes: &CteEnv,
    ) -> Result<CteEnv, HpqlError> {
        let needed: Option<Vec<bool>> = consumer.map(|body| {
            let mut flags = vec![false; ctes.len()];
            for i in (0..ctes.len()).rev() {
                if query_references_table(body, &ctes[i].name)
                    || flags.iter().enumerate().skip(i + 1).any(|(j, &used)| {
                        used && query_references_table(&ctes[j].query, &ctes[i].name)
                    })
                {
                    flags[i] = true;
                }
            }
            flags
        });
        let mut local = outer_ctes.clone();
        for (cte_idx, cte) in ctes.iter().enumerate() {
            if let Some(ref flags) = needed
                && !flags[cte_idx]
            {
                continue;
            }
            let is_recursive = with_recursive && query_references_table(&cte.query, &cte.name);
            if !is_recursive {
                let QueryResult::Rows { columns, rows, .. } = self.exec_get_with_context(
                    session, &cte.query, outer_row, params, allow_scan, &local, None,
                )?
                else {
                    return Err(HpqlError::Storage("CTE query did not return rows".into()));
                };
                let columns = rename_cte_columns(cte, columns)?;
                let nocase_cols = self.infer_query_nocase_cols(session, &cte.query, &local);
                for row in &rows {
                    charge_row_values(row)?;
                }
                local.insert(
                    cte.name.clone(),
                    Arc::new(MaterializedCte::with_nocase(columns, rows, nocase_cols)),
                );
                continue;
            }

            let mut base_check = cte.query.clone();
            base_check.set_ops.clear();
            let rec_start = cte
                .query
                .set_ops
                .iter()
                .position(|b| query_references_table(&b.query, &cte.name));
            let Some(rec_start) = rec_start else {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!(
                        "recursive CTE `{}` must have the form `<anchor> UNION [ALL] <recursive_term>`",
                        cte.name
                    ),
                });
            };
            if query_references_table(&base_check, &cte.name) {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!(
                        "recursive CTE `{}` anchor term cannot reference `{}`",
                        cte.name, cte.name
                    ),
                });
            }
            let mut anchor_q = cte.query.clone();
            let rec_branches: Vec<_> = anchor_q.set_ops.drain(rec_start..).collect();
            anchor_q.set_order_by.clear();
            anchor_q.set_limit = None;
            anchor_q.set_limit_expr = None;
            anchor_q.set_offset = None;
            anchor_q.set_offset_expr = None;

            let QueryResult::Rows {
                columns: anchor_cols,
                rows: anchor_rows,
                ..
            } = self.exec_get_with_context(
                session, &anchor_q, outer_row, params, allow_scan, &local, None,
            )?
            else {
                return Err(HpqlError::Storage(
                    "recursive CTE anchor did not return rows".into(),
                ));
            };
            let columns = rename_cte_columns(cte, anchor_cols)?;
            let anchor_nocase = self.infer_query_nocase_cols(session, &anchor_q, &local);
            let dedup = rec_branches.iter().any(|b| b.op == SetOpKind::Union);
            let mut seen: HashSet<PartitionKey> = HashSet::new();
            let mut all_rows: Vec<Row> = Vec::new();
            let mut working: Vec<Row> = Vec::new();

            for row in anchor_rows {
                charge_row_values(&row)?;
                if dedup {
                    let key = PartitionKey(row.values.clone());
                    charge(64 + row.values.len() * 32, 1)?;
                    if !seen.insert(key) {
                        continue;
                    }
                }
                working.push(row.clone());
                all_rows.push(row);
            }

            for _depth in 0..MAX_RECURSIVE_CTE_DEPTH {
                if working.is_empty() {
                    break;
                }
                let mut iter_env = local.clone();
                iter_env.insert(
                    cte.name.clone(),
                    Arc::new(MaterializedCte::new(
                        columns.clone(),
                        std::mem::take(&mut working),
                    )),
                );
                for rec_branch in &rec_branches {
                    let QueryResult::Rows {
                        columns: rec_cols,
                        rows: rec_rows,
                        ..
                    } = self.exec_get_with_context(
                        session,
                        &rec_branch.query,
                        outer_row,
                        params,
                        allow_scan,
                        &iter_env,
                        None,
                    )?
                    else {
                        return Err(HpqlError::Storage(
                            "recursive CTE term did not return rows".into(),
                        ));
                    };
                    if rec_cols.len() != columns.len() {
                        return Err(HpqlError::Syntax {
                            offset: 0,
                            message: format!(
                                "recursive CTE `{}` branch column count mismatch: anchor has {}, recursive term has {}",
                                cte.name,
                                columns.len(),
                                rec_cols.len()
                            ),
                        });
                    }
                    for row in rec_rows {
                        charge_row_values(&row)?;
                        if dedup {
                            let key = PartitionKey(row.values.clone());
                            charge(64 + row.values.len() * 32, 1)?;
                            if !seen.insert(key) {
                                continue;
                            }
                        }
                        working.push(row.clone());
                        all_rows.push(row);
                    }
                }
            }
            if !working.is_empty() {
                return Err(HpqlError::ResourceLimit(format!(
                    "recursive CTE `{}` exceeded maximum depth ({MAX_RECURSIVE_CTE_DEPTH})",
                    cte.name
                )));
            }

            // Apply outer ORDER BY / LIMIT / OFFSET if specified on the CTE query itself.
            let cte_set_limit = match &cte.query.set_limit_expr {
                Some(e) => {
                    self.eval_limit_expr(session, e, outer_row, params, allow_scan, &local)?
                }
                None => cte.query.set_limit,
            };
            let cte_set_offset = match &cte.query.set_offset_expr {
                Some(e) => {
                    self.eval_offset_expr(session, e, outer_row, params, allow_scan, &local)?
                }
                None => cte.query.set_offset,
            };
            if !cte.query.set_order_by.is_empty()
                || cte_set_offset.is_some()
                || cte_set_limit.is_some()
            {
                self.apply_outer_set_modifiers(
                    session,
                    &columns,
                    &mut all_rows,
                    &cte.query.set_order_by,
                    cte_set_offset,
                    cte_set_limit,
                    params,
                    allow_scan,
                    &local,
                )?;
            }

            local.insert(
                cte.name.clone(),
                Arc::new(MaterializedCte::with_nocase(
                    columns,
                    all_rows,
                    anchor_nocase,
                )),
            );
        }
        Ok(local)
    }

    /// Executes `GET ... (UNION [ALL] | EXCEPT | INTERSECT) GET ... [ORDER BY ...] [LIMIT ...] [OFFSET ...]`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn exec_set_ops(
        &self,
        session: &Session,
        q: &GetQuery,
        outer_row: Option<&RowMap>,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<QueryResult, HpqlError> {
        let mut first = q.clone();
        first.ctes.clear();
        first.with_recursive = false;
        let set_ops = std::mem::take(&mut first.set_ops);
        let set_order_by = std::mem::take(&mut first.set_order_by);
        let set_limit = first.set_limit.take();
        let set_offset = first.set_offset.take();

        let QueryResult::Rows {
            columns, mut rows, ..
        } =
            self.exec_get_with_context(session, &first, outer_row, params, allow_scan, ctes, None)?
        else {
            return Err(HpqlError::Storage(
                "compound query branch did not return rows".into(),
            ));
        };

        for branch in &set_ops {
            let QueryResult::Rows {
                columns: branch_cols,
                rows: branch_rows,
                ..
            } = self.exec_get_with_context(
                session,
                &branch.query,
                outer_row,
                params,
                allow_scan,
                ctes,
                None,
            )?
            else {
                return Err(HpqlError::Storage(
                    "compound query branch did not return rows".into(),
                ));
            };
            if branch_cols.len() != columns.len() {
                let op_name = match branch.op {
                    SetOpKind::Union => "UNION",
                    SetOpKind::UnionAll => "UNION ALL",
                    SetOpKind::Except => "EXCEPT",
                    SetOpKind::Intersect => "INTERSECT",
                };
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!(
                        "{op_name} branch column count mismatch: expected {}, got {}",
                        columns.len(),
                        branch_cols.len()
                    ),
                });
            }
            match branch.op {
                SetOpKind::UnionAll => {
                    for row in branch_rows {
                        charge_row_values(&row)?;
                        rows.push(row);
                    }
                }
                SetOpKind::Union => {
                    let mut seen: HashSet<PartitionKey> =
                        HashSet::with_capacity(rows.len() + branch_rows.len());
                    let mut out = Vec::with_capacity(rows.len() + branch_rows.len());
                    for row in rows.into_iter().chain(branch_rows) {
                        charge_row_values(&row)?;
                        let key = PartitionKey(row.values.clone());
                        charge(64 + row.values.len() * 32, 1)?;
                        if seen.insert(key) {
                            out.push(row);
                        }
                    }
                    rows = out;
                }
                SetOpKind::Except => {
                    let mut rhs_set: HashSet<PartitionKey> =
                        HashSet::with_capacity(branch_rows.len());
                    for row in branch_rows {
                        charge_row_values(&row)?;
                        charge(64 + row.values.len() * 32, 1)?;
                        rhs_set.insert(PartitionKey(row.values));
                    }
                    let mut seen: HashSet<PartitionKey> = HashSet::with_capacity(rows.len());
                    let mut out = Vec::with_capacity(rows.len());
                    for row in rows {
                        let key = PartitionKey(row.values.clone());
                        charge(64 + row.values.len() * 32, 1)?;
                        if !rhs_set.contains(&key) && seen.insert(key) {
                            out.push(row);
                        }
                    }
                    rows = out;
                }
                SetOpKind::Intersect => {
                    let mut rhs_set: HashSet<PartitionKey> =
                        HashSet::with_capacity(branch_rows.len());
                    for row in branch_rows {
                        charge_row_values(&row)?;
                        charge(64 + row.values.len() * 32, 1)?;
                        rhs_set.insert(PartitionKey(row.values));
                    }
                    let mut seen: HashSet<PartitionKey> =
                        HashSet::with_capacity(rows.len().min(rhs_set.len()));
                    let mut out = Vec::with_capacity(rows.len().min(rhs_set.len()));
                    for row in rows {
                        let key = PartitionKey(row.values.clone());
                        charge(64 + row.values.len() * 32, 1)?;
                        if rhs_set.contains(&key) && seen.insert(key) {
                            out.push(row);
                        }
                    }
                    rows = out;
                }
            }
        }

        self.apply_outer_set_modifiers(
            session,
            &columns,
            &mut rows,
            &set_order_by,
            set_offset,
            set_limit,
            params,
            allow_scan,
            ctes,
        )?;
        Ok(QueryResult::Rows {
            columns,
            rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    /// Infers per-output-column `COLLATE NOCASE` flags for a materialized CTE or derived query
    /// so outer `ORDER BY` / `WHERE` / `GROUP BY` clauses preserve base-column collations.
    #[allow(clippy::too_many_lines)]
    pub(super) fn infer_query_nocase_cols(
        &self,
        session: &Session,
        q: &GetQuery,
        ctes: &CteEnv,
    ) -> Vec<bool> {
        let mut base_cols: Vec<(String, bool)> = Vec::new();
        let mut qualified_nocase: HashMap<(String, String), bool> = HashMap::new();
        let mut unqualified_nocase: HashMap<String, bool> = HashMap::new();
        let base_qual = q.alias.as_deref().unwrap_or(&q.table).to_ascii_lowercase();
        let base_tbl_lower = q.table.to_ascii_lowercase();

        if let Some(derived) = &q.derived {
            let inner_flags = self.infer_query_nocase_cols(session, &derived.query, ctes);
            let mut inner_names = Vec::new();
            for item in &derived.query.select {
                match item {
                    SelectItem::Expr { alias: Some(a), .. } => inner_names.push(a.clone()),
                    SelectItem::Expr {
                        expr: Expr::Col(c), ..
                    } => inner_names.push(c.name.clone()),
                    SelectItem::Expr {
                        expr: Expr::Collate { expr, .. },
                        ..
                    } => {
                        if let Expr::Col(c) = expr.as_ref() {
                            inner_names.push(c.name.clone());
                        } else {
                            inner_names.push(String::new());
                        }
                    }
                    _ => {}
                }
            }
            if inner_names.len() == inner_flags.len() {
                for (name, flag) in inner_names.into_iter().zip(inner_flags) {
                    let lower = name.to_ascii_lowercase();
                    qualified_nocase.insert((base_qual.clone(), lower.clone()), flag);
                    unqualified_nocase.insert(lower, flag);
                    base_cols.push((name, flag));
                }
            }
        } else if let Some(cte) = ctes.get(&q.table) {
            let vis = cte.visible_cols.min(cte.columns.len());
            for i in 0..vis {
                let flag = cte.nocase_cols.get(i).copied().unwrap_or(false);
                let name = &cte.columns[i];
                let lower = name.to_ascii_lowercase();
                qualified_nocase.insert((base_qual.clone(), lower.clone()), flag);
                qualified_nocase.insert((base_tbl_lower.clone(), lower.clone()), flag);
                unqualified_nocase.insert(lower, flag);
                base_cols.push((name.clone(), flag));
            }
        } else if let Ok(tbl) = self.session_table(session, &session.database, &q.table) {
            for c in tbl.columns.iter().filter(|c| !c.hidden) {
                let lower = c.name.to_ascii_lowercase();
                qualified_nocase.insert((base_qual.clone(), lower.clone()), c.collate_nocase);
                qualified_nocase.insert((base_tbl_lower.clone(), lower.clone()), c.collate_nocase);
                unqualified_nocase.insert(lower, c.collate_nocase);
                base_cols.push((c.name.clone(), c.collate_nocase));
            }
        }

        let mut join_cols_by_qual: Vec<(String, String, Vec<bool>)> = Vec::new();
        for j in &q.joins {
            let j_qual = j.alias.as_deref().unwrap_or(&j.table).to_ascii_lowercase();
            let j_tbl_lower = j.table.to_ascii_lowercase();
            let mut flags = Vec::new();
            if let Some(cte) = ctes.get(&j.table) {
                let vis = cte.visible_cols.min(cte.columns.len());
                for i in 0..vis {
                    let flag = cte.nocase_cols.get(i).copied().unwrap_or(false);
                    let lower = cte.columns[i].to_ascii_lowercase();
                    qualified_nocase.insert((j_qual.clone(), lower.clone()), flag);
                    if j.alias.is_none() {
                        qualified_nocase.insert((j_tbl_lower.clone(), lower.clone()), flag);
                    }
                    unqualified_nocase.entry(lower).or_insert(flag);
                    flags.push(flag);
                }
            } else if let Ok(jtbl) = self.session_table(session, &session.database, &j.table) {
                for c in jtbl.columns.iter().filter(|c| !c.hidden) {
                    let lower = c.name.to_ascii_lowercase();
                    qualified_nocase.insert((j_qual.clone(), lower.clone()), c.collate_nocase);
                    if j.alias.is_none() {
                        qualified_nocase
                            .insert((j_tbl_lower.clone(), lower.clone()), c.collate_nocase);
                    }
                    unqualified_nocase.entry(lower).or_insert(c.collate_nocase);
                    flags.push(c.collate_nocase);
                }
            }
            join_cols_by_qual.push((j_qual, j_tbl_lower, flags));
        }

        let mut out = Vec::new();
        for item in &q.select {
            match item {
                SelectItem::Star => {
                    for (_, flag) in &base_cols {
                        out.push(*flag);
                    }
                    for (_, _, jflags) in &join_cols_by_qual {
                        out.extend_from_slice(jflags);
                    }
                }
                SelectItem::TableStar(qual) => {
                    let ql = qual.to_ascii_lowercase();
                    if ql == base_qual || (q.alias.is_none() && ql == base_tbl_lower) {
                        for (_, flag) in &base_cols {
                            out.push(*flag);
                        }
                    } else if let Some((_, _, jflags)) = join_cols_by_qual
                        .iter()
                        .find(|(jq, jt, _)| *jq == ql || *jt == ql)
                    {
                        out.extend_from_slice(jflags);
                    }
                }
                SelectItem::Expr { expr, .. } => match expr {
                    Expr::Collate { nocase, .. } => out.push(*nocase),
                    Expr::Col(c) => {
                        let cl = c.name.to_ascii_lowercase();
                        let flag = if let Some(qual) = &c.qualifier {
                            qualified_nocase
                                .get(&(qual.to_ascii_lowercase(), cl))
                                .copied()
                                .unwrap_or(false)
                        } else {
                            unqualified_nocase.get(&cl).copied().unwrap_or(false)
                        };
                        out.push(flag);
                    }
                    _ => out.push(false),
                },
                SelectItem::Nested(_) => out.push(false),
            }
        }
        out
    }

    /// Executes a `GET` query whose base relation is a materialized CTE (supporting JOINs,
    /// WHERE, GROUP BY/HAVING, window functions, ORDER BY, DISTINCT, OFFSET, LIMIT).
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(super) fn exec_cte_query(
        &self,
        session: &Session,
        q: &GetQuery,
        cte: &MaterializedCte,
        outer_row: Option<&RowMap>,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
        top_n_hint: Option<(&str, usize)>,
    ) -> Result<QueryResult, HpqlError> {
        if q.for_update || q.near.is_some() || q.after.is_some() {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: "FOR UPDATE, NEAR, and AFTER cursors are not supported on CTE queries"
                    .to_owned(),
            });
        }
        if session.sqlite_mode && q.joins.is_empty() {
            super::validate_sqlite_derived_columns(&cte.columns, q, outer_row)?;
        }

        let mut effective_q = std::borrow::Cow::Borrowed(q);
        if cte.nocase_cols.iter().any(|&b| b) {
            let mut specs = super::NocaseColSpecs::default();
            let qual = q.alias.as_deref().unwrap_or(&q.table).to_owned();
            for (c, &is_nc) in cte.columns.iter().zip(&cte.nocase_cols) {
                if is_nc {
                    specs.qualified.push((qual.clone(), c.clone()));
                    if q.alias.is_some() {
                        specs.qualified.push((q.table.clone(), c.clone()));
                    }
                    specs.unqualified.push(c.clone());
                }
            }
            if !specs.is_empty() {
                let mut tagged = effective_q.into_owned();
                if let Some(f) = &tagged.filter {
                    tagged.filter = Some(super::tag_nocase_expr(f, &specs));
                }
                for j in &mut tagged.joins {
                    j.on = super::tag_nocase_expr(&j.on, &specs);
                }
                for o in &mut tagged.order_by {
                    o.expr = super::tag_nocase_expr(&o.expr, &specs);
                }
                for g in &mut tagged.group_by {
                    *g = super::tag_nocase_expr(g, &specs);
                }
                if let Some(h) = &tagged.having {
                    tagged.having = Some(super::tag_nocase_expr(h, &specs));
                }
                for item in &mut tagged.select {
                    if let SelectItem::Expr { expr, .. } = item {
                        *expr = super::tag_nocase_expr(expr, &specs);
                    }
                }
                effective_q = std::borrow::Cow::Owned(tagged);
            }
        }
        let mut where_aliases: Vec<super::WhereSelectAlias> = Vec::new();
        if let Some(filter) = &effective_q.filter
            && super::filter_may_reference_select_alias(&effective_q.select, filter)
        {
            let mut known_cols: std::collections::HashSet<String> =
                cte.columns.iter().cloned().collect();
            if let Some(outer) = outer_row {
                for k in outer.keys() {
                    if !k.contains('.') {
                        known_cols.insert(k.clone());
                    }
                }
            }
            if let Some(alias_plan) = super::plan_where_select_aliases(
                &effective_q.select,
                filter,
                &known_cols,
                effective_q.joins.is_empty(),
            ) {
                if let Some(rewritten_filter) = alias_plan.rewritten_filter {
                    let mut rewritten = effective_q.into_owned();
                    rewritten.filter = Some(rewritten_filter);
                    effective_q = std::borrow::Cow::Owned(rewritten);
                }
                where_aliases = alias_plan.computed;
            }
        }
        let q = effective_q.as_ref();
        let has_where_aliases = !where_aliases.is_empty();

        if outer_row.is_none()
            && !has_where_aliases
            && q.joins.is_empty()
            && q.group_by.is_empty()
            && q.having.is_none()
            && !has_aggregates(&q.select)
            && !has_window_functions(&q.select)
            && !q.filter.as_ref().is_some_and(expr_has_subquery)
            && !q.order_by.iter().any(|o| expr_has_subquery(&o.expr))
            && !q.select.iter().any(|item| {
                matches!(item, SelectItem::Nested(_))
                    || matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr))
            })
        {
            return exec_positional_rows(
                &cte.columns,
                cte.visible_cols.min(cte.columns.len()),
                &cte.rows,
                q,
                params,
                false,
            );
        }

        let mut rows: Vec<RowMap> = Vec::with_capacity(cte.rows.len());
        for r in &cte.rows {
            charge(
                64 + cte.columns.len().saturating_mul(96),
                cte.columns.len().max(1),
            )?;
            let mut map = RowMap::new();
            for (c, v) in cte.columns.iter().zip(&r.values) {
                charge(c.len() + heap_bytes(v), 1)?;
                map.insert(c.clone(), v.clone());
            }
            rows.push(map);
        }

        if let Some(outer) = outer_row {
            super::join::restrict_links(q, outer, &mut rows)?;
        }
        let aliases_need_qual = where_aliases
            .iter()
            .any(|a| a.has_subquery || a.has_qualifier);
        let need_table_qual = !q.joins.is_empty()
            || aliases_need_qual
            || q.filter.as_ref().is_some_and(expr_has_subquery)
            || q.having.as_ref().is_some_and(expr_has_subquery)
            || q.order_by.iter().any(|o| expr_has_subquery(&o.expr))
            || q.select.iter().any(
                |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
            )
            || outer_row.is_some()
            || q.alias.is_some();
        if need_table_qual {
            qualify_base_rows(&mut rows, &q.table, q.alias.as_deref(), outer_row)?;
        }

        let mut joined_schemas = Vec::with_capacity(q.joins.len());
        let mut allowed_left: Vec<&str> = Vec::with_capacity(2 + q.joins.len() * 2);
        let base_qual = q.alias.as_deref().unwrap_or(&q.table);
        allowed_left.push(base_qual);
        if q.alias.is_none() {
            allowed_left.push(&q.table);
        }
        for join in &q.joins {
            let prefix = join.alias.as_deref().unwrap_or(&join.table);
            let right_table_match = if join.alias.is_some() {
                ""
            } else {
                &join.table
            };
            let equality = super::extract_equijoin_cols(&join.on, prefix, right_table_match)
                .or_else(|| {
                    (join.kind == hpql_lang::ast::JoinKind::Inner)
                        .then_some(q.filter.as_ref())
                        .flatten()
                        .and_then(|f| {
                            super::extract_equijoin_cols_for_left(
                                f,
                                prefix,
                                right_table_match,
                                &allowed_left,
                            )
                        })
                });
            let (next_rows, schema) = self.apply_join(
                session,
                &rows,
                join,
                q.filter.as_ref(),
                outer_row,
                params,
                equality,
                allow_scan,
                ctes,
            )?;
            rows = next_rows;
            joined_schemas.push(schema);
            allowed_left.push(prefix);
            if join.alias.is_none() {
                allowed_left.push(&join.table);
            }
        }

        if let Some(filter) = &q.filter {
            let mut sub_cache = super::subquery::SubqueryCache::default();
            let mut kept = 0;
            for i in 0..rows.len() {
                let passed = if has_where_aliases {
                    self.eval_filter_with_aliases(
                        session,
                        None,
                        filter,
                        &mut rows[i],
                        &where_aliases,
                        params,
                        allow_scan,
                        Some(&mut sub_cache),
                        ctes,
                    )?
                } else {
                    self.eval_filter_no_table(
                        session,
                        filter,
                        &rows[i],
                        params,
                        allow_scan,
                        Some(&mut sub_cache),
                        ctes,
                    )?
                };
                if passed {
                    if i != kept {
                        rows.swap(kept, i);
                    }
                    kept += 1;
                }
            }
            rows.truncate(kept);
        }

        if has_where_aliases && !q.order_by.is_empty() {
            self.populate_order_by_aliases(
                session,
                &mut rows,
                &q.order_by,
                &where_aliases,
                params,
                allow_scan,
                ctes,
            )?;
        }

        if !q.group_by.is_empty() || has_aggregates(&q.select) {
            let mut schema_cols: Vec<String> =
                cte.columns[..cte.visible_cols.min(cte.columns.len())].to_vec();
            for js in &joined_schemas {
                schema_cols.extend(js.columns.iter().cloned());
            }
            return self.exec_grouped(session, &rows, q, &schema_cols, params, allow_scan, ctes);
        }
        if q.having.is_some() {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: "HAVING clause on a non-aggregate query".to_owned(),
            });
        }

        let effective_select = if has_window_functions(&q.select) {
            evaluate_windows(&mut rows, &q.select, params, top_n_hint)?
        } else {
            q.select.clone()
        };

        self.sort_rows_with_subquery(session, &mut rows, &q.order_by, params, allow_scan, ctes)?;

        let base_qual = q.alias.as_deref().unwrap_or(&q.table);
        let visible_cte_cols = &cte.columns[..cte.visible_cols.min(cte.columns.len())];
        let mut out_cols = Vec::new();
        for (i, item) in effective_select.iter().enumerate() {
            match item {
                SelectItem::Star => {
                    for c in visible_cte_cols {
                        out_cols.push(c.clone());
                    }
                    for js in &joined_schemas {
                        for c in &js.columns {
                            out_cols.push(c.clone());
                        }
                    }
                }
                SelectItem::TableStar(qual) => {
                    if qual == base_qual || qual == &q.table {
                        for c in visible_cte_cols {
                            out_cols.push(c.clone());
                        }
                    } else if let Some(js) = joined_schemas.iter().find(|js| {
                        js.qualifier == *qual
                            || js.unaliased_table.as_deref() == Some(qual.as_str())
                    }) {
                        for c in &js.columns {
                            out_cols.push(c.clone());
                        }
                    }
                }
                SelectItem::Expr { expr, alias } => {
                    let name = alias.clone().unwrap_or_else(|| match expr {
                        Expr::Col(c) => c.name.clone(),
                        _ => format!("col_{i}"),
                    });
                    out_cols.push(name);
                }
                SelectItem::Nested(_) => {
                    return Err(HpqlError::Syntax {
                        offset: 0,
                        message: "nested FK projections are not supported on CTE queries"
                            .to_owned(),
                    });
                }
            }
        }

        let cached_keys: Vec<Option<String>> = if has_where_aliases {
            effective_select
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    matches!(item, SelectItem::Expr { alias: Some(_), .. })
                        .then(|| format!("\0sel:{i}"))
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut projected = Vec::with_capacity(rows.len());
        let mut sub_cache = super::subquery::SubqueryCache::default();
        for row in &rows {
            charge(row_bytes(row), out_cols.len().max(1))?;
            let mut vals = Vec::with_capacity(out_cols.len());
            for (idx, item) in effective_select.iter().enumerate() {
                match item {
                    SelectItem::Star => {
                        for c in visible_cte_cols {
                            let qualified = format!("{base_qual}.{c}");
                            vals.push(
                                row.get(&qualified)
                                    .or_else(|| row.get(c))
                                    .cloned()
                                    .unwrap_or(Value::Null),
                            );
                        }
                        for js in &joined_schemas {
                            for c in &js.columns {
                                let qualified = format!("{}.{c}", js.qualifier);
                                vals.push(
                                    row.get(&qualified)
                                        .or_else(|| row.get(c))
                                        .cloned()
                                        .unwrap_or(Value::Null),
                                );
                            }
                        }
                    }
                    SelectItem::TableStar(qual) => {
                        if qual == base_qual || qual == &q.table {
                            for c in visible_cte_cols {
                                let qualified = format!("{base_qual}.{c}");
                                vals.push(
                                    row.get(&qualified)
                                        .or_else(|| row.get(c))
                                        .cloned()
                                        .unwrap_or(Value::Null),
                                );
                            }
                        } else if let Some(js) = joined_schemas.iter().find(|js| {
                            js.qualifier == *qual
                                || js.unaliased_table.as_deref() == Some(qual.as_str())
                        }) {
                            for c in &js.columns {
                                let qualified = format!("{}.{c}", js.qualifier);
                                vals.push(
                                    row.get(&qualified)
                                        .or_else(|| row.get(c))
                                        .cloned()
                                        .unwrap_or(Value::Null),
                                );
                            }
                        }
                    }
                    SelectItem::Expr { expr, .. } => {
                        let val = if let Some(Some(ckey)) = cached_keys.get(idx)
                            && let Some(cached) = row.get(ckey)
                        {
                            cached.clone()
                        } else if expr_has_subquery(expr) {
                            self.eval_expr_with_subquery_and_ctes(
                                session,
                                expr,
                                row,
                                params,
                                allow_scan,
                                Some(&mut sub_cache),
                                ctes,
                            )?
                        } else {
                            eval_expr(expr, Some(row), params)?
                        };
                        vals.push(val);
                    }
                    SelectItem::Nested(_) => unreachable!(),
                }
            }
            projected.push(Row { values: vals });
        }

        if q.distinct {
            deduplicate(&mut projected, None)?;
        }
        let off = q.offset.unwrap_or_default().min(projected.len());
        if off > 0 {
            projected.drain(..off);
        }
        if let Some(lim) = q.limit {
            projected.truncate(lim);
        }
        Ok(QueryResult::Rows {
            columns: out_cols,
            rows: projected,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_outer_set_modifiers(
        &self,
        session: &Session,
        columns: &[String],
        rows: &mut Vec<Row>,
        order_by: &[OrderItem],
        offset: Option<usize>,
        limit: Option<usize>,
        params: &Params,
        allow_scan: bool,
        ctes: &CteEnv,
    ) -> Result<(), HpqlError> {
        if !order_by.is_empty() && rows.len() > 1 {
            let has_subq = order_by.iter().any(|o| super::expr_has_subquery(&o.expr));
            let mut sub_cache = super::subquery::SubqueryCache::default();
            let mut col_index: HashMap<&str, usize> = HashMap::with_capacity(columns.len());
            if !has_subq {
                for (i, c) in columns.iter().enumerate() {
                    col_index.insert(c.as_str(), i);
                }
            }
            let mut keyed: Vec<(Vec<Value>, Row)> = Vec::with_capacity(rows.len());
            for row in std::mem::take(rows) {
                let mut keys = Vec::with_capacity(order_by.len());
                let mut key_bytes = 48usize;
                if has_subq {
                    let mut map = RowMap::new();
                    for (c, v) in columns.iter().zip(&row.values) {
                        map.insert(c.clone(), v.clone());
                    }
                    for item in order_by {
                        let v = if let Expr::Int(pos) = item.expr
                            && pos >= 1
                            && let Ok(idx) = usize::try_from(pos - 1)
                            && idx < row.values.len()
                        {
                            row.values[idx].clone()
                        } else if super::expr_has_subquery(&item.expr) {
                            self.eval_expr_with_subquery_and_ctes(
                                session,
                                &item.expr,
                                &map,
                                params,
                                allow_scan,
                                Some(&mut sub_cache),
                                ctes,
                            )?
                        } else {
                            eval_expr(&item.expr, Some(&map), params)?
                        };
                        key_bytes += heap_bytes(&v) + 24;
                        keys.push(v);
                    }
                } else {
                    let prow = PositionalRow {
                        values: &row.values,
                        table: "",
                        alias: None,
                        col_index: &col_index,
                    };
                    for item in order_by {
                        let v = if let Expr::Int(pos) = item.expr
                            && pos >= 1
                            && let Ok(idx) = usize::try_from(pos - 1)
                            && idx < row.values.len()
                        {
                            row.values[idx].clone()
                        } else {
                            crate::eval::eval_expr_with_lookup(&item.expr, prow, params)?
                        };
                        key_bytes += heap_bytes(&v) + 24;
                        keys.push(v);
                    }
                }
                charge(key_bytes, 1)?;
                keyed.push((keys, row));
            }
            keyed.sort_by(|a, b| compare_keys(&a.0, &b.0, order_by));
            *rows = keyed.into_iter().map(|(_, r)| r).collect();
        }
        let off = offset.unwrap_or_default().min(rows.len());
        if off > 0 {
            rows.drain(..off);
        }
        if let Some(lim) = limit {
            rows.truncate(lim);
        }
        Ok(())
    }

    /// Flattens `AS NOT MATERIALIZED` (and eligible single-use non-recursive) CTEs into their
    /// consuming queries before CTE materialization, pushing outer `WHERE`, `ORDER BY ... LIMIT`,
    /// and column pruning down to the underlying base table and indexes.
    pub(super) fn flatten_ctes_for_query(
        &self,
        session: &Session,
        q: &GetQuery,
        outer_row: Option<&RowMap>,
    ) -> GetQuery {
        if q.ctes.is_empty() || !crate::opt::plan_opt_enabled() {
            return q.clone();
        }
        let mut ctes = q.ctes.clone();
        let mut body = q.clone();
        body.ctes.clear();
        body.with_recursive = false;

        // Precompute how many times each CTE is referenced across subsequent CTEs and body.
        let mut ref_counts = vec![0usize; ctes.len()];
        for i in 0..ctes.len() {
            let name = ctes[i].name.as_str();
            let mut count = count_query_table_refs(&body, name);
            for later in ctes.iter().skip(i + 1) {
                count += count_query_table_refs(&later.query, name);
            }
            ref_counts[i] = count;
        }

        let mut inlined_any = false;
        for i in 0..ctes.len() {
            if hpql_core::budget::check_interrupt().is_err() {
                break;
            }
            let is_recursive =
                q.with_recursive && query_references_table(&ctes[i].query, &ctes[i].name);
            if is_recursive || ctes[i].materialized == Some(true) {
                continue;
            }
            let allow_inline = ctes[i].materialized == Some(false) || ref_counts[i] <= 1;
            if !allow_inline || !is_flattenable_cte_query(&ctes[i].query) {
                continue;
            }
            let cte_snapshot = ctes[i].clone();
            let active_cte_names: HashSet<&str> =
                ctes[..i].iter().map(|c| c.name.as_str()).collect();
            let Some((prepared_cte_query, col_map)) =
                self.prepare_cte_for_inline(session, &cte_snapshot, &active_cte_names)
            else {
                continue;
            };
            for later in ctes.iter_mut().skip(i + 1) {
                if self.inline_cte_in_query_tree(
                    session,
                    &mut later.query,
                    &cte_snapshot.name,
                    &prepared_cte_query,
                    &col_map,
                    outer_row,
                ) {
                    inlined_any = true;
                }
            }
            if self.inline_cte_in_query_tree(
                session,
                &mut body,
                &cte_snapshot.name,
                &prepared_cte_query,
                &col_map,
                outer_row,
            ) {
                inlined_any = true;
            }
        }

        if !inlined_any {
            return q.clone();
        }

        // Drop any CTEs that are no longer referenced after flattening.
        let mut needed = vec![false; ctes.len()];
        for i in (0..ctes.len()).rev() {
            if query_references_table(&body, &ctes[i].name)
                || needed
                    .iter()
                    .enumerate()
                    .skip(i + 1)
                    .any(|(j, &used)| used && query_references_table(&ctes[j].query, &ctes[i].name))
            {
                needed[i] = true;
            }
        }
        let remaining: Vec<CteDef> = ctes
            .into_iter()
            .zip(needed)
            .filter_map(|(c, keep)| keep.then_some(c))
            .collect();
        body.ctes = remaining;
        body.with_recursive = q.with_recursive && !body.ctes.is_empty();
        body
    }

    /// Flattens a simple derived subquery `FROM (SELECT ...) AS alias` into the outer query
    /// using the same projection-substitution and qualifier-freshening pipeline as CTE flattening.
    pub(super) fn try_flatten_derived_query(
        &self,
        session: &Session,
        q: &GetQuery,
        outer_row: Option<&RowMap>,
        ctes: &CteEnv,
    ) -> Option<GetQuery> {
        let source = q.derived.as_ref()?;
        if !source.counters.is_empty() || q.index_hint.is_some() {
            return None;
        }
        let mut inner = if source.query.ctes.is_empty() {
            source.query.clone()
        } else {
            self.flatten_ctes_for_query(session, &source.query, outer_row)
        };
        if inner.derived.is_some()
            && let Some(flat_inner) =
                self.try_flatten_derived_query(session, &inner, outer_row, ctes)
        {
            inner = flat_inner;
        }
        if !is_flattenable_cte_query(&inner) {
            return None;
        }
        let active_ctes: HashSet<&str> = ctes.keys().map(String::as_str).collect();
        let (mut prepared_inner, mut col_map) =
            self.prepare_query_for_inline(session, &inner, &[], &active_ctes)?;

        // In SQLite mode, refuse to flatten if the outer query references any column (such as
        // `rowid` or an unknown column) not exposed by the derived table's output columns;
        // letting `derived::execute` handle it ensures SQLite `no such column` semantics!
        if session.sqlite_mode && q.joins.is_empty() && outer_row.is_none() {
            let exposed: Vec<String> = col_map.iter().map(|(name, _)| name.clone()).collect();
            if super::validate_sqlite_derived_columns(&exposed, q, None).is_err() {
                return None;
            }
        }

        let mut consumer = q.clone();
        consumer.derived = None;
        let consumer_qual = consumer
            .alias
            .as_deref()
            .unwrap_or(&consumer.table)
            .to_owned();
        let consumer_unaliased = if consumer.alias.is_some() {
            ""
        } else {
            consumer.table.as_str()
        };
        freshen_inline_qualifiers_for_base(
            &consumer,
            &consumer_qual,
            consumer_unaliased,
            &mut prepared_inner,
            &mut col_map,
            outer_row,
        );
        let dummy_name = consumer.table.clone();
        if try_inline_cte_into_base(
            &mut consumer,
            &dummy_name,
            &prepared_inner,
            &col_map,
            outer_row,
        ) {
            Some(consumer)
        } else {
            None
        }
    }

    /// Eliminates unused cardinality-preserving 1-to-1 PK / non-partial UNIQUE `LEFT JOIN`s
    /// in reverse order so cascading dead chains (e.g. `attempt` → `node`) drop out cleanly.
    pub(super) fn eliminate_dead_left_joins(
        &self,
        session: &Session,
        q: &mut GetQuery,
        ctes: &CteEnv,
    ) -> bool {
        if !crate::opt::plan_opt_enabled()
            || q.joins.is_empty()
            || q.select
                .iter()
                .any(|item| matches!(item, SelectItem::Star | SelectItem::Nested(_)))
        {
            return false;
        }
        let base_tbl =
            (!ctes.contains_key(&q.table) && q.derived.is_none() && q.table_func.is_none())
                .then(|| {
                    self.session_table(session, &session.database, &q.table)
                        .ok()
                })
                .flatten();

        let mut removed_any = false;
        for idx in (0..q.joins.len()).rev() {
            let j = &q.joins[idx];
            if j.kind != hpql_lang::ast::JoinKind::Left
                || j.subquery.is_some()
                || j.table_func.is_some()
                || ctes.contains_key(&j.table)
            {
                continue;
            }
            let Ok(right_tbl) = self.session_table(session, &session.database, &j.table) else {
                continue;
            };
            if Self::resolve_index_hint(&right_tbl, j.index_hint.as_ref()).is_err() {
                continue;
            }
            let right_prefix = j.alias.as_deref().unwrap_or(&j.table);
            let right_table = if j.alias.is_some() { "" } else { &j.table };
            if !self.join_on_is_at_most_one_row(
                session,
                q,
                idx,
                base_tbl.as_deref(),
                &j.on,
                right_prefix,
                right_table,
                &right_tbl,
                ctes,
            ) {
                continue;
            }
            if query_references_join(
                q,
                idx,
                right_prefix,
                right_table,
                &right_tbl,
                base_tbl.as_deref(),
            ) {
                continue;
            }
            q.joins.remove(idx);
            removed_any = true;
        }
        removed_any
    }

    fn prepare_cte_for_inline(
        &self,
        session: &Session,
        cte: &CteDef,
        earlier_cte_names: &HashSet<&str>,
    ) -> Option<(GetQuery, Vec<(String, Expr)>)> {
        self.prepare_query_for_inline(session, &cte.query, &cte.columns, earlier_cte_names)
    }

    fn prepare_query_for_inline(
        &self,
        session: &Session,
        source_query: &GetQuery,
        explicit_columns: &[String],
        earlier_cte_names: &HashSet<&str>,
    ) -> Option<(GetQuery, Vec<(String, Expr)>)> {
        let mut cq = source_query.clone();
        let base_qual = cq.alias.as_deref().unwrap_or(&cq.table).to_owned();
        let physical_tbl = if earlier_cte_names.contains(cq.table.as_str()) {
            None
        } else {
            self.session_table(session, &session.database, &cq.table)
                .ok()
        };

        // When CTE has a single physical base table, qualify unqualified columns belonging to
        // that table so they remain unambiguous after merging with outer joins or aliases.
        if cq.joins.is_empty()
            && let Some(ref tbl) = physical_tbl
        {
            if let Some(ref mut f) = cq.filter {
                qualify_unqualified_table_cols(f, tbl, &base_qual, false);
            }
            for o in &mut cq.order_by {
                qualify_unqualified_table_cols(&mut o.expr, tbl, &base_qual, false);
            }
        }

        let mut col_map: Vec<(String, Expr)> = Vec::with_capacity(cq.select.len());
        for (idx, item) in cq.select.iter().enumerate() {
            match item {
                SelectItem::Star => {
                    if !cq.joins.is_empty() {
                        return None;
                    }
                    let tbl = physical_tbl.as_ref()?;
                    for col in tbl.columns.iter().filter(|c| !c.hidden) {
                        col_map.push((
                            col.name.clone(),
                            Expr::Col(ColRef {
                                qualifier: Some(base_qual.clone()),
                                name: col.name.clone(),
                            }),
                        ));
                    }
                }
                SelectItem::TableStar(qual) => {
                    if !cq.joins.is_empty() || (qual != &base_qual && qual != &cq.table) {
                        return None;
                    }
                    let tbl = physical_tbl.as_ref()?;
                    for col in tbl.columns.iter().filter(|c| !c.hidden) {
                        col_map.push((
                            col.name.clone(),
                            Expr::Col(ColRef {
                                qualifier: Some(base_qual.clone()),
                                name: col.name.clone(),
                            }),
                        ));
                    }
                }
                SelectItem::Expr { expr, alias } => {
                    let mut mapped_expr = expr.clone();
                    if cq.joins.is_empty()
                        && let Some(ref tbl) = physical_tbl
                    {
                        qualify_unqualified_table_cols(&mut mapped_expr, tbl, &base_qual, false);
                    }
                    let out_name = alias.clone().unwrap_or_else(|| match expr {
                        Expr::Col(c) => c.name.clone(),
                        _ => format!("col_{idx}"),
                    });
                    col_map.push((out_name, mapped_expr));
                }
                SelectItem::Nested(_) => return None,
            }
        }
        if !explicit_columns.is_empty() {
            if explicit_columns.len() != col_map.len() {
                return None;
            }
            for (explicit, (name, _)) in explicit_columns.iter().zip(col_map.iter_mut()) {
                name.clone_from(explicit);
            }
        }
        Some((cq, col_map))
    }

    #[allow(clippy::too_many_lines)]
    fn inline_cte_in_query_tree(
        &self,
        session: &Session,
        consumer: &mut GetQuery,
        cte_name: &str,
        cte_query: &GetQuery,
        col_map: &[(String, Expr)],
        outer_row: Option<&RowMap>,
    ) -> bool {
        let mut changed = false;
        // Do not cross into a nested WITH that shadows `cte_name`.
        if consumer.ctes.iter().any(|c| c.name == cte_name) {
            return false;
        }
        if let Some(d) = &mut consumer.derived
            && self.inline_cte_in_query_tree(
                session,
                &mut d.query,
                cte_name,
                cte_query,
                col_map,
                outer_row,
            )
        {
            changed = true;
        }
        for j in &mut consumer.joins {
            if let Some(sub) = &mut j.subquery
                && self
                    .inline_cte_in_query_tree(session, sub, cte_name, cte_query, col_map, outer_row)
            {
                changed = true;
            }
            if self.inline_cte_in_expr_subqueries(
                session, &mut j.on, cte_name, cte_query, col_map, outer_row,
            ) {
                changed = true;
            }
        }
        if let Some(f) = &mut consumer.filter
            && self
                .inline_cte_in_expr_subqueries(session, f, cte_name, cte_query, col_map, outer_row)
        {
            changed = true;
        }
        if let Some(h) = &mut consumer.having
            && self
                .inline_cte_in_expr_subqueries(session, h, cte_name, cte_query, col_map, outer_row)
        {
            changed = true;
        }
        for g in &mut consumer.group_by {
            if self
                .inline_cte_in_expr_subqueries(session, g, cte_name, cte_query, col_map, outer_row)
            {
                changed = true;
            }
        }
        for o in &mut consumer.order_by {
            if self.inline_cte_in_expr_subqueries(
                session,
                &mut o.expr,
                cte_name,
                cte_query,
                col_map,
                outer_row,
            ) {
                changed = true;
            }
        }
        for item in &mut consumer.select {
            if let SelectItem::Expr { expr, .. } = item
                && self.inline_cte_in_expr_subqueries(
                    session, expr, cte_name, cte_query, col_map, outer_row,
                )
            {
                changed = true;
            }
        }
        for b in &mut consumer.set_ops {
            if self.inline_cte_in_query_tree(
                session,
                &mut b.query,
                cte_name,
                cte_query,
                col_map,
                outer_row,
            ) {
                changed = true;
            }
        }
        if try_inline_cte_into_base(consumer, cte_name, cte_query, col_map, outer_row) {
            changed = true;
        }
        if self.try_inline_cte_into_inner_joins(
            session, consumer, cte_name, cte_query, col_map, outer_row,
        ) {
            changed = true;
        }
        changed
    }

    fn inline_cte_in_expr_subqueries(
        &self,
        session: &Session,
        expr: &mut Expr,
        cte_name: &str,
        cte_query: &GetQuery,
        col_map: &[(String, Expr)],
        outer_row: Option<&RowMap>,
    ) -> bool {
        match expr {
            Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => self
                .inline_cte_in_expr_subqueries(session, e, cte_name, cte_query, col_map, outer_row),
            Expr::Binary { left, right, .. } => {
                let a = self.inline_cte_in_expr_subqueries(
                    session, left, cte_name, cte_query, col_map, outer_row,
                );
                let b = self.inline_cte_in_expr_subqueries(
                    session, right, cte_name, cte_query, col_map, outer_row,
                );
                a || b
            }
            Expr::InList { expr, list, .. } => {
                let mut changed = self.inline_cte_in_expr_subqueries(
                    session, expr, cte_name, cte_query, col_map, outer_row,
                );
                for item in list {
                    changed |= self.inline_cte_in_expr_subqueries(
                        session, item, cte_name, cte_query, col_map, outer_row,
                    );
                }
                changed
            }
            Expr::FuncCall { args, .. } => {
                let mut changed = false;
                for a in args {
                    changed |= self.inline_cte_in_expr_subqueries(
                        session, a, cte_name, cte_query, col_map, outer_row,
                    );
                }
                changed
            }
            Expr::Case {
                subject,
                branches,
                else_expr,
            } => {
                let mut changed = false;
                if let Some(s) = subject {
                    changed |= self.inline_cte_in_expr_subqueries(
                        session, s, cte_name, cte_query, col_map, outer_row,
                    );
                }
                for (c, v) in branches {
                    changed |= self.inline_cte_in_expr_subqueries(
                        session, c, cte_name, cte_query, col_map, outer_row,
                    );
                    changed |= self.inline_cte_in_expr_subqueries(
                        session, v, cte_name, cte_query, col_map, outer_row,
                    );
                }
                if let Some(e) = else_expr {
                    changed |= self.inline_cte_in_expr_subqueries(
                        session, e, cte_name, cte_query, col_map, outer_row,
                    );
                }
                changed
            }
            Expr::FilteredAgg { agg, filter } => {
                let a = self.inline_cte_in_expr_subqueries(
                    session, agg, cte_name, cte_query, col_map, outer_row,
                );
                let b = self.inline_cte_in_expr_subqueries(
                    session, filter, cte_name, cte_query, col_map, outer_row,
                );
                a || b
            }
            Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
                self.inline_cte_in_query_tree(session, sub, cte_name, cte_query, col_map, outer_row)
            }
            Expr::InSubquery { expr, subquery, .. } => {
                let a = self.inline_cte_in_expr_subqueries(
                    session, expr, cte_name, cte_query, col_map, outer_row,
                );
                let b = self.inline_cte_in_query_tree(
                    session, subquery, cte_name, cte_query, col_map, outer_row,
                );
                a || b
            }
            Expr::TupleCmpSubquery { lhs, subquery, .. }
            | Expr::TupleInSubquery { lhs, subquery, .. } => {
                let mut changed = false;
                for e in lhs {
                    if self.inline_cte_in_expr_subqueries(
                        session, e, cte_name, cte_query, col_map, outer_row,
                    ) {
                        changed = true;
                    }
                }
                if self.inline_cte_in_query_tree(
                    session, subquery, cte_name, cte_query, col_map, outer_row,
                ) {
                    changed = true;
                }
                changed
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn try_inline_cte_into_inner_joins(
        &self,
        session: &Session,
        consumer: &mut GetQuery,
        cte_name: &str,
        cte_query: &GetQuery,
        col_map: &[(String, Expr)],
        outer_row: Option<&RowMap>,
    ) -> bool {
        if consumer.joins.is_empty()
            || !is_flattenable_cte_query(cte_query)
            || (!cte_query.order_by.is_empty()
                && (has_window_functions(&consumer.select)
                    || has_aggregates(&consumer.select)
                    || !consumer.group_by.is_empty()
                    || consumer.having.is_some()))
            || consumer
                .select
                .iter()
                .any(|item| matches!(item, SelectItem::Star | SelectItem::Nested(_)))
        {
            return false;
        }
        let base_tbl = self
            .session_table(session, &session.database, &consumer.table)
            .ok();
        let filtered_map: Vec<(String, Expr)> = col_map
            .iter()
            .filter(|(k, _)| {
                base_tbl
                    .as_deref()
                    .is_none_or(|b| b.resolve_column_name(k).is_none())
            })
            .cloned()
            .collect();
        if !filtered_map.is_empty() && consumer_has_unqualified_col_in_map(consumer, &filtered_map)
        {
            return false;
        }

        let mut inlined_any = false;
        let mut j_idx = 0usize;
        while j_idx < consumer.joins.len() {
            if hpql_core::budget::check_interrupt().is_err() {
                break;
            }
            if consumer.joins.len().saturating_add(cte_query.joins.len()) > MAX_INLINED_JOINS {
                break;
            }
            let j = &consumer.joins[j_idx];
            if j.kind != hpql_lang::ast::JoinKind::Inner
                || j.subquery.is_some()
                || j.table_func.is_some()
                || j.table != cte_name
                || j.index_hint.is_some()
                || !j.using_cols.is_empty()
            {
                j_idx += 1;
                continue;
            }
            let join_qual_check = j.alias.as_deref().unwrap_or(&j.table).to_owned();
            let join_unaliased_check = if j.alias.is_some() {
                ""
            } else {
                j.table.as_str()
            };
            if !can_inline_within_ast_budget(
                consumer,
                cte_query,
                &join_qual_check,
                join_unaliased_check,
                col_map,
                true,
            ) {
                j_idx += 1;
                continue;
            }
            let join_qual = j.alias.as_deref().unwrap_or(&j.table).to_owned();
            let join_unaliased = if j.alias.is_some() { "" } else { cte_name };

            // Collect every qualifier already in scope (other than this join's alias).
            let mut used_quals: HashSet<String> = HashSet::new();
            let base_q = consumer.alias.as_deref().unwrap_or(&consumer.table);
            used_quals.insert(base_q.to_owned());
            if consumer.alias.is_none() {
                used_quals.insert(consumer.table.clone());
            }
            for (k, other) in consumer.joins.iter().enumerate() {
                if k == j_idx {
                    continue;
                }
                let oq = other.alias.as_deref().unwrap_or(&other.table);
                used_quals.insert(oq.to_owned());
                if other.alias.is_none() {
                    used_quals.insert(other.table.clone());
                }
            }
            let mut ref_quals = HashSet::new();
            collect_referenced_qualifiers_in_query(consumer, &mut ref_quals);
            for rq in ref_quals {
                if rq != join_qual && (join_unaliased.is_empty() || rq != join_unaliased) {
                    used_quals.insert(rq);
                }
            }
            if let Some(outer) = outer_row {
                for key in outer.keys() {
                    if let Some((prefix, _)) = key.split_once('.') {
                        used_quals.insert(prefix.to_owned());
                    }
                }
            }

            let mut cq = cte_query.clone();
            let mut local_col_map = col_map.to_vec();

            // Rename CTE base table qualifier to `join_qual` (if free) or a fresh unique alias.
            let old_base_qual = cq.alias.as_deref().unwrap_or(&cq.table).to_owned();
            let old_base_unaliased = if cq.alias.is_some() {
                String::new()
            } else {
                cq.table.clone()
            };
            let new_base_qual = if used_quals.contains(&join_qual) {
                fresh_qualifier(&format!("__hpql_cte_{cte_name}_{j_idx}"), &used_quals)
            } else {
                join_qual.clone()
            };
            used_quals.insert(new_base_qual.clone());
            if old_base_qual != new_base_qual || !old_base_unaliased.is_empty() {
                rename_qualifier_in_cte_body(
                    &mut cq,
                    &mut local_col_map,
                    &old_base_qual,
                    &old_base_unaliased,
                    &new_base_qual,
                );
            }
            cq.alias = Some(new_base_qual);

            // Rename any CTE internal join aliases that collide with `used_quals`.
            for k in 0..cq.joins.len() {
                let old_jq = cq.joins[k]
                    .alias
                    .as_deref()
                    .unwrap_or(&cq.joins[k].table)
                    .to_owned();
                let old_jun = if cq.joins[k].alias.is_some() {
                    String::new()
                } else {
                    cq.joins[k].table.clone()
                };
                if used_quals.contains(&old_jq)
                    || (!old_jun.is_empty() && used_quals.contains(&old_jun))
                {
                    let new_jq = fresh_qualifier(&format!("__hpql_j_{old_jq}_{k}"), &used_quals);
                    used_quals.insert(new_jq.clone());
                    rename_qualifier_in_cte_body(
                        &mut cq,
                        &mut local_col_map,
                        &old_jq,
                        &old_jun,
                        &new_jq,
                    );
                    cq.joins[k].alias = Some(new_jq);
                } else {
                    used_quals.insert(old_jq);
                    if !old_jun.is_empty() {
                        used_quals.insert(old_jun);
                    }
                }
            }

            let lookup_map: HashMap<&str, &Expr> =
                local_col_map.iter().map(|(k, v)| (k.as_str(), v)).collect();

            // Pre-check `j.on` before mutating `consumer`: if the CTE contains internal joins
            // (e.g. `x LEFT JOIN y`) and the outer `ON` references any of those internal joins
            // (e.g. `COALESCE(y.v, 0)`), attaching `new_on` onto the CTE's base table `x` would
            // evaluate it before `y` is joined. Skip inlining this join in that case.
            if !cq.joins.is_empty() {
                let preview_on = substitute_cte_expr(
                    &consumer.joins[j_idx].on,
                    &join_qual,
                    join_unaliased,
                    &lookup_map,
                    None,
                    true,
                );
                let cte_base_tbl = self
                    .session_table(session, &session.database, &cq.table)
                    .ok();
                let refs_cte_join = cq.joins.iter().any(|cj| {
                    let cj_qual = cj.alias.as_deref().unwrap_or(&cj.table);
                    super::expr_uses_qualifier(&preview_on, cj_qual)
                        || (cj.alias.is_none()
                            && super::expr_uses_qualifier(&preview_on, &cj.table))
                }) || {
                    let mut unqual = Vec::new();
                    super::collect_unqualified_col_names(&preview_on, &mut unqual);
                    unqual.iter().any(|name| {
                        cte_base_tbl
                            .as_deref()
                            .is_none_or(|t| t.resolve_column_name(name).is_none())
                            && cq.joins.iter().any(|cj| {
                                self.session_table(session, &session.database, &cj.table)
                                    .ok()
                                    .is_none_or(|jt| jt.resolve_column_name(name).is_some())
                            })
                    })
                };
                if refs_cte_join {
                    j_idx += 1;
                    continue;
                }
            }

            // Rewrite all qualified references to `join_qual` across `consumer` (`in_subquery = true`
            // restricts substitution strictly to qualified `join_qual.col` references!).
            let mut new_select = Vec::with_capacity(consumer.select.len() + local_col_map.len());
            for item in &consumer.select {
                match item {
                    SelectItem::TableStar(qual)
                        if qual == &join_qual
                            || (!join_unaliased.is_empty() && qual == join_unaliased) =>
                    {
                        for (name, mapped) in &local_col_map {
                            new_select.push(SelectItem::Expr {
                                expr: mapped.clone(),
                                alias: Some(name.clone()),
                            });
                        }
                    }
                    SelectItem::Expr { expr, alias } => {
                        let orig_col_name = alias
                            .is_none()
                            .then(|| match expr {
                                Expr::Col(c) => Some(c.name.clone()),
                                _ => None,
                            })
                            .flatten();
                        let new_expr = substitute_cte_expr(
                            expr,
                            &join_qual,
                            join_unaliased,
                            &lookup_map,
                            None,
                            true,
                        );
                        let effective_alias = if alias.is_some() {
                            alias.clone()
                        } else if let Some(orig) = orig_col_name {
                            let preserves_name =
                                matches!(&new_expr, Expr::Col(c) if c.name == orig);
                            if preserves_name { None } else { Some(orig) }
                        } else {
                            None
                        };
                        new_select.push(SelectItem::Expr {
                            expr: new_expr,
                            alias: effective_alias,
                        });
                    }
                    other => new_select.push(other.clone()),
                }
            }
            consumer.select = new_select;

            if let Some(f) = &mut consumer.filter {
                *f = substitute_cte_expr(f, &join_qual, join_unaliased, &lookup_map, None, true);
            }
            for g in &mut consumer.group_by {
                *g = substitute_cte_expr(g, &join_qual, join_unaliased, &lookup_map, None, true);
            }
            if let Some(h) = &mut consumer.having {
                *h = substitute_cte_expr(h, &join_qual, join_unaliased, &lookup_map, None, true);
            }
            for o in &mut consumer.order_by {
                o.expr = substitute_cte_expr(
                    &o.expr,
                    &join_qual,
                    join_unaliased,
                    &lookup_map,
                    None,
                    true,
                );
            }
            if let Some(le) = &mut consumer.limit_expr {
                *le = substitute_cte_expr(le, &join_qual, join_unaliased, &lookup_map, None, true);
            }
            if let Some(oe) = &mut consumer.offset_expr {
                *oe = substitute_cte_expr(oe, &join_qual, join_unaliased, &lookup_map, None, true);
            }
            for join_item in &mut consumer.joins {
                join_item.on = substitute_cte_expr(
                    &join_item.on,
                    &join_qual,
                    join_unaliased,
                    &lookup_map,
                    None,
                    true,
                );
            }

            let new_on = consumer.joins[j_idx].on.clone();
            let replacement_join = hpql_lang::ast::JoinClause {
                kind: hpql_lang::ast::JoinKind::Inner,
                table: cq.table,
                subquery: None,
                table_func: None,
                alias: cq.alias,
                index_hint: cq.index_hint,
                on: new_on,
                using_cols: Vec::new(),
            };
            let extra_len = cq.joins.len();
            consumer.joins[j_idx] = replacement_join;
            if extra_len > 0 {
                let tail = consumer.joins.split_off(j_idx + 1);
                consumer.joins.extend(cq.joins);
                consumer.joins.extend(tail);
            }
            if let Some(cf) = cq.filter {
                consumer.filter = Some(match consumer.filter.take() {
                    Some(prev) => Expr::Binary {
                        left: Box::new(prev),
                        op: BinOp::And,
                        right: Box::new(cf),
                    },
                    None => cf,
                });
            }
            consumer.allow_scan |= cq.allow_scan;
            inlined_any = true;
            j_idx += 1 + extra_len;
        }
        inlined_any
    }
}

#[derive(Clone, Copy)]
struct PositionalRow<'a> {
    values: &'a [Value],
    table: &'a str,
    alias: Option<&'a str>,
    col_index: &'a HashMap<&'a str, usize>,
}

impl crate::eval::RowLookup for PositionalRow<'_> {
    #[inline]
    fn resolve_col(&self, col: &ColRef) -> Value {
        if let Some(q) = col.qualifier.as_deref() {
            let valid = self.alias.map_or_else(|| q == self.table, |a| q == a);
            if !valid {
                return Value::Null;
            }
        }
        if let Some(&slot) = self.col_index.get(col.name.as_str()) {
            return self.values.get(slot).cloned().unwrap_or(Value::Null);
        }
        Value::Null
    }
}

/// Zero-`RowMap` positional tuple executor over a materialized `Row` slice for CTE and derived
/// table queries without joins, grouping, windows, or subqueries.
#[allow(clippy::too_many_lines)]
pub(super) fn exec_positional_rows(
    columns: &[String],
    visible_cols: usize,
    rows: &[Row],
    q: &GetQuery,
    params: &Params,
    reject_duplicate_cols: bool,
) -> Result<QueryResult, HpqlError> {
    let mut col_index: HashMap<&str, usize> = HashMap::with_capacity(columns.len());
    for (i, c) in columns.iter().enumerate() {
        if reject_duplicate_cols {
            if col_index.insert(c.as_str(), i).is_some() {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "duplicate derived column".to_owned(),
                });
            }
        } else {
            col_index.entry(c.as_str()).or_insert(i);
        }
    }

    let base_qual = q.alias.as_deref().unwrap_or(&q.table);
    let visible = &columns[..visible_cols.min(columns.len())];
    let mut out_cols = Vec::new();
    for (i, item) in q.select.iter().enumerate() {
        match item {
            SelectItem::Star => {
                for c in visible {
                    charge(size_of::<String>() + c.len(), 1)?;
                    out_cols.push(c.clone());
                }
            }
            SelectItem::TableStar(qual) => {
                if qual == base_qual || qual == &q.table {
                    for c in visible {
                        charge(size_of::<String>() + c.len(), 1)?;
                        out_cols.push(c.clone());
                    }
                }
            }
            SelectItem::Expr { expr, alias } => {
                let name = alias.clone().unwrap_or_else(|| match expr {
                    Expr::Col(c) => c.name.clone(),
                    Expr::Collate { expr: inner, .. } => match inner.as_ref() {
                        Expr::Col(c) => c.name.clone(),
                        _ => format!("col_{i}"),
                    },
                    _ => format!("col_{i}"),
                });
                charge(size_of::<String>() + name.len(), 1)?;
                out_cols.push(name);
            }
            SelectItem::Nested(_) => {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "unsupported nested projection".to_owned(),
                });
            }
        }
    }

    let off = q.offset.unwrap_or_default();
    let early_stop = if !q.distinct && q.order_by.is_empty() {
        q.limit.map(|lim| off.saturating_add(lim))
    } else {
        None
    };

    let mut kept: Vec<usize> =
        Vec::with_capacity(early_stop.map_or(rows.len(), |n| n.min(rows.len())));
    for (idx, r) in rows.iter().enumerate() {
        if let Some(filter) = &q.filter {
            charge(0, 1)?;
            let prow = PositionalRow {
                values: &r.values,
                table: &q.table,
                alias: q.alias.as_deref(),
                col_index: &col_index,
            };
            if !super::is_truthy(&crate::eval::eval_expr_with_lookup(filter, prow, params)?) {
                continue;
            }
        }
        kept.push(idx);
        if let Some(stop) = early_stop
            && kept.len() >= stop
        {
            break;
        }
    }

    if !q.order_by.is_empty() && kept.len() > 1 {
        let mut keyed: Vec<(Vec<Value>, usize)> = Vec::with_capacity(kept.len());
        for idx in kept {
            let prow = PositionalRow {
                values: &rows[idx].values,
                table: &q.table,
                alias: q.alias.as_deref(),
                col_index: &col_index,
            };
            let mut keys = Vec::with_capacity(q.order_by.len());
            let mut key_bytes = 32usize;
            for item in &q.order_by {
                let v = crate::eval::eval_expr_with_lookup(&item.expr, prow, params)?;
                key_bytes += heap_bytes(&v) + 24;
                keys.push(v);
            }
            charge(key_bytes, 1)?;
            keyed.push((keys, idx));
        }
        if !q.distinct
            && let Some(lim) = q.limit
        {
            let need = off.saturating_add(lim);
            if need == 0 {
                return Ok(QueryResult::Rows {
                    columns: out_cols,
                    rows: Vec::new(),
                    next_cursor: None,
                    affected: 0,
                    last_insert_id: None,
                });
            }
            if need < keyed.len() {
                keyed.select_nth_unstable_by(need, |a, b| compare_keys(&a.0, &b.0, &q.order_by));
                keyed.truncate(need);
            }
        }
        keyed.sort_by(|a, b| compare_keys(&a.0, &b.0, &q.order_by));
        kept = keyed.into_iter().map(|(_, idx)| idx).collect();
    }

    if !q.distinct {
        let start = off.min(kept.len());
        if start > 0 {
            kept.drain(..start);
        }
        if let Some(lim) = q.limit {
            kept.truncate(lim);
        }
    }

    let mut projected = Vec::with_capacity(kept.len());
    for idx in kept {
        let r = &rows[idx];
        let prow = PositionalRow {
            values: &r.values,
            table: &q.table,
            alias: q.alias.as_deref(),
            col_index: &col_index,
        };
        let mut vals = Vec::with_capacity(out_cols.len());
        for item in &q.select {
            match item {
                SelectItem::Star => {
                    for slot in 0..visible.len() {
                        let v = r.values.get(slot).cloned().unwrap_or(Value::Null);
                        charge(heap_bytes(&v), 1)?;
                        vals.push(v);
                    }
                }
                SelectItem::TableStar(qual) => {
                    if qual == base_qual || qual == &q.table {
                        for slot in 0..visible.len() {
                            let v = r.values.get(slot).cloned().unwrap_or(Value::Null);
                            charge(heap_bytes(&v), 1)?;
                            vals.push(v);
                        }
                    }
                }
                SelectItem::Expr { expr, .. } => {
                    let v = crate::eval::eval_expr_with_lookup(expr, prow, params)?;
                    vals.push(v);
                }
                SelectItem::Nested(_) => unreachable!(),
            }
        }
        projected.push(Row { values: vals });
    }

    if q.distinct {
        deduplicate(&mut projected, None)?;
        let start = off.min(projected.len());
        if start > 0 {
            projected.drain(..start);
        }
        if let Some(lim) = q.limit {
            projected.truncate(lim);
        }
    }

    Ok(QueryResult::Rows {
        columns: out_cols,
        rows: projected,
        next_cursor: None,
        affected: 0,
        last_insert_id: None,
    })
}

fn is_flattenable_cte_query(q: &GetQuery) -> bool {
    q.ctes.is_empty()
        && q.set_ops.is_empty()
        && q.derived.is_none()
        && q.table_func.is_none()
        && q.group_by.is_empty()
        && q.having.is_none()
        && !has_aggregates(&q.select)
        && !has_window_functions(&q.select)
        && !q.distinct
        && q.limit.is_none()
        && q.limit_expr.is_none()
        && q.offset.is_none()
        && q.offset_expr.is_none()
        && q.near.is_none()
        && q.after.is_none()
        && !q.for_update
        && q.select.iter().all(|item| match item {
            SelectItem::Nested(_) => false,
            SelectItem::Expr { expr, .. } => !expr_has_nondeterministic(expr),
            SelectItem::Star | SelectItem::TableStar(_) => true,
        })
}

fn expr_has_nondeterministic(expr: &Expr) -> bool {
    match expr {
        Expr::FuncCall { name, args, .. } => {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "random" | "randomblob" | "uuid" | "uuid7"
            ) || args.iter().any(expr_has_nondeterministic)
        }
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            expr_has_nondeterministic(e)
        }
        Expr::Binary { left, right, .. } => {
            expr_has_nondeterministic(left) || expr_has_nondeterministic(right)
        }
        Expr::InList { expr, list, .. } => {
            expr_has_nondeterministic(expr) || list.iter().any(expr_has_nondeterministic)
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject.as_deref().is_some_and(expr_has_nondeterministic)
                || branches
                    .iter()
                    .any(|(c, v)| expr_has_nondeterministic(c) || expr_has_nondeterministic(v))
                || else_expr.as_deref().is_some_and(expr_has_nondeterministic)
        }
        _ => false,
    }
}

fn count_query_table_refs(q: &GetQuery, target: &str) -> usize {
    let mut n = 0usize;
    if q.derived.is_none() && q.table_func.is_none() && q.table == target {
        n += 1;
    }
    if let Some(d) = &q.derived {
        n += count_query_table_refs(&d.query, target);
    }
    for j in &q.joins {
        if let Some(sub) = &j.subquery {
            n += count_query_table_refs(sub, target);
        } else if j.table_func.is_none() && j.table == target {
            n += 1;
        }
        n += count_expr_table_refs(&j.on, target);
    }
    if let Some(f) = &q.filter {
        n += count_expr_table_refs(f, target);
    }
    if let Some(h) = &q.having {
        n += count_expr_table_refs(h, target);
    }
    for g in &q.group_by {
        n += count_expr_table_refs(g, target);
    }
    for o in &q.order_by {
        n += count_expr_table_refs(&o.expr, target);
    }
    for item in &q.select {
        if let SelectItem::Expr { expr, .. } = item {
            n += count_expr_table_refs(expr, target);
        }
    }
    for c in &q.ctes {
        n += count_query_table_refs(&c.query, target);
    }
    for b in &q.set_ops {
        n += count_query_table_refs(&b.query, target);
    }
    n
}

fn count_expr_table_refs(expr: &Expr, target: &str) -> usize {
    match expr {
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            count_expr_table_refs(e, target)
        }
        Expr::Binary { left, right, .. } => {
            count_expr_table_refs(left, target) + count_expr_table_refs(right, target)
        }
        Expr::InList { expr, list, .. } => {
            count_expr_table_refs(expr, target)
                + list
                    .iter()
                    .map(|e| count_expr_table_refs(e, target))
                    .sum::<usize>()
        }
        Expr::FuncCall { args, .. } => args.iter().map(|a| count_expr_table_refs(a, target)).sum(),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject
                .as_deref()
                .map_or(0, |s| count_expr_table_refs(s, target))
                + branches
                    .iter()
                    .map(|(c, v)| {
                        count_expr_table_refs(c, target) + count_expr_table_refs(v, target)
                    })
                    .sum::<usize>()
                + else_expr
                    .as_deref()
                    .map_or(0, |e| count_expr_table_refs(e, target))
        }
        Expr::FilteredAgg { agg, filter } => {
            count_expr_table_refs(agg, target) + count_expr_table_refs(filter, target)
        }
        Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
            count_query_table_refs(sub, target)
        }
        Expr::InSubquery { expr, subquery, .. } => {
            count_expr_table_refs(expr, target) + count_query_table_refs(subquery, target)
        }
        Expr::TupleCmpSubquery { lhs, subquery, .. }
        | Expr::TupleInSubquery { lhs, subquery, .. } => {
            lhs.iter()
                .map(|e| count_expr_table_refs(e, target))
                .sum::<usize>()
                + count_query_table_refs(subquery, target)
        }
        _ => 0,
    }
}

fn qualify_unqualified_table_cols(
    expr: &mut Expr,
    tbl: &hpql_core::TableDef,
    base_qual: &str,
    in_subquery: bool,
) {
    match expr {
        Expr::Col(c)
            if c.qualifier.is_none()
                && !in_subquery
                && (tbl.columns.iter().any(|col| col.name == c.name)
                    || (hpql_core::is_rowid_alias(&c.name)
                        && tbl.rowid_column_name().is_some())) =>
        {
            c.qualifier = Some(base_qual.to_owned());
        }
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            qualify_unqualified_table_cols(e, tbl, base_qual, in_subquery);
        }
        Expr::Binary { left, right, .. } => {
            qualify_unqualified_table_cols(left, tbl, base_qual, in_subquery);
            qualify_unqualified_table_cols(right, tbl, base_qual, in_subquery);
        }
        Expr::InList { expr, list, .. } => {
            qualify_unqualified_table_cols(expr, tbl, base_qual, in_subquery);
            for item in list {
                qualify_unqualified_table_cols(item, tbl, base_qual, in_subquery);
            }
        }
        Expr::FuncCall { args, .. } => {
            for a in args {
                qualify_unqualified_table_cols(a, tbl, base_qual, in_subquery);
            }
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            if let Some(s) = subject {
                qualify_unqualified_table_cols(s, tbl, base_qual, in_subquery);
            }
            for (c, v) in branches {
                qualify_unqualified_table_cols(c, tbl, base_qual, in_subquery);
                qualify_unqualified_table_cols(v, tbl, base_qual, in_subquery);
            }
            if let Some(e) = else_expr {
                qualify_unqualified_table_cols(e, tbl, base_qual, in_subquery);
            }
        }
        Expr::FilteredAgg { agg, filter } => {
            qualify_unqualified_table_cols(agg, tbl, base_qual, in_subquery);
            qualify_unqualified_table_cols(filter, tbl, base_qual, in_subquery);
        }
        _ => {}
    }
}

fn collect_query_qualifiers(q: &GetQuery) -> Vec<String> {
    let mut out = Vec::with_capacity(2 + q.joins.len() * 2);
    let bq = q.alias.as_deref().unwrap_or(&q.table);
    out.push(bq.to_owned());
    if q.alias.is_none() {
        out.push(q.table.clone());
    }
    for j in &q.joins {
        let jq = j.alias.as_deref().unwrap_or(&j.table);
        out.push(jq.to_owned());
        if j.alias.is_none() {
            out.push(j.table.clone());
        }
    }
    out
}

fn collect_referenced_qualifiers_in_expr(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Col(c) => {
            if let Some(q) = &c.qualifier {
                out.insert(q.clone());
            }
        }
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            collect_referenced_qualifiers_in_expr(e, out);
        }
        Expr::Binary { left, right, .. } => {
            collect_referenced_qualifiers_in_expr(left, out);
            collect_referenced_qualifiers_in_expr(right, out);
        }
        Expr::InList { expr, list, .. } => {
            collect_referenced_qualifiers_in_expr(expr, out);
            for item in list {
                collect_referenced_qualifiers_in_expr(item, out);
            }
        }
        Expr::FuncCall { args, .. } => {
            for a in args {
                collect_referenced_qualifiers_in_expr(a, out);
            }
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            if let Some(s) = subject {
                collect_referenced_qualifiers_in_expr(s, out);
            }
            for (c, v) in branches {
                collect_referenced_qualifiers_in_expr(c, out);
                collect_referenced_qualifiers_in_expr(v, out);
            }
            if let Some(e) = else_expr {
                collect_referenced_qualifiers_in_expr(e, out);
            }
        }
        Expr::GroupConcat(gc) => {
            collect_referenced_qualifiers_in_expr(&gc.value, out);
            collect_referenced_qualifiers_in_expr(&gc.separator, out);
            for o in &gc.order_by {
                collect_referenced_qualifiers_in_expr(&o.expr, out);
            }
        }
        Expr::OrderedAgg(oa) => {
            for e in oa.expressions() {
                collect_referenced_qualifiers_in_expr(e, out);
            }
        }
        Expr::FilteredAgg { agg, filter } => {
            collect_referenced_qualifiers_in_expr(agg, out);
            collect_referenced_qualifiers_in_expr(filter, out);
        }
        Expr::Window { func, over } => {
            collect_referenced_qualifiers_in_expr(func, out);
            for p in &over.partition_by {
                collect_referenced_qualifiers_in_expr(p, out);
            }
            for o in &over.order_by {
                collect_referenced_qualifiers_in_expr(&o.expr, out);
            }
        }
        Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
            for q in collect_query_qualifiers(sub) {
                out.insert(q);
            }
            collect_referenced_qualifiers_in_query(sub, out);
        }
        Expr::InSubquery { expr, subquery, .. } => {
            collect_referenced_qualifiers_in_expr(expr, out);
            for q in collect_query_qualifiers(subquery) {
                out.insert(q);
            }
            collect_referenced_qualifiers_in_query(subquery, out);
        }
        Expr::TupleCmpSubquery { lhs, subquery, .. }
        | Expr::TupleInSubquery { lhs, subquery, .. } => {
            for e in lhs {
                collect_referenced_qualifiers_in_expr(e, out);
            }
            for q in collect_query_qualifiers(subquery) {
                out.insert(q);
            }
            collect_referenced_qualifiers_in_query(subquery, out);
        }
        _ => {}
    }
}

fn collect_referenced_qualifiers_in_query(q: &GetQuery, out: &mut HashSet<String>) {
    if let Some(f) = &q.filter {
        collect_referenced_qualifiers_in_expr(f, out);
    }
    if let Some(h) = &q.having {
        collect_referenced_qualifiers_in_expr(h, out);
    }
    for g in &q.group_by {
        collect_referenced_qualifiers_in_expr(g, out);
    }
    for o in &q.order_by {
        collect_referenced_qualifiers_in_expr(&o.expr, out);
    }
    for j in &q.joins {
        collect_referenced_qualifiers_in_expr(&j.on, out);
    }
    for item in &q.select {
        match item {
            SelectItem::Expr { expr, .. } => collect_referenced_qualifiers_in_expr(expr, out),
            SelectItem::TableStar(qual) => {
                out.insert(qual.clone());
            }
            _ => {}
        }
    }
}

fn fresh_qualifier(base: &str, used: &HashSet<String>) -> String {
    if !used.contains(base) {
        return base.to_owned();
    }
    let mut seq = 1usize;
    loop {
        let cand = format!("{base}_{seq}");
        if !used.contains(&cand) {
            return cand;
        }
        seq += 1;
    }
}

fn freshen_inline_qualifiers_for_base(
    consumer: &GetQuery,
    consumer_qual: &str,
    consumer_unaliased: &str,
    inner: &mut GetQuery,
    col_map: &mut [(String, Expr)],
    outer_row: Option<&RowMap>,
) {
    let mut forbidden: HashSet<String> = HashSet::new();
    for j in &consumer.joins {
        let jq = j.alias.as_deref().unwrap_or(&j.table);
        forbidden.insert(jq.to_owned());
        if j.alias.is_none() {
            forbidden.insert(j.table.clone());
        }
    }
    let mut ref_quals = HashSet::new();
    collect_referenced_qualifiers_in_query(consumer, &mut ref_quals);
    for rq in ref_quals {
        if rq != consumer_qual && (consumer_unaliased.is_empty() || rq != consumer_unaliased) {
            forbidden.insert(rq);
        }
    }
    if let Some(outer) = outer_row {
        for key in outer.keys() {
            if let Some((prefix, _)) = key.split_once('.') {
                forbidden.insert(prefix.to_owned());
            }
        }
    }
    if forbidden.is_empty() {
        return;
    }
    let mut used = forbidden.clone();
    for iq in collect_query_qualifiers(inner) {
        used.insert(iq);
    }

    let old_base_q = inner.alias.as_deref().unwrap_or(&inner.table).to_owned();
    let old_base_un = if inner.alias.is_some() {
        String::new()
    } else {
        inner.table.clone()
    };
    if forbidden.contains(&old_base_q)
        || (!old_base_un.is_empty() && forbidden.contains(&old_base_un))
    {
        let new_q = fresh_qualifier(&format!("__hpql_d_{old_base_q}"), &used);
        used.insert(new_q.clone());
        rename_qualifier_in_cte_body(inner, col_map, &old_base_q, &old_base_un, &new_q);
        inner.alias = Some(new_q);
    }

    for k in 0..inner.joins.len() {
        let old_jq = inner.joins[k]
            .alias
            .as_deref()
            .unwrap_or(&inner.joins[k].table)
            .to_owned();
        let old_jun = if inner.joins[k].alias.is_some() {
            String::new()
        } else {
            inner.joins[k].table.clone()
        };
        if forbidden.contains(&old_jq) || (!old_jun.is_empty() && forbidden.contains(&old_jun)) {
            let new_jq = fresh_qualifier(&format!("__hpql_dj_{old_jq}_{k}"), &used);
            used.insert(new_jq.clone());
            rename_qualifier_in_cte_body(inner, col_map, &old_jq, &old_jun, &new_jq);
            inner.joins[k].alias = Some(new_jq);
        }
    }
}

fn rename_qualifier_in_cte_body(
    cq: &mut GetQuery,
    col_map: &mut [(String, Expr)],
    old_qual: &str,
    old_unaliased: &str,
    new_qual: &str,
) {
    if let Some(f) = &mut cq.filter {
        rename_qualifier_in_expr(f, old_qual, old_unaliased, new_qual);
    }
    for o in &mut cq.order_by {
        rename_qualifier_in_expr(&mut o.expr, old_qual, old_unaliased, new_qual);
    }
    for j in &mut cq.joins {
        rename_qualifier_in_expr(&mut j.on, old_qual, old_unaliased, new_qual);
    }
    for (_, expr) in col_map.iter_mut() {
        rename_qualifier_in_expr(expr, old_qual, old_unaliased, new_qual);
    }
}

fn rename_qualifier_in_expr(expr: &mut Expr, old_qual: &str, old_unaliased: &str, new_qual: &str) {
    match expr {
        Expr::Col(c) => {
            if let Some(q) = &c.qualifier
                && (q == old_qual || (!old_unaliased.is_empty() && q == old_unaliased))
            {
                c.qualifier = Some(new_qual.to_owned());
            }
        }
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            rename_qualifier_in_expr(e, old_qual, old_unaliased, new_qual);
        }
        Expr::Binary { left, right, .. } => {
            rename_qualifier_in_expr(left, old_qual, old_unaliased, new_qual);
            rename_qualifier_in_expr(right, old_qual, old_unaliased, new_qual);
        }
        Expr::InList { expr, list, .. } => {
            rename_qualifier_in_expr(expr, old_qual, old_unaliased, new_qual);
            for item in list {
                rename_qualifier_in_expr(item, old_qual, old_unaliased, new_qual);
            }
        }
        Expr::FuncCall { args, .. } => {
            for a in args {
                rename_qualifier_in_expr(a, old_qual, old_unaliased, new_qual);
            }
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            if let Some(s) = subject {
                rename_qualifier_in_expr(s, old_qual, old_unaliased, new_qual);
            }
            for (c, v) in branches {
                rename_qualifier_in_expr(c, old_qual, old_unaliased, new_qual);
                rename_qualifier_in_expr(v, old_qual, old_unaliased, new_qual);
            }
            if let Some(e) = else_expr {
                rename_qualifier_in_expr(e, old_qual, old_unaliased, new_qual);
            }
        }
        Expr::GroupConcat(gc) => {
            rename_qualifier_in_expr(&mut gc.value, old_qual, old_unaliased, new_qual);
            rename_qualifier_in_expr(&mut gc.separator, old_qual, old_unaliased, new_qual);
            for o in &mut gc.order_by {
                rename_qualifier_in_expr(&mut o.expr, old_qual, old_unaliased, new_qual);
            }
        }
        Expr::OrderedAgg(oa) => {
            for a in &mut oa.args {
                rename_qualifier_in_expr(a, old_qual, old_unaliased, new_qual);
            }
            for o in &mut oa.order_by {
                rename_qualifier_in_expr(&mut o.expr, old_qual, old_unaliased, new_qual);
            }
        }
        Expr::FilteredAgg { agg, filter } => {
            rename_qualifier_in_expr(agg, old_qual, old_unaliased, new_qual);
            rename_qualifier_in_expr(filter, old_qual, old_unaliased, new_qual);
        }
        Expr::Window { func, over } => {
            rename_qualifier_in_expr(func, old_qual, old_unaliased, new_qual);
            for p in &mut over.partition_by {
                rename_qualifier_in_expr(p, old_qual, old_unaliased, new_qual);
            }
            for o in &mut over.order_by {
                rename_qualifier_in_expr(&mut o.expr, old_qual, old_unaliased, new_qual);
            }
        }
        Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
            rename_qualifier_in_subquery(sub, old_qual, old_unaliased, new_qual);
        }
        Expr::InSubquery { expr, subquery, .. } => {
            rename_qualifier_in_expr(expr, old_qual, old_unaliased, new_qual);
            rename_qualifier_in_subquery(subquery, old_qual, old_unaliased, new_qual);
        }
        Expr::TupleCmpSubquery { lhs, subquery, .. }
        | Expr::TupleInSubquery { lhs, subquery, .. } => {
            for e in lhs {
                rename_qualifier_in_expr(e, old_qual, old_unaliased, new_qual);
            }
            rename_qualifier_in_subquery(subquery, old_qual, old_unaliased, new_qual);
        }
        _ => {}
    }
}

fn rename_qualifier_in_subquery(
    sub: &mut GetQuery,
    old_qual: &str,
    old_unaliased: &str,
    new_qual: &str,
) {
    let sub_quals = collect_query_qualifiers(sub);
    if sub_quals
        .iter()
        .any(|sq| sq == old_qual || (!old_unaliased.is_empty() && sq == old_unaliased))
    {
        return;
    }
    if let Some(d) = &mut sub.derived {
        rename_qualifier_in_subquery(&mut d.query, old_qual, old_unaliased, new_qual);
    }
    if let Some(tf) = &mut sub.table_func {
        for a in &mut tf.args {
            rename_qualifier_in_expr(a, old_qual, old_unaliased, new_qual);
        }
    }
    if let Some(f) = &mut sub.filter {
        rename_qualifier_in_expr(f, old_qual, old_unaliased, new_qual);
    }
    if let Some(h) = &mut sub.having {
        rename_qualifier_in_expr(h, old_qual, old_unaliased, new_qual);
    }
    for g in &mut sub.group_by {
        rename_qualifier_in_expr(g, old_qual, old_unaliased, new_qual);
    }
    for o in &mut sub.order_by {
        rename_qualifier_in_expr(&mut o.expr, old_qual, old_unaliased, new_qual);
    }
    for j in &mut sub.joins {
        if let Some(jsub) = &mut j.subquery {
            rename_qualifier_in_subquery(jsub, old_qual, old_unaliased, new_qual);
        }
        rename_qualifier_in_expr(&mut j.on, old_qual, old_unaliased, new_qual);
    }
    for item in &mut sub.select {
        match item {
            SelectItem::Expr { expr, .. } => {
                rename_qualifier_in_expr(expr, old_qual, old_unaliased, new_qual);
            }
            SelectItem::TableStar(ts)
                if ts == old_qual || (!old_unaliased.is_empty() && ts == old_unaliased) =>
            {
                new_qual.clone_into(ts);
            }
            _ => {}
        }
    }
    for b in &mut sub.set_ops {
        rename_qualifier_in_subquery(&mut b.query, old_qual, old_unaliased, new_qual);
    }
}

fn is_text_col_type(ct: &hpql_core::ColumnType) -> bool {
    matches!(
        ct,
        hpql_core::ColumnType::Str { .. }
            | hpql_core::ColumnType::Char(_)
            | hpql_core::ColumnType::MediumText
            | hpql_core::ColumnType::LongText
    )
}

impl Engine {
    fn col_is_guaranteed_text(
        &self,
        session: &Session,
        q: &GetQuery,
        join_limit: usize,
        base_tbl: Option<&hpql_core::TableDef>,
        col: &ColRef,
        ctes: &CteEnv,
    ) -> bool {
        let base_qual = q.alias.as_deref().unwrap_or(&q.table);
        let check_tbl = |tbl: &hpql_core::TableDef| -> Option<bool> {
            let resolved = tbl.resolve_column_name(&col.name)?;
            let cdef = tbl.columns.iter().find(|c| c.name == resolved)?;
            Some(is_text_col_type(&cdef.col_type))
        };
        if let Some(qual) = col.qualifier.as_deref() {
            if qual == base_qual || (q.alias.is_none() && qual == q.table) {
                return base_tbl.and_then(check_tbl).unwrap_or(false);
            }
            for j in &q.joins[..join_limit] {
                let j_qual = j.alias.as_deref().unwrap_or(&j.table);
                if qual == j_qual || (j.alias.is_none() && qual == j.table) {
                    if j.subquery.is_some() || j.table_func.is_some() || ctes.contains_key(&j.table)
                    {
                        return false;
                    }
                    return self
                        .session_table(session, &session.database, &j.table)
                        .ok()
                        .as_deref()
                        .and_then(check_tbl)
                        .unwrap_or(false);
                }
            }
            return false;
        }
        // Unqualified column: must resolve unambiguously to a text column across base + prior joins.
        let mut found_text = false;
        if let Some(bt) = base_tbl
            && let Some(is_txt) = check_tbl(bt)
        {
            if !is_txt {
                return false;
            }
            found_text = true;
        } else if base_tbl.is_none() {
            return false;
        }
        for j in &q.joins[..join_limit] {
            if j.subquery.is_some() || j.table_func.is_some() || ctes.contains_key(&j.table) {
                return false;
            }
            let Ok(jtbl) = self.session_table(session, &session.database, &j.table) else {
                return false;
            };
            if let Some(is_txt) = check_tbl(&jtbl) {
                if !is_txt {
                    return false;
                }
                found_text = true;
            }
        }
        found_text
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn probe_is_guaranteed_text_or_null(
        &self,
        session: &Session,
        q: &GetQuery,
        join_limit: usize,
        base_tbl: Option<&hpql_core::TableDef>,
        expr: &Expr,
        ctes: &CteEnv,
        depth: usize,
    ) -> bool {
        if depth > 4 {
            return false;
        }
        match expr {
            Expr::Str(_) | Expr::Null => true,
            Expr::Collate { expr: inner, .. } => self.probe_is_guaranteed_text_or_null(
                session,
                q,
                join_limit,
                base_tbl,
                inner,
                ctes,
                depth + 1,
            ),
            Expr::Col(col) => {
                self.col_is_guaranteed_text(session, q, join_limit, base_tbl, col, ctes)
            }
            Expr::FuncCall { name, args, .. } => match name.to_ascii_lowercase().as_str() {
                "coalesce" | "ifnull" => {
                    !args.is_empty()
                        && args.iter().all(|a| {
                            self.probe_is_guaranteed_text_or_null(
                                session,
                                q,
                                join_limit,
                                base_tbl,
                                a,
                                ctes,
                                depth + 1,
                            )
                        })
                }
                "nullif" if args.len() == 2 => self.probe_is_guaranteed_text_or_null(
                    session,
                    q,
                    join_limit,
                    base_tbl,
                    &args[0],
                    ctes,
                    depth + 1,
                ),
                "iif" | "if" if args.len() == 3 => {
                    self.probe_is_guaranteed_text_or_null(
                        session,
                        q,
                        join_limit,
                        base_tbl,
                        &args[1],
                        ctes,
                        depth + 1,
                    ) && self.probe_is_guaranteed_text_or_null(
                        session,
                        q,
                        join_limit,
                        base_tbl,
                        &args[2],
                        ctes,
                        depth + 1,
                    )
                }
                "lower" | "upper" | "trim" | "ltrim" | "rtrim" | "substr" | "substring"
                | "replace" | "concat" | "printf" | "cast_text" | "hex" | "typeof" => true,
                _ => false,
            },
            Expr::Case {
                branches,
                else_expr,
                ..
            } => {
                branches.iter().all(|(_, res)| {
                    self.probe_is_guaranteed_text_or_null(
                        session,
                        q,
                        join_limit,
                        base_tbl,
                        res,
                        ctes,
                        depth + 1,
                    )
                }) && else_expr.as_deref().is_none_or(|e| {
                    self.probe_is_guaranteed_text_or_null(
                        session,
                        q,
                        join_limit,
                        base_tbl,
                        e,
                        ctes,
                        depth + 1,
                    )
                })
            }
            Expr::ScalarSubquery(sub) => {
                if !sub.set_ops.is_empty()
                    || sub.derived.is_some()
                    || sub.table_func.is_some()
                    || !sub.ctes.is_empty()
                    || ctes.contains_key(&sub.table)
                    || sub.select.len() != 1
                {
                    return false;
                }
                let SelectItem::Expr { expr: sel_expr, .. } = &sub.select[0] else {
                    return false;
                };
                let Ok(sub_base) = self.session_table(session, &session.database, &sub.table)
                else {
                    return false;
                };
                self.probe_is_guaranteed_text_or_null(
                    session,
                    sub,
                    sub.joins.len(),
                    Some(&sub_base),
                    sel_expr,
                    ctes,
                    depth + 1,
                )
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn join_on_is_at_most_one_row(
        &self,
        session: &Session,
        q: &GetQuery,
        join_idx: usize,
        base_tbl: Option<&hpql_core::TableDef>,
        on: &Expr,
        right_prefix: &str,
        right_table: &str,
        right_tbl: &hpql_core::TableDef,
        ctes: &CteEnv,
    ) -> bool {
        let mut conjuncts = Vec::new();
        super::collect_and_conjuncts(on, &mut conjuncts);
        let has_col = |name: &str| right_tbl.resolve_column_name(name).is_some();
        let mut equated_cols: HashSet<&str> = HashSet::new();

        for conj in conjuncts {
            let Expr::Binary {
                left,
                op: BinOp::Eq,
                right,
            } = conj
            else {
                continue;
            };
            // Case-insensitive collation can match multiple case-distinct rows in a
            // case-sensitive UNIQUE/PK index (e.g. `'abc'` and `'ABC'`).
            if crate::eval::expr_collation(left)
                .or_else(|| crate::eval::expr_collation(right))
                .unwrap_or(false)
            {
                continue;
            }
            let rc_opt = match (left.as_ref(), right.as_ref()) {
                (Expr::Col(rc), probe) | (probe, Expr::Col(rc))
                    if super::col_matches_right(rc, right_prefix, right_table)
                        && !super::expr_refs_right_cols(
                            probe,
                            right_prefix,
                            right_table,
                            &has_col,
                            false,
                        ) =>
                {
                    Some((rc, probe))
                }
                _ => None,
            };
            if let Some((rc, probe)) = rc_opt
                && let Some(resolved) = right_tbl.resolve_column_name(&rc.name)
            {
                // Under SQLite numeric affinity, distinct text values like `'1'` and `'01'` in a
                // UNIQUE/PK TEXT column can both match a single numeric probe `1`. Allow
                // elimination only when the probe expression is provably text or NULL.
                if session.sqlite_mode
                    && right_tbl
                        .columns
                        .iter()
                        .any(|c| c.name == resolved && is_text_col_type(&c.col_type))
                    && !self.probe_is_guaranteed_text_or_null(
                        session, q, join_idx, base_tbl, probe, ctes, 0,
                    )
                {
                    continue;
                }
                equated_cols.insert(resolved);
            }
        }
        if equated_cols.is_empty() {
            return false;
        }
        let pk_cols = right_tbl.pk_column_names();
        if !pk_cols.is_empty() && pk_cols.iter().all(|pk| equated_cols.contains(pk)) {
            return true;
        }
        if right_tbl
            .rowid_column_name()
            .is_some_and(|rid| equated_cols.contains(rid))
        {
            return true;
        }
        Self::all_indexes(right_tbl).into_iter().any(|idx| {
            idx.unique
                && idx.where_sql.is_none()
                && !idx.has_expr_keys()
                && !idx.columns.is_empty()
                && idx
                    .columns
                    .iter()
                    .all(|(c, _)| equated_cols.contains(c.as_str()))
        })
    }
}

fn query_references_join(
    q: &GetQuery,
    join_idx: usize,
    right_prefix: &str,
    right_table: &str,
    right_tbl: &hpql_core::TableDef,
    base_tbl: Option<&hpql_core::TableDef>,
) -> bool {
    let check =
        |e: &Expr| expr_references_join(e, right_prefix, right_table, right_tbl, base_tbl, false);
    for item in &q.select {
        match item {
            SelectItem::Star | SelectItem::Nested(_) => return true,
            SelectItem::TableStar(ts)
                if ts == right_prefix || (!right_table.is_empty() && ts == right_table) =>
            {
                return true;
            }
            SelectItem::Expr { expr, .. } if check(expr) => return true,
            _ => {}
        }
    }
    if q.filter.as_ref().is_some_and(check)
        || q.having.as_ref().is_some_and(check)
        || q.group_by.iter().any(check)
        || q.order_by.iter().any(|o| check(&o.expr))
        || q.limit_expr.as_ref().is_some_and(check)
        || q.offset_expr.as_ref().is_some_and(check)
    {
        return true;
    }
    for later in q.joins.iter().skip(join_idx + 1) {
        if check(&later.on) {
            return true;
        }
        if let Some(sub) = &later.subquery
            && subquery_references_join(sub, right_prefix, right_table, right_tbl, base_tbl)
        {
            return true;
        }
        if let Some(tf) = &later.table_func
            && tf.args.iter().any(check)
        {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_lines)]
fn expr_references_join(
    expr: &Expr,
    right_prefix: &str,
    right_table: &str,
    right_tbl: &hpql_core::TableDef,
    base_tbl: Option<&hpql_core::TableDef>,
    outer_shadowed: bool,
) -> bool {
    match expr {
        Expr::Col(c) => match c.qualifier.as_deref() {
            Some(q) => {
                !outer_shadowed
                    && (q == right_prefix || (!right_table.is_empty() && q == right_table))
            }
            None => {
                !outer_shadowed
                    && right_tbl
                        .columns
                        .iter()
                        .any(|col| !col.hidden && col.name == c.name)
                    && base_tbl.is_none_or(|b| b.resolve_column_name(&c.name).is_none())
            }
        },
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            expr_references_join(
                e,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            )
        }
        Expr::Binary { left, right, .. } => {
            expr_references_join(
                left,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            ) || expr_references_join(
                right,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            )
        }
        Expr::InList { expr, list, .. } => {
            expr_references_join(
                expr,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            ) || list.iter().any(|item| {
                expr_references_join(
                    item,
                    right_prefix,
                    right_table,
                    right_tbl,
                    base_tbl,
                    outer_shadowed,
                )
            })
        }
        Expr::FuncCall { args, .. } => args.iter().any(|a| {
            expr_references_join(
                a,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            )
        }),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject.as_deref().is_some_and(|s| {
                expr_references_join(
                    s,
                    right_prefix,
                    right_table,
                    right_tbl,
                    base_tbl,
                    outer_shadowed,
                )
            }) || branches.iter().any(|(c, v)| {
                expr_references_join(
                    c,
                    right_prefix,
                    right_table,
                    right_tbl,
                    base_tbl,
                    outer_shadowed,
                ) || expr_references_join(
                    v,
                    right_prefix,
                    right_table,
                    right_tbl,
                    base_tbl,
                    outer_shadowed,
                )
            }) || else_expr.as_deref().is_some_and(|e| {
                expr_references_join(
                    e,
                    right_prefix,
                    right_table,
                    right_tbl,
                    base_tbl,
                    outer_shadowed,
                )
            })
        }
        Expr::GroupConcat(gc) => {
            expr_references_join(
                &gc.value,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            ) || expr_references_join(
                &gc.separator,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            ) || gc.order_by.iter().any(|o| {
                expr_references_join(
                    &o.expr,
                    right_prefix,
                    right_table,
                    right_tbl,
                    base_tbl,
                    outer_shadowed,
                )
            })
        }
        Expr::OrderedAgg(oa) => oa.expressions().any(|e| {
            expr_references_join(
                e,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            )
        }),
        Expr::FilteredAgg { agg, filter } => {
            expr_references_join(
                agg,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            ) || expr_references_join(
                filter,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            )
        }
        Expr::Window { func, over } => {
            expr_references_join(
                func,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            ) || over.partition_by.iter().any(|p| {
                expr_references_join(
                    p,
                    right_prefix,
                    right_table,
                    right_tbl,
                    base_tbl,
                    outer_shadowed,
                )
            }) || over.order_by.iter().any(|o| {
                expr_references_join(
                    &o.expr,
                    right_prefix,
                    right_table,
                    right_tbl,
                    base_tbl,
                    outer_shadowed,
                )
            })
        }
        Expr::ScalarSubquery(sub) | Expr::ExistsSubquery { subquery: sub, .. } => {
            subquery_references_join(sub, right_prefix, right_table, right_tbl, base_tbl)
        }
        Expr::InSubquery { expr, subquery, .. } => {
            expr_references_join(
                expr,
                right_prefix,
                right_table,
                right_tbl,
                base_tbl,
                outer_shadowed,
            ) || subquery_references_join(subquery, right_prefix, right_table, right_tbl, base_tbl)
        }
        Expr::TupleCmpSubquery { lhs, subquery, .. }
        | Expr::TupleInSubquery { lhs, subquery, .. } => {
            lhs.iter().any(|e| {
                expr_references_join(
                    e,
                    right_prefix,
                    right_table,
                    right_tbl,
                    base_tbl,
                    outer_shadowed,
                )
            }) || subquery_references_join(subquery, right_prefix, right_table, right_tbl, base_tbl)
        }
        Expr::Exists { .. } => true,
        _ => false,
    }
}

fn subquery_references_join(
    sub: &GetQuery,
    right_prefix: &str,
    right_table: &str,
    right_tbl: &hpql_core::TableDef,
    base_tbl: Option<&hpql_core::TableDef>,
) -> bool {
    let sub_quals = collect_query_qualifiers(sub);
    let shadowed = sub_quals
        .iter()
        .any(|sq| sq == right_prefix || (!right_table.is_empty() && sq == right_table));
    let check = |e: &Expr| {
        expr_references_join(e, right_prefix, right_table, right_tbl, base_tbl, shadowed)
    };
    if sub
        .ctes
        .iter()
        .any(|c| subquery_references_join(&c.query, right_prefix, right_table, right_tbl, base_tbl))
    {
        return true;
    }
    if sub.derived.as_deref().is_some_and(|d| {
        subquery_references_join(&d.query, right_prefix, right_table, right_tbl, base_tbl)
    }) {
        return true;
    }
    if sub
        .table_func
        .as_ref()
        .is_some_and(|tf| tf.args.iter().any(check))
    {
        return true;
    }
    for j in &sub.joins {
        if j.subquery.as_deref().is_some_and(|s| {
            subquery_references_join(s, right_prefix, right_table, right_tbl, base_tbl)
        }) || check(&j.on)
        {
            return true;
        }
    }
    sub.filter.as_ref().is_some_and(check)
        || sub.having.as_ref().is_some_and(check)
        || sub.group_by.iter().any(check)
        || sub.order_by.iter().any(|o| check(&o.expr))
        || sub.select.iter().any(|item| match item {
            SelectItem::Expr { expr, .. } => check(expr),
            SelectItem::TableStar(ts) => {
                !shadowed && (ts == right_prefix || (!right_table.is_empty() && ts == right_table))
            }
            _ => false,
        })
        || sub.set_ops.iter().any(|b| {
            subquery_references_join(&b.query, right_prefix, right_table, right_tbl, base_tbl)
        })
}

#[allow(clippy::too_many_lines)]
fn try_inline_cte_into_base(
    consumer: &mut GetQuery,
    cte_name: &str,
    cte_query: &GetQuery,
    col_map: &[(String, Expr)],
    outer_row: Option<&RowMap>,
) -> bool {
    if consumer.derived.is_some()
        || consumer.table_func.is_some()
        || consumer.table != cte_name
        || consumer.index_hint.is_some()
    {
        return false;
    }
    if crate::eval::is_sqlite_mode() && consumer.joins.is_empty() {
        let cte_cols: Vec<String> = col_map.iter().map(|(c, _)| c.clone()).collect();
        if super::validate_sqlite_derived_columns(&cte_cols, consumer, outer_row).is_err() {
            return false;
        }
    }
    // Preserve inner ORDER BY before outer window functions or aggregates/GROUP BY:
    // lifting `cte_query.order_by` onto `consumer.order_by` would move the sort AFTER
    // `OVER (...)` / `group_concat` / `json_group_array` evaluation.
    if !cte_query.order_by.is_empty()
        && (has_window_functions(&consumer.select)
            || has_aggregates(&consumer.select)
            || !consumer.group_by.is_empty()
            || consumer.having.is_some())
    {
        return false;
    }
    let consumer_qual = consumer
        .alias
        .as_deref()
        .unwrap_or(&consumer.table)
        .to_owned();
    let consumer_unaliased_name = if consumer.alias.is_some() {
        ""
    } else {
        cte_name
    };
    let cte_quals = collect_query_qualifiers(cte_query);

    // Ensure CTE's internal table/join qualifiers don't collide with outer joins or outer scope.
    for j in &consumer.joins {
        let jq = j.alias.as_deref().unwrap_or(&j.table);
        if cte_quals
            .iter()
            .any(|cq| cq == jq || (j.alias.is_none() && cq == &j.table))
        {
            return false;
        }
    }
    let mut ref_quals = HashSet::new();
    collect_referenced_qualifiers_in_query(consumer, &mut ref_quals);
    for rq in &ref_quals {
        if rq == &consumer_qual
            || (!consumer_unaliased_name.is_empty() && rq == consumer_unaliased_name)
        {
            continue;
        }
        if cte_quals.iter().any(|cq| cq == rq) {
            return false;
        }
    }
    if let Some(outer) = outer_row {
        for cq in &cte_quals {
            let prefix = format!("{cq}.");
            if outer.keys().any(|k| k.starts_with(&prefix)) {
                return false;
            }
        }
    }
    // If consumer has joins and references unqualified columns that might come from joins,
    // keep flattening conservative unless consumer has no joins.
    if !consumer.joins.is_empty() && consumer_has_unqualified_col_in_map(consumer, col_map) {
        return false;
    }
    if hpql_core::budget::check_interrupt().is_err()
        || consumer.joins.len().saturating_add(cte_query.joins.len()) > MAX_INLINED_JOINS
        || !can_inline_within_ast_budget(
            consumer,
            cte_query,
            &consumer_qual,
            consumer_unaliased_name,
            col_map,
            false,
        )
    {
        return false;
    }

    let lookup_map: HashMap<&str, &Expr> = col_map.iter().map(|(k, v)| (k.as_str(), v)).collect();

    // Detect SELECT aliases in `consumer` that shadow a CTE column with a different expression
    // so `ORDER BY <alias>` stays bound to the consumer alias.
    let mut order_shadowed: HashSet<String> = HashSet::new();
    for item in &consumer.select {
        if let SelectItem::Expr {
            expr,
            alias: Some(a),
        } = item
            && lookup_map.contains_key(a.as_str())
        {
            let same_col = matches!(expr, Expr::Col(c) if c.name == *a);
            if !same_col {
                order_shadowed.insert(a.clone());
            }
        }
    }

    let mut new_select = Vec::with_capacity(consumer.select.len() + col_map.len());
    for item in &consumer.select {
        match item {
            SelectItem::Star => {
                for (name, mapped) in col_map {
                    new_select.push(SelectItem::Expr {
                        expr: mapped.clone(),
                        alias: Some(name.clone()),
                    });
                }
                for j in &consumer.joins {
                    let jq = j.alias.as_deref().unwrap_or(&j.table);
                    new_select.push(SelectItem::TableStar(jq.to_owned()));
                }
            }
            SelectItem::TableStar(qual)
                if qual == &consumer_qual
                    || (!consumer_unaliased_name.is_empty() && qual == consumer_unaliased_name) =>
            {
                for (name, mapped) in col_map {
                    new_select.push(SelectItem::Expr {
                        expr: mapped.clone(),
                        alias: Some(name.clone()),
                    });
                }
            }
            SelectItem::TableStar(other) => {
                new_select.push(SelectItem::TableStar(other.clone()));
            }
            SelectItem::Expr { expr, alias } => {
                let orig_col_name = alias
                    .is_none()
                    .then(|| match expr {
                        Expr::Col(c) => Some(c.name.clone()),
                        _ => None,
                    })
                    .flatten();
                let new_expr = substitute_cte_expr(
                    expr,
                    &consumer_qual,
                    consumer_unaliased_name,
                    &lookup_map,
                    None,
                    false,
                );
                let effective_alias = if alias.is_some() {
                    alias.clone()
                } else if let Some(orig) = orig_col_name {
                    let preserves_name = matches!(&new_expr, Expr::Col(c) if c.name == orig);
                    if preserves_name { None } else { Some(orig) }
                } else {
                    None
                };
                new_select.push(SelectItem::Expr {
                    expr: new_expr,
                    alias: effective_alias,
                });
            }
            SelectItem::Nested(_) => return false,
        }
    }
    consumer.select = new_select;

    if let Some(f) = &consumer.filter {
        let sub_f = substitute_cte_expr(
            f,
            &consumer_qual,
            consumer_unaliased_name,
            &lookup_map,
            None,
            false,
        );
        consumer.filter = Some(match &cte_query.filter {
            Some(cf) => Expr::Binary {
                left: Box::new(cf.clone()),
                op: BinOp::And,
                right: Box::new(sub_f),
            },
            None => sub_f,
        });
    } else if let Some(cf) = &cte_query.filter {
        consumer.filter = Some(cf.clone());
    }

    for g in &mut consumer.group_by {
        *g = substitute_cte_expr(
            g,
            &consumer_qual,
            consumer_unaliased_name,
            &lookup_map,
            None,
            false,
        );
    }
    if let Some(h) = &mut consumer.having {
        *h = substitute_cte_expr(
            h,
            &consumer_qual,
            consumer_unaliased_name,
            &lookup_map,
            None,
            false,
        );
    }
    for o in &mut consumer.order_by {
        o.expr = substitute_cte_expr(
            &o.expr,
            &consumer_qual,
            consumer_unaliased_name,
            &lookup_map,
            Some(&order_shadowed),
            false,
        );
    }
    if consumer.order_by.is_empty() && !cte_query.order_by.is_empty() {
        consumer.order_by.clone_from(&cte_query.order_by);
    }
    if let Some(le) = &mut consumer.limit_expr {
        *le = substitute_cte_expr(
            le,
            &consumer_qual,
            consumer_unaliased_name,
            &lookup_map,
            None,
            false,
        );
    }
    if let Some(oe) = &mut consumer.offset_expr {
        *oe = substitute_cte_expr(
            oe,
            &consumer_qual,
            consumer_unaliased_name,
            &lookup_map,
            None,
            false,
        );
    }
    for j in &mut consumer.joins {
        j.on = substitute_cte_expr(
            &j.on,
            &consumer_qual,
            consumer_unaliased_name,
            &lookup_map,
            None,
            false,
        );
    }

    consumer.table.clone_from(&cte_query.table);
    consumer.alias.clone_from(&cte_query.alias);
    consumer.index_hint.clone_from(&cte_query.index_hint);
    consumer.allow_scan |= cte_query.allow_scan;
    if !cte_query.joins.is_empty() {
        let mut combined_joins = cte_query.joins.clone();
        combined_joins.append(&mut consumer.joins);
        consumer.joins = combined_joins;
    }
    true
}

fn consumer_has_unqualified_col_in_map(q: &GetQuery, col_map: &[(String, Expr)]) -> bool {
    let check_expr = |e: &Expr| expr_has_unqualified_in_map(e, col_map);
    q.filter.as_ref().is_some_and(check_expr)
        || q.having.as_ref().is_some_and(check_expr)
        || q.group_by.iter().any(check_expr)
        || q.order_by.iter().any(|o| check_expr(&o.expr))
        || q.joins.iter().any(|j| check_expr(&j.on))
        || q.select.iter().any(|item| match item {
            SelectItem::Expr { expr, .. } => check_expr(expr),
            _ => false,
        })
}

fn expr_has_unqualified_in_map(expr: &Expr, col_map: &[(String, Expr)]) -> bool {
    match expr {
        Expr::Col(c) => c.qualifier.is_none() && col_map.iter().any(|(k, _)| k == &c.name),
        Expr::Not(e) | Expr::IsNull { expr: e, .. } | Expr::Collate { expr: e, .. } => {
            expr_has_unqualified_in_map(e, col_map)
        }
        Expr::Binary { left, right, .. } => {
            expr_has_unqualified_in_map(left, col_map)
                || expr_has_unqualified_in_map(right, col_map)
        }
        Expr::InList { expr, list, .. } => {
            expr_has_unqualified_in_map(expr, col_map)
                || list.iter().any(|e| expr_has_unqualified_in_map(e, col_map))
        }
        Expr::FuncCall { args, .. } => args.iter().any(|a| expr_has_unqualified_in_map(a, col_map)),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject
                .as_deref()
                .is_some_and(|s| expr_has_unqualified_in_map(s, col_map))
                || branches.iter().any(|(c, v)| {
                    expr_has_unqualified_in_map(c, col_map)
                        || expr_has_unqualified_in_map(v, col_map)
                })
                || else_expr
                    .as_deref()
                    .is_some_and(|e| expr_has_unqualified_in_map(e, col_map))
        }
        Expr::FilteredAgg { agg, filter } => {
            expr_has_unqualified_in_map(agg, col_map)
                || expr_has_unqualified_in_map(filter, col_map)
        }
        _ => false,
    }
}

const MAX_INLINED_AST_NODES: usize = 8_192;
const MAX_INLINED_AST_DEPTH: usize = 64;
const MAX_INLINED_JOINS: usize = 16;

fn expr_ast_stats_capped(root: &Expr, cap_nodes: usize, cap_depth: usize) -> (usize, usize) {
    let mut stack = vec![(root, 1usize)];
    let mut nodes = 0usize;
    let mut max_depth = 0usize;
    while let Some((e, d)) = stack.pop() {
        nodes += 1;
        if d > max_depth {
            max_depth = d;
        }
        if nodes > cap_nodes || max_depth > cap_depth {
            return (nodes, max_depth);
        }
        match e {
            Expr::Not(inner)
            | Expr::IsNull { expr: inner, .. }
            | Expr::Collate { expr: inner, .. } => {
                stack.push((inner, d + 1));
            }
            Expr::Binary { left, right, .. } => {
                stack.push((left, d + 1));
                stack.push((right, d + 1));
            }
            Expr::InList { expr, list, .. } => {
                stack.push((expr, d + 1));
                for item in list {
                    stack.push((item, d + 1));
                }
            }
            Expr::FuncCall { args, .. } => {
                for a in args {
                    stack.push((a, d + 1));
                }
            }
            Expr::Case {
                subject,
                branches,
                else_expr,
            } => {
                if let Some(s) = subject {
                    stack.push((s, d + 1));
                }
                for (w, t) in branches {
                    stack.push((w, d + 1));
                    stack.push((t, d + 1));
                }
                if let Some(el) = else_expr {
                    stack.push((el, d + 1));
                }
            }
            Expr::Window { func, over } => {
                stack.push((func, d + 1));
                for p in &over.partition_by {
                    stack.push((p, d + 1));
                }
                for o in &over.order_by {
                    stack.push((&o.expr, d + 1));
                }
            }
            Expr::GroupConcat(gc) => {
                for ge in gc.expressions() {
                    stack.push((ge, d + 1));
                }
            }
            Expr::OrderedAgg(oa) => {
                for ge in oa.expressions() {
                    stack.push((ge, d + 1));
                }
            }
            Expr::FilteredAgg { agg, filter } => {
                stack.push((agg, d + 1));
                stack.push((filter, d + 1));
            }
            _ => {}
        }
    }
    (nodes, max_depth)
}

fn check_substituted_expr_budget(
    root: &Expr,
    consumer_qual: &str,
    consumer_unaliased: &str,
    col_stats: &HashMap<&str, (usize, usize)>,
    in_subquery: bool,
    total_nodes: &mut usize,
) -> bool {
    let mut stack = vec![(root, 1usize)];
    while let Some((e, d)) = stack.pop() {
        if d > MAX_INLINED_AST_DEPTH || *total_nodes > MAX_INLINED_AST_NODES {
            return false;
        }
        match e {
            Expr::Col(c) => {
                let matches_consumer = match c.qualifier.as_deref() {
                    Some(q) => {
                        q == consumer_qual
                            || (!consumer_unaliased.is_empty() && q == consumer_unaliased)
                    }
                    None => !in_subquery,
                };
                if matches_consumer && let Some(&(cn, cd)) = col_stats.get(c.name.as_str()) {
                    *total_nodes = total_nodes.saturating_add(cn);
                    if *total_nodes > MAX_INLINED_AST_NODES
                        || d.saturating_add(cd) > MAX_INLINED_AST_DEPTH
                    {
                        return false;
                    }
                } else {
                    *total_nodes = total_nodes.saturating_add(1);
                }
            }
            Expr::Not(inner)
            | Expr::IsNull { expr: inner, .. }
            | Expr::Collate { expr: inner, .. } => {
                *total_nodes = total_nodes.saturating_add(1);
                stack.push((inner, d + 1));
            }
            Expr::Binary { left, right, .. } => {
                *total_nodes = total_nodes.saturating_add(1);
                stack.push((left, d + 1));
                stack.push((right, d + 1));
            }
            Expr::InList { expr, list, .. } => {
                *total_nodes = total_nodes.saturating_add(1);
                stack.push((expr, d + 1));
                for item in list {
                    stack.push((item, d + 1));
                }
            }
            Expr::FuncCall { args, .. } => {
                *total_nodes = total_nodes.saturating_add(1);
                for a in args {
                    stack.push((a, d + 1));
                }
            }
            Expr::Case {
                subject,
                branches,
                else_expr,
            } => {
                *total_nodes = total_nodes.saturating_add(1);
                if let Some(s) = subject {
                    stack.push((s, d + 1));
                }
                for (w, t) in branches {
                    stack.push((w, d + 1));
                    stack.push((t, d + 1));
                }
                if let Some(el) = else_expr {
                    stack.push((el, d + 1));
                }
            }
            Expr::Window { func, over } => {
                *total_nodes = total_nodes.saturating_add(1);
                stack.push((func, d + 1));
                for p in &over.partition_by {
                    stack.push((p, d + 1));
                }
                for o in &over.order_by {
                    stack.push((&o.expr, d + 1));
                }
            }
            Expr::GroupConcat(gc) => {
                *total_nodes = total_nodes.saturating_add(1);
                for ge in gc.expressions() {
                    stack.push((ge, d + 1));
                }
            }
            Expr::OrderedAgg(oa) => {
                *total_nodes = total_nodes.saturating_add(1);
                for ge in oa.expressions() {
                    stack.push((ge, d + 1));
                }
            }
            Expr::FilteredAgg { agg, filter } => {
                *total_nodes = total_nodes.saturating_add(1);
                stack.push((agg, d + 1));
                stack.push((filter, d + 1));
            }
            _ => {
                *total_nodes = total_nodes.saturating_add(1);
            }
        }
    }
    *total_nodes <= MAX_INLINED_AST_NODES
}

fn can_inline_within_ast_budget(
    consumer: &GetQuery,
    cte_query: &GetQuery,
    consumer_qual: &str,
    consumer_unaliased: &str,
    col_map: &[(String, Expr)],
    in_subquery: bool,
) -> bool {
    let mut col_stats: HashMap<&str, (usize, usize)> = HashMap::with_capacity(col_map.len());
    for (k, v) in col_map {
        let stats = expr_ast_stats_capped(v, MAX_INLINED_AST_NODES, MAX_INLINED_AST_DEPTH);
        if stats.0 > MAX_INLINED_AST_NODES || stats.1 > MAX_INLINED_AST_DEPTH {
            return false;
        }
        col_stats.insert(k.as_str(), stats);
    }
    let mut total_nodes = 0usize;
    if let Some(cf) = &cte_query.filter {
        let (fnodes, fdepth) =
            expr_ast_stats_capped(cf, MAX_INLINED_AST_NODES, MAX_INLINED_AST_DEPTH);
        if fnodes > MAX_INLINED_AST_NODES || fdepth + 1 > MAX_INLINED_AST_DEPTH {
            return false;
        }
        total_nodes = total_nodes.saturating_add(fnodes);
    }
    for item in &consumer.select {
        if let SelectItem::Expr { expr, .. } = item
            && !check_substituted_expr_budget(
                expr,
                consumer_qual,
                consumer_unaliased,
                &col_stats,
                in_subquery,
                &mut total_nodes,
            )
        {
            return false;
        }
    }
    for opt_e in [
        consumer.filter.as_ref(),
        consumer.having.as_ref(),
        consumer.limit_expr.as_ref(),
        consumer.offset_expr.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if !check_substituted_expr_budget(
            opt_e,
            consumer_qual,
            consumer_unaliased,
            &col_stats,
            in_subquery,
            &mut total_nodes,
        ) {
            return false;
        }
    }
    for g in &consumer.group_by {
        if !check_substituted_expr_budget(
            g,
            consumer_qual,
            consumer_unaliased,
            &col_stats,
            in_subquery,
            &mut total_nodes,
        ) {
            return false;
        }
    }
    for o in &consumer.order_by {
        if !check_substituted_expr_budget(
            &o.expr,
            consumer_qual,
            consumer_unaliased,
            &col_stats,
            in_subquery,
            &mut total_nodes,
        ) {
            return false;
        }
    }
    for j in &consumer.joins {
        if !check_substituted_expr_budget(
            &j.on,
            consumer_qual,
            consumer_unaliased,
            &col_stats,
            in_subquery,
            &mut total_nodes,
        ) {
            return false;
        }
    }
    total_nodes <= MAX_INLINED_AST_NODES
}

#[allow(clippy::too_many_lines)]
fn substitute_cte_expr(
    expr: &Expr,
    consumer_qual: &str,
    consumer_unaliased: &str,
    col_map: &HashMap<&str, &Expr>,
    shadowed_unqual: Option<&HashSet<String>>,
    in_subquery: bool,
) -> Expr {
    match expr {
        Expr::Col(c) => {
            let matches_consumer = match c.qualifier.as_deref() {
                Some(q) => {
                    q == consumer_qual
                        || (!consumer_unaliased.is_empty() && q == consumer_unaliased)
                }
                None => !in_subquery && shadowed_unqual.is_none_or(|s| !s.contains(&c.name)),
            };
            if matches_consumer && let Some(&replacement) = col_map.get(c.name.as_str()) {
                return replacement.clone();
            }
            expr.clone()
        }
        Expr::Not(inner) => Expr::Not(Box::new(substitute_cte_expr(
            inner,
            consumer_qual,
            consumer_unaliased,
            col_map,
            shadowed_unqual,
            in_subquery,
        ))),
        Expr::IsNull {
            expr: inner,
            negated,
        } => Expr::IsNull {
            expr: Box::new(substitute_cte_expr(
                inner,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            )),
            negated: *negated,
        },
        Expr::Collate {
            expr: inner,
            nocase,
        } => Expr::Collate {
            expr: Box::new(substitute_cte_expr(
                inner,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            )),
            nocase: *nocase,
        },
        Expr::Binary { left, op, right } => Expr::Binary {
            left: Box::new(substitute_cte_expr(
                left,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            )),
            op: *op,
            right: Box::new(substitute_cte_expr(
                right,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            )),
        },
        Expr::InList {
            expr: lhs,
            list,
            negated,
        } => Expr::InList {
            expr: Box::new(substitute_cte_expr(
                lhs,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            )),
            list: list
                .iter()
                .map(|item| {
                    substitute_cte_expr(
                        item,
                        consumer_qual,
                        consumer_unaliased,
                        col_map,
                        shadowed_unqual,
                        in_subquery,
                    )
                })
                .collect(),
            negated: *negated,
        },
        Expr::FuncCall {
            name,
            distinct,
            args,
        } => Expr::FuncCall {
            name: name.clone(),
            distinct: *distinct,
            args: args
                .iter()
                .map(|a| {
                    substitute_cte_expr(
                        a,
                        consumer_qual,
                        consumer_unaliased,
                        col_map,
                        shadowed_unqual,
                        in_subquery,
                    )
                })
                .collect(),
        },
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => Expr::Case {
            subject: subject.as_deref().map(|s| {
                Box::new(substitute_cte_expr(
                    s,
                    consumer_qual,
                    consumer_unaliased,
                    col_map,
                    shadowed_unqual,
                    in_subquery,
                ))
            }),
            branches: branches
                .iter()
                .map(|(c, v)| {
                    (
                        substitute_cte_expr(
                            c,
                            consumer_qual,
                            consumer_unaliased,
                            col_map,
                            shadowed_unqual,
                            in_subquery,
                        ),
                        substitute_cte_expr(
                            v,
                            consumer_qual,
                            consumer_unaliased,
                            col_map,
                            shadowed_unqual,
                            in_subquery,
                        ),
                    )
                })
                .collect(),
            else_expr: else_expr.as_deref().map(|e| {
                Box::new(substitute_cte_expr(
                    e,
                    consumer_qual,
                    consumer_unaliased,
                    col_map,
                    shadowed_unqual,
                    in_subquery,
                ))
            }),
        },
        Expr::GroupConcat(gc) => Expr::GroupConcat(Box::new(hpql_lang::ast::GroupConcat {
            distinct: gc.distinct,
            value: substitute_cte_expr(
                &gc.value,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            ),
            order_by: gc
                .order_by
                .iter()
                .map(|o| OrderItem {
                    expr: substitute_cte_expr(
                        &o.expr,
                        consumer_qual,
                        consumer_unaliased,
                        col_map,
                        shadowed_unqual,
                        in_subquery,
                    ),
                    order: o.order,
                    nulls: o.nulls,
                })
                .collect(),
            separator: substitute_cte_expr(
                &gc.separator,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            ),
        })),
        Expr::OrderedAgg(oa) => Expr::OrderedAgg(Box::new(hpql_lang::ast::OrderedAgg {
            name: oa.name.clone(),
            distinct: oa.distinct,
            args: oa
                .args
                .iter()
                .map(|a| {
                    substitute_cte_expr(
                        a,
                        consumer_qual,
                        consumer_unaliased,
                        col_map,
                        shadowed_unqual,
                        in_subquery,
                    )
                })
                .collect(),
            order_by: oa
                .order_by
                .iter()
                .map(|o| OrderItem {
                    expr: substitute_cte_expr(
                        &o.expr,
                        consumer_qual,
                        consumer_unaliased,
                        col_map,
                        shadowed_unqual,
                        in_subquery,
                    ),
                    order: o.order,
                    nulls: o.nulls,
                })
                .collect(),
        })),
        Expr::FilteredAgg { agg, filter } => Expr::FilteredAgg {
            agg: Box::new(substitute_cte_expr(
                agg,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            )),
            filter: Box::new(substitute_cte_expr(
                filter,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            )),
        },
        Expr::Window { func, over } => Expr::Window {
            func: Box::new(substitute_cte_expr(
                func,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            )),
            over: hpql_lang::ast::WindowSpec {
                partition_by: over
                    .partition_by
                    .iter()
                    .map(|p| {
                        substitute_cte_expr(
                            p,
                            consumer_qual,
                            consumer_unaliased,
                            col_map,
                            shadowed_unqual,
                            in_subquery,
                        )
                    })
                    .collect(),
                order_by: over
                    .order_by
                    .iter()
                    .map(|o| OrderItem {
                        expr: substitute_cte_expr(
                            &o.expr,
                            consumer_qual,
                            consumer_unaliased,
                            col_map,
                            shadowed_unqual,
                            in_subquery,
                        ),
                        order: o.order,
                        nulls: o.nulls,
                    })
                    .collect(),
                frame: over.frame,
            },
        },
        Expr::ScalarSubquery(sub) => Expr::ScalarSubquery(Box::new(substitute_cte_in_subquery(
            sub,
            consumer_qual,
            consumer_unaliased,
            col_map,
        ))),
        Expr::ExistsSubquery { subquery, negated } => Expr::ExistsSubquery {
            subquery: Box::new(substitute_cte_in_subquery(
                subquery,
                consumer_qual,
                consumer_unaliased,
                col_map,
            )),
            negated: *negated,
        },
        Expr::InSubquery {
            expr: lhs,
            subquery,
            negated,
        } => Expr::InSubquery {
            expr: Box::new(substitute_cte_expr(
                lhs,
                consumer_qual,
                consumer_unaliased,
                col_map,
                shadowed_unqual,
                in_subquery,
            )),
            subquery: Box::new(substitute_cte_in_subquery(
                subquery,
                consumer_qual,
                consumer_unaliased,
                col_map,
            )),
            negated: *negated,
        },
        Expr::TupleCmpSubquery { lhs, op, subquery } => Expr::TupleCmpSubquery {
            lhs: lhs
                .iter()
                .map(|e| {
                    substitute_cte_expr(
                        e,
                        consumer_qual,
                        consumer_unaliased,
                        col_map,
                        shadowed_unqual,
                        in_subquery,
                    )
                })
                .collect(),
            op: *op,
            subquery: Box::new(substitute_cte_in_subquery(
                subquery,
                consumer_qual,
                consumer_unaliased,
                col_map,
            )),
        },
        Expr::TupleInSubquery {
            lhs,
            subquery,
            negated,
        } => Expr::TupleInSubquery {
            lhs: lhs
                .iter()
                .map(|e| {
                    substitute_cte_expr(
                        e,
                        consumer_qual,
                        consumer_unaliased,
                        col_map,
                        shadowed_unqual,
                        in_subquery,
                    )
                })
                .collect(),
            subquery: Box::new(substitute_cte_in_subquery(
                subquery,
                consumer_qual,
                consumer_unaliased,
                col_map,
            )),
            negated: *negated,
        },
        _ => expr.clone(),
    }
}

fn substitute_cte_in_subquery(
    sub: &GetQuery,
    consumer_qual: &str,
    consumer_unaliased: &str,
    col_map: &HashMap<&str, &Expr>,
) -> GetQuery {
    let sub_quals = collect_query_qualifiers(sub);
    if sub_quals.iter().any(|sq| {
        sq == consumer_qual || (!consumer_unaliased.is_empty() && sq == consumer_unaliased)
    }) {
        return sub.clone();
    }
    let mut out = sub.clone();
    if let Some(f) = &mut out.filter {
        *f = substitute_cte_expr(f, consumer_qual, consumer_unaliased, col_map, None, true);
    }
    if let Some(h) = &mut out.having {
        *h = substitute_cte_expr(h, consumer_qual, consumer_unaliased, col_map, None, true);
    }
    for g in &mut out.group_by {
        *g = substitute_cte_expr(g, consumer_qual, consumer_unaliased, col_map, None, true);
    }
    for o in &mut out.order_by {
        o.expr = substitute_cte_expr(
            &o.expr,
            consumer_qual,
            consumer_unaliased,
            col_map,
            None,
            true,
        );
    }
    for j in &mut out.joins {
        j.on = substitute_cte_expr(
            &j.on,
            consumer_qual,
            consumer_unaliased,
            col_map,
            None,
            true,
        );
    }
    for item in &mut out.select {
        if let SelectItem::Expr { expr, .. } = item {
            *expr =
                substitute_cte_expr(expr, consumer_qual, consumer_unaliased, col_map, None, true);
        }
    }
    out
}

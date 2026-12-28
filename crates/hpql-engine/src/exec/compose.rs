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
    pub(super) rows: Vec<Row>,
}

impl MaterializedCte {
    pub(super) fn new(columns: Vec<String>, rows: Vec<Row>) -> Self {
        let visible_cols = columns.len();
        Self {
            columns,
            visible_cols,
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
            branches,
            else_expr,
        } => {
            branches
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
            branches,
            else_expr,
        } => {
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
            1_u8.hash(state);
            u8::from(*b).hash(state);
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
            let f = if *mantissa == 0 {
                0.0
            } else {
                format!("{mantissa}e-{scale}").parse::<f64>().unwrap_or(0.0)
            };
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
                let f = if *mantissa == 0 {
                    0.0
                } else {
                    format!("{mantissa}e-{scale}").parse::<f64>().unwrap_or(0.0)
                };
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
            while j < entries.len() && order_keys_equal(&entries[j].1, &entries[i].1) {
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
                for (row_idx, _) in entries {
                    computed.push((*row_idx, best.clone()));
                }
            }
            (WindowFrameBound::CurrentRow, WindowFrameBound::UnboundedFollowing) => {
                let mut acc = RunningExtremum::new(is_max);
                let mut suffix = Vec::with_capacity(entries.len());
                for (row_idx, _) in entries.iter().rev() {
                    let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                    acc.add(&v);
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
                    let mut acc = RunningExtremum::new(is_max);
                    if let Some(range) = resolve_rows_frame(pos, entries.len(), frame) {
                        for val in &vals[range] {
                            charge(0, 1)?;
                            acc.add(val);
                        }
                    }
                    computed.push((*row_idx, acc.to_value()));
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
        for (row_idx, _) in entries {
            computed.push((*row_idx, best.clone()));
        }
    } else {
        let mut acc = RunningExtremum::new(is_max);
        let mut i = 0usize;
        while i < entries.len() {
            let mut j = i + 1;
            while j < entries.len() && order_keys_equal(&entries[j].1, &entries[i].1) {
                j += 1;
            }
            for (row_idx, _) in &entries[i..j] {
                let v = eval_expr(arg, Some(&rows[*row_idx]), params)?;
                acc.add(&v);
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

fn order_keys_equal(a: &[Value], b: &[Value]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| match (x, y) {
            (Value::Null, Value::Null) => true,
            (Value::Null, _) | (_, Value::Null) => false,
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
        let mut partitions: HashMap<PartitionKey, Vec<usize>> = HashMap::new();
        for (row_idx, row) in rows.iter().enumerate() {
            let mut pkey = Vec::with_capacity(plan.over.partition_by.len());
            let mut key_bytes = 64usize;
            for expr in &plan.over.partition_by {
                let v = eval_expr(expr, Some(row), params)?;
                key_bytes += heap_bytes(&v) + 24;
                pkey.push(v);
            }
            charge(key_bytes, 1)?;
            partitions
                .entry(PartitionKey(pkey))
                .or_default()
                .push(row_idx);
        }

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
        for (_pkey, indices) in partitions {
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
                            && !order_keys_equal(okeys, &entries[pos - 1].1)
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
                            && !order_keys_equal(okeys, &entries[pos - 1].1)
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
                                && order_keys_equal(&entries[j].1, &entries[i].1)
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
                                && order_keys_equal(&entries[j].1, &entries[i].1)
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
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, r)| expr_references_table(c, name) || expr_references_table(r, name))
                || else_expr
                    .as_deref()
                    .is_some_and(|e| expr_references_table(e, name))
        }
        Expr::GroupConcat(gc) => gc.expressions().any(|e| expr_references_table(e, name)),
        _ => false,
    }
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
        || q.select.iter().any(|item| match item {
            SelectItem::Expr { expr, .. } => expr_references_table(expr, name),
            SelectItem::Nested(n) => {
                n.filter
                    .as_ref()
                    .is_some_and(|e| expr_references_table(e, name))
                    || n.order_by
                        .iter()
                        .any(|o| expr_references_table(&o.expr, name))
            }
            _ => false,
        })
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
                for row in &rows {
                    charge_row_values(row)?;
                }
                local.insert(
                    cte.name.clone(),
                    Arc::new(MaterializedCte::new(columns, rows)),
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
                Arc::new(MaterializedCte::new(columns, all_rows)),
            );
        }
        Ok(local)
    }

    /// Executes `GET ... UNION [ALL] GET ... [ORDER BY ...] [LIMIT ...] [OFFSET ...]`.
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
                "UNION branch did not return rows".into(),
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
                    "UNION branch did not return rows".into(),
                ));
            };
            if branch_cols.len() != columns.len() {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: format!(
                        "UNION branch column count mismatch: expected {}, got {}",
                        columns.len(),
                        branch_cols.len()
                    ),
                });
            }
            for row in branch_rows {
                charge_row_values(&row)?;
                rows.push(row);
            }
            if branch.op == SetOpKind::Union {
                deduplicate(&mut rows, None)?;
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
        let need_table_qual = !q.joins.is_empty()
            || q.filter.as_ref().is_some_and(expr_has_subquery)
            || q.select.iter().any(
                |item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
            )
            || outer_row.is_some()
            || q.alias.is_some();
        if need_table_qual {
            qualify_base_rows(&mut rows, &q.table, q.alias.as_deref(), outer_row)?;
        }

        let mut joined_schemas = Vec::with_capacity(q.joins.len());
        for join in &q.joins {
            let prefix = join.alias.as_deref().unwrap_or(&join.table);
            let right_table_match = if join.alias.is_some() {
                ""
            } else {
                &join.table
            };
            let equality = super::extract_equijoin_cols(&join.on, prefix, right_table_match);
            let (next_rows, schema) =
                self.apply_join(session, &rows, join, params, equality, allow_scan, ctes)?;
            rows = next_rows;
            joined_schemas.push(schema);
        }

        if let Some(filter) = &q.filter {
            let mut sub_cache = super::subquery::SubqueryCache::default();
            let mut kept = 0;
            for i in 0..rows.len() {
                if self.eval_filter_no_table(
                    session,
                    filter,
                    &rows[i],
                    params,
                    allow_scan,
                    Some(&mut sub_cache),
                    ctes,
                )? {
                    if i != kept {
                        rows.swap(kept, i);
                    }
                    kept += 1;
                }
            }
            rows.truncate(kept);
        }

        if !q.group_by.is_empty() || has_aggregates(&q.select) {
            return self.exec_grouped(session, &rows, q, params, allow_scan, ctes);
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

        let mut projected = Vec::with_capacity(rows.len());
        let mut sub_cache = super::subquery::SubqueryCache::default();
        for row in &rows {
            charge(row_bytes(row), out_cols.len().max(1))?;
            let mut vals = Vec::with_capacity(out_cols.len());
            for item in &effective_select {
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
                        let val = if expr_has_subquery(expr) {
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
            let mut sub_cache = super::subquery::SubqueryCache::default();
            let mut keyed: Vec<(Vec<Value>, Row)> = Vec::with_capacity(rows.len());
            for row in std::mem::take(rows) {
                let mut map = RowMap::new();
                for (c, v) in columns.iter().zip(&row.values) {
                    map.insert(c.clone(), v.clone());
                }
                let mut keys = Vec::with_capacity(order_by.len());
                let mut key_bytes = 48usize;
                for item in order_by {
                    let v = if super::expr_has_subquery(&item.expr) {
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
}

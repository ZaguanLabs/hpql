//! Zero-`RowMap`, selective-column positional fast-path executor & pre-compiled `GET` plans.
//!
//! Combines offset-indexed row decoding (`ROW_CODEC_INDEXED = 0x04`), zero-copy borrowed
//! storage lookups (`ReadView::get_with`), and pre-compiled query plans (`CompiledGet`)
//! to achieve sub-microsecond point lookups and low-microsecond index scans.

use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::Arc;

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, SortOrder, TableDef, Value};
use hpql_lang::ast::{BinOp, Expr, GetQuery, SelectItem};
use hpql_storage::{ReadView, RowRangeScan, RowScan};

use super::row_codec::{IndexedRowView, decode_selected_columns};
use super::{
    AccessPlan, Engine, Params, QueryResult, Session, compare_values, decode_index_component,
    decode_key_value_typed, decode_positional_for_table, encode_index_component, encode_key_value,
    eval_binary_values, eval_expr, expr_has_subquery, format_cursor_value, has_aggregates,
    is_decodable_index_type, is_truthy, qualifier_matches_table, scan, values_equal,
};

/// Parameter lookup abstraction avoiding `HashMap` allocation on hot embedded queries.
pub trait ParamLookup {
    fn get_param(&self, name: &str) -> Option<&Value>;
}

impl ParamLookup for Params {
    #[inline]
    fn get_param(&self, name: &str) -> Option<&Value> {
        self.get(name)
    }
}

impl ParamLookup for [(&str, Value)] {
    #[inline]
    fn get_param(&self, name: &str) -> Option<&Value> {
        self.iter().find(|(k, _)| *k == name).map(|(_, v)| v)
    }
}

impl ParamLookup for [(&str, &Value)] {
    #[inline]
    fn get_param(&self, name: &str) -> Option<&Value> {
        self.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
    }
}

pub(crate) enum PosPred {
    Bin {
        col: usize,
        op: BinOp,
        rhs: Value,
    },
    IsNull {
        col: usize,
        negated: bool,
    },
    InList {
        col: usize,
        negated: bool,
        values: Vec<Value>,
    },
}

impl PosPred {
    #[inline]
    fn eval_value(&self, lhs: &Value) -> Result<bool, HpqlError> {
        match self {
            Self::Bin { op, rhs, .. } => {
                let out = eval_binary_values(lhs, *op, rhs)?;
                Ok(is_truthy(&out))
            }
            Self::IsNull { negated, .. } => {
                let is_null = matches!(lhs, Value::Null);
                Ok(if *negated { !is_null } else { is_null })
            }
            Self::InList {
                negated, values, ..
            } => {
                if matches!(lhs, Value::Null) {
                    return Ok(false);
                }
                let mut saw_null = false;
                for item in values {
                    if matches!(item, Value::Null) {
                        saw_null = true;
                        continue;
                    }
                    if values_equal(lhs, item) {
                        return Ok(!*negated);
                    }
                }
                if *negated { Ok(!saw_null) } else { Ok(false) }
            }
        }
    }

    #[inline]
    pub(crate) fn col(&self) -> usize {
        match self {
            Self::Bin { col, .. } | Self::IsNull { col, .. } | Self::InList { col, .. } => *col,
        }
    }

    #[inline]
    fn eval_slice(&self, row: &[Value]) -> Result<bool, HpqlError> {
        let lhs = row.get(self.col()).unwrap_or(&Value::Null);
        self.eval_value(lhs)
    }

    #[inline]
    fn eval_indexed(&self, view: &IndexedRowView<'_>) -> Result<bool, HpqlError> {
        let lhs = view.decode_col(self.col())?;
        self.eval_value(&lhs)
    }
}

#[derive(Debug, Clone)]
enum ConstOrParam {
    Const(Value),
    Param(String),
}

impl ConstOrParam {
    #[inline]
    fn resolve<'a>(
        &'a self,
        params: &'a (impl ParamLookup + ?Sized),
    ) -> Result<&'a Value, HpqlError> {
        match self {
            Self::Const(v) => Ok(v),
            Self::Param(name) => params.get_param(name).ok_or_else(|| HpqlError::Syntax {
                offset: 0,
                message: format!("missing parameter `${name}`"),
            }),
        }
    }
}

#[derive(Debug, Clone)]
enum PredTemplate {
    Bin {
        col: usize,
        op: BinOp,
        rhs: ConstOrParam,
    },
    IsNull {
        col: usize,
        negated: bool,
    },
    InList {
        col: usize,
        negated: bool,
        values: Vec<ConstOrParam>,
    },
}

impl PredTemplate {
    fn eval_indexed(
        &self,
        view: &IndexedRowView<'_>,
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<bool, HpqlError> {
        match self {
            Self::Bin { col, op, rhs } => {
                let lhs = view.decode_col(*col)?;
                let r = rhs.resolve(params)?;
                Ok(is_truthy(&eval_binary_values(&lhs, *op, r)?))
            }
            Self::IsNull { col, negated } => {
                let is_null = matches!(view.decode_col(*col)?, Value::Null);
                Ok(if *negated { !is_null } else { is_null })
            }
            Self::InList {
                col,
                negated,
                values,
            } => {
                let lhs = view.decode_col(*col)?;
                if matches!(lhs, Value::Null) {
                    return Ok(false);
                }
                let mut saw_null = false;
                for item in values {
                    let v = item.resolve(params)?;
                    if matches!(v, Value::Null) {
                        saw_null = true;
                        continue;
                    }
                    if values_equal(&lhs, v) {
                        return Ok(!*negated);
                    }
                }
                if *negated { Ok(!saw_null) } else { Ok(false) }
            }
        }
    }

    fn eval_slice(
        &self,
        row: &[Value],
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<bool, HpqlError> {
        match self {
            Self::Bin { col, op, rhs } => {
                let lhs = row.get(*col).unwrap_or(&Value::Null);
                let r = rhs.resolve(params)?;
                Ok(is_truthy(&eval_binary_values(lhs, *op, r)?))
            }
            Self::IsNull { col, negated } => {
                let is_null = matches!(row.get(*col).unwrap_or(&Value::Null), Value::Null);
                Ok(if *negated { !is_null } else { is_null })
            }
            Self::InList {
                col,
                negated,
                values,
            } => {
                let lhs = row.get(*col).unwrap_or(&Value::Null);
                if matches!(lhs, Value::Null) {
                    return Ok(false);
                }
                let mut saw_null = false;
                for item in values {
                    let v = item.resolve(params)?;
                    if matches!(v, Value::Null) {
                        saw_null = true;
                        continue;
                    }
                    if values_equal(lhs, v) {
                        return Ok(!*negated);
                    }
                }
                if *negated { Ok(!saw_null) } else { Ok(false) }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum CoveringSource {
    Pk,
    PrefixParam(usize),
    KeyCol(usize),
    IncludeCol(usize),
}

#[derive(Debug, Clone)]
struct CoveringSpec {
    pk_type: hpql_core::ColumnType,
    /// Leading index key columns (`0..=max_key_col`) to decode from `idx_key` when any
    /// `CoveringSource::KeyCol` is referenced; empty when no key decoding is needed.
    key_cols: Vec<(hpql_core::ColumnType, SortOrder)>,
    proj: Vec<CoveringSource>,
    /// Residual predicates remapped to covering column sources (empty when all preds are covered by prefix/partial).
    residual_preds: Vec<(CoveringSource, PredTemplate)>,
}

impl CoveringSpec {
    #[inline]
    fn decode_key_cols_into(&self, idx_key: &[u8], out: &mut Vec<Value>) -> Result<(), HpqlError> {
        if self.key_cols.is_empty() {
            return Ok(());
        }
        out.clear();
        let mut rest = idx_key;
        for (col_type, order) in &self.key_cols {
            let (val, tail) = decode_index_component(rest, col_type, *order).ok_or_else(|| {
                HpqlError::Storage("corrupt index key component in covering scan".into())
            })?;
            out.push(val);
            rest = tail;
        }
        Ok(())
    }
}

impl CoveringSource {
    #[inline]
    fn resolve(
        &self,
        pk_bytes: &[u8],
        pk_type: &hpql_core::ColumnType,
        iv: Option<&IndexedRowView<'_>>,
        prefix_vals: &[&Value],
        key_vals: &[Value],
    ) -> Result<Value, HpqlError> {
        match self {
            Self::Pk => decode_key_value_typed(pk_bytes, pk_type)
                .ok_or_else(|| HpqlError::Storage("corrupt primary key in covering index".into())),
            Self::PrefixParam(i) => Ok(prefix_vals[*i].clone()),
            Self::KeyCol(i) => Ok(key_vals.get(*i).cloned().unwrap_or(Value::Null)),
            Self::IncludeCol(i) => match iv {
                Some(view) => view.decode_col(*i),
                None => Ok(Value::Null),
            },
        }
    }
}

#[inline]
fn est_col_width(col_type: &hpql_core::ColumnType) -> usize {
    use hpql_core::ColumnType;
    match col_type {
        ColumnType::Bool => 1,
        ColumnType::I16 => 2,
        ColumnType::I32 | ColumnType::U32 | ColumnType::Date => 4,
        ColumnType::I64 | ColumnType::F64 | ColumnType::Timestamp => 8,
        ColumnType::Uuid | ColumnType::Uuid7 | ColumnType::Decimal { .. } => 16,
        ColumnType::Enum(_) => 12,
        ColumnType::Char(n) => usize::from(*n),
        ColumnType::VarBinary(n) => usize::from(*n).min(48),
        ColumnType::Str { max_len: Some(n) } => usize::try_from(*n).unwrap_or(32).min(48),
        ColumnType::MediumText | ColumnType::LongText | ColumnType::Blob | ColumnType::Json => 64,
        ColumnType::VecF32(dims) => usize::try_from(*dims)
            .unwrap_or(64)
            .saturating_mul(4)
            .max(64),
        ColumnType::VecF16(dims) => usize::try_from(*dims)
            .unwrap_or(64)
            .saturating_mul(2)
            .max(64),
        _ => 32,
    }
}

fn build_covering_spec_for_index(
    tbl: &TableDef,
    idx: &hpql_core::IndexDef,
    pk_idx: usize,
    prefix_cols: &[usize],
    proj_indices: &[usize],
    residual_preds: &[PredTemplate],
) -> Option<CoveringSpec> {
    let pk_type = tbl.columns[pk_idx].col_type.clone();
    let pk_decodable = is_decodable_index_type(&pk_type);
    let include_col_indices: Vec<usize> = idx
        .include
        .iter()
        .filter_map(|cname| tbl.columns.iter().position(|c| &c.name == cname))
        .collect();
    let key_col_indices: Vec<(usize, hpql_core::ColumnType, SortOrder)> = idx
        .columns
        .iter()
        .filter_map(|(cname, ord)| {
            let ci = tbl.columns.iter().position(|c| &c.name == cname)?;
            Some((ci, tbl.columns[ci].col_type.clone(), *ord))
        })
        .collect();
    if key_col_indices.len() != idx.columns.len() {
        return None;
    }

    let mut max_key_needed: Option<usize> = None;
    let mut map_col = |col_idx: usize| -> Option<CoveringSource> {
        if let Some(inc_pos) = include_col_indices.iter().position(|&c| c == col_idx) {
            return Some(CoveringSource::IncludeCol(inc_pos));
        }
        if col_idx == pk_idx && pk_decodable {
            return Some(CoveringSource::Pk);
        }
        if let Some(p_pos) = prefix_cols.iter().position(|&c| c == col_idx) {
            return Some(CoveringSource::PrefixParam(p_pos));
        }
        if let Some(k_pos) = key_col_indices.iter().position(|(c, _, _)| *c == col_idx)
            && key_col_indices[..=k_pos]
                .iter()
                .all(|(_, ty, _)| is_decodable_index_type(ty))
        {
            max_key_needed = Some(max_key_needed.map_or(k_pos, |m| m.max(k_pos)));
            return Some(CoveringSource::KeyCol(k_pos));
        }
        None
    };

    let mut cov_proj = Vec::with_capacity(proj_indices.len());
    for &c in proj_indices {
        cov_proj.push(map_col(c)?);
    }
    let mut cov_res = Vec::with_capacity(residual_preds.len());
    for rp in residual_preds {
        let c = match rp {
            PredTemplate::Bin { col, .. }
            | PredTemplate::IsNull { col, .. }
            | PredTemplate::InList { col, .. } => *col,
        };
        cov_res.push((map_col(c)?, rp.clone()));
    }
    let key_cols = match max_key_needed {
        Some(max_k) => key_col_indices[..=max_k]
            .iter()
            .map(|(_, ty, ord)| (ty.clone(), *ord))
            .collect(),
        None => Vec::new(),
    };
    Some(CoveringSpec {
        pk_type,
        key_cols,
        proj: cov_proj,
        residual_preds: cov_res,
    })
}

/// Picks the narrowest non-partial covering index capable of serving a `FullScan` without
/// touching the main data table, preserving any requested `ORDER BY`.
fn select_covering_full_scan_index(
    db: &str,
    tbl: &TableDef,
    q: &GetQuery,
    proj_indices: &[usize],
    preds: &[PredTemplate],
    order: &[(usize, SortOrder)],
    pk_idx: usize,
) -> Option<(String, bool, CoveringSpec)> {
    type CoveringCandidate = ((usize, usize, usize), String, bool, CoveringSpec);
    let table_width: usize = tbl
        .columns
        .iter()
        .map(|c| est_col_width(&c.col_type) + 4)
        .sum();
    let mut best: Option<CoveringCandidate> = None;
    for idx in Engine::all_indexes(tbl) {
        if idx.where_sql.is_some() {
            continue;
        }
        let reverse = if order.is_empty() {
            false
        } else if let Some(dir) = scan::traversal(tbl, &idx.columns, q) {
            dir == SortOrder::Desc
        } else {
            continue;
        };
        let mut idx_width = est_col_width(&tbl.columns[pk_idx].col_type) + 4;
        for (cname, _) in &idx.columns {
            if let Some(c) = tbl.columns.iter().find(|c| &c.name == cname) {
                idx_width += est_col_width(&c.col_type) + 4;
            }
        }
        for cname in &idx.include {
            if let Some(c) = tbl.columns.iter().find(|c| &c.name == cname) {
                idx_width += est_col_width(&c.col_type) + 4;
            }
        }
        if idx_width >= table_width {
            continue;
        }
        let Some(spec) = build_covering_spec_for_index(tbl, &idx, pk_idx, &[], proj_indices, preds)
        else {
            continue;
        };
        let rank = (idx_width, idx.include.len(), idx.columns.len());
        if best.as_ref().is_none_or(|(b_rank, _, _, _)| rank < *b_rank) {
            best = Some((
                rank,
                Engine::idx_table_name(db, &tbl.name, &idx.name),
                reverse,
                spec,
            ));
        }
    }
    best.map(|(_, idx_table, reverse, spec)| (idx_table, reverse, spec))
}

#[derive(Debug, Clone)]
enum CompiledAccess {
    PkLookup {
        key: ConstOrParam,
        pk_type: hpql_core::ColumnType,
        /// Predicates excluding the PK equality itself (when parameter type matches `pk_type`).
        residual_preds: Vec<PredTemplate>,
    },
    PkRangeScan {
        bounds: Vec<(BinOp, ConstOrParam)>,
        ordered_reverse: Option<bool>,
    },
    IndexScan {
        idx_table: String,
        prefix_exprs: Vec<(ConstOrParam, SortOrder, hpql_core::ColumnType, bool)>,
        /// Predicates excluding leading equality prefix columns (when parameter types match).
        residual_preds: Vec<PredTemplate>,
        /// `Some(reverse)` when the index scan order already satisfies `ORDER BY`.
        ordered_reverse: Option<bool>,
        /// `Some(spec)` when the index + `INCLUDE` payload covers every projected & residual column
        /// so execution skips the main data table completely.
        covering: Option<CoveringSpec>,
    },
    IndexRangeScan {
        idx_table: String,
        prefix_exprs: Vec<(ConstOrParam, SortOrder, hpql_core::ColumnType, bool)>,
        range_col: usize,
        range_order: SortOrder,
        bounds: Vec<(BinOp, ConstOrParam)>,
        ordered_reverse: Option<bool>,
    },
    FullScan {
        /// `Some(reverse)` when primary-key (or covering-index) order already satisfies `ORDER BY`.
        ordered_reverse: Option<bool>,
        /// `true` when the query omitted explicit `SCAN` and thus requires `strict_indexes == false`.
        requires_non_strict: bool,
        /// `Some((idx_table, spec))` when a narrower non-partial index covers the full scan.
        covering: Option<(String, CoveringSpec)>,
    },
}

/// Pre-compiled, schema-generation-pinned execution plan for simple single-table `GET` queries.
///
/// Stored inside `hpql_embedded::PreparedStatement` to skip lexing, parsing, planning,
/// table-name formatting, and `HashMap` parameter construction on repeated queries.
#[derive(Debug, Clone)]
pub struct CompiledGet {
    pub(crate) schema_generation: u64,
    database: String,
    table: Arc<TableDef>,
    data_table: String,
    access: CompiledAccess,
    columns: Arc<[String]>,
    proj_indices: Vec<usize>,
    preds: Vec<PredTemplate>,
    order: Vec<(usize, SortOrder)>,
    pk_idx: usize,
    offset: usize,
    limit: Option<usize>,
}

impl CompiledGet {
    /// Returns the logical database name this plan was compiled against.
    #[must_use]
    pub fn database(&self) -> &str {
        &self.database
    }

    /// Returns `true` when this plan executes as a zero-data-table covering index scan.
    #[must_use]
    pub const fn uses_covering_index(&self) -> bool {
        matches!(
            &self.access,
            CompiledAccess::IndexScan {
                covering: Some(_),
                ..
            } | CompiledAccess::FullScan {
                covering: Some(_),
                ..
            }
        )
    }
}

struct ProjectionSpec {
    columns: Vec<String>,
    indices: Vec<usize>,
    unique_cols: bool,
}

impl ProjectionSpec {
    fn project(&self, mut row: Vec<Value>) -> Row {
        let mut out = Vec::with_capacity(self.indices.len());
        if self.unique_cols {
            for &idx in &self.indices {
                let val = row
                    .get_mut(idx)
                    .map_or(Value::Null, |slot| std::mem::replace(slot, Value::Null));
                out.push(val);
            }
        } else {
            for &idx in &self.indices {
                out.push(row.get(idx).cloned().unwrap_or(Value::Null));
            }
        }
        Row { values: out }
    }
}

fn col_pos(tbl: &TableDef, q: &GetQuery, col: &hpql_lang::ast::ColRef) -> Option<usize> {
    if !qualifier_matches_table(col.qualifier.as_deref(), &tbl.name, q.alias.as_deref()) {
        return None;
    }
    tbl.columns.iter().position(|c| c.name == col.name)
}

fn compile_projection(tbl: &TableDef, q: &GetQuery) -> Option<ProjectionSpec> {
    let mut columns = Vec::new();
    let mut indices = Vec::new();
    let mut seen = HashSet::new();
    let mut unique_cols = true;

    for item in &q.select {
        match item {
            SelectItem::Star => {
                for (i, c) in tbl.columns.iter().enumerate() {
                    columns.push(c.name.clone());
                    indices.push(i);
                    if !seen.insert(i) {
                        unique_cols = false;
                    }
                }
            }
            SelectItem::TableStar(qual) => {
                if !qualifier_matches_table(Some(qual.as_str()), &tbl.name, q.alias.as_deref()) {
                    return None;
                }
                for (i, c) in tbl.columns.iter().enumerate() {
                    columns.push(c.name.clone());
                    indices.push(i);
                    if !seen.insert(i) {
                        unique_cols = false;
                    }
                }
            }
            SelectItem::Expr {
                expr: Expr::Col(col),
                alias,
            } => {
                let idx = col_pos(tbl, q, col)?;
                columns.push(alias.clone().unwrap_or_else(|| col.name.clone()));
                indices.push(idx);
                if !seen.insert(idx) {
                    unique_cols = false;
                }
            }
            SelectItem::Expr { .. } | SelectItem::Nested(_) => return None,
        }
    }

    if columns.is_empty() {
        return None;
    }
    Some(ProjectionSpec {
        columns,
        indices,
        unique_cols,
    })
}

fn parse_const_or_param(expr: &Expr) -> Option<ConstOrParam> {
    match expr {
        Expr::Null => Some(ConstOrParam::Const(Value::Null)),
        Expr::Bool(b) => Some(ConstOrParam::Const(Value::Bool(*b))),
        Expr::Int(i) => Some(ConstOrParam::Const(Value::I64(*i))),
        Expr::Float(f) => Some(ConstOrParam::Const(Value::F64(*f))),
        Expr::Str(s) => Some(ConstOrParam::Const(Value::Str(s.clone()))),
        Expr::Param(name) => Some(ConstOrParam::Param(name.clone())),
        _ => None,
    }
}

/// Streaming callback receiving `(column_names, row_values)` during `query_each`.
pub type RowStreamCallback<'a> =
    dyn FnMut(&[String], &[Value]) -> Result<ControlFlow<()>, HpqlError> + 'a;

type TrailingRangeSpec = (usize, SortOrder, Vec<(BinOp, ConstOrParam)>);

#[allow(clippy::too_many_lines)]
fn compile_pred_templates(
    tbl: &TableDef,
    q: &GetQuery,
    expr: &Expr,
    out: &mut Vec<PredTemplate>,
) -> bool {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            compile_pred_templates(tbl, q, left, out) && compile_pred_templates(tbl, q, right, out)
        }
        Expr::Binary { left, op, right }
            if matches!(
                op,
                BinOp::Eq | BinOp::NotEq | BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq
            ) =>
        {
            if let Expr::Col(col) = left.as_ref()
                && let Some(rhs) = parse_const_or_param(right)
            {
                let Some(idx) = col_pos(tbl, q, col) else {
                    return false;
                };
                out.push(PredTemplate::Bin {
                    col: idx,
                    op: *op,
                    rhs,
                });
                return true;
            }
            if let Expr::Col(col) = right.as_ref()
                && let Some(rhs) = parse_const_or_param(left)
            {
                let Some(idx) = col_pos(tbl, q, col) else {
                    return false;
                };
                let flipped = match op {
                    BinOp::Lt => BinOp::Gt,
                    BinOp::LtEq => BinOp::GtEq,
                    BinOp::Gt => BinOp::Lt,
                    BinOp::GtEq => BinOp::LtEq,
                    other => *other,
                };
                out.push(PredTemplate::Bin {
                    col: idx,
                    op: flipped,
                    rhs,
                });
                return true;
            }
            false
        }
        Expr::IsNull { expr, negated } => {
            let Expr::Col(col) = expr.as_ref() else {
                return false;
            };
            let Some(idx) = col_pos(tbl, q, col) else {
                return false;
            };
            out.push(PredTemplate::IsNull {
                col: idx,
                negated: *negated,
            });
            true
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let Expr::Col(col) = expr.as_ref() else {
                return false;
            };
            let Some(idx) = col_pos(tbl, q, col) else {
                return false;
            };
            let mut vals = Vec::with_capacity(list.len());
            for item in list {
                let Some(cp) = parse_const_or_param(item) else {
                    return false;
                };
                vals.push(cp);
            }
            out.push(PredTemplate::InList {
                col: idx,
                negated: *negated,
                values: vals,
            });
            true
        }
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } if name.eq_ignore_ascii_case("between") && args.len() == 3 => {
            let Expr::Col(col) = &args[0] else {
                return false;
            };
            let Some(idx) = col_pos(tbl, q, col) else {
                return false;
            };
            let (Some(lo), Some(hi)) = (
                parse_const_or_param(&args[1]),
                parse_const_or_param(&args[2]),
            ) else {
                return false;
            };
            out.push(PredTemplate::Bin {
                col: idx,
                op: BinOp::GtEq,
                rhs: lo,
            });
            out.push(PredTemplate::Bin {
                col: idx,
                op: BinOp::LtEq,
                rhs: hi,
            });
            true
        }
        _ => false,
    }
}

fn col_pos_unaliased(tbl: &TableDef, col: &hpql_lang::ast::ColRef) -> Option<usize> {
    if !qualifier_matches_table(col.qualifier.as_deref(), &tbl.name, None) {
        return None;
    }
    tbl.columns.iter().position(|c| c.name == col.name)
}

#[allow(clippy::too_many_lines)]
fn compile_delete_templates(tbl: &TableDef, expr: &Expr, out: &mut Vec<PredTemplate>) -> bool {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => compile_delete_templates(tbl, left, out) && compile_delete_templates(tbl, right, out),
        Expr::Binary { left, op, right }
            if matches!(
                op,
                BinOp::Eq | BinOp::NotEq | BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq
            ) =>
        {
            if let Expr::Col(col) = left.as_ref()
                && let Some(idx) = col_pos_unaliased(tbl, col)
                && let Some(cp) = parse_const_or_param(right)
            {
                out.push(PredTemplate::Bin {
                    col: idx,
                    op: *op,
                    rhs: cp,
                });
                return true;
            }
            if let Expr::Col(col) = right.as_ref()
                && let Some(idx) = col_pos_unaliased(tbl, col)
                && let Some(cp) = parse_const_or_param(left)
            {
                let flipped = match op {
                    BinOp::Lt => BinOp::Gt,
                    BinOp::LtEq => BinOp::GtEq,
                    BinOp::Gt => BinOp::Lt,
                    BinOp::GtEq => BinOp::LtEq,
                    other => *other,
                };
                out.push(PredTemplate::Bin {
                    col: idx,
                    op: flipped,
                    rhs: cp,
                });
                return true;
            }
            false
        }
        Expr::IsNull { expr, negated } => {
            let Expr::Col(col) = expr.as_ref() else {
                return false;
            };
            let Some(idx) = col_pos_unaliased(tbl, col) else {
                return false;
            };
            out.push(PredTemplate::IsNull {
                col: idx,
                negated: *negated,
            });
            true
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let Expr::Col(col) = expr.as_ref() else {
                return false;
            };
            let Some(idx) = col_pos_unaliased(tbl, col) else {
                return false;
            };
            let mut vals = Vec::with_capacity(list.len());
            for item in list {
                let Some(cp) = parse_const_or_param(item) else {
                    return false;
                };
                vals.push(cp);
            }
            out.push(PredTemplate::InList {
                col: idx,
                negated: *negated,
                values: vals,
            });
            true
        }
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } if name.eq_ignore_ascii_case("between") && args.len() == 3 => {
            let Expr::Col(col) = &args[0] else {
                return false;
            };
            let Some(idx) = col_pos_unaliased(tbl, col) else {
                return false;
            };
            let (Some(lo), Some(hi)) = (
                parse_const_or_param(&args[1]),
                parse_const_or_param(&args[2]),
            ) else {
                return false;
            };
            out.push(PredTemplate::Bin {
                col: idx,
                op: BinOp::GtEq,
                rhs: lo,
            });
            out.push(PredTemplate::Bin {
                col: idx,
                op: BinOp::LtEq,
                rhs: hi,
            });
            true
        }
        _ => false,
    }
}

pub(crate) fn compile_delete_filter(
    tbl: &TableDef,
    expr: &Expr,
    params: &Params,
    out: &mut Vec<PosPred>,
) -> Result<bool, HpqlError> {
    let mut templates = Vec::new();
    if !compile_delete_templates(tbl, expr, &mut templates) {
        return Ok(false);
    }
    for tmpl in templates {
        match tmpl {
            PredTemplate::Bin { col, op, rhs } => {
                let val = match rhs {
                    ConstOrParam::Const(v) => v,
                    ConstOrParam::Param(name) => eval_expr(&Expr::Param(name), None, params)?,
                };
                out.push(PosPred::Bin { col, op, rhs: val });
            }
            PredTemplate::IsNull { col, negated } => out.push(PosPred::IsNull { col, negated }),
            PredTemplate::InList {
                col,
                negated,
                values,
            } => {
                let mut vals = Vec::with_capacity(values.len());
                for cp in values {
                    let v = match cp {
                        ConstOrParam::Const(v) => v,
                        ConstOrParam::Param(name) => eval_expr(&Expr::Param(name), None, params)?,
                    };
                    vals.push(v);
                }
                out.push(PosPred::InList {
                    col,
                    negated,
                    values: vals,
                });
            }
        }
    }
    Ok(true)
}

#[inline]
pub(crate) fn eval_delete_preds_indexed(
    preds: &[PosPred],
    view: &IndexedRowView<'_>,
) -> Result<bool, HpqlError> {
    matches_preds_indexed(preds, view)
}

#[inline]
pub(crate) fn eval_delete_preds_slice(preds: &[PosPred], row: &[Value]) -> Result<bool, HpqlError> {
    matches_preds_slice(preds, row)
}

fn compile_filter(
    tbl: &TableDef,
    q: &GetQuery,
    expr: &Expr,
    params: &Params,
    out: &mut Vec<PosPred>,
) -> Result<bool, HpqlError> {
    let mut templates = Vec::new();
    if !compile_pred_templates(tbl, q, expr, &mut templates) {
        return Ok(false);
    }
    for tmpl in templates {
        match tmpl {
            PredTemplate::Bin { col, op, rhs } => {
                let val = match rhs {
                    ConstOrParam::Const(v) => v,
                    ConstOrParam::Param(name) => eval_expr(&Expr::Param(name), None, params)?,
                };
                out.push(PosPred::Bin { col, op, rhs: val });
            }
            PredTemplate::IsNull { col, negated } => out.push(PosPred::IsNull { col, negated }),
            PredTemplate::InList {
                col,
                negated,
                values,
            } => {
                let mut vals = Vec::with_capacity(values.len());
                for cp in values {
                    let v = match cp {
                        ConstOrParam::Const(v) => v,
                        ConstOrParam::Param(name) => eval_expr(&Expr::Param(name), None, params)?,
                    };
                    vals.push(v);
                }
                out.push(PosPred::InList {
                    col,
                    negated,
                    values: vals,
                });
            }
        }
    }
    Ok(true)
}

fn compile_order(tbl: &TableDef, q: &GetQuery) -> Option<Vec<(usize, SortOrder)>> {
    let mut order = Vec::with_capacity(q.order_by.len());
    for item in &q.order_by {
        let Expr::Col(col) = &item.expr else {
            return None;
        };
        let idx = col_pos(tbl, q, col)?;
        order.push((idx, item.order));
    }
    Some(order)
}

fn index_satisfies_order(
    tbl: &TableDef,
    q: &GetQuery,
    index_name: &str,
    prefix_len: usize,
) -> Option<SortOrder> {
    let idx = Engine::all_indexes(tbl)
        .into_iter()
        .find(|i| i.name == index_name)?;
    let suffix = idx.columns.get(prefix_len..)?;
    scan::traversal(tbl, suffix, q)
}

#[inline]
fn matches_preds_indexed(preds: &[PosPred], view: &IndexedRowView<'_>) -> Result<bool, HpqlError> {
    for pred in preds {
        if !pred.eval_indexed(view)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[inline]
fn matches_preds_slice(preds: &[PosPred], row: &[Value]) -> Result<bool, HpqlError> {
    for pred in preds {
        if !pred.eval_slice(row)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[inline]
fn matches_templates_indexed(
    preds: &[PredTemplate],
    view: &IndexedRowView<'_>,
    params: &(impl ParamLookup + ?Sized),
) -> Result<bool, HpqlError> {
    for pred in preds {
        if !pred.eval_indexed(view, params)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[inline]
fn matches_templates_slice(
    preds: &[PredTemplate],
    row: &[Value],
    params: &(impl ParamLookup + ?Sized),
) -> Result<bool, HpqlError> {
    for pred in preds {
        if !pred.eval_slice(row, params)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[inline]
pub(crate) fn value_matches_col_type(val: &Value, expected: &hpql_core::ColumnType) -> bool {
    use hpql_core::ColumnType;
    matches!(
        (val, expected),
        (Value::Bool(_), ColumnType::Bool)
            | (Value::I32(_), ColumnType::I32)
            | (Value::I64(_), ColumnType::I64)
            | (Value::F64(_), ColumnType::F64)
            | (Value::Str(_), ColumnType::Str { .. })
            | (Value::Bytes(_), ColumnType::Bytes)
            | (Value::Uuid(_), ColumnType::Uuid)
            | (Value::Timestamp(_), ColumnType::Timestamp)
            | (Value::Date(_), ColumnType::Date)
    )
}

#[inline]
fn encode_i64_key_stack(v: i64) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = 0x03;
    let bits = u64::from_be_bytes(v.to_be_bytes()) ^ 0x8000_0000_0000_0000;
    out[1..9].copy_from_slice(&bits.to_be_bytes());
    out
}

fn encode_value_for_key(
    val: &Value,
    expected: &hpql_core::ColumnType,
) -> Result<Vec<u8>, HpqlError> {
    if value_matches_col_type(val, expected) {
        return Ok(encode_key_value(val));
    }
    let coerced = super::coerce_value(val.clone(), expected, true, "key")?;
    Ok(encode_key_value(&coerced))
}

/// Returns `(prefix_bytes, all_exact_types, has_null)`.
fn encode_prefix_from_templates(
    exprs: &[(ConstOrParam, SortOrder, hpql_core::ColumnType, bool)],
    params: &(impl ParamLookup + ?Sized),
) -> Result<(Vec<u8>, bool, bool), HpqlError> {
    let mut out = Vec::with_capacity(32);
    let mut all_exact = true;
    for (cp, order, col_type, nullable) in exprs {
        let raw = cp.resolve(params)?;
        if matches!(raw, Value::Null) {
            return Ok((out, false, true));
        }
        if value_matches_col_type(raw, col_type) {
            encode_index_component(raw, *order, &mut out);
        } else {
            all_exact = false;
            let coerced = super::coerce_value(raw.clone(), col_type, *nullable, "key")?;
            encode_index_component(&coerced, *order, &mut out);
        }
    }
    Ok((out, all_exact, false))
}

impl Engine {
    /// Returns the current catalog schema generation counter for prepared-plan invalidation.
    #[must_use]
    pub fn schema_generation(&self) -> u64 {
        self.schema_generation
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Compiles a simple single-table `GET` statement into a reusable [`CompiledGet`] plan
    /// if eligible, or returns `Ok(None)` when the statement requires the general executor.
    #[allow(clippy::too_many_lines)]
    pub fn compile_fast_get(
        &self,
        db: &str,
        stmt: &hpql_lang::Statement,
    ) -> Result<Option<CompiledGet>, HpqlError> {
        let hpql_lang::Statement::Get(q) = stmt else {
            return Ok(None);
        };
        if q.derived.is_some()
            || !q.joins.is_empty()
            || !q.group_by.is_empty()
            || q.having.is_some()
            || q.distinct
            || q.for_update
            || q.after.is_some()
            || q.near.is_some()
            || has_aggregates(&q.select)
            || q.filter.as_ref().is_some_and(expr_has_subquery)
        {
            return Ok(None);
        }

        let schema_gen = self.schema_generation();
        let Ok(tbl) = self.get_table(db, &q.table) else {
            return Ok(None);
        };
        if tbl.ttl_column.is_some() {
            return Ok(None);
        }
        let Some(proj) = compile_projection(&tbl, q) else {
            return Ok(None);
        };
        let mut preds = Vec::new();
        if let Some(filter) = &q.filter
            && !compile_pred_templates(&tbl, q, filter, &mut preds)
        {
            return Ok(None);
        }
        let Some(order) = compile_order(&tbl, q) else {
            return Ok(None);
        };
        let Some(pk_idx) = tbl.columns.iter().position(|c| c.primary_key) else {
            return Ok(None);
        };

        // Extract equality and range predicates on columns to select PK or best secondary index once.
        let mut eq_map: Vec<(usize, ConstOrParam)> = Vec::new();
        let mut range_map: Vec<(usize, BinOp, ConstOrParam)> = Vec::new();
        for p in &preds {
            if let PredTemplate::Bin { col, op, rhs } = p {
                match op {
                    BinOp::Eq => eq_map.push((*col, rhs.clone())),
                    BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq => {
                        range_map.push((*col, *op, rhs.clone()));
                    }
                    _ => {}
                }
            }
        }

        let access = if let Some((_, key_cp)) = eq_map.iter().find(|(c, _)| *c == pk_idx) {
            let residual_preds = preds
                .iter()
                .filter(|p| {
                    !matches!(
                        p,
                        PredTemplate::Bin {
                            col,
                            op: BinOp::Eq,
                            ..
                        } if *col == pk_idx
                    )
                })
                .cloned()
                .collect();
            CompiledAccess::PkLookup {
                key: key_cp.clone(),
                pk_type: tbl.columns[pk_idx].col_type.clone(),
                residual_preds,
            }
        } else {
            // Find the secondary index with the longest matching leading equality prefix
            // (plus optional trailing range or partial-index match).
            let all_indexes = Self::all_indexes(&tbl);
            let mut best: Option<(usize, bool, bool, bool, bool, CompiledAccess)> = None;
            for idx in &all_indexes {
                if !super::filter_implies_partial_index(q.filter.as_ref(), idx.where_sql.as_deref())
                {
                    continue;
                }
                let mut prefix_exprs = Vec::new();
                let mut prefix_cols = Vec::new();
                let mut trailing_range: Option<TrailingRangeSpec> = None;
                for (cname, ord) in &idx.columns {
                    let Some(cidx) = tbl.columns.iter().position(|c| &c.name == cname) else {
                        break;
                    };
                    if let Some((_, cp)) = eq_map.iter().find(|(c, _)| *c == cidx) {
                        let cdef = &tbl.columns[cidx];
                        prefix_exprs.push((cp.clone(), *ord, cdef.col_type.clone(), cdef.nullable));
                        prefix_cols.push(cidx);
                    } else {
                        let col_bounds: Vec<(BinOp, ConstOrParam)> = range_map
                            .iter()
                            .filter(|(c, _, _)| *c == cidx)
                            .map(|(_, op, cp)| (*op, cp.clone()))
                            .collect();
                        if !col_bounds.is_empty()
                            && super::is_ordered_column_type(&tbl.columns[cidx].col_type)
                        {
                            trailing_range = Some((cidx, *ord, col_bounds));
                        }
                        break;
                    }
                }
                let is_partial = idx.where_sql.is_some();
                if prefix_exprs.is_empty() && trailing_range.is_none() && !is_partial {
                    continue;
                }
                let matched_len = prefix_exprs.len();

                if let Some((range_col, range_order, bounds)) = trailing_range {
                    let ordered_reverse = index_satisfies_order(&tbl, q, &idx.name, matched_len)
                        .map(|dir| dir == SortOrder::Desc);
                    let is_ordered = ordered_reverse.is_some();
                    let rank = matched_len * 2 + 1;
                    let better = match &best {
                        None => true,
                        Some((b_rank, b_cov, b_ord, b_part, b_uniq, _)) => {
                            (rank, false, is_ordered, is_partial, idx.unique)
                                > (*b_rank, *b_cov, *b_ord, *b_part, *b_uniq)
                        }
                    };
                    if better {
                        best = Some((
                            rank,
                            false,
                            is_ordered,
                            is_partial,
                            idx.unique,
                            CompiledAccess::IndexRangeScan {
                                idx_table: Self::idx_table_name(db, &tbl.name, &idx.name),
                                prefix_exprs,
                                range_col,
                                range_order,
                                bounds,
                                ordered_reverse,
                            },
                        ));
                    }
                    continue;
                }

                let ordered_reverse = index_satisfies_order(&tbl, q, &idx.name, matched_len)
                    .map(|dir| dir == SortOrder::Desc);
                let is_ordered = ordered_reverse.is_some();

                let residual_preds: Vec<PredTemplate> = preds
                    .iter()
                    .filter(|p| {
                        !matches!(
                            p,
                            PredTemplate::Bin {
                                col,
                                op: BinOp::Eq,
                                ..
                            } if prefix_cols.contains(col)
                        )
                    })
                    .cloned()
                    .collect();

                let covering = if ordered_reverse.is_some() {
                    build_covering_spec_for_index(
                        &tbl,
                        idx,
                        pk_idx,
                        &prefix_cols,
                        &proj.indices,
                        &residual_preds,
                    )
                } else {
                    None
                };

                let is_covering = covering.is_some();
                let rank = matched_len * 2;
                let better = match &best {
                    None => true,
                    Some((b_rank, b_cov, b_ord, b_part, b_uniq, _)) => {
                        (rank, is_covering, is_ordered, is_partial, idx.unique)
                            > (*b_rank, *b_cov, *b_ord, *b_part, *b_uniq)
                    }
                };
                if better {
                    best = Some((
                        rank,
                        is_covering,
                        is_ordered,
                        is_partial,
                        idx.unique,
                        CompiledAccess::IndexScan {
                            idx_table: Self::idx_table_name(db, &tbl.name, &idx.name),
                            prefix_exprs,
                            residual_preds,
                            ordered_reverse,
                            covering,
                        },
                    ));
                }
            }

            let pk_range_bounds: Vec<(BinOp, ConstOrParam)> = range_map
                .iter()
                .filter(|(c, _, _)| *c == pk_idx)
                .map(|(_, op, cp)| (*op, cp.clone()))
                .collect();
            let pk_range = if !pk_range_bounds.is_empty()
                && super::is_ordered_column_type(&tbl.columns[pk_idx].col_type)
            {
                let ordered_reverse = scan::traversal(&tbl, &[], q).map(|d| d == SortOrder::Desc);
                Some(CompiledAccess::PkRangeScan {
                    bounds: pk_range_bounds,
                    ordered_reverse,
                })
            } else {
                None
            };

            if let Some((rank, _, _, _, _, chosen)) = best {
                if rank == 0
                    && let Some(pkr) = pk_range
                {
                    pkr
                } else {
                    chosen
                }
            } else if let Some(pkr) = pk_range {
                pkr
            } else if let Some((cov_idx_tbl, cov_rev, cov_spec)) =
                select_covering_full_scan_index(db, &tbl, q, &proj.indices, &preds, &order, pk_idx)
            {
                CompiledAccess::FullScan {
                    ordered_reverse: Some(cov_rev),
                    requires_non_strict: !q.allow_scan,
                    covering: Some((cov_idx_tbl, cov_spec)),
                }
            } else {
                let ordered_reverse = if order.is_empty() {
                    Some(false)
                } else if order.len() == 1 && order[0].0 == pk_idx {
                    Some(order[0].1 == SortOrder::Desc)
                } else {
                    None
                };
                CompiledAccess::FullScan {
                    ordered_reverse,
                    requires_non_strict: !q.allow_scan,
                    covering: None,
                }
            }
        };

        Ok(Some(CompiledGet {
            schema_generation: schema_gen,
            database: db.to_owned(),
            data_table: Self::data_table_name(db, &tbl.name),
            table: tbl,
            access,
            columns: Arc::from(proj.columns),
            proj_indices: proj.indices,
            preds,
            order,
            pk_idx,
            offset: q.offset.unwrap_or_default(),
            limit: q.limit,
        }))
    }

    /// Executes a pre-compiled [`CompiledGet`] returning shared `Arc<[String]>` column headers
    /// so hot embedded queries avoid cloning column name strings on every invocation.
    #[allow(clippy::type_complexity)]
    pub fn execute_compiled_get_fast(
        &self,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<Option<(Arc<[String]>, Vec<Row>, Option<String>)>, HpqlError> {
        self.execute_compiled_get_fast_on_view(self.storage.as_ref(), true, plan, params)
    }

    /// Executes a pre-compiled [`CompiledGet`] against `self.storage` with explicit `strict_indexes`.
    #[allow(clippy::type_complexity)]
    pub fn execute_compiled_get_fast_with_strict(
        &self,
        strict_indexes: bool,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<Option<(Arc<[String]>, Vec<Row>, Option<String>)>, HpqlError> {
        self.execute_compiled_get_fast_on_view(self.storage.as_ref(), strict_indexes, plan, params)
    }

    /// Executes a pre-compiled [`CompiledGet`] inside an active `Session` (including open ACID
    /// transactions, reading uncommitted staged writes via `session.view(self)`).
    #[allow(clippy::type_complexity)]
    pub fn execute_compiled_get_in_session(
        &self,
        session: &Session,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<Option<(Arc<[String]>, Vec<Row>, Option<String>)>, HpqlError> {
        self.execute_compiled_get_fast_on_view(
            session.view(self),
            session.strict_indexes,
            plan,
            params,
        )
    }

    /// Streams rows of a pre-compiled [`CompiledGet`] directly into `callback` with O(1) memory
    /// (zero `RowMap`, zero `Vec<Row>`, reusable row value buffer).
    ///
    /// Returns `Ok(true)` if handled by the compiled path, or `Ok(false)` to fall back to the
    /// general executor.
    pub fn execute_compiled_get_each(
        &self,
        strict_indexes: bool,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
        callback: &mut RowStreamCallback<'_>,
    ) -> Result<bool, HpqlError> {
        self.execute_compiled_get_each_on_view(
            self.storage.as_ref(),
            strict_indexes,
            plan,
            params,
            callback,
        )
    }

    /// Streams rows of a pre-compiled [`CompiledGet`] inside an active `Session` (including
    /// uncommitted transaction writes) with O(1) memory.
    pub fn execute_compiled_get_each_in_session(
        &self,
        session: &Session,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
        callback: &mut RowStreamCallback<'_>,
    ) -> Result<bool, HpqlError> {
        self.execute_compiled_get_each_on_view(
            session.view(self),
            session.strict_indexes,
            plan,
            params,
            callback,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn execute_compiled_get_each_on_view(
        &self,
        view: &dyn ReadView,
        strict_indexes: bool,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
        callback: &mut RowStreamCallback<'_>,
    ) -> Result<bool, HpqlError> {
        if self.schema_generation() != plan.schema_generation {
            return Ok(false);
        }
        if let CompiledAccess::FullScan {
            requires_non_strict: true,
            ..
        } = plan.access
            && strict_indexes
        {
            return Ok(false);
        }
        let tbl = &plan.table;
        let offset = plan.offset;
        let limit = plan.limit;
        if limit == Some(0) {
            return Ok(true);
        }
        let cols: &[String] = &plan.columns;
        let mut row_buf: Vec<Value> = Vec::with_capacity(plan.proj_indices.len());

        match &plan.access {
            CompiledAccess::PkLookup {
                key,
                pk_type,
                residual_preds,
            } => {
                if offset == 0 {
                    let raw_key = key.resolve(params)?;
                    if !matches!(raw_key, Value::Null) {
                        let exact_type = value_matches_col_type(raw_key, pk_type);
                        let active_preds = if exact_type {
                            residual_preds.as_slice()
                        } else {
                            plan.preds.as_slice()
                        };
                        let stack_i64;
                        let heap_key;
                        let pk_bytes: &[u8] = if let (Value::I64(n), hpql_core::ColumnType::I64) =
                            (raw_key, pk_type)
                        {
                            stack_i64 = encode_i64_key_stack(*n);
                            &stack_i64
                        } else {
                            heap_key = encode_value_for_key(raw_key, pk_type)?;
                            &heap_key
                        };
                        let _ = view.get_with(&plan.data_table, pk_bytes, &mut |raw| {
                            if let Some(iv) = IndexedRowView::parse(raw) {
                                if active_preds.is_empty()
                                    || matches_templates_indexed(active_preds, &iv, params)?
                                {
                                    iv.decode_selected_into(&plan.proj_indices, &mut row_buf)?;
                                    let _ = callback(cols, &row_buf)?;
                                }
                            } else {
                                let vals = decode_positional_for_table(tbl, raw)?;
                                if active_preds.is_empty()
                                    || matches_templates_slice(active_preds, &vals, params)?
                                {
                                    row_buf.clear();
                                    for &i in &plan.proj_indices {
                                        row_buf.push(vals.get(i).cloned().unwrap_or(Value::Null));
                                    }
                                    let _ = callback(cols, &row_buf)?;
                                }
                            }
                            Ok(())
                        })?;
                    }
                }
                Ok(true)
            }
            CompiledAccess::IndexScan {
                idx_table,
                prefix_exprs,
                residual_preds,
                ordered_reverse: Some(reverse),
                covering,
            } => {
                let (prefix, all_exact, has_null) =
                    encode_prefix_from_templates(prefix_exprs, params)?;
                if has_null {
                    return Ok(true);
                }
                let active_preds = if all_exact {
                    residual_preds.as_slice()
                } else {
                    plan.preds.as_slice()
                };
                let mut skip = offset;
                let mut emitted = 0usize;

                if let (Some(cov), true) = (covering, all_exact) {
                    let mut prefix_vals: Vec<&Value> = Vec::with_capacity(prefix_exprs.len());
                    for (cp, _, _, _) in prefix_exprs {
                        prefix_vals.push(cp.resolve(params)?);
                    }
                    let mut key_vals_buf: Vec<Value> = Vec::with_capacity(cov.key_cols.len());
                    view.walk_prefix_raw(idx_table, &prefix, *reverse, &mut |idx_k, idx_val| {
                        cov.decode_key_cols_into(idx_k, &mut key_vals_buf)?;
                        let pk_bytes = hpql_storage::index_value_pk(idx_val);
                        let iv = hpql_storage::index_value_covering_payload(idx_val)
                            .and_then(IndexedRowView::parse);
                        for (src, tmpl) in &cov.residual_preds {
                            let lhs = src.resolve(
                                pk_bytes,
                                &cov.pk_type,
                                iv.as_ref(),
                                &prefix_vals,
                                &key_vals_buf,
                            )?;
                            let matched = eval_covering_pred(&lhs, tmpl, params)?;
                            if !matched {
                                return Ok(true);
                            }
                        }
                        if skip > 0 {
                            skip -= 1;
                            return Ok(true);
                        }
                        row_buf.clear();
                        for src in &cov.proj {
                            row_buf.push(src.resolve(
                                pk_bytes,
                                &cov.pk_type,
                                iv.as_ref(),
                                &prefix_vals,
                                &key_vals_buf,
                            )?);
                        }
                        emitted += 1;
                        if matches!(callback(cols, &row_buf)?, ControlFlow::Break(())) {
                            return Ok(false);
                        }
                        Ok(limit.is_none_or(|lim| emitted < lim))
                    })?;
                    return Ok(true);
                }

                view.walk_rows(
                    RowScan {
                        data: &plan.data_table,
                        index: Some((idx_table, &prefix)),
                        reverse: *reverse,
                    },
                    &mut |_, raw| {
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if !active_preds.is_empty()
                                && !matches_templates_indexed(active_preds, &iv, params)?
                            {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            iv.decode_selected_into(&plan.proj_indices, &mut row_buf)?;
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if !active_preds.is_empty()
                                && !matches_templates_slice(active_preds, &vals, params)?
                            {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            row_buf.clear();
                            for &i in &plan.proj_indices {
                                row_buf.push(vals.get(i).cloned().unwrap_or(Value::Null));
                            }
                        }
                        emitted += 1;
                        if matches!(callback(cols, &row_buf)?, ControlFlow::Break(())) {
                            return Ok(false);
                        }
                        Ok(limit.is_none_or(|lim| emitted < lim))
                    },
                )?;
                Ok(true)
            }
            CompiledAccess::PkRangeScan {
                bounds,
                ordered_reverse: Some(reverse),
            } => {
                let mut resolved_bounds = Vec::with_capacity(bounds.len());
                for (op, cp) in bounds {
                    let v = cp.resolve(params)?;
                    if matches!(v, Value::Null) {
                        return Ok(true);
                    }
                    resolved_bounds.push((*op, v.clone()));
                }
                let Some((start_key, end_key)) = super::compute_col_range_bounds(
                    &[],
                    &tbl.columns[plan.pk_idx],
                    SortOrder::Asc,
                    true,
                    &resolved_bounds,
                ) else {
                    return Ok(true);
                };
                let active_preds = plan.preds.as_slice();
                let mut skip = offset;
                let mut emitted = 0usize;
                view.walk_rows_range(
                    RowRangeScan {
                        data: &plan.data_table,
                        index: None,
                        start_key: &start_key,
                        end_key: end_key.as_deref(),
                        reverse: *reverse,
                    },
                    &mut |_, raw| {
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if !active_preds.is_empty()
                                && !matches_templates_indexed(active_preds, &iv, params)?
                            {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            iv.decode_selected_into(&plan.proj_indices, &mut row_buf)?;
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if !active_preds.is_empty()
                                && !matches_templates_slice(active_preds, &vals, params)?
                            {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            row_buf.clear();
                            for &i in &plan.proj_indices {
                                row_buf.push(vals.get(i).cloned().unwrap_or(Value::Null));
                            }
                        }
                        emitted += 1;
                        if matches!(callback(cols, &row_buf)?, ControlFlow::Break(())) {
                            return Ok(false);
                        }
                        Ok(limit.is_none_or(|lim| emitted < lim))
                    },
                )?;
                Ok(true)
            }
            CompiledAccess::IndexRangeScan {
                idx_table,
                prefix_exprs,
                range_col,
                range_order,
                bounds,
                ordered_reverse: Some(reverse),
            } => {
                let (prefix, _, has_null) = encode_prefix_from_templates(prefix_exprs, params)?;
                if has_null {
                    return Ok(true);
                }
                let mut resolved_bounds = Vec::with_capacity(bounds.len());
                for (op, cp) in bounds {
                    let v = cp.resolve(params)?;
                    if matches!(v, Value::Null) {
                        return Ok(true);
                    }
                    resolved_bounds.push((*op, v.clone()));
                }
                let Some((start_key, end_key)) = super::compute_col_range_bounds(
                    &prefix,
                    &tbl.columns[*range_col],
                    *range_order,
                    false,
                    &resolved_bounds,
                ) else {
                    return Ok(true);
                };
                let active_preds = plan.preds.as_slice();
                let mut skip = offset;
                let mut emitted = 0usize;
                view.walk_rows_range(
                    RowRangeScan {
                        data: &plan.data_table,
                        index: Some(idx_table),
                        start_key: &start_key,
                        end_key: end_key.as_deref(),
                        reverse: *reverse,
                    },
                    &mut |_, raw| {
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if !active_preds.is_empty()
                                && !matches_templates_indexed(active_preds, &iv, params)?
                            {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            iv.decode_selected_into(&plan.proj_indices, &mut row_buf)?;
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if !active_preds.is_empty()
                                && !matches_templates_slice(active_preds, &vals, params)?
                            {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            row_buf.clear();
                            for &i in &plan.proj_indices {
                                row_buf.push(vals.get(i).cloned().unwrap_or(Value::Null));
                            }
                        }
                        emitted += 1;
                        if matches!(callback(cols, &row_buf)?, ControlFlow::Break(())) {
                            return Ok(false);
                        }
                        Ok(limit.is_none_or(|lim| emitted < lim))
                    },
                )?;
                Ok(true)
            }
            CompiledAccess::FullScan {
                ordered_reverse: Some(reverse),
                covering: Some((cov_idx_tbl, cov)),
                ..
            } => {
                let mut skip = offset;
                let mut emitted = 0usize;
                let mut key_vals_buf: Vec<Value> = Vec::with_capacity(cov.key_cols.len());
                view.walk_prefix_raw(cov_idx_tbl, &[], *reverse, &mut |idx_k, idx_val| {
                    cov.decode_key_cols_into(idx_k, &mut key_vals_buf)?;
                    let pk_bytes = hpql_storage::index_value_pk(idx_val);
                    let iv = hpql_storage::index_value_covering_payload(idx_val)
                        .and_then(IndexedRowView::parse);
                    for (src, tmpl) in &cov.residual_preds {
                        let lhs =
                            src.resolve(pk_bytes, &cov.pk_type, iv.as_ref(), &[], &key_vals_buf)?;
                        if !eval_covering_pred(&lhs, tmpl, params)? {
                            return Ok(true);
                        }
                    }
                    if skip > 0 {
                        skip -= 1;
                        return Ok(true);
                    }
                    row_buf.clear();
                    for src in &cov.proj {
                        row_buf.push(src.resolve(
                            pk_bytes,
                            &cov.pk_type,
                            iv.as_ref(),
                            &[],
                            &key_vals_buf,
                        )?);
                    }
                    emitted += 1;
                    if matches!(callback(cols, &row_buf)?, ControlFlow::Break(())) {
                        return Ok(false);
                    }
                    Ok(limit.is_none_or(|lim| emitted < lim))
                })?;
                Ok(true)
            }
            CompiledAccess::FullScan {
                ordered_reverse: Some(reverse),
                ..
            } => {
                let active_preds = plan.preds.as_slice();
                let mut skip = offset;
                let mut emitted = 0usize;
                view.walk_rows(
                    RowScan {
                        data: &plan.data_table,
                        index: None,
                        reverse: *reverse,
                    },
                    &mut |_, raw| {
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if !active_preds.is_empty()
                                && !matches_templates_indexed(active_preds, &iv, params)?
                            {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            iv.decode_selected_into(&plan.proj_indices, &mut row_buf)?;
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if !active_preds.is_empty()
                                && !matches_templates_slice(active_preds, &vals, params)?
                            {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            row_buf.clear();
                            for &i in &plan.proj_indices {
                                row_buf.push(vals.get(i).cloned().unwrap_or(Value::Null));
                            }
                        }
                        emitted += 1;
                        if matches!(callback(cols, &row_buf)?, ControlFlow::Break(())) {
                            return Ok(false);
                        }
                        Ok(limit.is_none_or(|lim| emitted < lim))
                    },
                )?;
                Ok(true)
            }
            // Requires in-memory sort: delegate to `execute_compiled_get_fast_on_view` and stream sorted rows.
            _ => {
                let Some((hdrs, rows, _)) =
                    self.execute_compiled_get_fast_on_view(view, strict_indexes, plan, params)?
                else {
                    return Ok(false);
                };
                for row in rows {
                    if matches!(callback(&hdrs, &row.values)?, ControlFlow::Break(())) {
                        break;
                    }
                }
                Ok(true)
            }
        }
    }

    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    fn execute_compiled_get_fast_on_view(
        &self,
        view: &dyn ReadView,
        strict_indexes: bool,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<Option<(Arc<[String]>, Vec<Row>, Option<String>)>, HpqlError> {
        if self.schema_generation() != plan.schema_generation {
            return Ok(None);
        }
        if let CompiledAccess::FullScan {
            requires_non_strict: true,
            ..
        } = plan.access
            && strict_indexes
        {
            return Ok(None);
        }
        let tbl = &plan.table;
        let offset = plan.offset;
        let limit = plan.limit;

        match &plan.access {
            CompiledAccess::PkLookup {
                key,
                pk_type,
                residual_preds,
            } => {
                let mut rows = Vec::new();
                if limit != Some(0) && offset == 0 {
                    let raw_key = key.resolve(params)?;
                    if !matches!(raw_key, Value::Null) {
                        let exact_type = value_matches_col_type(raw_key, pk_type);
                        let active_preds = if exact_type {
                            residual_preds.as_slice()
                        } else {
                            plan.preds.as_slice()
                        };
                        let stack_i64;
                        let heap_key;
                        let pk_bytes: &[u8] = if let (Value::I64(n), hpql_core::ColumnType::I64) =
                            (raw_key, pk_type)
                        {
                            stack_i64 = encode_i64_key_stack(*n);
                            &stack_i64
                        } else {
                            heap_key = encode_value_for_key(raw_key, pk_type)?;
                            &heap_key
                        };
                        let _ = view.get_with(&plan.data_table, pk_bytes, &mut |raw| {
                            if let Some(iv) = IndexedRowView::parse(raw) {
                                if active_preds.is_empty()
                                    || matches_templates_indexed(active_preds, &iv, params)?
                                {
                                    let values = iv.decode_selected(&plan.proj_indices)?;
                                    rows.push(Row { values });
                                }
                            } else {
                                let vals = decode_positional_for_table(tbl, raw)?;
                                if active_preds.is_empty()
                                    || matches_templates_slice(active_preds, &vals, params)?
                                {
                                    let values = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    rows.push(Row { values });
                                }
                            }
                            Ok(())
                        })?;
                    }
                }
                Ok(Some((Arc::clone(&plan.columns), rows, None)))
            }
            CompiledAccess::IndexScan {
                idx_table,
                prefix_exprs,
                residual_preds,
                ordered_reverse,
                covering,
            } => {
                let (prefix, all_exact, has_null) =
                    encode_prefix_from_templates(prefix_exprs, params)?;
                if has_null {
                    return Ok(Some((Arc::clone(&plan.columns), Vec::new(), None)));
                }
                let active_preds = if all_exact {
                    residual_preds.as_slice()
                } else {
                    plan.preds.as_slice()
                };

                // ZERO-DATA-LOOKUP covering index fast path!
                if let (Some(cov), Some(reverse), true) = (covering, ordered_reverse, all_exact) {
                    let mut prefix_vals: Vec<&Value> = Vec::with_capacity(prefix_exprs.len());
                    for (cp, _, _, _) in prefix_exprs {
                        prefix_vals.push(cp.resolve(params)?);
                    }
                    let mut skip = offset;
                    let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
                    let mut out_rows = Vec::with_capacity(limit.map_or(16, |l| l.min(64)));
                    let mut last_pk_val: Option<Value> = None;
                    let mut has_more = false;
                    let mut key_vals_buf: Vec<Value> = Vec::with_capacity(cov.key_cols.len());

                    if limit != Some(0) {
                        view.walk_prefix_raw(
                            idx_table,
                            &prefix,
                            *reverse,
                            &mut |idx_k, idx_val| {
                                cov.decode_key_cols_into(idx_k, &mut key_vals_buf)?;
                                let pk_bytes = hpql_storage::index_value_pk(idx_val);
                                let iv = hpql_storage::index_value_covering_payload(idx_val)
                                    .and_then(IndexedRowView::parse);
                                for (src, tmpl) in &cov.residual_preds {
                                    let lhs = src.resolve(
                                        pk_bytes,
                                        &cov.pk_type,
                                        iv.as_ref(),
                                        &prefix_vals,
                                        &key_vals_buf,
                                    )?;
                                    if !eval_covering_pred(&lhs, tmpl, params)? {
                                        return Ok(true);
                                    }
                                }
                                if skip > 0 {
                                    skip -= 1;
                                    return Ok(true);
                                }
                                if let Some(lim) = limit {
                                    if out_rows.len() == lim {
                                        has_more = true;
                                        return Ok(false);
                                    }
                                    if out_rows.len() + 1 == lim {
                                        last_pk_val =
                                            decode_key_value_typed(pk_bytes, &cov.pk_type);
                                    }
                                }
                                let mut values = Vec::with_capacity(cov.proj.len());
                                for src in &cov.proj {
                                    values.push(src.resolve(
                                        pk_bytes,
                                        &cov.pk_type,
                                        iv.as_ref(),
                                        &prefix_vals,
                                        &key_vals_buf,
                                    )?);
                                }
                                out_rows.push(Row { values });
                                Ok(out_rows.len() < want)
                            },
                        )?;
                    }
                    let next_cursor = if has_more {
                        last_pk_val.as_ref().map(format_cursor_value)
                    } else {
                        None
                    };
                    return Ok(Some((Arc::clone(&plan.columns), out_rows, next_cursor)));
                }

                if let Some(reverse) = ordered_reverse {
                    let mut skip = offset;
                    let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
                    let mut out_rows = Vec::with_capacity(limit.map_or(16, |l| l.min(64)));
                    let mut last_pk_val: Option<Value> = None;
                    let mut has_more = false;

                    if limit != Some(0) {
                        view.walk_rows(
                            RowScan {
                                data: &plan.data_table,
                                index: Some((idx_table, &prefix)),
                                reverse: *reverse,
                            },
                            &mut |_, raw| {
                                if let Some(iv) = IndexedRowView::parse(raw) {
                                    if !active_preds.is_empty()
                                        && !matches_templates_indexed(active_preds, &iv, params)?
                                    {
                                        return Ok(true);
                                    }
                                    if skip > 0 {
                                        skip -= 1;
                                        return Ok(true);
                                    }
                                    if let Some(lim) = limit {
                                        if out_rows.len() == lim {
                                            has_more = true;
                                            return Ok(false);
                                        }
                                        if out_rows.len() + 1 == lim {
                                            last_pk_val = Some(iv.decode_col(plan.pk_idx)?);
                                        }
                                    }
                                    let values = iv.decode_selected(&plan.proj_indices)?;
                                    out_rows.push(Row { values });
                                    Ok(out_rows.len() < want)
                                } else {
                                    let vals = decode_positional_for_table(tbl, raw)?;
                                    if !active_preds.is_empty()
                                        && !matches_templates_slice(active_preds, &vals, params)?
                                    {
                                        return Ok(true);
                                    }
                                    if skip > 0 {
                                        skip -= 1;
                                        return Ok(true);
                                    }
                                    if let Some(lim) = limit {
                                        if out_rows.len() == lim {
                                            has_more = true;
                                            return Ok(false);
                                        }
                                        if out_rows.len() + 1 == lim {
                                            last_pk_val = vals.get(plan.pk_idx).cloned();
                                        }
                                    }
                                    let values = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    out_rows.push(Row { values });
                                    Ok(out_rows.len() < want)
                                }
                            },
                        )?;
                    }
                    let next_cursor = if has_more {
                        last_pk_val.as_ref().map(format_cursor_value)
                    } else {
                        None
                    };
                    return Ok(Some((Arc::clone(&plan.columns), out_rows, next_cursor)));
                }

                // Needs in-memory sort.
                let mut matched: Vec<Vec<Value>> = Vec::new();
                view.walk_rows(
                    RowScan {
                        data: &plan.data_table,
                        index: Some((idx_table, &prefix)),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let vals = decode_positional_for_table(tbl, raw)?;
                        if active_preds.is_empty()
                            || matches_templates_slice(active_preds, &vals, params)?
                        {
                            matched.push(vals);
                        }
                        Ok(true)
                    },
                )?;
                sort_positional(&mut matched, &plan.order);
                let start = offset.min(matched.len());
                let end = limit.map_or(matched.len(), |l| {
                    start.saturating_add(l).min(matched.len())
                });
                let next_cursor = if start < end && end < matched.len() {
                    matched[end - 1].get(plan.pk_idx).map(format_cursor_value)
                } else {
                    None
                };
                let rows = matched
                    .into_iter()
                    .skip(start)
                    .take(end - start)
                    .map(|vals| Row {
                        values: plan
                            .proj_indices
                            .iter()
                            .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                            .collect(),
                    })
                    .collect();
                Ok(Some((Arc::clone(&plan.columns), rows, next_cursor)))
            }
            CompiledAccess::PkRangeScan {
                bounds,
                ordered_reverse,
            } => {
                let mut resolved_bounds = Vec::with_capacity(bounds.len());
                for (op, cp) in bounds {
                    let v = cp.resolve(params)?;
                    if matches!(v, Value::Null) {
                        return Ok(Some((Arc::clone(&plan.columns), Vec::new(), None)));
                    }
                    resolved_bounds.push((*op, v.clone()));
                }
                let Some((start_key, end_key)) = super::compute_col_range_bounds(
                    &[],
                    &tbl.columns[plan.pk_idx],
                    SortOrder::Asc,
                    true,
                    &resolved_bounds,
                ) else {
                    return Ok(Some((Arc::clone(&plan.columns), Vec::new(), None)));
                };
                let active_preds = plan.preds.as_slice();
                if let Some(reverse) = ordered_reverse {
                    let mut skip = offset;
                    let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
                    let mut out_rows = Vec::with_capacity(limit.map_or(32, |l| l.min(256)));
                    let mut last_pk_val: Option<Value> = None;
                    let mut has_more = false;
                    if limit != Some(0) {
                        view.walk_rows_range(
                            RowRangeScan {
                                data: &plan.data_table,
                                index: None,
                                start_key: &start_key,
                                end_key: end_key.as_deref(),
                                reverse: *reverse,
                            },
                            &mut |_, raw| {
                                if let Some(iv) = IndexedRowView::parse(raw) {
                                    if !active_preds.is_empty()
                                        && !matches_templates_indexed(active_preds, &iv, params)?
                                    {
                                        return Ok(true);
                                    }
                                    if skip > 0 {
                                        skip -= 1;
                                        return Ok(true);
                                    }
                                    if let Some(lim) = limit {
                                        if out_rows.len() == lim {
                                            has_more = true;
                                            return Ok(false);
                                        }
                                        if out_rows.len() + 1 == lim {
                                            last_pk_val = Some(iv.decode_col(plan.pk_idx)?);
                                        }
                                    }
                                    let values = iv.decode_selected(&plan.proj_indices)?;
                                    out_rows.push(Row { values });
                                    Ok(out_rows.len() < want)
                                } else {
                                    let vals = decode_positional_for_table(tbl, raw)?;
                                    if !active_preds.is_empty()
                                        && !matches_templates_slice(active_preds, &vals, params)?
                                    {
                                        return Ok(true);
                                    }
                                    if skip > 0 {
                                        skip -= 1;
                                        return Ok(true);
                                    }
                                    if let Some(lim) = limit {
                                        if out_rows.len() == lim {
                                            has_more = true;
                                            return Ok(false);
                                        }
                                        if out_rows.len() + 1 == lim {
                                            last_pk_val = vals.get(plan.pk_idx).cloned();
                                        }
                                    }
                                    let values = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    out_rows.push(Row { values });
                                    Ok(out_rows.len() < want)
                                }
                            },
                        )?;
                    }
                    let next_cursor = if has_more {
                        last_pk_val.as_ref().map(format_cursor_value)
                    } else {
                        None
                    };
                    return Ok(Some((Arc::clone(&plan.columns), out_rows, next_cursor)));
                }
                let mut matched: Vec<Vec<Value>> = Vec::new();
                view.walk_rows_range(
                    RowRangeScan {
                        data: &plan.data_table,
                        index: None,
                        start_key: &start_key,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let vals = decode_positional_for_table(tbl, raw)?;
                        if active_preds.is_empty()
                            || matches_templates_slice(active_preds, &vals, params)?
                        {
                            charge(size_of::<Vec<Value>>(), 0)?;
                            matched.push(vals);
                        }
                        Ok(true)
                    },
                )?;
                sort_positional(&mut matched, &plan.order);
                let start = offset.min(matched.len());
                let end = limit.map_or(matched.len(), |l| {
                    start.saturating_add(l).min(matched.len())
                });
                let next_cursor = if start < end && end < matched.len() {
                    matched[end - 1].get(plan.pk_idx).map(format_cursor_value)
                } else {
                    None
                };
                let rows = matched
                    .into_iter()
                    .skip(start)
                    .take(end - start)
                    .map(|vals| Row {
                        values: plan
                            .proj_indices
                            .iter()
                            .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                            .collect(),
                    })
                    .collect();
                Ok(Some((Arc::clone(&plan.columns), rows, next_cursor)))
            }
            CompiledAccess::IndexRangeScan {
                idx_table,
                prefix_exprs,
                range_col,
                range_order,
                bounds,
                ordered_reverse,
            } => {
                let (prefix, _, has_null) = encode_prefix_from_templates(prefix_exprs, params)?;
                if has_null {
                    return Ok(Some((Arc::clone(&plan.columns), Vec::new(), None)));
                }
                let mut resolved_bounds = Vec::with_capacity(bounds.len());
                for (op, cp) in bounds {
                    let v = cp.resolve(params)?;
                    if matches!(v, Value::Null) {
                        return Ok(Some((Arc::clone(&plan.columns), Vec::new(), None)));
                    }
                    resolved_bounds.push((*op, v.clone()));
                }
                let Some((start_key, end_key)) = super::compute_col_range_bounds(
                    &prefix,
                    &tbl.columns[*range_col],
                    *range_order,
                    false,
                    &resolved_bounds,
                ) else {
                    return Ok(Some((Arc::clone(&plan.columns), Vec::new(), None)));
                };
                let active_preds = plan.preds.as_slice();
                if let Some(reverse) = ordered_reverse {
                    let mut skip = offset;
                    let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
                    let mut out_rows = Vec::with_capacity(limit.map_or(32, |l| l.min(256)));
                    let mut last_pk_val: Option<Value> = None;
                    let mut has_more = false;
                    if limit != Some(0) {
                        view.walk_rows_range(
                            RowRangeScan {
                                data: &plan.data_table,
                                index: Some(idx_table),
                                start_key: &start_key,
                                end_key: end_key.as_deref(),
                                reverse: *reverse,
                            },
                            &mut |_, raw| {
                                if let Some(iv) = IndexedRowView::parse(raw) {
                                    if !active_preds.is_empty()
                                        && !matches_templates_indexed(active_preds, &iv, params)?
                                    {
                                        return Ok(true);
                                    }
                                    if skip > 0 {
                                        skip -= 1;
                                        return Ok(true);
                                    }
                                    if let Some(lim) = limit {
                                        if out_rows.len() == lim {
                                            has_more = true;
                                            return Ok(false);
                                        }
                                        if out_rows.len() + 1 == lim {
                                            last_pk_val = Some(iv.decode_col(plan.pk_idx)?);
                                        }
                                    }
                                    let values = iv.decode_selected(&plan.proj_indices)?;
                                    out_rows.push(Row { values });
                                    Ok(out_rows.len() < want)
                                } else {
                                    let vals = decode_positional_for_table(tbl, raw)?;
                                    if !active_preds.is_empty()
                                        && !matches_templates_slice(active_preds, &vals, params)?
                                    {
                                        return Ok(true);
                                    }
                                    if skip > 0 {
                                        skip -= 1;
                                        return Ok(true);
                                    }
                                    if let Some(lim) = limit {
                                        if out_rows.len() == lim {
                                            has_more = true;
                                            return Ok(false);
                                        }
                                        if out_rows.len() + 1 == lim {
                                            last_pk_val = vals.get(plan.pk_idx).cloned();
                                        }
                                    }
                                    let values = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    out_rows.push(Row { values });
                                    Ok(out_rows.len() < want)
                                }
                            },
                        )?;
                    }
                    let next_cursor = if has_more {
                        last_pk_val.as_ref().map(format_cursor_value)
                    } else {
                        None
                    };
                    return Ok(Some((Arc::clone(&plan.columns), out_rows, next_cursor)));
                }
                let mut matched: Vec<Vec<Value>> = Vec::new();
                view.walk_rows_range(
                    RowRangeScan {
                        data: &plan.data_table,
                        index: Some(idx_table),
                        start_key: &start_key,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let vals = decode_positional_for_table(tbl, raw)?;
                        if active_preds.is_empty()
                            || matches_templates_slice(active_preds, &vals, params)?
                        {
                            charge(size_of::<Vec<Value>>(), 0)?;
                            matched.push(vals);
                        }
                        Ok(true)
                    },
                )?;
                sort_positional(&mut matched, &plan.order);
                let start = offset.min(matched.len());
                let end = limit.map_or(matched.len(), |l| {
                    start.saturating_add(l).min(matched.len())
                });
                let next_cursor = if start < end && end < matched.len() {
                    matched[end - 1].get(plan.pk_idx).map(format_cursor_value)
                } else {
                    None
                };
                let rows = matched
                    .into_iter()
                    .skip(start)
                    .take(end - start)
                    .map(|vals| Row {
                        values: plan
                            .proj_indices
                            .iter()
                            .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                            .collect(),
                    })
                    .collect();
                Ok(Some((Arc::clone(&plan.columns), rows, next_cursor)))
            }
            CompiledAccess::FullScan {
                ordered_reverse: Some(reverse),
                covering: Some((cov_idx_tbl, cov)),
                ..
            } => {
                let mut skip = offset;
                let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
                let mut out_rows = Vec::with_capacity(limit.map_or(64, |l| l.min(256)));
                let mut last_pk_val: Option<Value> = None;
                let mut has_more = false;
                let mut key_vals_buf: Vec<Value> = Vec::with_capacity(cov.key_cols.len());
                if limit != Some(0) {
                    view.walk_prefix_raw(cov_idx_tbl, &[], *reverse, &mut |idx_k, idx_val| {
                        cov.decode_key_cols_into(idx_k, &mut key_vals_buf)?;
                        let pk_bytes = hpql_storage::index_value_pk(idx_val);
                        let iv = hpql_storage::index_value_covering_payload(idx_val)
                            .and_then(IndexedRowView::parse);
                        for (src, tmpl) in &cov.residual_preds {
                            let lhs = src.resolve(
                                pk_bytes,
                                &cov.pk_type,
                                iv.as_ref(),
                                &[],
                                &key_vals_buf,
                            )?;
                            if !eval_covering_pred(&lhs, tmpl, params)? {
                                return Ok(true);
                            }
                        }
                        if skip > 0 {
                            skip -= 1;
                            return Ok(true);
                        }
                        if let Some(lim) = limit {
                            if out_rows.len() == lim {
                                has_more = true;
                                return Ok(false);
                            }
                            if out_rows.len() + 1 == lim {
                                last_pk_val = decode_key_value_typed(pk_bytes, &cov.pk_type);
                            }
                        }
                        let mut values = Vec::with_capacity(cov.proj.len());
                        for src in &cov.proj {
                            values.push(src.resolve(
                                pk_bytes,
                                &cov.pk_type,
                                iv.as_ref(),
                                &[],
                                &key_vals_buf,
                            )?);
                        }
                        charge_row_mem(&values)?;
                        out_rows.push(Row { values });
                        Ok(out_rows.len() < want)
                    })?;
                }
                let next_cursor = if has_more {
                    last_pk_val.as_ref().map(format_cursor_value)
                } else {
                    None
                };
                Ok(Some((Arc::clone(&plan.columns), out_rows, next_cursor)))
            }
            CompiledAccess::FullScan {
                ordered_reverse, ..
            } => {
                let active_preds = plan.preds.as_slice();
                if let Some(reverse) = ordered_reverse {
                    let mut skip = offset;
                    let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
                    let mut out_rows = Vec::with_capacity(limit.map_or(64, |l| l.min(256)));
                    let mut last_pk_val: Option<Value> = None;
                    let mut has_more = false;
                    if limit != Some(0) {
                        view.walk_rows(
                            RowScan {
                                data: &plan.data_table,
                                index: None,
                                reverse: *reverse,
                            },
                            &mut |_, raw| {
                                if let Some(iv) = IndexedRowView::parse(raw) {
                                    if !active_preds.is_empty()
                                        && !matches_templates_indexed(active_preds, &iv, params)?
                                    {
                                        return Ok(true);
                                    }
                                    if skip > 0 {
                                        skip -= 1;
                                        return Ok(true);
                                    }
                                    if let Some(lim) = limit {
                                        if out_rows.len() == lim {
                                            has_more = true;
                                            return Ok(false);
                                        }
                                        if out_rows.len() + 1 == lim {
                                            last_pk_val = Some(iv.decode_col(plan.pk_idx)?);
                                        }
                                    }
                                    let values = iv.decode_selected(&plan.proj_indices)?;
                                    out_rows.push(Row { values });
                                    Ok(out_rows.len() < want)
                                } else {
                                    let vals = decode_positional_for_table(tbl, raw)?;
                                    if !active_preds.is_empty()
                                        && !matches_templates_slice(active_preds, &vals, params)?
                                    {
                                        return Ok(true);
                                    }
                                    if skip > 0 {
                                        skip -= 1;
                                        return Ok(true);
                                    }
                                    if let Some(lim) = limit {
                                        if out_rows.len() == lim {
                                            has_more = true;
                                            return Ok(false);
                                        }
                                        if out_rows.len() + 1 == lim {
                                            last_pk_val = vals.get(plan.pk_idx).cloned();
                                        }
                                    }
                                    let values = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    out_rows.push(Row { values });
                                    Ok(out_rows.len() < want)
                                }
                            },
                        )?;
                    }
                    let next_cursor = if has_more {
                        last_pk_val.as_ref().map(format_cursor_value)
                    } else {
                        None
                    };
                    return Ok(Some((Arc::clone(&plan.columns), out_rows, next_cursor)));
                }
                let mut matched: Vec<Vec<Value>> = Vec::new();
                view.walk_rows(
                    RowScan {
                        data: &plan.data_table,
                        index: None,
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let vals = decode_positional_for_table(tbl, raw)?;
                        if active_preds.is_empty()
                            || matches_templates_slice(active_preds, &vals, params)?
                        {
                            charge(size_of::<Vec<Value>>(), 0)?;
                            matched.push(vals);
                        }
                        Ok(true)
                    },
                )?;
                sort_positional(&mut matched, &plan.order);
                let start = offset.min(matched.len());
                let end = limit.map_or(matched.len(), |l| {
                    start.saturating_add(l).min(matched.len())
                });
                let next_cursor = if start < end && end < matched.len() {
                    matched[end - 1].get(plan.pk_idx).map(format_cursor_value)
                } else {
                    None
                };
                let rows = matched
                    .into_iter()
                    .skip(start)
                    .take(end - start)
                    .map(|vals| Row {
                        values: plan
                            .proj_indices
                            .iter()
                            .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                            .collect(),
                    })
                    .collect();
                Ok(Some((Arc::clone(&plan.columns), rows, next_cursor)))
            }
        }
    }

    /// Executes a pre-compiled [`CompiledGet`] with zero re-parsing, zero re-planning,
    /// zero `Session`/`RowMap` allocation, and O(1) selective column decoding (`0x04`).
    pub fn execute_compiled_get(
        &self,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<Option<QueryResult>, HpqlError> {
        let Some((columns, rows, next_cursor)) = self.execute_compiled_get_fast(plan, params)?
        else {
            return Ok(None);
        };
        Ok(Some(QueryResult::Rows {
            columns: columns.to_vec(),
            rows,
            next_cursor,
            affected: 0,
            last_insert_id: None,
        }))
    }

    /// Attempts to execute a simple single-table `GET` query without allocating `RowMap`s.
    ///
    /// Returns `Ok(Some(result))` when handled, or `Ok(None)` to fall back to the general executor.
    #[allow(clippy::too_many_lines)]
    pub(super) fn try_exec_fast_get(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        params: &Params,
    ) -> Result<Option<QueryResult>, HpqlError> {
        if q.derived.is_some()
            || !q.joins.is_empty()
            || !q.group_by.is_empty()
            || q.having.is_some()
            || q.distinct
            || q.for_update
            || q.after.is_some()
            || q.near.is_some()
            || tbl.ttl_column.is_some()
            || has_aggregates(&q.select)
            || q.filter.as_ref().is_some_and(expr_has_subquery)
        {
            return Ok(None);
        }
        if !matches!(
            plan,
            AccessPlan::PkLookup { .. }
                | AccessPlan::PkMultiLookup { .. }
                | AccessPlan::PkRangeScan { .. }
                | AccessPlan::IndexScan { .. }
                | AccessPlan::IndexRangeScan { .. }
                | AccessPlan::IndexMultiScan { .. }
                | AccessPlan::FullScan
        ) {
            return Ok(None);
        }

        let Some(proj) = compile_projection(tbl, q) else {
            return Ok(None);
        };
        let mut preds = Vec::new();
        if let Some(filter) = &q.filter
            && !compile_filter(tbl, q, filter, params, &mut preds)?
        {
            return Ok(None);
        }
        let Some(order) = compile_order(tbl, q) else {
            return Ok(None);
        };
        let pk_idx = tbl
            .columns
            .iter()
            .position(|c| c.primary_key)
            .ok_or_else(|| {
                HpqlError::Storage(format!("table `{}` has no primary key", tbl.name))
            })?;

        let view = session.view(self);
        let db = &session.database;
        let data_tbl = Self::data_table_name(db, &tbl.name);
        let offset = q.offset.unwrap_or_default();
        let limit = q.limit;

        // 1. Direct PK lookup with zero-copy `get_with` + O(1) selective column decode (`0x04`).
        if let AccessPlan::PkLookup { key_val } = plan {
            let pk_bytes = encode_key_value(key_val);
            let mut rows = Vec::new();
            if limit != Some(0) && offset == 0 {
                let _ = view.get_with(&data_tbl, &pk_bytes, &mut |raw| {
                    if let Some(iv) = IndexedRowView::parse(raw) {
                        if matches_preds_indexed(&preds, &iv)? {
                            let values = iv.decode_selected(&proj.indices)?;
                            rows.push(Row { values });
                        }
                    } else {
                        let vals = decode_positional_for_table(tbl, raw)?;
                        if matches_preds_slice(&preds, &vals)? {
                            rows.push(proj.project(vals));
                        }
                    }
                    Ok(())
                })?;
            }
            return Ok(Some(QueryResult::Rows {
                columns: proj.columns,
                rows,
                next_cursor: None,
                affected: 0,
                last_insert_id: None,
            }));
        }

        // 2. Streaming IndexScan when index order already satisfies ORDER BY.
        if let AccessPlan::IndexScan {
            index_name,
            prefix_vals,
            ..
        } = plan
            && let Some(dir) = index_satisfies_order(tbl, q, index_name, prefix_vals.len())
        {
            let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
            let idx_orders = Self::index_column_orders(tbl, index_name);
            let prefix = Self::encode_index_prefix_vals(prefix_vals, &idx_orders);
            let reverse = dir == SortOrder::Desc;

            let mut skip = offset;
            let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
            let mut out_rows = Vec::with_capacity(limit.map_or(16, |l| l.min(64)));
            let mut last_pk_val: Option<Value> = None;
            let mut has_more = false;

            if limit != Some(0) {
                view.walk_rows(
                    RowScan {
                        data: &data_tbl,
                        index: Some((&idx_tbl, &prefix)),
                        reverse,
                    },
                    &mut |_, raw| {
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if !matches_preds_indexed(&preds, &iv)? {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            if let Some(lim) = limit
                                && out_rows.len() == lim
                            {
                                has_more = true;
                                return Ok(false);
                            }
                            if limit.is_some() {
                                last_pk_val = Some(iv.decode_col(pk_idx)?);
                            }
                            let values = iv.decode_selected(&proj.indices)?;
                            charge_row_mem(&values)?;
                            out_rows.push(Row { values });
                            Ok(out_rows.len() < want)
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if !matches_preds_slice(&preds, &vals)? {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            if let Some(lim) = limit
                                && out_rows.len() == lim
                            {
                                has_more = true;
                                return Ok(false);
                            }
                            if limit.is_some() {
                                last_pk_val = vals.get(pk_idx).cloned();
                            }
                            let row = proj.project(vals);
                            charge_row_mem(&row.values)?;
                            out_rows.push(row);
                            Ok(out_rows.len() < want)
                        }
                    },
                )?;
            }

            let next_cursor = if has_more {
                last_pk_val.as_ref().map(format_cursor_value)
            } else {
                None
            };
            return Ok(Some(QueryResult::Rows {
                columns: proj.columns,
                rows: out_rows,
                next_cursor,
                affected: 0,
                last_insert_id: None,
            }));
        }

        // 2a. Zero-RowMap streaming PkRangeScan / IndexRangeScan when order already matches ORDER BY.
        if let AccessPlan::PkRangeScan {
            start_key, end_key, ..
        } = plan
            && let Some(dir) = scan::traversal(tbl, &[], q)
        {
            let reverse = dir == SortOrder::Desc;
            let mut skip = offset;
            let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
            let mut out_rows = Vec::with_capacity(limit.map_or(32, |l| l.min(256)));
            let mut last_pk_val: Option<Value> = None;
            let mut has_more = false;
            if limit != Some(0) {
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data_tbl,
                        index: None,
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse,
                    },
                    &mut |_, raw| {
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if !matches_preds_indexed(&preds, &iv)? {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            if let Some(lim) = limit
                                && out_rows.len() == lim
                            {
                                has_more = true;
                                return Ok(false);
                            }
                            if limit.is_some() {
                                last_pk_val = Some(iv.decode_col(pk_idx)?);
                            }
                            let values = iv.decode_selected(&proj.indices)?;
                            charge_row_mem(&values)?;
                            out_rows.push(Row { values });
                            Ok(out_rows.len() < want)
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if !matches_preds_slice(&preds, &vals)? {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            if let Some(lim) = limit
                                && out_rows.len() == lim
                            {
                                has_more = true;
                                return Ok(false);
                            }
                            if limit.is_some() {
                                last_pk_val = vals.get(pk_idx).cloned();
                            }
                            let row = proj.project(vals);
                            charge_row_mem(&row.values)?;
                            out_rows.push(row);
                            Ok(out_rows.len() < want)
                        }
                    },
                )?;
            }
            let next_cursor = if has_more {
                last_pk_val.as_ref().map(format_cursor_value)
            } else {
                None
            };
            return Ok(Some(QueryResult::Rows {
                columns: proj.columns,
                rows: out_rows,
                next_cursor,
                affected: 0,
                last_insert_id: None,
            }));
        }

        if let AccessPlan::IndexRangeScan {
            index_name,
            prefix_len,
            start_key,
            end_key,
            ..
        } = plan
            && let Some(dir) = index_satisfies_order(tbl, q, index_name, *prefix_len)
        {
            let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
            let reverse = dir == SortOrder::Desc;
            let mut skip = offset;
            let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
            let mut out_rows = Vec::with_capacity(limit.map_or(32, |l| l.min(256)));
            let mut last_pk_val: Option<Value> = None;
            let mut has_more = false;
            if limit != Some(0) {
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data_tbl,
                        index: Some(&idx_tbl),
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse,
                    },
                    &mut |_, raw| {
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if !matches_preds_indexed(&preds, &iv)? {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            if let Some(lim) = limit
                                && out_rows.len() == lim
                            {
                                has_more = true;
                                return Ok(false);
                            }
                            if limit.is_some() {
                                last_pk_val = Some(iv.decode_col(pk_idx)?);
                            }
                            let values = iv.decode_selected(&proj.indices)?;
                            charge_row_mem(&values)?;
                            out_rows.push(Row { values });
                            Ok(out_rows.len() < want)
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if !matches_preds_slice(&preds, &vals)? {
                                return Ok(true);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(true);
                            }
                            if let Some(lim) = limit
                                && out_rows.len() == lim
                            {
                                has_more = true;
                                return Ok(false);
                            }
                            if limit.is_some() {
                                last_pk_val = vals.get(pk_idx).cloned();
                            }
                            let row = proj.project(vals);
                            charge_row_mem(&row.values)?;
                            out_rows.push(row);
                            Ok(out_rows.len() < want)
                        }
                    },
                )?;
            }
            let next_cursor = if has_more {
                last_pk_val.as_ref().map(format_cursor_value)
            } else {
                None
            };
            return Ok(Some(QueryResult::Rows {
                columns: proj.columns,
                rows: out_rows,
                next_cursor,
                affected: 0,
                last_insert_id: None,
            }));
        }

        // 2b. Zero-RowMap streaming FullScan (preferring a narrower covering index when available).
        if matches!(plan, AccessPlan::FullScan) {
            let mut pred_templates = Vec::new();
            let templates_ok = q
                .filter
                .as_ref()
                .is_none_or(|f| compile_pred_templates(tbl, q, f, &mut pred_templates));
            if templates_ok
                && let Some((cov_idx_tbl, reverse, cov)) = select_covering_full_scan_index(
                    db,
                    tbl,
                    q,
                    &proj.indices,
                    &pred_templates,
                    &order,
                    pk_idx,
                )
            {
                let mut skip = offset;
                let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
                let mut out_rows = Vec::with_capacity(limit.map_or(64, |l| l.min(256)));
                let mut last_pk_val: Option<Value> = None;
                let mut has_more = false;
                let mut key_vals_buf: Vec<Value> = Vec::with_capacity(cov.key_cols.len());
                if limit != Some(0) {
                    view.walk_prefix_raw(&cov_idx_tbl, &[], reverse, &mut |idx_k, idx_val| {
                        cov.decode_key_cols_into(idx_k, &mut key_vals_buf)?;
                        let pk_bytes = hpql_storage::index_value_pk(idx_val);
                        let iv = hpql_storage::index_value_covering_payload(idx_val)
                            .and_then(IndexedRowView::parse);
                        for (src, tmpl) in &cov.residual_preds {
                            let lhs = src.resolve(
                                pk_bytes,
                                &cov.pk_type,
                                iv.as_ref(),
                                &[],
                                &key_vals_buf,
                            )?;
                            if !eval_covering_pred(&lhs, tmpl, params)? {
                                return Ok(true);
                            }
                        }
                        if skip > 0 {
                            skip -= 1;
                            return Ok(true);
                        }
                        if let Some(lim) = limit
                            && out_rows.len() == lim
                        {
                            has_more = true;
                            return Ok(false);
                        }
                        if limit.is_some() {
                            last_pk_val = decode_key_value_typed(pk_bytes, &cov.pk_type);
                        }
                        let mut values = Vec::with_capacity(cov.proj.len());
                        for src in &cov.proj {
                            values.push(src.resolve(
                                pk_bytes,
                                &cov.pk_type,
                                iv.as_ref(),
                                &[],
                                &key_vals_buf,
                            )?);
                        }
                        charge_row_mem(&values)?;
                        out_rows.push(Row { values });
                        Ok(out_rows.len() < want)
                    })?;
                }
                let next_cursor = if has_more {
                    last_pk_val.as_ref().map(format_cursor_value)
                } else {
                    None
                };
                return Ok(Some(QueryResult::Rows {
                    columns: proj.columns,
                    rows: out_rows,
                    next_cursor,
                    affected: 0,
                    last_insert_id: None,
                }));
            }

            let ordered_reverse = if order.is_empty() {
                Some(false)
            } else if order.len() == 1 && order[0].0 == pk_idx {
                Some(order[0].1 == SortOrder::Desc)
            } else {
                None
            };
            if let Some(reverse) = ordered_reverse {
                let mut skip = offset;
                let want = limit.map_or(usize::MAX, |l| l.saturating_add(1));
                let mut out_rows = Vec::with_capacity(limit.map_or(64, |l| l.min(256)));
                let mut last_pk_val: Option<Value> = None;
                let mut has_more = false;
                if limit != Some(0) {
                    view.walk_rows(
                        RowScan {
                            data: &data_tbl,
                            index: None,
                            reverse,
                        },
                        &mut |_, raw| {
                            if let Some(iv) = IndexedRowView::parse(raw) {
                                if !matches_preds_indexed(&preds, &iv)? {
                                    return Ok(true);
                                }
                                if skip > 0 {
                                    skip -= 1;
                                    return Ok(true);
                                }
                                if let Some(lim) = limit
                                    && out_rows.len() == lim
                                {
                                    has_more = true;
                                    return Ok(false);
                                }
                                if limit.is_some() {
                                    last_pk_val = Some(iv.decode_col(pk_idx)?);
                                }
                                let values = iv.decode_selected(&proj.indices)?;
                                charge_row_mem(&values)?;
                                out_rows.push(Row { values });
                                Ok(out_rows.len() < want)
                            } else {
                                let vals = decode_positional_for_table(tbl, raw)?;
                                if !matches_preds_slice(&preds, &vals)? {
                                    return Ok(true);
                                }
                                if skip > 0 {
                                    skip -= 1;
                                    return Ok(true);
                                }
                                if let Some(lim) = limit
                                    && out_rows.len() == lim
                                {
                                    has_more = true;
                                    return Ok(false);
                                }
                                if limit.is_some() {
                                    last_pk_val = vals.get(pk_idx).cloned();
                                }
                                let row = proj.project(vals);
                                charge_row_mem(&row.values)?;
                                out_rows.push(row);
                                Ok(out_rows.len() < want)
                            }
                        },
                    )?;
                }
                let next_cursor = if has_more {
                    last_pk_val.as_ref().map(format_cursor_value)
                } else {
                    None
                };
                return Ok(Some(QueryResult::Rows {
                    columns: proj.columns,
                    rows: out_rows,
                    next_cursor,
                    affected: 0,
                    last_insert_id: None,
                }));
            }
        }

        // 3. Collect positional Vec<Value> rows for PkMultiLookup, IndexMultiScan, or sorted scans.
        let mut matched: Vec<Vec<Value>> = Vec::new();
        match plan {
            AccessPlan::PkMultiLookup { key_vals } => {
                let mut seen = HashSet::with_capacity(key_vals.len());
                let keys: Vec<Vec<u8>> = key_vals
                    .iter()
                    .map(encode_key_value)
                    .filter(|k| seen.insert(k.clone()))
                    .collect();
                for raw in view.get_many(&data_tbl, &keys)? {
                    let vals = decode_positional_for_table(tbl, &raw)?;
                    if matches_preds_slice(&preds, &vals)? {
                        charge(size_of::<Vec<Value>>(), 0)?;
                        matched.push(vals);
                    }
                }
            }
            AccessPlan::IndexScan {
                index_name,
                prefix_vals,
                ..
            } => {
                let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                let idx_orders = Self::index_column_orders(tbl, index_name);
                let prefix = Self::encode_index_prefix_vals(prefix_vals, &idx_orders);
                view.walk_rows(
                    RowScan {
                        data: &data_tbl,
                        index: Some((&idx_tbl, &prefix)),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let vals = decode_positional_for_table(tbl, raw)?;
                        if matches_preds_slice(&preds, &vals)? {
                            charge(size_of::<Vec<Value>>(), 0)?;
                            matched.push(vals);
                        }
                        Ok(true)
                    },
                )?;
            }
            AccessPlan::IndexMultiScan {
                index_name,
                prefixes,
            } => {
                let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                for raw in view.scan_index_multi_lookup(&idx_tbl, &data_tbl, prefixes)? {
                    let vals = decode_positional_for_table(tbl, &raw)?;
                    if matches_preds_slice(&preds, &vals)? {
                        charge(size_of::<Vec<Value>>(), 0)?;
                        matched.push(vals);
                    }
                }
            }
            AccessPlan::PkRangeScan {
                start_key, end_key, ..
            } => {
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data_tbl,
                        index: None,
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let vals = decode_positional_for_table(tbl, raw)?;
                        if matches_preds_slice(&preds, &vals)? {
                            charge(size_of::<Vec<Value>>(), 0)?;
                            matched.push(vals);
                        }
                        Ok(true)
                    },
                )?;
            }
            AccessPlan::IndexRangeScan {
                index_name,
                start_key,
                end_key,
                ..
            } => {
                let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                view.walk_rows_range(
                    RowRangeScan {
                        data: &data_tbl,
                        index: Some(&idx_tbl),
                        start_key,
                        end_key: end_key.as_deref(),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let vals = decode_positional_for_table(tbl, raw)?;
                        if matches_preds_slice(&preds, &vals)? {
                            charge(size_of::<Vec<Value>>(), 0)?;
                            matched.push(vals);
                        }
                        Ok(true)
                    },
                )?;
            }
            AccessPlan::FullScan => {
                view.walk_rows(
                    RowScan {
                        data: &data_tbl,
                        index: None,
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let vals = decode_positional_for_table(tbl, raw)?;
                        if matches_preds_slice(&preds, &vals)? {
                            charge(size_of::<Vec<Value>>(), 0)?;
                            matched.push(vals);
                        }
                        Ok(true)
                    },
                )?;
            }
            _ => unreachable!(),
        }

        sort_positional(&mut matched, &order);

        let start = offset.min(matched.len());
        let end = limit.map_or(matched.len(), |l| {
            start.saturating_add(l).min(matched.len())
        });
        let next_cursor = if start < end && end < matched.len() {
            matched[end - 1].get(pk_idx).map(format_cursor_value)
        } else {
            None
        };
        let rows = matched
            .into_iter()
            .skip(start)
            .take(end - start)
            .map(|vals| proj.project(vals))
            .collect();

        let _ = decode_selected_columns;
        Ok(Some(QueryResult::Rows {
            columns: proj.columns,
            rows,
            next_cursor,
            affected: 0,
            last_insert_id: None,
        }))
    }
}

fn eval_covering_pred(
    lhs: &Value,
    tmpl: &PredTemplate,
    params: &(impl ParamLookup + ?Sized),
) -> Result<bool, HpqlError> {
    match tmpl {
        PredTemplate::Bin { op, rhs, .. } => {
            let r = rhs.resolve(params)?;
            Ok(is_truthy(&eval_binary_values(lhs, *op, r)?))
        }
        PredTemplate::IsNull { negated, .. } => {
            let is_null = matches!(lhs, Value::Null);
            Ok(if *negated { !is_null } else { is_null })
        }
        PredTemplate::InList {
            negated, values, ..
        } => {
            if matches!(lhs, Value::Null) {
                return Ok(false);
            }
            let mut saw_null = false;
            for item in values {
                let v = item.resolve(params)?;
                if matches!(v, Value::Null) {
                    saw_null = true;
                    continue;
                }
                if values_equal(lhs, v) {
                    return Ok(!*negated);
                }
            }
            if *negated { Ok(!saw_null) } else { Ok(false) }
        }
    }
}

#[inline]
fn charge_row_mem(values: &[Value]) -> Result<(), HpqlError> {
    let bytes = size_of::<Row>()
        + values.len().saturating_mul(size_of::<Value>())
        + values.iter().map(super::heap_bytes).sum::<usize>();
    charge(bytes, 1)
}

fn sort_positional(rows: &mut [Vec<Value>], order: &[(usize, SortOrder)]) {
    if order.is_empty() {
        return;
    }
    rows.sort_by(|a, b| {
        for &(col_i, dir) in order {
            let va = a.get(col_i).unwrap_or(&Value::Null);
            let vb = b.get(col_i).unwrap_or(&Value::Null);
            let ord = compare_values(va, vb);
            let ord = match dir {
                SortOrder::Asc => ord,
                SortOrder::Desc => ord.reverse(),
            };
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        std::cmp::Ordering::Equal
    });
}

//! Zero-`RowMap`, selective-column positional fast-path executor & pre-compiled `GET` plans.
//!
//! Combines offset-indexed row decoding (`ROW_CODEC_INDEXED = 0x04`), zero-copy borrowed
//! storage lookups (`ReadView::get_with`), and pre-compiled query plans (`CompiledGet`)
//! to achieve sub-microsecond point lookups and low-microsecond index scans.

use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::{Arc, OnceLock};

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, SortOrder, TableDef, Value};
use hpql_lang::ast::{BinOp, Expr, GetQuery, SelectItem};
use hpql_storage::{ReadView, RowRangeScan, RowScan};

use super::row_codec::{IndexedRowView, ValueRef, decode_selected_columns};
use super::{
    AccessPlan, DecodedKeySlot, Engine, Params, QueryResult, Session, compare_values,
    decode_index_component, decode_index_component_slot, decode_key_value_typed,
    decode_positional_for_table, encode_index_component, encode_key_value, eval_expr,
    expr_has_subquery, format_cursor_value, has_aggregates, is_decodable_index_type, is_truthy,
    qualifier_matches_table, scan,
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

#[derive(Clone, Copy)]
struct SliceRowLookup<'a> {
    row: &'a [Value],
    cols: &'a [(usize, String)],
}

impl crate::eval::RowLookup for SliceRowLookup<'_> {
    #[inline]
    fn resolve_col(&self, col: &hpql_lang::ast::ColRef) -> Value {
        for &(ci, ref cname) in self.cols {
            if *cname == col.name {
                return self.row.get(ci).cloned().unwrap_or(Value::Null);
            }
        }
        Value::Null
    }
}

#[derive(Clone, Copy)]
struct IndexedRowLookup<'a> {
    view: IndexedRowView<'a>,
    cols: &'a [(usize, String)],
}

impl crate::eval::RowLookup for IndexedRowLookup<'_> {
    #[inline]
    fn resolve_col(&self, col: &hpql_lang::ast::ColRef) -> Value {
        for &(ci, ref cname) in self.cols {
            if *cname == col.name {
                return self.view.decode_col(ci).unwrap_or(Value::Null);
            }
        }
        Value::Null
    }
}

enum FastTribool {
    Known(Option<bool>),
    Fallback,
}

/// Zero-allocation fast-path binary comparison directly on a borrowed [`ValueRef`]
/// against a bound [`Value`] RHS.
#[inline]
fn try_eval_bin_ref(lhs: ValueRef<'_>, op: BinOp, rhs: &Value) -> FastTribool {
    if matches!(op, BinOp::Is | BinOp::IsNot) {
        if matches!(lhs, ValueRef::Null) && matches!(rhs, Value::Null) {
            return FastTribool::Known(Some(op == BinOp::Is));
        }
        if matches!(lhs, ValueRef::Null) || matches!(rhs, Value::Null) {
            return FastTribool::Known(Some(op == BinOp::IsNot));
        }
    }
    if matches!(lhs, ValueRef::Null) || matches!(rhs, Value::Null) {
        return FastTribool::Known(None);
    }
    let ord = match (lhs, rhs) {
        (ValueRef::I64(a), Value::I64(b)) | (ValueRef::Timestamp(a), Value::Timestamp(b)) => {
            a.cmp(b)
        }
        (ValueRef::I64(a), Value::I32(b)) => a.cmp(&i64::from(*b)),
        (ValueRef::I32(a), Value::I64(b)) => i64::from(a).cmp(b),
        (ValueRef::I32(a), Value::I32(b)) | (ValueRef::Date(a), Value::Date(b)) => a.cmp(b),
        (ValueRef::Bool(a), Value::Bool(b)) => a.cmp(b),
        (ValueRef::Str(a), Value::Str(b)) => a.cmp(b.as_str()),
        (ValueRef::F64(a), Value::F64(b)) if !a.is_nan() && !b.is_nan() => {
            a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal)
        }
        _ => return FastTribool::Fallback,
    };
    let res = match op {
        BinOp::Eq | BinOp::Is => ord == std::cmp::Ordering::Equal,
        BinOp::NotEq | BinOp::IsNot => ord != std::cmp::Ordering::Equal,
        BinOp::Lt => ord == std::cmp::Ordering::Less,
        BinOp::LtEq => ord != std::cmp::Ordering::Greater,
        BinOp::Gt => ord == std::cmp::Ordering::Greater,
        BinOp::GtEq => ord != std::cmp::Ordering::Less,
        _ => return FastTribool::Fallback,
    };
    FastTribool::Known(Some(res))
}

#[inline]
#[allow(clippy::float_cmp)]
fn try_eq_ref(lhs: ValueRef<'_>, rhs: &Value) -> Option<bool> {
    if matches!(lhs, ValueRef::Null) || matches!(rhs, Value::Null) {
        return Some(false);
    }
    match (lhs, rhs) {
        (ValueRef::I64(a), Value::I64(b)) | (ValueRef::Timestamp(a), Value::Timestamp(b)) => {
            Some(a == *b)
        }
        (ValueRef::I64(a), Value::I32(b)) => Some(a == i64::from(*b)),
        (ValueRef::I32(a), Value::I64(b)) => Some(i64::from(a) == *b),
        (ValueRef::I32(a), Value::I32(b)) | (ValueRef::Date(a), Value::Date(b)) => Some(a == *b),
        (ValueRef::Bool(a), Value::Bool(b)) => Some(a == *b),
        (ValueRef::Str(a), Value::Str(b)) => Some(a == b.as_str()),
        (ValueRef::F64(a), Value::F64(b)) if !a.is_nan() && !b.is_nan() => Some(a == *b),
        _ => None,
    }
}

#[derive(Clone)]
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
    ColTruthy(usize),
    Expr {
        expr: Arc<Expr>,
        cols: Vec<(usize, String)>,
    },
    Const(Option<bool>),
    Not(Box<Self>),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
}

impl PosPred {
    #[inline]
    fn eval_atom_tribool(&self, lhs: &Value) -> Result<Option<bool>, HpqlError> {
        match self {
            Self::Bin { op, rhs, .. } => {
                let out = crate::eval::sqlite_affinity_cmp_values(lhs, true, *op, rhs, false)?;
                Ok(crate::eval::as_tribool(&out))
            }
            Self::IsNull { negated, .. } => {
                let is_null = matches!(lhs, Value::Null);
                Ok(Some(if *negated { !is_null } else { is_null }))
            }
            Self::InList {
                negated, values, ..
            } => {
                if values.is_empty() {
                    return Ok(Some(*negated));
                }
                if matches!(lhs, Value::Null) {
                    return Ok(None);
                }
                let mut saw_null = false;
                for item in values {
                    charge(0, 1)?;
                    if matches!(item, Value::Null) {
                        saw_null = true;
                        continue;
                    }
                    if crate::eval::sqlite_affinity_values_equal(lhs, true, item, false) {
                        return Ok(Some(!*negated));
                    }
                }
                if saw_null {
                    Ok(None)
                } else {
                    Ok(Some(*negated))
                }
            }
            Self::ColTruthy(_) => Ok(crate::eval::as_tribool(lhs)),
            _ => unreachable!(),
        }
    }

    pub(crate) fn collect_cols(&self, out: &mut Vec<usize>) {
        match self {
            Self::Bin { col, .. }
            | Self::IsNull { col, .. }
            | Self::InList { col, .. }
            | Self::ColTruthy(col) => {
                if !out.contains(col) {
                    out.push(*col);
                }
            }
            Self::Expr { cols, .. } => {
                for (c, _) in cols {
                    if !out.contains(c) {
                        out.push(*c);
                    }
                }
            }
            Self::Const(_) => {}
            Self::Not(inner) => inner.collect_cols(out),
            Self::And(l, r) | Self::Or(l, r) => {
                l.collect_cols(out);
                r.collect_cols(out);
            }
        }
    }

    pub(crate) fn references_any_col(&self, cols: &[usize]) -> bool {
        match self {
            Self::Bin { col, .. }
            | Self::IsNull { col, .. }
            | Self::InList { col, .. }
            | Self::ColTruthy(col) => cols.contains(col),
            Self::Expr { cols: ecols, .. } => ecols.iter().any(|(c, _)| cols.contains(c)),
            Self::Const(_) => false,
            Self::Not(inner) => inner.references_any_col(cols),
            Self::And(l, r) | Self::Or(l, r) => {
                l.references_any_col(cols) || r.references_any_col(cols)
            }
        }
    }

    fn eval_tribool_slice(&self, row: &[Value]) -> Result<Option<bool>, HpqlError> {
        match self {
            Self::Bin { col, .. }
            | Self::IsNull { col, .. }
            | Self::InList { col, .. }
            | Self::ColTruthy(col) => {
                let lhs = row.get(*col).unwrap_or(&Value::Null);
                self.eval_atom_tribool(lhs)
            }
            Self::Expr { expr, cols } => {
                static EMPTY_PARAMS: OnceLock<Params> = OnceLock::new();
                let empty_params = EMPTY_PARAMS.get_or_init(Params::new);
                let lookup = SliceRowLookup { row, cols };
                let out = crate::eval::eval_expr_with_lookup(expr, lookup, empty_params)?;
                Ok(crate::eval::as_tribool(&out))
            }
            Self::Const(v) => Ok(*v),
            Self::Not(inner) => Ok(inner.eval_tribool_slice(row)?.map(|b| !b)),
            Self::And(l, r) => {
                let lv = l.eval_tribool_slice(row)?;
                if lv == Some(false) {
                    return Ok(Some(false));
                }
                let rv = r.eval_tribool_slice(row)?;
                Ok(match (lv, rv) {
                    (Some(true), Some(true)) => Some(true),
                    (_, Some(false)) => Some(false),
                    _ => None,
                })
            }
            Self::Or(l, r) => {
                let lv = l.eval_tribool_slice(row)?;
                if lv == Some(true) {
                    return Ok(Some(true));
                }
                let rv = r.eval_tribool_slice(row)?;
                Ok(match (lv, rv) {
                    (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                })
            }
        }
    }

    fn eval_tribool_indexed(&self, view: &IndexedRowView<'_>) -> Result<Option<bool>, HpqlError> {
        match self {
            Self::IsNull { col, negated } => {
                let is_null = view.col_is_null(*col);
                Ok(Some(if *negated { !is_null } else { is_null }))
            }
            Self::Bin { col, op, rhs } => {
                let vref = view.col_ref(*col)?;
                if let FastTribool::Known(fast) = try_eval_bin_ref(vref, *op, rhs) {
                    return Ok(fast);
                }
                let lhs = vref.to_owned_value(view, *col)?;
                self.eval_atom_tribool(&lhs)
            }
            Self::InList {
                col,
                negated,
                values,
            } => {
                if values.is_empty() {
                    return Ok(Some(*negated));
                }
                let vref = view.col_ref(*col)?;
                if matches!(vref, ValueRef::Null) {
                    return Ok(None);
                }
                let mut saw_null = false;
                let mut owned_fallback: Option<Value> = None;
                for item in values {
                    charge(0, 1)?;
                    if matches!(item, Value::Null) {
                        saw_null = true;
                        continue;
                    }
                    let matched = if let Some(eq) = try_eq_ref(vref, item) {
                        eq
                    } else {
                        let lhs = match owned_fallback.as_ref() {
                            Some(v) => v,
                            None => owned_fallback.insert(vref.to_owned_value(view, *col)?),
                        };
                        crate::eval::sqlite_affinity_values_equal(lhs, true, item, false)
                    };
                    if matched {
                        return Ok(Some(!*negated));
                    }
                }
                if saw_null {
                    Ok(None)
                } else {
                    Ok(Some(*negated))
                }
            }
            Self::ColTruthy(col) => {
                let lhs = view.decode_col(*col)?;
                self.eval_atom_tribool(&lhs)
            }
            Self::Expr { expr, cols } => {
                static EMPTY_PARAMS: OnceLock<Params> = OnceLock::new();
                let empty_params = EMPTY_PARAMS.get_or_init(Params::new);
                let lookup = IndexedRowLookup { view: *view, cols };
                let out = crate::eval::eval_expr_with_lookup(expr, lookup, empty_params)?;
                Ok(crate::eval::as_tribool(&out))
            }
            Self::Const(v) => Ok(*v),
            Self::Not(inner) => Ok(inner.eval_tribool_indexed(view)?.map(|b| !b)),
            Self::And(l, r) => {
                let lv = l.eval_tribool_indexed(view)?;
                if lv == Some(false) {
                    return Ok(Some(false));
                }
                let rv = r.eval_tribool_indexed(view)?;
                Ok(match (lv, rv) {
                    (Some(true), Some(true)) => Some(true),
                    (_, Some(false)) => Some(false),
                    _ => None,
                })
            }
            Self::Or(l, r) => {
                let lv = l.eval_tribool_indexed(view)?;
                if lv == Some(true) {
                    return Ok(Some(true));
                }
                let rv = r.eval_tribool_indexed(view)?;
                Ok(match (lv, rv) {
                    (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                })
            }
        }
    }

    #[inline]
    fn eval_slice(&self, row: &[Value]) -> Result<bool, HpqlError> {
        Ok(self.eval_tribool_slice(row)? == Some(true))
    }

    #[inline]
    fn eval_indexed(&self, view: &IndexedRowView<'_>) -> Result<bool, HpqlError> {
        Ok(self.eval_tribool_indexed(view)? == Some(true))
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
            Self::Param(name) => {
                if let Some(v) = params.get_param(name) {
                    Ok(v)
                } else if crate::eval::is_sqlite_mode() && !crate::eval::strict_unbound_params() {
                    static NULL_VAL: Value = Value::Null;
                    Ok(&NULL_VAL)
                } else {
                    Err(HpqlError::Syntax {
                        offset: 0,
                        message: format!("missing parameter `${name}`"),
                    })
                }
            }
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
                let r = rhs.resolve(params)?;
                let vref = view.col_ref(*col)?;
                if let FastTribool::Known(fast) = try_eval_bin_ref(vref, *op, r) {
                    return Ok(fast == Some(true));
                }
                let lhs = vref.to_owned_value(view, *col)?;
                Ok(is_truthy(&crate::eval::sqlite_affinity_cmp_values(
                    &lhs, true, *op, r, false,
                )?))
            }
            Self::IsNull { col, negated } => {
                let is_null = view.col_is_null(*col);
                Ok(if *negated { !is_null } else { is_null })
            }
            Self::InList {
                col,
                negated,
                values,
            } => {
                if values.is_empty() {
                    return Ok(*negated);
                }
                let vref = view.col_ref(*col)?;
                if matches!(vref, ValueRef::Null) {
                    return Ok(false);
                }
                let mut saw_null = false;
                let mut owned_fallback: Option<Value> = None;
                for item in values {
                    charge(0, 1)?;
                    let v = item.resolve(params)?;
                    if matches!(v, Value::Null) {
                        saw_null = true;
                        continue;
                    }
                    let matched = if let Some(eq) = try_eq_ref(vref, v) {
                        eq
                    } else {
                        let lhs = match owned_fallback.as_ref() {
                            Some(val) => val,
                            None => owned_fallback.insert(vref.to_owned_value(view, *col)?),
                        };
                        crate::eval::sqlite_affinity_values_equal(lhs, true, v, false)
                    };
                    if matched {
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
                Ok(is_truthy(&crate::eval::sqlite_affinity_cmp_values(
                    lhs, true, *op, r, false,
                )?))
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
                if values.is_empty() {
                    return Ok(*negated);
                }
                let lhs = row.get(*col).unwrap_or(&Value::Null);
                if matches!(lhs, Value::Null) {
                    return Ok(false);
                }
                let mut saw_null = false;
                for item in values {
                    charge(0, 1)?;
                    let v = item.resolve(params)?;
                    if matches!(v, Value::Null) {
                        saw_null = true;
                        continue;
                    }
                    if crate::eval::sqlite_affinity_values_equal(lhs, true, v, false) {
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

    #[inline]
    fn decode_key_slots_into(
        &self,
        idx_key: &[u8],
        slots: &mut Vec<DecodedKeySlot>,
        scratch: &mut Vec<u8>,
    ) -> Result<(), HpqlError> {
        if self.key_cols.is_empty() {
            return Ok(());
        }
        slots.clear();
        scratch.clear();
        let mut off = 0usize;
        for (col_type, order) in &self.key_cols {
            let (slot, next_off) =
                decode_index_component_slot(idx_key, off, col_type, *order, scratch).ok_or_else(
                    || HpqlError::Storage("corrupt index key component in covering scan".into()),
                )?;
            slots.push(slot);
            off = next_off;
        }
        Ok(())
    }
}

#[inline]
fn pk_as_str(pk_bytes: &[u8]) -> Option<&str> {
    let (&tag, payload) = pk_bytes.split_first()?;
    if tag == 0x06 {
        std::str::from_utf8(payload).ok()
    } else {
        None
    }
}

#[inline]
fn pk_as_bytes(pk_bytes: &[u8]) -> Option<&[u8]> {
    let (&tag, payload) = pk_bytes.split_first()?;
    (tag == 0x07).then_some(payload)
}

#[inline]
fn pk_as_i64(pk_bytes: &[u8]) -> Option<i64> {
    let (&tag, payload) = pk_bytes.split_first()?;
    match tag {
        0x03 if payload.len() == 8 => {
            let bits = u64::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000_0000_0000;
            Some(i64::from_be_bytes(bits.to_be_bytes()))
        }
        0x02 | 0x05 if payload.len() == 4 => {
            let bits = u32::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000;
            Some(i64::from(i32::from_be_bytes(bits.to_be_bytes())))
        }
        _ => None,
    }
}

#[inline]
fn pk_as_i32(pk_bytes: &[u8]) -> Option<i32> {
    let (&tag, payload) = pk_bytes.split_first()?;
    match tag {
        0x02 | 0x05 if payload.len() == 4 => {
            let bits = u32::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000;
            Some(i32::from_be_bytes(bits.to_be_bytes()))
        }
        0x03 if payload.len() == 8 => {
            let bits = u64::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000_0000_0000;
            i32::try_from(i64::from_be_bytes(bits.to_be_bytes())).ok()
        }
        _ => None,
    }
}

#[inline]
fn pk_as_f64(pk_bytes: &[u8]) -> Option<f64> {
    let (&tag, payload) = pk_bytes.split_first()?;
    match tag {
        0x04 if payload.len() == 8 => {
            let ordered = u64::from_be_bytes(payload.try_into().ok()?);
            let bits = if ordered & (1_u64 << 63) != 0 {
                ordered ^ (1_u64 << 63)
            } else {
                !ordered
            };
            Some(f64::from_bits(bits))
        }
        0x02 if payload.len() == 4 => {
            let bits = u32::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000;
            Some(f64::from(i32::from_be_bytes(bits.to_be_bytes())))
        }
        0x03 if payload.len() == 8 => {
            let bits = u64::from_be_bytes(payload.try_into().ok()?) ^ 0x8000_0000_0000_0000;
            #[allow(clippy::cast_precision_loss)]
            Some(i64::from_be_bytes(bits.to_be_bytes()) as f64)
        }
        _ => None,
    }
}

#[inline]
fn pk_as_bool(pk_bytes: &[u8]) -> Option<bool> {
    let (&tag, payload) = pk_bytes.split_first()?;
    (tag == 0x01 && payload.len() == 1).then(|| payload[0] != 0)
}

#[inline]
fn pk_is_null(pk_bytes: &[u8]) -> bool {
    pk_bytes == [0x00]
}

#[inline]
fn val_as_str(v: &Value) -> Option<&str> {
    match v {
        Value::Str(s) | Value::Json(s) => Some(s.as_str()),
        _ => None,
    }
}

#[inline]
fn val_as_bytes(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

#[inline]
fn val_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::I64(n) | Value::Timestamp(n) => Some(*n),
        Value::I32(n) | Value::Date(n) => Some(i64::from(*n)),
        _ => None,
    }
}

#[inline]
fn val_as_i32(v: &Value) -> Option<i32> {
    match v {
        Value::I32(n) | Value::Date(n) => Some(*n),
        Value::I64(n) | Value::Timestamp(n) => i32::try_from(*n).ok(),
        _ => None,
    }
}

#[inline]
fn val_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::F64(f) => Some(*f),
        Value::I32(n) => Some(f64::from(*n)),
        #[allow(clippy::cast_precision_loss)]
        Value::I64(n) => Some(*n as f64),
        _ => None,
    }
}

#[inline]
fn val_as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        _ => None,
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

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn resolve_from_slots(
        &self,
        pk_bytes: &[u8],
        pk_type: &hpql_core::ColumnType,
        iv: Option<&IndexedRowView<'_>>,
        prefix_vals: &[&Value],
        idx_key: &[u8],
        key_slots: &[DecodedKeySlot],
        key_scratch: &[u8],
    ) -> Result<Value, HpqlError> {
        match self {
            Self::Pk => decode_key_value_typed(pk_bytes, pk_type)
                .ok_or_else(|| HpqlError::Storage("corrupt primary key in covering index".into())),
            Self::PrefixParam(i) => Ok(prefix_vals[*i].clone()),
            Self::KeyCol(i) => match key_slots.get(*i) {
                Some(slot) => slot.to_value(idx_key, key_scratch),
                None => Ok(Value::Null),
            },
            Self::IncludeCol(i) => match iv {
                Some(view) => view.decode_col(*i),
                None => Ok(Value::Null),
            },
        }
    }

    #[inline]
    fn str_col<'a>(
        &self,
        pk_bytes: &'a [u8],
        iv: Option<&IndexedRowView<'a>>,
        prefix_vals: &'a [&'a Value],
        idx_key: &'a [u8],
        key_slots: &'a [DecodedKeySlot],
        key_scratch: &'a [u8],
    ) -> Option<&'a str> {
        match self {
            Self::Pk => pk_as_str(pk_bytes),
            Self::PrefixParam(i) => prefix_vals.get(*i).and_then(|v| val_as_str(v)),
            Self::KeyCol(i) => key_slots
                .get(*i)
                .and_then(|s| s.as_str(idx_key, key_scratch)),
            Self::IncludeCol(i) => iv.and_then(|v| v.col_str(*i)),
        }
    }

    #[inline]
    fn bytes_col<'a>(
        &self,
        pk_bytes: &'a [u8],
        iv: Option<&IndexedRowView<'a>>,
        prefix_vals: &'a [&'a Value],
        idx_key: &'a [u8],
        key_slots: &'a [DecodedKeySlot],
        key_scratch: &'a [u8],
    ) -> Option<&'a [u8]> {
        match self {
            Self::Pk => pk_as_bytes(pk_bytes),
            Self::PrefixParam(i) => prefix_vals.get(*i).and_then(|v| val_as_bytes(v)),
            Self::KeyCol(i) => key_slots
                .get(*i)
                .and_then(|s| s.as_bytes(idx_key, key_scratch)),
            Self::IncludeCol(i) => iv.and_then(|v| v.col_bytes(*i)),
        }
    }

    #[inline]
    fn i64_col(
        &self,
        pk_bytes: &[u8],
        iv: Option<&IndexedRowView<'_>>,
        prefix_vals: &[&Value],
        key_slots: &[DecodedKeySlot],
    ) -> Option<i64> {
        match self {
            Self::Pk => pk_as_i64(pk_bytes),
            Self::PrefixParam(i) => prefix_vals.get(*i).and_then(|v| val_as_i64(v)),
            Self::KeyCol(i) => key_slots.get(*i).and_then(DecodedKeySlot::as_i64),
            Self::IncludeCol(i) => iv.and_then(|v| v.col_i64(*i).ok().flatten()),
        }
    }

    #[inline]
    fn i32_col(
        &self,
        pk_bytes: &[u8],
        iv: Option<&IndexedRowView<'_>>,
        prefix_vals: &[&Value],
        key_slots: &[DecodedKeySlot],
    ) -> Option<i32> {
        match self {
            Self::Pk => pk_as_i32(pk_bytes),
            Self::PrefixParam(i) => prefix_vals.get(*i).and_then(|v| val_as_i32(v)),
            Self::KeyCol(i) => key_slots.get(*i).and_then(DecodedKeySlot::as_i32),
            Self::IncludeCol(i) => iv.and_then(|v| v.col_i32(*i)),
        }
    }

    #[inline]
    fn f64_col(
        &self,
        pk_bytes: &[u8],
        iv: Option<&IndexedRowView<'_>>,
        prefix_vals: &[&Value],
        key_slots: &[DecodedKeySlot],
    ) -> Option<f64> {
        match self {
            Self::Pk => pk_as_f64(pk_bytes),
            Self::PrefixParam(i) => prefix_vals.get(*i).and_then(|v| val_as_f64(v)),
            Self::KeyCol(i) => key_slots.get(*i).and_then(DecodedKeySlot::as_f64),
            Self::IncludeCol(i) => iv.and_then(|v| v.col_f64(*i)),
        }
    }

    #[inline]
    fn bool_col(
        &self,
        pk_bytes: &[u8],
        iv: Option<&IndexedRowView<'_>>,
        prefix_vals: &[&Value],
        key_slots: &[DecodedKeySlot],
    ) -> Option<bool> {
        match self {
            Self::Pk => pk_as_bool(pk_bytes),
            Self::PrefixParam(i) => prefix_vals.get(*i).and_then(|v| val_as_bool(v)),
            Self::KeyCol(i) => key_slots.get(*i).and_then(DecodedKeySlot::as_bool),
            Self::IncludeCol(i) => iv.and_then(|v| v.col_bool(*i)),
        }
    }

    #[inline]
    fn is_null(
        &self,
        pk_bytes: &[u8],
        iv: Option<&IndexedRowView<'_>>,
        prefix_vals: &[&Value],
        key_slots: &[DecodedKeySlot],
    ) -> bool {
        match self {
            Self::Pk => pk_is_null(pk_bytes),
            Self::PrefixParam(i) => prefix_vals.get(*i).is_none_or(|v| matches!(v, Value::Null)),
            Self::KeyCol(i) => key_slots.get(*i).is_none_or(DecodedKeySlot::is_null),
            Self::IncludeCol(i) => iv.is_none_or(|v| v.col_is_null(*i)),
        }
    }
}

#[derive(Debug)]
enum StreamRowBacking<'a> {
    Values(&'a [Value]),
    Indexed {
        view: IndexedRowView<'a>,
        proj: &'a [usize],
    },
    Covering {
        pk_bytes: &'a [u8],
        iv: Option<IndexedRowView<'a>>,
        prefix_vals: &'a [&'a Value],
        idx_key: &'a [u8],
        key_slots: &'a [DecodedKeySlot],
        key_scratch: &'a [u8],
        spec: &'a CoveringSpec,
    },
}

/// Zero-copy borrowed row view yielded by streaming `execute_compiled_get_each*` scans.
///
/// Directly borrows UTF-8 string and byte columns from storage block slices (or a per-scan
/// scratch buffer for escaped/descending index keys) without materializing `Vec<Value>` or
/// allocating heap `String`s per row.
#[derive(Debug)]
pub struct StreamRow<'a> {
    columns: &'a [String],
    backing: StreamRowBacking<'a>,
    materialized: OnceLock<Vec<Value>>,
}

impl<'a> StreamRow<'a> {
    #[inline]
    fn from_values(columns: &'a [String], values: &'a [Value]) -> Self {
        Self {
            columns,
            backing: StreamRowBacking::Values(values),
            materialized: OnceLock::new(),
        }
    }

    #[inline]
    fn from_indexed(columns: &'a [String], view: IndexedRowView<'a>, proj: &'a [usize]) -> Self {
        Self {
            columns,
            backing: StreamRowBacking::Indexed { view, proj },
            materialized: OnceLock::new(),
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn from_covering(
        columns: &'a [String],
        pk_bytes: &'a [u8],
        iv: Option<IndexedRowView<'a>>,
        prefix_vals: &'a [&'a Value],
        idx_key: &'a [u8],
        key_slots: &'a [DecodedKeySlot],
        key_scratch: &'a [u8],
        spec: &'a CoveringSpec,
    ) -> Self {
        Self {
            columns,
            backing: StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                idx_key,
                key_slots,
                key_scratch,
                spec,
            },
            materialized: OnceLock::new(),
        }
    }

    /// Returns the already-materialized values slice if [`Self::values`] was called previously.
    #[must_use]
    #[inline]
    pub fn materialized(&self) -> Option<&[Value]> {
        match &self.backing {
            StreamRowBacking::Values(vals) => Some(vals),
            _ => self.materialized.get().map(Vec::as_slice),
        }
    }

    /// Returns all projected column values, lazily materializing once on demand.
    #[must_use]
    pub fn values(&self) -> &[Value] {
        match &self.backing {
            StreamRowBacking::Values(vals) => vals,
            _ => self
                .materialized
                .get_or_init(|| self.decode_all().unwrap_or_default())
                .as_slice(),
        }
    }

    /// Column names for this streaming row.
    #[must_use]
    #[inline]
    pub const fn columns(&self) -> &'a [String] {
        self.columns
    }

    /// Number of projected columns in this row.
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.columns.len()
    }

    /// Returns `true` when this row has zero projected columns.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.columns.is_empty()
    }

    /// Zero-copy borrowed UTF-8 string access for column `index`.
    #[must_use]
    #[inline]
    pub fn str_col(&self, index: usize) -> Option<&'a str> {
        match &self.backing {
            StreamRowBacking::Values(vals) => vals.get(index).and_then(val_as_str),
            StreamRowBacking::Indexed { view, proj } => view.col_str(*proj.get(index)?),
            StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                idx_key,
                key_slots,
                key_scratch,
                spec,
            } => spec.proj.get(index)?.str_col(
                pk_bytes,
                iv.as_ref(),
                prefix_vals,
                idx_key,
                key_slots,
                key_scratch,
            ),
        }
    }

    /// Zero-copy borrowed byte-slice access for column `index`.
    #[must_use]
    #[inline]
    pub fn bytes_col(&self, index: usize) -> Option<&'a [u8]> {
        match &self.backing {
            StreamRowBacking::Values(vals) => vals.get(index).and_then(val_as_bytes),
            StreamRowBacking::Indexed { view, proj } => view.col_bytes(*proj.get(index)?),
            StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                idx_key,
                key_slots,
                key_scratch,
                spec,
            } => spec.proj.get(index)?.bytes_col(
                pk_bytes,
                iv.as_ref(),
                prefix_vals,
                idx_key,
                key_slots,
                key_scratch,
            ),
        }
    }

    /// Zero-allocation `i64` extraction for column `index`.
    #[must_use]
    #[inline]
    pub fn i64_col(&self, index: usize) -> Option<i64> {
        match &self.backing {
            StreamRowBacking::Values(vals) => vals.get(index).and_then(val_as_i64),
            StreamRowBacking::Indexed { view, proj } => {
                view.col_i64(*proj.get(index)?).ok().flatten()
            }
            StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                key_slots,
                spec,
                ..
            } => spec
                .proj
                .get(index)?
                .i64_col(pk_bytes, iv.as_ref(), prefix_vals, key_slots),
        }
    }

    /// Zero-allocation `i32` extraction for column `index`.
    #[must_use]
    #[inline]
    pub fn i32_col(&self, index: usize) -> Option<i32> {
        match &self.backing {
            StreamRowBacking::Values(vals) => vals.get(index).and_then(val_as_i32),
            StreamRowBacking::Indexed { view, proj } => view.col_i32(*proj.get(index)?),
            StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                key_slots,
                spec,
                ..
            } => spec
                .proj
                .get(index)?
                .i32_col(pk_bytes, iv.as_ref(), prefix_vals, key_slots),
        }
    }

    /// Zero-allocation `f64` extraction for column `index`.
    #[must_use]
    #[inline]
    pub fn f64_col(&self, index: usize) -> Option<f64> {
        match &self.backing {
            StreamRowBacking::Values(vals) => vals.get(index).and_then(val_as_f64),
            StreamRowBacking::Indexed { view, proj } => view.col_f64(*proj.get(index)?),
            StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                key_slots,
                spec,
                ..
            } => spec
                .proj
                .get(index)?
                .f64_col(pk_bytes, iv.as_ref(), prefix_vals, key_slots),
        }
    }

    /// Zero-allocation `bool` extraction for column `index`.
    #[must_use]
    #[inline]
    pub fn bool_col(&self, index: usize) -> Option<bool> {
        match &self.backing {
            StreamRowBacking::Values(vals) => vals.get(index).and_then(val_as_bool),
            StreamRowBacking::Indexed { view, proj } => view.col_bool(*proj.get(index)?),
            StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                key_slots,
                spec,
                ..
            } => spec
                .proj
                .get(index)?
                .bool_col(pk_bytes, iv.as_ref(), prefix_vals, key_slots),
        }
    }

    /// Zero-allocation `NULL` check for column `index`.
    #[must_use]
    #[inline]
    pub fn is_null_col(&self, index: usize) -> bool {
        match &self.backing {
            StreamRowBacking::Values(vals) => {
                vals.get(index).is_none_or(|v| matches!(v, Value::Null))
            }
            StreamRowBacking::Indexed { view, proj } => proj
                .get(index)
                .is_none_or(|&col_idx| view.col_is_null(col_idx)),
            StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                key_slots,
                spec,
                ..
            } => spec
                .proj
                .get(index)
                .is_none_or(|src| src.is_null(pk_bytes, iv.as_ref(), prefix_vals, key_slots)),
        }
    }

    /// Lazily decodes a single column at `index` into an owned [`Value`].
    pub fn decode_col(&self, index: usize) -> Result<Value, HpqlError> {
        if index >= self.columns.len() {
            return Err(HpqlError::Storage(format!(
                "column index {index} out of bounds (len {})",
                self.columns.len()
            )));
        }
        match &self.backing {
            StreamRowBacking::Values(vals) => Ok(vals.get(index).cloned().unwrap_or(Value::Null)),
            StreamRowBacking::Indexed { view, proj } => view.decode_col(proj[index]),
            StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                idx_key,
                key_slots,
                key_scratch,
                spec,
            } => spec.proj[index].resolve_from_slots(
                pk_bytes,
                &spec.pk_type,
                iv.as_ref(),
                prefix_vals,
                idx_key,
                key_slots,
                key_scratch,
            ),
        }
    }

    /// Materializes every projected column into an owned `Vec<Value>`.
    pub fn decode_all(&self) -> Result<Vec<Value>, HpqlError> {
        match &self.backing {
            StreamRowBacking::Values(vals) => Ok(vals.to_vec()),
            StreamRowBacking::Indexed { view, proj } => view.decode_selected(proj),
            StreamRowBacking::Covering {
                pk_bytes,
                iv,
                prefix_vals,
                idx_key,
                key_slots,
                key_scratch,
                spec,
            } => {
                let mut out = Vec::with_capacity(spec.proj.len());
                for src in &spec.proj {
                    out.push(src.resolve_from_slots(
                        pk_bytes,
                        &spec.pk_type,
                        iv.as_ref(),
                        prefix_vals,
                        idx_key,
                        key_slots,
                        key_scratch,
                    )?);
                }
                Ok(out)
            }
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
    if idx.has_expr_keys() {
        return None;
    }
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
    /// Unfiltered `SELECT COUNT(*)` answered directly from table metadata (`ReadView::row_count`).
    TableCount {
        /// `true` when the query omitted explicit `SCAN` and thus requires `strict_indexes == false`.
        requires_non_strict: bool,
    },
    /// Index-only `SELECT COUNT(*)` answered directly from block key headers (`ReadView::count_prefix`)
    /// with zero data-table reads and zero row decoding.
    IndexPrefixCount {
        idx_table: String,
        prefix_exprs: Vec<(ConstOrParam, SortOrder, hpql_core::ColumnType, bool)>,
    },
}

/// Pre-compiled, schema-generation-pinned execution plan for simple single-table `GET` queries.
///
/// Stored inside `hpql_embedded::PreparedStatement` to skip lexing, parsing, planning,
/// table-name formatting, and `HashMap` parameter construction on repeated queries.
#[derive(Debug, Clone)]
pub struct CompiledGet {
    engine_id: u64,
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
    offset_param: Option<String>,
    limit: Option<usize>,
    limit_param: Option<String>,
}

fn resolve_compiled_limit_offset(
    plan: &CompiledGet,
    params: &(impl ParamLookup + ?Sized),
) -> Result<(usize, Option<usize>), HpqlError> {
    let offset = if let Some(pname) = &plan.offset_param {
        match params.get_param(pname) {
            Some(Value::I64(n)) => usize::try_from((*n).max(0)).unwrap_or(usize::MAX),
            Some(Value::I32(n)) => usize::try_from((*n).max(0)).unwrap_or(usize::MAX),
            Some(Value::Null) => 0,
            Some(other) => {
                return Err(HpqlError::TypeMismatch {
                    expected: "integer".into(),
                    actual: format!("{other:?}"),
                });
            }
            None => {
                if crate::eval::is_sqlite_mode() && !crate::eval::strict_unbound_params() {
                    0
                } else {
                    return Err(HpqlError::Syntax {
                        offset: 0,
                        message: format!("unbound parameter `${pname}`"),
                    });
                }
            }
        }
    } else {
        plan.offset
    };
    let limit = if let Some(pname) = &plan.limit_param {
        match params.get_param(pname) {
            Some(Value::I64(n)) if *n >= 0 => Some(usize::try_from(*n).unwrap_or(usize::MAX)),
            Some(Value::I32(n)) if *n >= 0 => Some(usize::try_from(*n).unwrap_or(usize::MAX)),
            Some(Value::I64(_) | Value::I32(_) | Value::Null) => None,
            Some(other) => {
                return Err(HpqlError::TypeMismatch {
                    expected: "integer".into(),
                    actual: format!("{other:?}"),
                });
            }
            None => {
                if crate::eval::is_sqlite_mode() && !crate::eval::strict_unbound_params() {
                    None
                } else {
                    return Err(HpqlError::Syntax {
                        offset: 0,
                        message: format!("unbound parameter `${pname}`"),
                    });
                }
            }
        }
    } else {
        plan.limit
    };
    Ok((offset, limit))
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

    /// Returns `true` when this plan executes as an index-only or metadata-only `COUNT(*)`.
    #[must_use]
    pub const fn uses_index_count(&self) -> bool {
        matches!(
            self.access,
            CompiledAccess::TableCount { .. } | CompiledAccess::IndexPrefixCount { .. }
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

#[inline]
fn col_pos_alias(
    tbl: &TableDef,
    alias: Option<&str>,
    col: &hpql_lang::ast::ColRef,
) -> Option<usize> {
    if !qualifier_matches_table(col.qualifier.as_deref(), &tbl.name, alias) {
        return None;
    }
    tbl.resolve_column_index(&col.name)
}

pub(super) fn col_pos(tbl: &TableDef, q: &GetQuery, col: &hpql_lang::ast::ColRef) -> Option<usize> {
    col_pos_alias(tbl, q.alias.as_deref(), col)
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
                    if c.hidden {
                        continue;
                    }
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
                    if c.hidden {
                        continue;
                    }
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

/// Streaming callback receiving a zero-copy [`StreamRow`] during `query_each`.
pub type RowStreamCallback<'a> =
    dyn FnMut(&StreamRow<'_>) -> Result<ControlFlow<()>, HpqlError> + 'a;

fn compile_count_star_column(q: &GetQuery) -> Option<String> {
    let [
        SelectItem::Expr {
            expr:
                Expr::FuncCall {
                    name,
                    distinct: false,
                    args,
                },
            alias,
        },
    ] = q.select.as_slice()
    else {
        return None;
    };
    if !name.eq_ignore_ascii_case("count")
        || !matches!(args.as_slice(), [Expr::Str(s)] if s == "*")
        || !q.order_by.is_empty()
    {
        return None;
    }
    Some(alias.clone().unwrap_or_else(|| "count".to_owned()))
}

fn flip_cmp(op: BinOp) -> BinOp {
    match op {
        BinOp::Lt => BinOp::Gt,
        BinOp::LtEq => BinOp::GtEq,
        BinOp::Gt => BinOp::Lt,
        BinOp::GtEq => BinOp::LtEq,
        other => other,
    }
}

fn parse_const_literal(expr: &Expr) -> Option<Value> {
    match parse_const_or_param(expr)? {
        ConstOrParam::Const(v) => Some(v),
        ConstOrParam::Param(_) => None,
    }
}

fn compile_partial_expr_fallback(tbl: &TableDef, expr: &Expr) -> Result<PosPred, HpqlError> {
    let mut col_indices = Vec::new();
    super::validate_deterministic_row_expr(tbl, expr, "partial index WHERE", &mut col_indices)?;
    let cols = col_indices
        .into_iter()
        .map(|ci| (ci, tbl.columns[ci].name.clone()))
        .collect();
    Ok(PosPred::Expr {
        expr: Arc::new(expr.clone()),
        cols,
    })
}

/// Compiles a deterministic row-local partial index `WHERE` predicate into a [`PosPred`] tree.
/// Simple column comparisons execute zero-`RowMap`, while general deterministic scalar/JSON
/// expressions (e.g. `json_valid(payload)`, `lower(email)`, `CASE WHEN ...`) fall back to
/// `PosPred::Expr`; rejects subqueries, `$params`, unknown columns, and non-deterministic calls.
#[allow(clippy::too_many_lines)]
pub(crate) fn compile_partial_where(tbl: &TableDef, expr: &Expr) -> Result<PosPred, HpqlError> {
    match expr {
        Expr::Bool(b) => Ok(PosPred::Const(Some(*b))),
        Expr::Null => Ok(PosPred::Const(None)),
        Expr::Col(col) => {
            let idx = col_pos_unaliased(tbl, col).ok_or_else(|| {
                HpqlError::Storage(format!(
                    "partial index WHERE references unknown column `{}` on `{}`",
                    col.name, tbl.name
                ))
            })?;
            Ok(PosPred::ColTruthy(idx))
        }
        Expr::Not(inner) => Ok(PosPred::Not(Box::new(compile_partial_where(tbl, inner)?))),
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => Ok(PosPred::And(
            Box::new(compile_partial_where(tbl, left)?),
            Box::new(compile_partial_where(tbl, right)?),
        )),
        Expr::Binary {
            left,
            op: BinOp::Or,
            right,
        } => Ok(PosPred::Or(
            Box::new(compile_partial_where(tbl, left)?),
            Box::new(compile_partial_where(tbl, right)?),
        )),
        Expr::Binary { left, op, right }
            if matches!(
                op,
                BinOp::Eq | BinOp::NotEq | BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq
            ) =>
        {
            if let Expr::Col(col) = left.as_ref()
                && let Some(rhs) = parse_const_literal(right)
            {
                let idx = col_pos_unaliased(tbl, col).ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "partial index WHERE references unknown column `{}` on `{}`",
                        col.name, tbl.name
                    ))
                })?;
                return Ok(PosPred::Bin {
                    col: idx,
                    op: *op,
                    rhs,
                });
            }
            if let Expr::Col(col) = right.as_ref()
                && let Some(lhs) = parse_const_literal(left)
            {
                let idx = col_pos_unaliased(tbl, col).ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "partial index WHERE references unknown column `{}` on `{}`",
                        col.name, tbl.name
                    ))
                })?;
                return Ok(PosPred::Bin {
                    col: idx,
                    op: flip_cmp(*op),
                    rhs: lhs,
                });
            }
            compile_partial_expr_fallback(tbl, expr)
        }
        Expr::IsNull {
            expr: inner,
            negated,
        } => {
            if let Expr::Col(col) = inner.as_ref() {
                let idx = col_pos_unaliased(tbl, col).ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "partial index WHERE references unknown column `{}` on `{}`",
                        col.name, tbl.name
                    ))
                })?;
                return Ok(PosPred::IsNull {
                    col: idx,
                    negated: *negated,
                });
            }
            compile_partial_expr_fallback(tbl, expr)
        }
        Expr::InList {
            expr: inner,
            list,
            negated,
        } => {
            if let Expr::Col(col) = inner.as_ref()
                && list.iter().all(|item| parse_const_literal(item).is_some())
            {
                let idx = col_pos_unaliased(tbl, col).ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "partial index WHERE references unknown column `{}` on `{}`",
                        col.name, tbl.name
                    ))
                })?;
                let values = list
                    .iter()
                    .filter_map(parse_const_literal)
                    .collect::<Vec<_>>();
                return Ok(PosPred::InList {
                    col: idx,
                    negated: *negated,
                    values,
                });
            }
            compile_partial_expr_fallback(tbl, expr)
        }
        Expr::FuncCall {
            name,
            distinct: false,
            args,
        } if name.eq_ignore_ascii_case("between") && args.len() == 3 => {
            if let Expr::Col(col) = &args[0]
                && let (Some(lo), Some(hi)) =
                    (parse_const_literal(&args[1]), parse_const_literal(&args[2]))
            {
                let idx = col_pos_unaliased(tbl, col).ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "partial index WHERE references unknown column `{}` on `{}`",
                        col.name, tbl.name
                    ))
                })?;
                return Ok(PosPred::And(
                    Box::new(PosPred::Bin {
                        col: idx,
                        op: BinOp::GtEq,
                        rhs: lo,
                    }),
                    Box::new(PosPred::Bin {
                        col: idx,
                        op: BinOp::LtEq,
                        rhs: hi,
                    }),
                ));
            }
            compile_partial_expr_fallback(tbl, expr)
        }
        _ => compile_partial_expr_fallback(tbl, expr),
    }
}

fn pred_template_to_const_expr(tbl: &TableDef, pred: &PredTemplate) -> Option<Expr> {
    let val_to_expr = |v: &Value| -> Option<Expr> {
        match v {
            Value::Null => Some(Expr::Null),
            Value::Bool(b) => Some(Expr::Bool(*b)),
            Value::I32(n) => Some(Expr::Int(i64::from(*n))),
            Value::I64(n) => Some(Expr::Int(*n)),
            Value::F64(f) => Some(Expr::Float(*f)),
            Value::Str(s) => Some(Expr::Str(s.clone())),
            _ => None,
        }
    };
    let col_expr = |col: usize| -> Expr {
        Expr::Col(hpql_lang::ast::ColRef {
            qualifier: None,
            name: tbl.columns[col].name.clone(),
        })
    };
    match pred {
        PredTemplate::Bin {
            col,
            op,
            rhs: ConstOrParam::Const(v),
        } => Some(Expr::Binary {
            left: Box::new(col_expr(*col)),
            op: *op,
            right: Box::new(val_to_expr(v)?),
        }),
        PredTemplate::Bin {
            rhs: ConstOrParam::Param(_),
            ..
        } => None,
        PredTemplate::IsNull { col, negated } => Some(Expr::IsNull {
            expr: Box::new(col_expr(*col)),
            negated: *negated,
        }),
        PredTemplate::InList {
            col,
            negated,
            values,
        } => {
            let mut list = Vec::with_capacity(values.len());
            for cp in values {
                let ConstOrParam::Const(v) = cp else {
                    return None;
                };
                list.push(val_to_expr(v)?);
            }
            Some(Expr::InList {
                expr: Box::new(col_expr(*col)),
                list,
                negated: *negated,
            })
        }
    }
}

fn extract_count_eq(tbl: &TableDef, q: &GetQuery, expr: &Expr) -> Option<(usize, ConstOrParam)> {
    let Expr::Binary {
        left,
        op: BinOp::Eq,
        right,
    } = expr
    else {
        return None;
    };
    if let Expr::Col(col) = left.as_ref()
        && let Some(rhs) = parse_const_or_param(right)
    {
        return col_pos(tbl, q, col).map(|idx| (idx, rhs));
    }
    if let Expr::Col(col) = right.as_ref()
        && let Some(lhs) = parse_const_or_param(left)
    {
        return col_pos(tbl, q, col).map(|idx| (idx, lhs));
    }
    None
}

type TrailingRangeSpec = (usize, SortOrder, Vec<(BinOp, ConstOrParam)>);
type CountCandidate = (
    (
        usize,
        bool,
        std::cmp::Reverse<usize>,
        std::cmp::Reverse<usize>,
    ),
    CompiledAccess,
);

#[allow(clippy::too_many_lines)]
fn compile_pred_templates_alias(
    tbl: &TableDef,
    alias: Option<&str>,
    expr: &Expr,
    out: &mut Vec<PredTemplate>,
) -> bool {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            compile_pred_templates_alias(tbl, alias, left, out)
                && compile_pred_templates_alias(tbl, alias, right, out)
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
                let Some(idx) = col_pos_alias(tbl, alias, col) else {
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
                let Some(idx) = col_pos_alias(tbl, alias, col) else {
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
            let Some(idx) = col_pos_alias(tbl, alias, col) else {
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
            let Some(idx) = col_pos_alias(tbl, alias, col) else {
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
            let Some(idx) = col_pos_alias(tbl, alias, col) else {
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

fn compile_pred_templates(
    tbl: &TableDef,
    q: &GetQuery,
    expr: &Expr,
    out: &mut Vec<PredTemplate>,
) -> bool {
    compile_pred_templates_alias(tbl, q.alias.as_deref(), expr, out)
}

fn col_pos_unaliased(tbl: &TableDef, col: &hpql_lang::ast::ColRef) -> Option<usize> {
    if !qualifier_matches_table(col.qualifier.as_deref(), &tbl.name, None) {
        return None;
    }
    tbl.resolve_column_index(&col.name)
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

pub(super) fn compile_filter_for_alias(
    tbl: &TableDef,
    alias: Option<&str>,
    expr: &Expr,
    params: &Params,
    out: &mut Vec<PosPred>,
) -> Result<bool, HpqlError> {
    let mut templates = Vec::new();
    if !compile_pred_templates_alias(tbl, alias, expr, &mut templates) {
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

pub(super) fn compile_filter(
    tbl: &TableDef,
    q: &GetQuery,
    expr: &Expr,
    params: &Params,
    out: &mut Vec<PosPred>,
) -> Result<bool, HpqlError> {
    compile_filter_for_alias(tbl, q.alias.as_deref(), expr, params, out)
}

fn compile_order(tbl: &TableDef, q: &GetQuery) -> Option<Vec<(usize, SortOrder)>> {
    let mut order = Vec::with_capacity(q.order_by.len());
    for item in &q.order_by {
        if item.has_non_default_nulls() {
            return None;
        }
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
    scan::traversal_index(tbl, &idx, prefix_len, q)
}

#[inline]
pub(super) fn matches_preds_indexed(
    preds: &[PosPred],
    view: &IndexedRowView<'_>,
) -> Result<bool, HpqlError> {
    for pred in preds {
        if !pred.eval_indexed(view)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[inline]
pub(super) fn matches_preds_slice(preds: &[PosPred], row: &[Value]) -> Result<bool, HpqlError> {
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

pub(super) fn encode_value_for_key(
    val: &Value,
    expected: &hpql_core::ColumnType,
) -> Option<Vec<u8>> {
    if value_matches_col_type(val, expected) {
        return Some(encode_key_value(val));
    }
    match crate::eval::coerce_exact_eq_probe(val, expected, true, "key") {
        crate::eval::EqProbe::Match(coerced) => Some(encode_key_value(&coerced)),
        crate::eval::EqProbe::Impossible | crate::eval::EqProbe::Passthrough(_) => None,
    }
}

/// Encodes an index prefix only when every non-null parameter matches the exact schema type
/// (or coerces cleanly under `SQLite` numeric affinity).
/// Returns `Ok(Some((prefix, has_null)))` when exact (or null), or `Ok(None)` to fall back to
/// the general executor for cross-type SQL comparisons (e.g. `i64 = f64`).
fn encode_exact_prefix_from_templates(
    exprs: &[(ConstOrParam, SortOrder, hpql_core::ColumnType, bool)],
    params: &(impl ParamLookup + ?Sized),
) -> Result<Option<(Vec<u8>, bool)>, HpqlError> {
    let mut out = Vec::with_capacity(32);
    for (cp, order, col_type, _) in exprs {
        let raw = cp.resolve(params)?;
        if matches!(raw, Value::Null) {
            return Ok(Some((out, true)));
        }
        if value_matches_col_type(raw, col_type) {
            encode_index_component(raw, *order, &mut out);
        } else if let Some(coerced) = crate::eval::apply_sqlite_numeric_affinity(raw, col_type)
            && value_matches_col_type(&coerced, col_type)
        {
            encode_index_component(&coerced, *order, &mut out);
        } else {
            return Ok(None);
        }
    }
    Ok(Some((out, false)))
}

/// Returns `Ok(Some((prefix_bytes, all_exact_types, has_null)))`, or `Ok(None)` to fall back
/// to the general executor when a parameter cannot be coerced to the indexed column type.
#[allow(clippy::type_complexity)]
fn encode_prefix_from_templates(
    exprs: &[(ConstOrParam, SortOrder, hpql_core::ColumnType, bool)],
    params: &(impl ParamLookup + ?Sized),
) -> Result<Option<(Vec<u8>, bool, bool)>, HpqlError> {
    let mut out = Vec::with_capacity(32);
    let mut all_exact = true;
    for (cp, order, col_type, nullable) in exprs {
        let raw = cp.resolve(params)?;
        if matches!(raw, Value::Null) {
            return Ok(Some((out, false, true)));
        }
        if value_matches_col_type(raw, col_type) {
            encode_index_component(raw, *order, &mut out);
        } else {
            all_exact = false;
            match crate::eval::coerce_exact_eq_probe(raw, col_type, *nullable, "key") {
                crate::eval::EqProbe::Match(coerced) => {
                    encode_index_component(&coerced, *order, &mut out);
                }
                crate::eval::EqProbe::Impossible | crate::eval::EqProbe::Passthrough(_) => {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some((out, all_exact, false)))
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
        if !crate::opt::fast_read_enabled() {
            return Ok(None);
        }
        let hpql_lang::Statement::Get(q) = stmt else {
            return Ok(None);
        };
        if q.derived.is_some()
            || q.table_func.is_some()
            || !q.ctes.is_empty()
            || !q.set_ops.is_empty()
            || !q.joins.is_empty()
            || !q.group_by.is_empty()
            || q.having.is_some()
            || q.distinct
            || q.for_update
            || q.after.is_some()
            || q.near.is_some()
            || q.index_hint.is_some()
            || super::sys_tables::is_virtual_system_table(&q.table)
            || super::has_window_functions(&q.select)
            || q.filter.as_ref().is_some_and(expr_has_subquery)
        {
            return Ok(None);
        }

        let limit_param = match &q.limit_expr {
            None => None,
            Some(Expr::Param(p)) => Some(p.clone()),
            Some(_) => return Ok(None),
        };
        let offset_param = match &q.offset_expr {
            None => None,
            Some(Expr::Param(p)) => Some(p.clone()),
            Some(_) => return Ok(None),
        };

        let schema_gen = self.schema_generation();
        let Ok(tbl) = self.get_table(db, &q.table) else {
            return Ok(None);
        };
        if tbl.has_virtual_generated_columns() || tbl.columns.iter().any(|c| c.collate_nocase) {
            return Ok(None);
        }
        if tbl.ttl_column.is_some() {
            return Ok(None);
        }

        // Pre-compiled COUNT(*) fast path (unfiltered table count or index-only prefix count).
        if has_aggregates(&q.select) {
            let Some(count_col) = compile_count_star_column(q) else {
                return Ok(None);
            };
            let Some(pk_idx) = tbl.columns.iter().position(|c| c.primary_key) else {
                return Ok(None);
            };
            if q.filter.is_none() {
                return Ok(Some(CompiledGet {
                    engine_id: self.id,
                    schema_generation: schema_gen,
                    database: db.to_owned(),
                    data_table: Self::data_table_name(db, &tbl.name),
                    table: tbl,
                    access: CompiledAccess::TableCount {
                        requires_non_strict: !q.allow_scan,
                    },
                    columns: Arc::from(vec![count_col]),
                    proj_indices: Vec::new(),
                    preds: Vec::new(),
                    order: Vec::new(),
                    pk_idx,
                    offset: q.offset.unwrap_or_default(),
                    offset_param,
                    limit: q.limit,
                    limit_param,
                }));
            }
            let filter = q.filter.as_ref().expect("filter is_some");
            let mut q_conj = Vec::new();
            super::collect_and_conjuncts(filter, &mut q_conj);
            let mut eq_map: Vec<(usize, ConstOrParam)> = Vec::new();
            for c in &q_conj {
                if let Some(eq) = extract_count_eq(&tbl, q, c) {
                    eq_map.push(eq);
                }
            }
            let mut best: Option<CountCandidate> = None;
            for idx in Self::all_indexes(&tbl) {
                if idx.has_expr_keys() {
                    continue;
                }
                if !super::filter_implies_partial_index(
                    q.filter.as_ref(),
                    idx.where_sql.as_deref(),
                    &tbl.name,
                    q.alias.as_deref(),
                    None,
                ) {
                    continue;
                }
                let idx_where_expr = match idx.where_sql.as_deref() {
                    Some(w) => match super::cached_partial_where_expr(w) {
                        Ok(expr) => Some(expr),
                        Err(_) => continue,
                    },
                    None => None,
                };
                let mut prefix_exprs = Vec::new();
                let mut prefix_cols = Vec::new();
                for (cname, ord) in &idx.columns {
                    let Some(cidx) = tbl.columns.iter().position(|c| &c.name == cname) else {
                        break;
                    };
                    if let Some((_, cp)) = eq_map.iter().find(|(c, _)| *c == cidx) {
                        let cdef = &tbl.columns[cidx];
                        prefix_exprs.push((cp.clone(), *ord, cdef.col_type.clone(), cdef.nullable));
                        prefix_cols.push(cidx);
                    } else {
                        break;
                    }
                }
                if prefix_exprs.is_empty() && idx_where_expr.is_none() {
                    continue;
                }
                // Verify 100% of WHERE conjuncts are covered by `(prefix_cols, idx_where_expr)`
                // and no prefix column is constrained by conflicting duplicate equalities.
                let mut eq_hits = vec![0usize; prefix_cols.len()];
                let mut all_covered = true;
                for c in &q_conj {
                    if let Some((col, _)) = extract_count_eq(&tbl, q, c)
                        && let Some(pos) = prefix_cols.iter().position(|p| *p == col)
                    {
                        eq_hits[pos] += 1;
                        if eq_hits[pos] > 1 {
                            all_covered = false;
                            break;
                        }
                        continue;
                    }
                    if let Some(iw) = idx_where_expr.as_deref()
                        && super::partial_index_implies_expr(
                            iw,
                            c,
                            &tbl.name,
                            q.alias.as_deref(),
                            None,
                        )
                    {
                        continue;
                    }
                    all_covered = false;
                    break;
                }
                if !all_covered {
                    continue;
                }
                // Prefer longest matched prefix, then partial index, then narrowest index
                // (fewest INCLUDE and key columns = more keys packed per 16 KiB block).
                let rank = (
                    prefix_exprs.len(),
                    idx_where_expr.is_some(),
                    std::cmp::Reverse(idx.include.len()),
                    std::cmp::Reverse(idx.columns.len()),
                );
                if best.as_ref().is_none_or(|(b_rank, _)| rank > *b_rank) {
                    best = Some((
                        rank,
                        CompiledAccess::IndexPrefixCount {
                            idx_table: Self::idx_table_name(db, &tbl.name, &idx.name),
                            prefix_exprs,
                        },
                    ));
                }
            }
            let Some((_, access)) = best else {
                return Ok(None);
            };
            return Ok(Some(CompiledGet {
                engine_id: self.id,
                schema_generation: schema_gen,
                database: db.to_owned(),
                data_table: Self::data_table_name(db, &tbl.name),
                table: tbl,
                access,
                columns: Arc::from(vec![count_col]),
                proj_indices: Vec::new(),
                preds: Vec::new(),
                order: Vec::new(),
                pk_idx,
                offset: q.offset.unwrap_or_default(),
                offset_param,
                limit: q.limit,
                limit_param,
            }));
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
        if tbl.is_composite_pk() {
            if !q.allow_scan || !order.is_empty() || q.limit.is_some() || limit_param.is_some() {
                return Ok(None);
            }
            return Ok(Some(CompiledGet {
                engine_id: self.id,
                schema_generation: schema_gen,
                database: db.to_owned(),
                data_table: Self::data_table_name(db, &tbl.name),
                table: tbl,
                access: CompiledAccess::FullScan {
                    ordered_reverse: Some(false),
                    requires_non_strict: false,
                    covering: None,
                },
                columns: Arc::from(proj.columns),
                proj_indices: proj.indices,
                preds,
                order,
                pk_idx,
                offset: q.offset.unwrap_or_default(),
                offset_param,
                limit: None,
                limit_param: None,
            }));
        }

        // Extract equality and range predicates on columns to select PK or best secondary index once.
        let mut eq_map: Vec<(usize, usize, ConstOrParam)> = Vec::new();
        let mut range_map: Vec<(usize, BinOp, ConstOrParam)> = Vec::new();
        for (pred_idx, p) in preds.iter().enumerate() {
            if let PredTemplate::Bin { col, op, rhs } = p {
                match op {
                    BinOp::Eq => eq_map.push((pred_idx, *col, rhs.clone())),
                    BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq => {
                        range_map.push((*col, *op, rhs.clone()));
                    }
                    _ => {}
                }
            }
        }

        let access = if let Some((pk_pred_idx, _, key_cp)) =
            eq_map.iter().find(|(_, c, _)| *c == pk_idx)
        {
            let residual_preds = preds
                .iter()
                .enumerate()
                .filter(|&(idx, _)| idx != *pk_pred_idx)
                .map(|(_, p)| p.clone())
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
                if idx.has_expr_keys() {
                    continue;
                }
                if !super::filter_implies_partial_index(
                    q.filter.as_ref(),
                    idx.where_sql.as_deref(),
                    &tbl.name,
                    q.alias.as_deref(),
                    None,
                ) {
                    continue;
                }
                let idx_where_expr = idx
                    .where_sql
                    .as_deref()
                    .and_then(|w| super::cached_partial_where_expr(w).ok());
                let mut prefix_exprs = Vec::new();
                let mut prefix_cols = Vec::new();
                let mut consumed_eq_preds = Vec::new();
                let mut trailing_range: Option<TrailingRangeSpec> = None;
                for (cname, ord) in &idx.columns {
                    let Some(cidx) = tbl.columns.iter().position(|c| &c.name == cname) else {
                        break;
                    };
                    if let Some((pred_idx, _, cp)) = eq_map.iter().find(|(_, c, _)| *c == cidx) {
                        let cdef = &tbl.columns[cidx];
                        prefix_exprs.push((cp.clone(), *ord, cdef.col_type.clone(), cdef.nullable));
                        prefix_cols.push(cidx);
                        consumed_eq_preds.push(*pred_idx);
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
                    .enumerate()
                    .filter(|&(pred_idx, p)| {
                        if consumed_eq_preds.contains(&pred_idx) {
                            return false;
                        }
                        if let Some(iw) = idx_where_expr.as_deref()
                            && let Some(expr) = pred_template_to_const_expr(&tbl, p)
                            && super::partial_index_implies_expr(iw, &expr, &tbl.name, None, None)
                        {
                            return false;
                        }
                        true
                    })
                    .map(|(_, p)| p.clone())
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
            engine_id: self.id,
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
            offset_param,
            limit: q.limit,
            limit_param,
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
        self.execute_compiled_get_fast_on_view(self.storage.as_ref(), true, true, plan, params)
    }

    /// Executes a pre-compiled [`CompiledGet`] against `self.storage` with explicit `strict_indexes`.
    #[allow(clippy::type_complexity)]
    pub fn execute_compiled_get_fast_with_strict(
        &self,
        strict_indexes: bool,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<Option<(Arc<[String]>, Vec<Row>, Option<String>)>, HpqlError> {
        self.execute_compiled_get_fast_on_view(
            self.storage.as_ref(),
            strict_indexes,
            true,
            plan,
            params,
        )
    }

    /// Executes a pre-compiled [`CompiledGet`] in `SQLite` compatibility mode (non-strict indexes
    /// with `SQLite` `INTEGER`/`REAL`/`NUMERIC` affinity coercion active for the duration of the read).
    #[allow(clippy::type_complexity)]
    pub fn execute_compiled_get_fast_sqlite(
        &self,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<Option<(Arc<[String]>, Vec<Row>, Option<String>)>, HpqlError> {
        let _guard = crate::eval::SessionDmlGuard::enter(0, 0, 0, true);
        self.execute_compiled_get_fast_on_view(self.storage.as_ref(), false, false, plan, params)
    }

    /// Validates engine ownership, active transaction health, live RBAC grants, and
    /// tenant/database isolation before running a pre-compiled [`CompiledGet`] on `session`.
    ///
    /// Returns `Ok(true)` when safe to execute `plan` directly, `Ok(false)` when the plan
    /// does not apply to `session.database` or pending DDL (requiring fallback to `execute`),
    /// and `Err(...)` (fail-closed) on cross-engine, failed-transaction, or unauthorized access.
    fn authorize_compiled_get_in_session(
        &self,
        session: &Session,
        plan: &CompiledGet,
    ) -> Result<bool, HpqlError> {
        if plan.engine_id != self.id {
            return Err(HpqlError::TransactionState(
                "compiled statement belongs to another engine",
            ));
        }
        if let Some(tx) = &session.tx {
            if !Arc::ptr_eq(&tx.locks.manager, &self.locks) {
                return Err(HpqlError::TransactionState(
                    "transaction belongs to another engine",
                ));
            }
            if tx.failed {
                return Err(HpqlError::TransactionState(
                    "transaction failed, rollback required",
                ));
            }
            if tx.generation != self.schema_generation() {
                return Err(HpqlError::TransactionConflict);
            }
        }
        if session.is_authenticated() {
            let _ = self.quiescent_seq()?;
            self.authorize_session_table_privilege(
                session,
                &session.database,
                &plan.table.name,
                super::Privilege::Read,
            )?;
            if plan.database != session.database {
                // Fail closed with PermissionDenied if the caller also lacks Read on the
                // plan's compiled database; otherwise force fallback to `session.database`.
                self.authorize_session_table_privilege(
                    session,
                    &plan.database,
                    &plan.table.name,
                    super::Privilege::Read,
                )?;
                return Ok(false);
            }
        } else if plan.database != session.database {
            return Ok(false);
        }
        if session.has_pending_catalog() {
            return Ok(false);
        }
        Ok(true)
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
        if !self.authorize_compiled_get_in_session(session, plan)? {
            return Ok(None);
        }
        let seq_before = if session.tx.is_none() {
            Some(self.quiescent_seq()?)
        } else {
            None
        };
        let _guard = crate::eval::SessionDmlGuard::enter(
            session.last_changes,
            session.last_insert_rowid.unwrap_or(0),
            session.total_changes,
            session.sqlite_mode,
        );
        let res = self.execute_compiled_get_fast_on_view(
            session.view(self),
            session.strict_indexes,
            !session.sqlite_mode,
            plan,
            params,
        )?;
        if let Some(seq) = seq_before
            && self
                .schema_commit_seq
                .load(std::sync::atomic::Ordering::Acquire)
                != seq
        {
            return Ok(None);
        }
        Ok(res)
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
        if !self.authorize_compiled_get_in_session(session, plan)? {
            return Ok(false);
        }
        let _guard = crate::eval::SessionDmlGuard::enter(
            session.last_changes,
            session.last_insert_rowid.unwrap_or(0),
            session.total_changes,
            session.sqlite_mode,
        );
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
        if plan.engine_id != self.id {
            return Err(HpqlError::TransactionState(
                "compiled statement belongs to another engine",
            ));
        }
        if self.schema_generation() != plan.schema_generation {
            return Ok(false);
        }
        if matches!(
            plan.access,
            CompiledAccess::FullScan {
                requires_non_strict: true,
                ..
            } | CompiledAccess::TableCount {
                requires_non_strict: true
            }
        ) && strict_indexes
        {
            return Ok(false);
        }
        let tbl = &plan.table;
        let (offset, limit) = resolve_compiled_limit_offset(plan, params)?;
        if limit == Some(0) {
            return Ok(true);
        }
        let cols: &[String] = &plan.columns;
        let mut row_buf: Vec<Value> = Vec::new();

        match &plan.access {
            CompiledAccess::TableCount { .. } => {
                if offset == 0 {
                    let count = view.row_count(&plan.data_table)?;
                    let val = [Value::I64(i64::try_from(count).unwrap_or(i64::MAX))];
                    let sr = StreamRow::from_values(cols, &val);
                    let _ = callback(&sr)?;
                }
                Ok(true)
            }
            CompiledAccess::IndexPrefixCount {
                idx_table,
                prefix_exprs,
            } => {
                let Some((prefix, has_null)) =
                    encode_exact_prefix_from_templates(prefix_exprs, params)?
                else {
                    return Ok(false);
                };
                if offset == 0 {
                    let count = if has_null {
                        0_u64
                    } else {
                        view.count_prefix(idx_table, &prefix)?
                    };
                    let val = [Value::I64(i64::try_from(count).unwrap_or(i64::MAX))];
                    let sr = StreamRow::from_values(cols, &val);
                    let _ = callback(&sr)?;
                }
                Ok(true)
            }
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
                            let Some(encoded) = encode_value_for_key(raw_key, pk_type) else {
                                return Ok(false);
                            };
                            heap_key = encoded;
                            &heap_key
                        };
                        let _ = view.get_with(&plan.data_table, pk_bytes, &mut |raw| {
                            if let Some(iv) = IndexedRowView::parse(raw) {
                                if active_preds.is_empty()
                                    || matches_templates_indexed(active_preds, &iv, params)?
                                {
                                    let sr = StreamRow::from_indexed(cols, iv, &plan.proj_indices);
                                    let _ = callback(&sr)?;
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
                                    let sr = StreamRow::from_values(cols, &row_buf);
                                    let _ = callback(&sr)?;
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
                let Some((prefix, all_exact, has_null)) =
                    encode_prefix_from_templates(prefix_exprs, params)?
                else {
                    return Ok(false);
                };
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
                    let mut key_slots: Vec<DecodedKeySlot> = Vec::with_capacity(cov.key_cols.len());
                    let mut key_scratch: Vec<u8> = Vec::new();
                    view.walk_prefix_raw(idx_table, &prefix, *reverse, &mut |idx_k, idx_val| {
                        cov.decode_key_slots_into(idx_k, &mut key_slots, &mut key_scratch)?;
                        let pk_bytes = hpql_storage::index_value_pk(idx_val);
                        let iv = hpql_storage::index_value_covering_payload(idx_val)
                            .and_then(IndexedRowView::parse);
                        for (src, tmpl) in &cov.residual_preds {
                            let lhs = src.resolve_from_slots(
                                pk_bytes,
                                &cov.pk_type,
                                iv.as_ref(),
                                &prefix_vals,
                                idx_k,
                                &key_slots,
                                &key_scratch,
                            )?;
                            if !eval_covering_pred(&lhs, tmpl, params)? {
                                return Ok(true);
                            }
                        }
                        if skip > 0 {
                            skip -= 1;
                            return Ok(true);
                        }
                        let sr = StreamRow::from_covering(
                            cols,
                            pk_bytes,
                            iv,
                            &prefix_vals,
                            idx_k,
                            &key_slots,
                            &key_scratch,
                            cov,
                        );
                        emitted += 1;
                        if matches!(callback(&sr)?, ControlFlow::Break(())) {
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
                            let sr = StreamRow::from_indexed(cols, iv, &plan.proj_indices);
                            emitted += 1;
                            if matches!(callback(&sr)?, ControlFlow::Break(())) {
                                return Ok(false);
                            }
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
                            let sr = StreamRow::from_values(cols, &row_buf);
                            emitted += 1;
                            if matches!(callback(&sr)?, ControlFlow::Break(())) {
                                return Ok(false);
                            }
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
                    return Ok(false);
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
                            let sr = StreamRow::from_indexed(cols, iv, &plan.proj_indices);
                            emitted += 1;
                            if matches!(callback(&sr)?, ControlFlow::Break(())) {
                                return Ok(false);
                            }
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
                            let sr = StreamRow::from_values(cols, &row_buf);
                            emitted += 1;
                            if matches!(callback(&sr)?, ControlFlow::Break(())) {
                                return Ok(false);
                            }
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
                let Some((prefix, _, has_null)) =
                    encode_prefix_from_templates(prefix_exprs, params)?
                else {
                    return Ok(false);
                };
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
                    return Ok(false);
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
                            let sr = StreamRow::from_indexed(cols, iv, &plan.proj_indices);
                            emitted += 1;
                            if matches!(callback(&sr)?, ControlFlow::Break(())) {
                                return Ok(false);
                            }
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
                            let sr = StreamRow::from_values(cols, &row_buf);
                            emitted += 1;
                            if matches!(callback(&sr)?, ControlFlow::Break(())) {
                                return Ok(false);
                            }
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
                let mut key_slots: Vec<DecodedKeySlot> = Vec::with_capacity(cov.key_cols.len());
                let mut key_scratch: Vec<u8> = Vec::new();
                view.walk_prefix_raw(cov_idx_tbl, &[], *reverse, &mut |idx_k, idx_val| {
                    cov.decode_key_slots_into(idx_k, &mut key_slots, &mut key_scratch)?;
                    let pk_bytes = hpql_storage::index_value_pk(idx_val);
                    let iv = hpql_storage::index_value_covering_payload(idx_val)
                        .and_then(IndexedRowView::parse);
                    for (src, tmpl) in &cov.residual_preds {
                        let lhs = src.resolve_from_slots(
                            pk_bytes,
                            &cov.pk_type,
                            iv.as_ref(),
                            &[],
                            idx_k,
                            &key_slots,
                            &key_scratch,
                        )?;
                        if !eval_covering_pred(&lhs, tmpl, params)? {
                            return Ok(true);
                        }
                    }
                    if skip > 0 {
                        skip -= 1;
                        return Ok(true);
                    }
                    let sr = StreamRow::from_covering(
                        cols,
                        pk_bytes,
                        iv,
                        &[],
                        idx_k,
                        &key_slots,
                        &key_scratch,
                        cov,
                    );
                    emitted += 1;
                    if matches!(callback(&sr)?, ControlFlow::Break(())) {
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
                            let sr = StreamRow::from_indexed(cols, iv, &plan.proj_indices);
                            emitted += 1;
                            if matches!(callback(&sr)?, ControlFlow::Break(())) {
                                return Ok(false);
                            }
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
                            let sr = StreamRow::from_values(cols, &row_buf);
                            emitted += 1;
                            if matches!(callback(&sr)?, ControlFlow::Break(())) {
                                return Ok(false);
                            }
                        }
                        Ok(limit.is_none_or(|lim| emitted < lim))
                    },
                )?;
                Ok(true)
            }
            // Requires in-memory sort: delegate to `execute_compiled_get_fast_on_view` and stream sorted rows.
            _ => {
                let Some((hdrs, rows, _)) = self.execute_compiled_get_fast_on_view(
                    view,
                    strict_indexes,
                    false,
                    plan,
                    params,
                )?
                else {
                    return Ok(false);
                };
                for row in rows {
                    let sr = StreamRow::from_values(&hdrs, &row.values);
                    if matches!(callback(&sr)?, ControlFlow::Break(())) {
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
        need_cursor: bool,
        plan: &CompiledGet,
        params: &(impl ParamLookup + ?Sized),
    ) -> Result<Option<(Arc<[String]>, Vec<Row>, Option<String>)>, HpqlError> {
        if plan.engine_id != self.id {
            return Err(HpqlError::TransactionState(
                "compiled statement belongs to another engine",
            ));
        }
        if self.schema_generation() != plan.schema_generation {
            return Ok(None);
        }
        if matches!(
            plan.access,
            CompiledAccess::FullScan {
                requires_non_strict: true,
                ..
            } | CompiledAccess::TableCount {
                requires_non_strict: true
            }
        ) && strict_indexes
        {
            return Ok(None);
        }
        let tbl = &plan.table;
        let (offset, limit) = resolve_compiled_limit_offset(plan, params)?;

        match &plan.access {
            CompiledAccess::TableCount { .. } => {
                let rows = if limit != Some(0) && offset == 0 {
                    let count = view.row_count(&plan.data_table)?;
                    vec![Row {
                        values: vec![Value::I64(i64::try_from(count).unwrap_or(i64::MAX))],
                    }]
                } else {
                    Vec::new()
                };
                Ok(Some((Arc::clone(&plan.columns), rows, None)))
            }
            CompiledAccess::IndexPrefixCount {
                idx_table,
                prefix_exprs,
            } => {
                let Some((prefix, has_null)) =
                    encode_exact_prefix_from_templates(prefix_exprs, params)?
                else {
                    return Ok(None);
                };
                let rows = if limit != Some(0) && offset == 0 {
                    let count = if has_null {
                        0_u64
                    } else {
                        view.count_prefix(idx_table, &prefix)?
                    };
                    vec![Row {
                        values: vec![Value::I64(i64::try_from(count).unwrap_or(i64::MAX))],
                    }]
                } else {
                    Vec::new()
                };
                Ok(Some((Arc::clone(&plan.columns), rows, None)))
            }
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
                            let Some(encoded) = encode_value_for_key(raw_key, pk_type) else {
                                return Ok(None);
                            };
                            heap_key = encoded;
                            &heap_key
                        };
                        let _ = view.get_with(&plan.data_table, pk_bytes, &mut |raw| {
                            if let Some(iv) = IndexedRowView::parse(raw) {
                                if active_preds.is_empty()
                                    || matches_templates_indexed(active_preds, &iv, params)?
                                {
                                    let values = iv.decode_selected(&plan.proj_indices)?;
                                    charge_row_mem(&values)?;
                                    rows.push(Row { values });
                                }
                            } else {
                                let vals = decode_positional_for_table(tbl, raw)?;
                                if active_preds.is_empty()
                                    || matches_templates_slice(active_preds, &vals, params)?
                                {
                                    let values: Vec<Value> = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    charge_row_mem(&values)?;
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
                let Some((prefix, all_exact, has_null)) =
                    encode_prefix_from_templates(prefix_exprs, params)?
                else {
                    return Ok(None);
                };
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
                    let want = limit.map_or(usize::MAX, |l| {
                        if need_cursor { l.saturating_add(1) } else { l }
                    });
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
                                charge_row_mem(&values)?;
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
                    let want = limit.map_or(usize::MAX, |l| {
                        if need_cursor { l.saturating_add(1) } else { l }
                    });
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
                                    charge_row_mem(&values)?;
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
                                    let values: Vec<Value> = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    charge_row_mem(&values)?;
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
                            charge_row_mem(&vals)?;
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
                    return Ok(None);
                };
                let active_preds = plan.preds.as_slice();
                if let Some(reverse) = ordered_reverse {
                    let mut skip = offset;
                    let want = limit.map_or(usize::MAX, |l| {
                        if need_cursor { l.saturating_add(1) } else { l }
                    });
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
                                    charge_row_mem(&values)?;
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
                                    let values: Vec<Value> = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    charge_row_mem(&values)?;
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
                let (needed_cols, proj_remap, order_remap, pk_remap, proj_identity) =
                    build_sorted_projection_plan(
                        &plan.proj_indices,
                        &plan.order,
                        plan.pk_idx,
                        need_cursor && limit.is_some(),
                    );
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
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if active_preds.is_empty()
                                || matches_templates_indexed(active_preds, &iv, params)?
                            {
                                let vals = iv.decode_selected(&needed_cols)?;
                                charge_row_mem(&vals)?;
                                matched.push(vals);
                            }
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if active_preds.is_empty()
                                || matches_templates_slice(active_preds, &vals, params)?
                            {
                                let selected = select_from_slice(&vals, &needed_cols);
                                charge_row_mem(&selected)?;
                                matched.push(selected);
                            }
                        }
                        Ok(true)
                    },
                )?;
                sort_positional(&mut matched, &order_remap);
                let start = offset.min(matched.len());
                let end = limit.map_or(matched.len(), |l| {
                    start.saturating_add(l).min(matched.len())
                });
                let next_cursor = if let Some(pk_pos) = pk_remap
                    && start < end
                    && end < matched.len()
                {
                    matched[end - 1].get(pk_pos).map(format_cursor_value)
                } else {
                    None
                };
                let rows = project_sorted_slice(matched, start, end, &proj_remap, proj_identity);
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
                let Some((prefix, _, has_null)) =
                    encode_prefix_from_templates(prefix_exprs, params)?
                else {
                    return Ok(None);
                };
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
                    return Ok(None);
                };
                let active_preds = plan.preds.as_slice();
                if let Some(reverse) = ordered_reverse {
                    let mut skip = offset;
                    let want = limit.map_or(usize::MAX, |l| {
                        if need_cursor { l.saturating_add(1) } else { l }
                    });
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
                                    charge_row_mem(&values)?;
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
                                    let values: Vec<Value> = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    charge_row_mem(&values)?;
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
                let (needed_cols, proj_remap, order_remap, pk_remap, proj_identity) =
                    build_sorted_projection_plan(
                        &plan.proj_indices,
                        &plan.order,
                        plan.pk_idx,
                        need_cursor && limit.is_some(),
                    );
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
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if active_preds.is_empty()
                                || matches_templates_indexed(active_preds, &iv, params)?
                            {
                                let vals = iv.decode_selected(&needed_cols)?;
                                charge_row_mem(&vals)?;
                                matched.push(vals);
                            }
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if active_preds.is_empty()
                                || matches_templates_slice(active_preds, &vals, params)?
                            {
                                let selected = select_from_slice(&vals, &needed_cols);
                                charge_row_mem(&selected)?;
                                matched.push(selected);
                            }
                        }
                        Ok(true)
                    },
                )?;
                sort_positional(&mut matched, &order_remap);
                let start = offset.min(matched.len());
                let end = limit.map_or(matched.len(), |l| {
                    start.saturating_add(l).min(matched.len())
                });
                let next_cursor = if let Some(pk_pos) = pk_remap
                    && start < end
                    && end < matched.len()
                {
                    matched[end - 1].get(pk_pos).map(format_cursor_value)
                } else {
                    None
                };
                let rows = project_sorted_slice(matched, start, end, &proj_remap, proj_identity);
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
                    let want = limit.map_or(usize::MAX, |l| {
                        if need_cursor { l.saturating_add(1) } else { l }
                    });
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
                                    charge_row_mem(&values)?;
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
                                    let values: Vec<Value> = plan
                                        .proj_indices
                                        .iter()
                                        .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                        .collect();
                                    charge_row_mem(&values)?;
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
                let (needed_cols, proj_remap, order_remap, pk_remap, proj_identity) =
                    build_sorted_projection_plan(
                        &plan.proj_indices,
                        &plan.order,
                        plan.pk_idx,
                        need_cursor && limit.is_some(),
                    );
                let mut matched: Vec<Vec<Value>> = Vec::new();
                view.walk_rows(
                    RowScan {
                        data: &plan.data_table,
                        index: None,
                        reverse: false,
                    },
                    &mut |_, raw| {
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if active_preds.is_empty()
                                || matches_templates_indexed(active_preds, &iv, params)?
                            {
                                let vals = iv.decode_selected(&needed_cols)?;
                                charge_row_mem(&vals)?;
                                matched.push(vals);
                            }
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if active_preds.is_empty()
                                || matches_templates_slice(active_preds, &vals, params)?
                            {
                                let selected = select_from_slice(&vals, &needed_cols);
                                charge_row_mem(&selected)?;
                                matched.push(selected);
                            }
                        }
                        Ok(true)
                    },
                )?;
                sort_positional(&mut matched, &order_remap);
                let start = offset.min(matched.len());
                let end = limit.map_or(matched.len(), |l| {
                    start.saturating_add(l).min(matched.len())
                });
                let next_cursor = if let Some(pk_pos) = pk_remap
                    && start < end
                    && end < matched.len()
                {
                    matched[end - 1].get(pk_pos).map(format_cursor_value)
                } else {
                    None
                };
                let rows = project_sorted_slice(matched, start, end, &proj_remap, proj_identity);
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
        need_cursor: bool,
        params: &Params,
    ) -> Result<Option<QueryResult>, HpqlError> {
        if !crate::opt::fast_read_enabled()
            || tbl.has_virtual_generated_columns()
            || q.derived.is_some()
            || q.table_func.is_some()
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
        ) || tbl.is_composite_pk()
        {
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
        let stream_want = limit.map_or(usize::MAX, |l| {
            if need_cursor { l.saturating_add(1) } else { l }
        });

        // 1. Direct PK lookup with zero-copy `get_with` + O(1) selective column decode (`0x04`).
        if let AccessPlan::PkLookup { key_val } = plan {
            let mut rows = Vec::new();
            if !matches!(key_val, Value::Null) && limit != Some(0) && offset == 0 {
                let Some(pk_bytes) = encode_value_for_key(key_val, &tbl.columns[pk_idx].col_type)
                else {
                    return Ok(None);
                };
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
            let want = stream_want;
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
                            if need_cursor && limit.is_some() {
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
                            if need_cursor && limit.is_some() {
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
            let want = stream_want;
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
                            if need_cursor && limit.is_some() {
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
                            if need_cursor && limit.is_some() {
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
            let want = stream_want;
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
                            if need_cursor && limit.is_some() {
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
                            if need_cursor && limit.is_some() {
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
                let want = stream_want;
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
                        if need_cursor && limit.is_some() {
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
                let want = stream_want;
                let mut out_rows = Vec::with_capacity(limit.map_or(64, |l| l.min(256)));
                let mut last_pk_val: Option<Value> = None;
                let mut has_more = false;
                if limit != Some(0) {
                    let zone_pred = q.filter.as_ref().and_then(|f| {
                        Self::extract_zone_predicate(tbl, q.alias.as_deref(), f, params, true)
                    });
                    let mut visit = |_: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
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
                            if need_cursor && limit.is_some() {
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
                            if need_cursor && limit.is_some() {
                                last_pk_val = vals.get(pk_idx).cloned();
                            }
                            let row = proj.project(vals);
                            charge_row_mem(&row.values)?;
                            out_rows.push(row);
                            Ok(out_rows.len() < want)
                        }
                    };
                    if let Some(ref pred) = zone_pred {
                        let stats = view.walk_rows_pruned(
                            RowScan {
                                data: &data_tbl,
                                index: None,
                                reverse,
                            },
                            pred,
                            &mut visit,
                        )?;
                        crate::opt::record_zonemap_stats(stats);
                    } else {
                        view.walk_rows(
                            RowScan {
                                data: &data_tbl,
                                index: None,
                                reverse,
                            },
                            &mut visit,
                        )?;
                    }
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
            // Yield unindexed single-column Top-N queries (or forced external spill tests)
            // to the Late-Materialized Top-N Heap + BlockReorderer / spill path instead of
            // decoding and sorting all N rows in memory.
            if (crate::opt::plan_opt_enabled() && limit.is_some() && order.len() == 1)
                || crate::opt::force_external_spill()
            {
                return Ok(None);
            }
        }

        // 3. Collect ONLY needed positional columns for PkMultiLookup, IndexMultiScan, or sorted scans.
        let (needed_cols, proj_remap, order_remap, pk_remap, proj_identity) =
            build_sorted_projection_plan(
                &proj.indices,
                &order,
                pk_idx,
                need_cursor && limit.is_some(),
            );
        let mut matched: Vec<Vec<Value>> = Vec::new();
        let push_matched_raw =
            |raw: &[u8], matched: &mut Vec<Vec<Value>>| -> Result<(), HpqlError> {
                if let Some(iv) = IndexedRowView::parse(raw) {
                    if matches_preds_indexed(&preds, &iv)? {
                        let vals = iv.decode_selected(&needed_cols)?;
                        charge_row_mem(&vals)?;
                        matched.push(vals);
                    }
                } else {
                    let vals = decode_positional_for_table(tbl, raw)?;
                    if matches_preds_slice(&preds, &vals)? {
                        let selected = select_from_slice(&vals, &needed_cols);
                        charge_row_mem(&selected)?;
                        matched.push(selected);
                    }
                }
                Ok(())
            };
        match plan {
            AccessPlan::PkMultiLookup { key_vals } => {
                let mut seen = HashSet::with_capacity(key_vals.len());
                let mut keys = Vec::with_capacity(key_vals.len());
                for kv in key_vals {
                    if let crate::eval::EqProbe::Match(coerced) = crate::eval::coerce_exact_eq_probe(
                        kv,
                        &tbl.columns[pk_idx].col_type,
                        false,
                        &tbl.columns[pk_idx].name,
                    ) {
                        let k = encode_key_value(&coerced);
                        if seen.insert(k.clone()) {
                            keys.push(k);
                        }
                    }
                }
                for key in &keys {
                    let _ = view.get_with(&data_tbl, key, &mut |raw| {
                        push_matched_raw(raw, &mut matched)
                    })?;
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
                        push_matched_raw(raw, &mut matched)?;
                        Ok(true)
                    },
                )?;
            }
            AccessPlan::IndexMultiScan {
                index_name,
                prefixes,
            } => {
                let idx_tbl = Self::idx_table_name(db, &tbl.name, index_name);
                for prefix in prefixes {
                    view.walk_rows(
                        RowScan {
                            data: &data_tbl,
                            index: Some((&idx_tbl, prefix)),
                            reverse: false,
                        },
                        &mut |_, raw| {
                            push_matched_raw(raw, &mut matched)?;
                            Ok(true)
                        },
                    )?;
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
                        push_matched_raw(raw, &mut matched)?;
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
                        push_matched_raw(raw, &mut matched)?;
                        Ok(true)
                    },
                )?;
            }
            AccessPlan::FullScan => {
                let zone_pred = q.filter.as_ref().and_then(|f| {
                    Self::extract_zone_predicate(tbl, q.alias.as_deref(), f, params, true)
                });
                let mut visit = |_: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
                    push_matched_raw(raw, &mut matched)?;
                    Ok(true)
                };
                if let Some(ref pred) = zone_pred {
                    let stats = view.walk_rows_pruned(
                        RowScan {
                            data: &data_tbl,
                            index: None,
                            reverse: false,
                        },
                        pred,
                        &mut visit,
                    )?;
                    crate::opt::record_zonemap_stats(stats);
                } else {
                    view.walk_rows(
                        RowScan {
                            data: &data_tbl,
                            index: None,
                            reverse: false,
                        },
                        &mut visit,
                    )?;
                }
            }
            _ => unreachable!(),
        }

        sort_positional(&mut matched, &order_remap);

        let start = offset.min(matched.len());
        let end = limit.map_or(matched.len(), |l| {
            start.saturating_add(l).min(matched.len())
        });
        let next_cursor = if let Some(pk_pos) = pk_remap
            && start < end
            && end < matched.len()
        {
            matched[end - 1].get(pk_pos).map(format_cursor_value)
        } else {
            None
        };
        let rows = project_sorted_slice(matched, start, end, &proj_remap, proj_identity);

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
            Ok(is_truthy(&crate::eval::sqlite_affinity_cmp_values(
                lhs, true, *op, r, false,
            )?))
        }
        PredTemplate::IsNull { negated, .. } => {
            let is_null = matches!(lhs, Value::Null);
            Ok(if *negated { !is_null } else { is_null })
        }
        PredTemplate::InList {
            negated, values, ..
        } => {
            if values.is_empty() {
                return Ok(*negated);
            }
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
                if crate::eval::sqlite_affinity_values_equal(lhs, true, v, false) {
                    return Ok(!*negated);
                }
            }
            if *negated { Ok(!saw_null) } else { Ok(false) }
        }
    }
}

#[allow(clippy::type_complexity)]
fn build_sorted_projection_plan(
    proj_indices: &[usize],
    order: &[(usize, SortOrder)],
    pk_idx: usize,
    need_pk: bool,
) -> (
    Vec<usize>,
    Vec<usize>,
    Vec<(usize, SortOrder)>,
    Option<usize>,
    bool,
) {
    let mut needed: Vec<usize> = Vec::with_capacity(proj_indices.len() + order.len() + 1);
    let mut add_col = |c: usize| -> usize {
        if let Some(pos) = needed.iter().position(|&x| x == c) {
            pos
        } else {
            let pos = needed.len();
            needed.push(c);
            pos
        }
    };
    let proj_remap: Vec<usize> = proj_indices.iter().map(|&c| add_col(c)).collect();
    let order_remap: Vec<(usize, SortOrder)> =
        order.iter().map(|&(c, dir)| (add_col(c), dir)).collect();
    let pk_remap = need_pk.then(|| add_col(pk_idx));
    let proj_identity =
        proj_remap.len() == needed.len() && proj_remap.iter().enumerate().all(|(i, &p)| i == p);
    (needed, proj_remap, order_remap, pk_remap, proj_identity)
}

#[inline]
fn select_from_slice(vals: &[Value], needed_cols: &[usize]) -> Vec<Value> {
    needed_cols
        .iter()
        .map(|&idx| vals.get(idx).cloned().unwrap_or(Value::Null))
        .collect()
}

fn project_sorted_slice(
    matched: Vec<Vec<Value>>,
    start: usize,
    end: usize,
    proj_remap: &[usize],
    proj_identity: bool,
) -> Vec<Row> {
    let unique_proj = if proj_identity {
        true
    } else {
        let mut unique = true;
        'outer: for (i, &p) in proj_remap.iter().enumerate() {
            for &q in &proj_remap[i + 1..] {
                if p == q {
                    unique = false;
                    break 'outer;
                }
            }
        }
        unique
    };
    matched
        .into_iter()
        .skip(start)
        .take(end - start)
        .map(|mut vals| {
            if proj_identity {
                Row { values: vals }
            } else if unique_proj {
                let mut out = Vec::with_capacity(proj_remap.len());
                for &idx in proj_remap {
                    out.push(
                        vals.get_mut(idx)
                            .map_or(Value::Null, |slot| std::mem::replace(slot, Value::Null)),
                    );
                }
                Row { values: out }
            } else {
                let mut out = Vec::with_capacity(proj_remap.len());
                for &idx in proj_remap {
                    out.push(vals.get(idx).cloned().unwrap_or(Value::Null));
                }
                Row { values: out }
            }
        })
        .collect()
}

#[inline]
pub(super) fn charge_row_mem(values: &[Value]) -> Result<(), HpqlError> {
    let bytes = size_of::<Row>()
        + values.len().saturating_mul(size_of::<Value>())
        + values.iter().map(super::heap_bytes).sum::<usize>();
    charge(bytes, 1)
}

pub(super) fn sort_positional(rows: &mut [Vec<Value>], order: &[(usize, SortOrder)]) {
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

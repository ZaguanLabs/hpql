#![forbid(unsafe_code)]

//! Zero-`RowMap` streaming fast paths for `GROUP BY` aggregations and single-table
//! equijoins (`INNER JOIN` / `LEFT JOIN`).
//!
//! Both executors stream raw offset-indexed (`0x04`/`0x05`) rows directly from storage
//! blocks, evaluate predicates on borrowed [`ValueRef`] slices, decode ONLY the exact
//! needed column subset, and pack intermediate state into flat contiguous arenas/arrays
//! so peak RSS stays close to the final result size instead of 10-45x inflated `RowMap`s.

use std::cmp::Ordering;
use std::collections::HashSet;

use hpql_core::budget::charge;
use hpql_core::{ColumnType, HpqlError, Row, SortOrder, TableDef, Value};
use hpql_lang::ast::{BinOp, ColRef, Expr, GetQuery, Grouping, JoinKind, SelectItem};
use hpql_storage::{ReadView, RowRangeScan, RowScan};

use super::compact::{
    CompactStr, EMPTY_SLOT, PerfectHashIndex, SaltedHashTable, StringArena, hash_bytes_salted,
    hash_u64_salted,
};
use super::fast_read::{
    PosPred, charge_row_mem, col_pos, compile_filter, compile_filter_for_alias,
    encode_value_for_key, matches_preds_indexed, matches_preds_slice,
};
use super::group::{decimal_to_f64_lossy, deduplicate};
use super::row_codec::{IndexedRowView, ValueRef};
use super::{
    AccessPlan, Engine, Params, QueryResult, Session, compare_values, decode_positional_for_table,
    encode_key_value, expr_has_subquery, has_aggregates, heap_bytes, qualifier_matches_table,
    rescale_decimal_checked, values_equal,
};

// ============================================================================
// Shared plan-driven raw row walker
// ============================================================================

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn walk_plan_raw(
    view: &dyn ReadView,
    db: &str,
    tbl: &TableDef,
    q: &GetQuery,
    plan: &AccessPlan,
    params: &Params,
    single_table_zone: bool,
    visit: &mut dyn FnMut(&[u8]) -> Result<bool, HpqlError>,
) -> Result<(), HpqlError> {
    let data_tbl = Engine::data_table_name(db, &tbl.name);
    match plan {
        AccessPlan::PkLookup { key_val } => {
            if !matches!(key_val, Value::Null)
                && let Some(pk_idx) = tbl.columns.iter().position(|c| c.primary_key)
                && let Some(pk_bytes) = encode_value_for_key(key_val, &tbl.columns[pk_idx].col_type)
            {
                let _ = view.get_with(&data_tbl, &pk_bytes, &mut |raw| {
                    let _ = visit(raw)?;
                    Ok(())
                })?;
            }
            Ok(())
        }
        AccessPlan::PkMultiLookup { key_vals } => {
            let Some(pk_idx) = tbl.columns.iter().position(|c| c.primary_key) else {
                return Ok(());
            };
            let mut seen = HashSet::with_capacity(key_vals.len());
            for kv in key_vals {
                if let crate::eval::EqProbe::Match(coerced) = crate::eval::coerce_exact_eq_probe(
                    kv,
                    &tbl.columns[pk_idx].col_type,
                    false,
                    &tbl.columns[pk_idx].name,
                ) {
                    let k = encode_key_value(&coerced);
                    if seen.insert(k.clone()) {
                        let mut cont = true;
                        let _ = view.get_with(&data_tbl, &k, &mut |raw| {
                            cont = visit(raw)?;
                            Ok(())
                        })?;
                        if !cont {
                            break;
                        }
                    }
                }
            }
            Ok(())
        }
        AccessPlan::PkPrefixScan { prefix_bytes, .. } => {
            let end_key = super::next_key_prefix(prefix_bytes);
            view.walk_rows_range(
                RowRangeScan {
                    data: &data_tbl,
                    index: None,
                    start_key: prefix_bytes,
                    end_key: end_key.as_deref(),
                    reverse: false,
                },
                &mut |_, raw| visit(raw),
            )
        }
        AccessPlan::PkRangeScan {
            start_key, end_key, ..
        } => view.walk_rows_range(
            RowRangeScan {
                data: &data_tbl,
                index: None,
                start_key,
                end_key: end_key.as_deref(),
                reverse: false,
            },
            &mut |_, raw| visit(raw),
        ),
        AccessPlan::IndexScan {
            index_name,
            prefix_vals,
            ..
        } => {
            let idx_tbl = Engine::idx_table_name(db, &tbl.name, index_name);
            let idx_orders = Engine::index_column_orders(tbl, index_name);
            let prefix = Engine::encode_index_prefix_vals(prefix_vals, &idx_orders);
            view.walk_rows(
                RowScan {
                    data: &data_tbl,
                    index: Some((&idx_tbl, &prefix)),
                    reverse: false,
                },
                &mut |_, raw| visit(raw),
            )
        }
        AccessPlan::IndexRangeScan {
            index_name,
            start_key,
            end_key,
            ..
        } => {
            let idx_tbl = Engine::idx_table_name(db, &tbl.name, index_name);
            view.walk_rows_range(
                RowRangeScan {
                    data: &data_tbl,
                    index: Some(&idx_tbl),
                    start_key,
                    end_key: end_key.as_deref(),
                    reverse: false,
                },
                &mut |_, raw| visit(raw),
            )
        }
        AccessPlan::IndexMultiScan {
            index_name,
            prefixes,
        } => {
            let idx_tbl = Engine::idx_table_name(db, &tbl.name, index_name);
            let mut stop = false;
            for prefix in prefixes {
                view.walk_rows(
                    RowScan {
                        data: &data_tbl,
                        index: Some((&idx_tbl, prefix)),
                        reverse: false,
                    },
                    &mut |_, raw| {
                        let cont = visit(raw)?;
                        if !cont {
                            stop = true;
                        }
                        Ok(cont)
                    },
                )?;
                if stop {
                    break;
                }
            }
            Ok(())
        }
        AccessPlan::FullScan => {
            let zone_pred = q.filter.as_ref().and_then(|f| {
                Engine::extract_zone_predicate(
                    tbl,
                    q.alias.as_deref(),
                    f,
                    params,
                    single_table_zone,
                )
            });
            if let Some(ref pred) = zone_pred {
                let stats = view.walk_rows_pruned(
                    RowScan {
                        data: &data_tbl,
                        index: None,
                        reverse: false,
                    },
                    pred,
                    &mut |_, raw| visit(raw),
                )?;
                crate::opt::record_zonemap_stats(stats);
                Ok(())
            } else {
                view.walk_rows(
                    RowScan {
                        data: &data_tbl,
                        index: None,
                        reverse: false,
                    },
                    &mut |_, raw| visit(raw),
                )
            }
        }
        _ => unreachable!("unsupported plan for walk_plan_raw"),
    }
}

// ============================================================================
// 1. Zero-RowMap Streaming GROUP BY & Global Aggregates
// ============================================================================

#[derive(Clone, Copy)]
enum FastAggKind {
    CountStar,
    CountCol(usize),
    Sum(usize),
    Total(usize),
    Avg(usize),
    Min(usize),
    Max(usize),
}

#[derive(Clone, Copy)]
enum FastGroupOut {
    GroupKey(usize),
    Agg(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IntKeyKind {
    I32,
    I64,
    Date,
    Timestamp,
}

impl IntKeyKind {
    #[inline]
    const fn to_value(self, k: i64) -> Value {
        match self {
            #[allow(clippy::cast_possible_truncation)]
            Self::I32 => Value::I32(k as i32),
            Self::I64 => Value::I64(k),
            #[allow(clippy::cast_possible_truncation)]
            Self::Date => Value::Date(k as i32),
            Self::Timestamp => Value::Timestamp(k),
        }
    }
}

enum AggState {
    Count(i64),
    SumAvg {
        integral: i128,
        decimal: Option<(i128, u8)>,
        floating: Option<f64>,
        count: u64,
    },
    Extremum(Option<Value>),
}

impl AggState {
    #[inline]
    const fn new(kind: FastAggKind) -> Self {
        match kind {
            FastAggKind::CountStar | FastAggKind::CountCol(_) => Self::Count(0),
            FastAggKind::Sum(_) | FastAggKind::Total(_) | FastAggKind::Avg(_) => Self::SumAvg {
                integral: 0,
                decimal: None,
                floating: None,
                count: 0,
            },
            FastAggKind::Min(_) | FastAggKind::Max(_) => Self::Extremum(None),
        }
    }

    #[inline]
    fn update_sum_val(
        integral: &mut i128,
        decimal: &mut Option<(i128, u8)>,
        floating: &mut Option<f64>,
        count: &mut u64,
        val: &Value,
        sqlite_mode: bool,
    ) -> Result<(), HpqlError> {
        let parse_sqlite_sum_text = |raw: &str| {
            let trimmed = raw.trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
            if let Ok(n) = trimmed.parse::<i64>() {
                (Some(n), None)
            } else {
                (None, Some(crate::eval::parse_sqlite_leading_f64(raw)))
            }
        };
        match val {
            Value::Bool(v) => {
                *integral += i128::from(*v);
                *count += 1;
            }
            Value::I32(v) => {
                *integral += i128::from(*v);
                *count += 1;
            }
            Value::I64(v) => {
                *integral += i128::from(*v);
                *count += 1;
            }
            Value::F64(v) => {
                *floating.get_or_insert(0.0) += *v;
                *count += 1;
            }
            Value::Decimal { mantissa, scale } => {
                match *decimal {
                    None => *decimal = Some((*mantissa, *scale)),
                    Some((acc, acc_scale)) => {
                        let target_scale = acc_scale.max(*scale);
                        let lhs = rescale_decimal_checked(acc, acc_scale, target_scale)
                            .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                        let rhs = rescale_decimal_checked(*mantissa, *scale, target_scale)
                            .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                        let sum = lhs
                            .checked_add(rhs)
                            .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                        *decimal = Some((sum, target_scale));
                    }
                }
                *count += 1;
            }
            Value::Str(s) | Value::Json(s) if sqlite_mode => {
                let (i, f) = parse_sqlite_sum_text(s);
                if let Some(n) = i {
                    *integral += i128::from(n);
                } else if let Some(fv) = f {
                    *floating.get_or_insert(0.0) += fv;
                }
                *count += 1;
            }
            Value::Bytes(b) if sqlite_mode => {
                let s = String::from_utf8_lossy(b);
                let (i, f) = parse_sqlite_sum_text(&s);
                if let Some(n) = i {
                    *integral += i128::from(n);
                } else if let Some(fv) = f {
                    *floating.get_or_insert(0.0) += fv;
                }
                *count += 1;
            }
            _ => {}
        }
        Ok(())
    }

    #[inline]
    fn update_sum_ref(
        integral: &mut i128,
        decimal: &mut Option<(i128, u8)>,
        floating: &mut Option<f64>,
        count: &mut u64,
        vref: ValueRef<'_>,
        sqlite_mode: bool,
    ) -> Result<(), HpqlError> {
        let parse_sqlite_sum_text = |raw: &str| {
            let trimmed = raw.trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
            if let Ok(n) = trimmed.parse::<i64>() {
                (Some(n), None)
            } else {
                (None, Some(crate::eval::parse_sqlite_leading_f64(raw)))
            }
        };
        match vref {
            ValueRef::Bool(v) => {
                *integral += i128::from(v);
                *count += 1;
            }
            ValueRef::I32(v) => {
                *integral += i128::from(v);
                *count += 1;
            }
            ValueRef::I64(v) => {
                *integral += i128::from(v);
                *count += 1;
            }
            ValueRef::F64(v) => {
                *floating.get_or_insert(0.0) += v;
                *count += 1;
            }
            ValueRef::Decimal { mantissa, scale } => {
                match *decimal {
                    None => *decimal = Some((mantissa, scale)),
                    Some((acc, acc_scale)) => {
                        let target_scale = acc_scale.max(scale);
                        let lhs = rescale_decimal_checked(acc, acc_scale, target_scale)
                            .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                        let rhs = rescale_decimal_checked(mantissa, scale, target_scale)
                            .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                        let sum = lhs
                            .checked_add(rhs)
                            .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                        *decimal = Some((sum, target_scale));
                    }
                }
                *count += 1;
            }
            ValueRef::Str(s) | ValueRef::Json(s) if sqlite_mode => {
                let (i, f) = parse_sqlite_sum_text(s);
                if let Some(n) = i {
                    *integral += i128::from(n);
                } else if let Some(fv) = f {
                    *floating.get_or_insert(0.0) += fv;
                }
                *count += 1;
            }
            ValueRef::Bytes(b) if sqlite_mode => {
                let s = String::from_utf8_lossy(b);
                let (i, f) = parse_sqlite_sum_text(&s);
                if let Some(n) = i {
                    *integral += i128::from(n);
                } else if let Some(fv) = f {
                    *floating.get_or_insert(0.0) += fv;
                }
                *count += 1;
            }
            _ => {}
        }
        Ok(())
    }

    #[inline]
    fn update_extremum_ref(
        slot: &mut Option<Value>,
        vref: ValueRef<'_>,
        iv: &IndexedRowView<'_>,
        col_idx: usize,
        is_max: bool,
    ) -> Result<(), HpqlError> {
        if matches!(vref, ValueRef::Null) {
            return Ok(());
        }
        match (slot.as_mut(), vref) {
            (None, _) => {
                *slot = Some(vref.to_owned_value(iv, col_idx)?);
            }
            // Zero-alloc string comparison + in-place String buffer reuse when new winner arrives!
            (Some(Value::Str(cur)), ValueRef::Str(cand)) => {
                let ord = cand.cmp(cur.as_str());
                if (is_max && ord == Ordering::Greater) || (!is_max && ord == Ordering::Less) {
                    cur.clear();
                    cur.push_str(cand);
                }
            }
            (Some(Value::I64(cur)), ValueRef::I64(cand))
            | (Some(Value::Timestamp(cur)), ValueRef::Timestamp(cand)) => {
                if (is_max && cand > *cur) || (!is_max && cand < *cur) {
                    *cur = cand;
                }
            }
            (Some(Value::I32(cur)), ValueRef::I32(cand))
            | (Some(Value::Date(cur)), ValueRef::Date(cand)) => {
                if (is_max && cand > *cur) || (!is_max && cand < *cur) {
                    *cur = cand;
                }
            }
            (Some(Value::F64(cur)), ValueRef::F64(cand)) if !cur.is_nan() && !cand.is_nan() => {
                if (is_max && cand > *cur) || (!is_max && cand < *cur) {
                    *cur = cand;
                }
            }
            (Some(cur), _) => {
                let cand = vref.to_owned_value(iv, col_idx)?;
                let ord = compare_values(&cand, cur);
                if (is_max && ord == Ordering::Greater) || (!is_max && ord == Ordering::Less) {
                    *cur = cand;
                }
            }
        }
        Ok(())
    }

    #[inline]
    fn update_extremum_val(slot: &mut Option<Value>, cand: &Value, is_max: bool) {
        if matches!(cand, Value::Null) {
            return;
        }
        match (slot.as_mut(), cand) {
            (None, _) => *slot = Some(cand.clone()),
            (Some(Value::Str(cur)), Value::Str(s)) => {
                let ord = s.as_str().cmp(cur.as_str());
                if (is_max && ord == Ordering::Greater) || (!is_max && ord == Ordering::Less) {
                    cur.clear();
                    cur.push_str(s);
                }
            }
            (Some(cur), _) => {
                let ord = compare_values(cand, cur);
                if (is_max && ord == Ordering::Greater) || (!is_max && ord == Ordering::Less) {
                    *cur = cand.clone();
                }
            }
        }
    }

    #[inline]
    fn update_indexed(
        &mut self,
        kind: FastAggKind,
        iv: &IndexedRowView<'_>,
        sqlite_mode: bool,
    ) -> Result<(), HpqlError> {
        match (self, kind) {
            (Self::Count(c), FastAggKind::CountStar) => {
                *c += 1;
            }
            (Self::Count(c), FastAggKind::CountCol(ci)) => {
                if !iv.col_is_null(ci) {
                    *c += 1;
                }
            }
            (
                Self::SumAvg {
                    integral,
                    decimal,
                    floating,
                    count,
                },
                FastAggKind::Sum(ci) | FastAggKind::Total(ci) | FastAggKind::Avg(ci),
            ) => {
                let vref = iv.col_ref(ci)?;
                Self::update_sum_ref(integral, decimal, floating, count, vref, sqlite_mode)?;
            }
            (Self::Extremum(slot), FastAggKind::Min(ci)) => {
                let vref = iv.col_ref(ci)?;
                Self::update_extremum_ref(slot, vref, iv, ci, false)?;
            }
            (Self::Extremum(slot), FastAggKind::Max(ci)) => {
                let vref = iv.col_ref(ci)?;
                Self::update_extremum_ref(slot, vref, iv, ci, true)?;
            }
            _ => unreachable!("mismatched AggState/FastAggKind"),
        }
        Ok(())
    }

    #[inline]
    fn update_slice(
        &mut self,
        kind: FastAggKind,
        row: &[Value],
        sqlite_mode: bool,
    ) -> Result<(), HpqlError> {
        match (self, kind) {
            (Self::Count(c), FastAggKind::CountStar) => {
                *c += 1;
            }
            (Self::Count(c), FastAggKind::CountCol(ci)) => {
                if !matches!(row.get(ci).unwrap_or(&Value::Null), Value::Null) {
                    *c += 1;
                }
            }
            (
                Self::SumAvg {
                    integral,
                    decimal,
                    floating,
                    count,
                },
                FastAggKind::Sum(ci) | FastAggKind::Total(ci) | FastAggKind::Avg(ci),
            ) => {
                let v = row.get(ci).unwrap_or(&Value::Null);
                Self::update_sum_val(integral, decimal, floating, count, v, sqlite_mode)?;
            }
            (Self::Extremum(slot), FastAggKind::Min(ci)) => {
                Self::update_extremum_val(slot, row.get(ci).unwrap_or(&Value::Null), false);
            }
            (Self::Extremum(slot), FastAggKind::Max(ci)) => {
                Self::update_extremum_val(slot, row.get(ci).unwrap_or(&Value::Null), true);
            }
            _ => unreachable!("mismatched AggState/FastAggKind"),
        }
        Ok(())
    }

    fn finalize(self, kind: FastAggKind) -> Result<Value, HpqlError> {
        match (self, kind) {
            (Self::Count(c), _) => Ok(Value::I64(c)),
            (Self::Extremum(slot), _) => Ok(slot.unwrap_or(Value::Null)),
            (
                Self::SumAvg {
                    integral,
                    decimal,
                    floating,
                    count,
                },
                k,
            ) => {
                let is_total = matches!(k, FastAggKind::Total(_));
                if count == 0 {
                    return Ok(if is_total {
                        Value::F64(0.0)
                    } else {
                        Value::Null
                    });
                }
                let average = matches!(k, FastAggKind::Avg(_));
                if !average && !is_total && floating.is_none() {
                    if let Some((dec_m, dec_s)) = decimal {
                        let int_scaled = rescale_decimal_checked(integral, 0, dec_s)
                            .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                        let total = dec_m
                            .checked_add(int_scaled)
                            .ok_or_else(|| HpqlError::Storage("decimal SUM overflow".into()))?;
                        return Ok(Value::Decimal {
                            mantissa: total,
                            scale: dec_s,
                        });
                    }
                    return i64::try_from(integral)
                        .map(Value::I64)
                        .map_err(|_| HpqlError::Storage("integer SUM overflow".into()));
                }
                let dec_f64 = match decimal {
                    Some((m, s)) => decimal_to_f64_lossy(m, s),
                    None => 0.0,
                };
                #[allow(clippy::cast_precision_loss)]
                let sum = integral as f64 + dec_f64 + floating.unwrap_or(0.0);
                if !sum.is_finite() {
                    return Err(HpqlError::Storage(
                        "aggregate floating-point overflow".into(),
                    ));
                }
                if average {
                    #[allow(clippy::cast_precision_loss)]
                    Ok(Value::F64(sum / (count as f64)))
                } else {
                    Ok(Value::F64(sum))
                }
            }
        }
    }
}

fn hash_group_values(vals: &[Value], sqlite_mode: bool) -> u64 {
    if crate::opt::force_hash_zero() {
        return 0;
    }
    let mut h = hash_u64_salted(vals.len() as u64);
    for v in vals {
        let vh = if sqlite_mode {
            match v {
                Value::Bool(b) => hash_u64_salted(f64::from(u8::from(*b)).to_bits() ^ 0x1111),
                Value::I32(n) => hash_u64_salted(f64::from(*n).to_bits() ^ 0x1111),
                #[allow(clippy::cast_precision_loss)]
                Value::I64(n) => {
                    let f = *n as f64;
                    let bits = if f == 0.0 {
                        0.0_f64.to_bits()
                    } else {
                        f.to_bits()
                    };
                    hash_u64_salted(bits ^ 0x1111)
                }
                Value::F64(f) => {
                    let bits = if *f == 0.0 {
                        0.0_f64.to_bits()
                    } else {
                        f.to_bits()
                    };
                    hash_u64_salted(bits ^ 0x1111)
                }
                Value::Decimal { mantissa, scale } => {
                    let f = decimal_to_f64_lossy(*mantissa, *scale);
                    let bits = if f == 0.0 {
                        0.0_f64.to_bits()
                    } else {
                        f.to_bits()
                    };
                    hash_u64_salted(bits ^ 0x1111)
                }
                _ => hash_single_typed_value(v),
            }
        } else {
            hash_single_typed_value(v)
        };
        h = hash_u64_salted(h.rotate_left(13) ^ vh);
    }
    h
}

fn hash_single_typed_value(v: &Value) -> u64 {
    match v {
        Value::Null => hash_u64_salted(0x5555_0000),
        Value::Bool(b) => hash_u64_salted(0x5555_0001 ^ u64::from(*b)),
        Value::I32(n) => hash_u64_salted(0x5555_0002 ^ u64::from(n.cast_unsigned())),
        Value::I64(n) => hash_u64_salted(0x5555_0003 ^ n.cast_unsigned()),
        Value::F64(f) => {
            let bits = if *f == 0.0 { 0 } else { f.to_bits() };
            hash_u64_salted(0x5555_0004 ^ bits)
        }
        Value::Str(s) => hash_bytes_salted(s.as_bytes()) ^ 0x5555_0005,
        Value::Bytes(b) => hash_bytes_salted(b) ^ 0x5555_0006,
        Value::Uuid(u) => hash_bytes_salted(u.as_bytes()) ^ 0x5555_0007,
        Value::Timestamp(t) => hash_u64_salted(0x5555_0008 ^ t.cast_unsigned()),
        Value::Date(d) => hash_u64_salted(0x5555_0009 ^ u64::from(d.cast_unsigned())),
        Value::Json(j) => hash_bytes_salted(j.as_bytes()) ^ 0x5555_000A,
        Value::Decimal { mantissa, scale } => {
            let bits = mantissa.cast_unsigned();
            #[allow(clippy::cast_possible_truncation)]
            let lo = bits as u64;
            #[allow(clippy::cast_possible_truncation)]
            let hi = (bits >> 64) as u64;
            hash_u64_salted(lo ^ hi.rotate_left(17) ^ u64::from(*scale) ^ 0x5555_000B)
        }
        _ => hash_u64_salted(0x5555_FFFF),
    }
}

fn group_keys_equal(a: &[Value], b: &[Value], sqlite_mode: bool) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if !sqlite_mode {
        return a == b;
    }
    let is_num = |v: &Value| {
        matches!(
            v,
            Value::Bool(_) | Value::I32(_) | Value::I64(_) | Value::F64(_) | Value::Decimal { .. }
        )
    };
    a.iter().zip(b).all(|(x, y)| {
        if is_num(x) && is_num(y) {
            values_equal(x, y)
        } else {
            x == y
        }
    })
}

enum GroupDir {
    Global,
    SingleStr {
        arena: StringArena,
        /// `(key, hash, group_idx)` indexed by table entry id.
        entries: Vec<(CompactStr, u64, usize)>,
        table: SaltedHashTable,
        null_group: Option<usize>,
        group_keys: Vec<Option<CompactStr>>,
    },
    SingleInt {
        kind: IntKeyKind,
        /// `(key, hash, group_idx)` indexed by table entry id.
        entries: Vec<(i64, u64, usize)>,
        table: SaltedHashTable,
        null_group: Option<usize>,
        group_keys: Vec<Option<i64>>,
    },
    Multi {
        sqlite_mode: bool,
        /// `(key_vec, hash, group_idx)` indexed by table entry id.
        entries: Vec<(Vec<Value>, u64, usize)>,
        table: SaltedHashTable,
        /// Group keys in encounter order (supports NaN rows that don't enter `table`).
        group_keys: Vec<Vec<Value>>,
        probe_buf: Vec<Value>,
    },
}

impl GroupDir {
    fn new(group_cols: &[usize], tbl: &TableDef, sqlite_mode: bool) -> Self {
        if group_cols.is_empty() {
            return Self::Global;
        }
        if group_cols.len() == 1 {
            match tbl.columns[group_cols[0]].col_type {
                ColumnType::Str { .. }
                | ColumnType::Char(_)
                | ColumnType::MediumText
                | ColumnType::LongText
                | ColumnType::Enum(_) => {
                    return Self::SingleStr {
                        arena: StringArena::new(),
                        entries: Vec::new(),
                        table: SaltedHashTable::with_capacity(64),
                        null_group: None,
                        group_keys: Vec::new(),
                    };
                }
                ColumnType::I16 | ColumnType::I32 => {
                    return Self::SingleInt {
                        kind: IntKeyKind::I32,
                        entries: Vec::new(),
                        table: SaltedHashTable::with_capacity(64),
                        null_group: None,
                        group_keys: Vec::new(),
                    };
                }
                ColumnType::U32 | ColumnType::I64 => {
                    return Self::SingleInt {
                        kind: IntKeyKind::I64,
                        entries: Vec::new(),
                        table: SaltedHashTable::with_capacity(64),
                        null_group: None,
                        group_keys: Vec::new(),
                    };
                }
                ColumnType::Date => {
                    return Self::SingleInt {
                        kind: IntKeyKind::Date,
                        entries: Vec::new(),
                        table: SaltedHashTable::with_capacity(64),
                        null_group: None,
                        group_keys: Vec::new(),
                    };
                }
                ColumnType::Timestamp => {
                    return Self::SingleInt {
                        kind: IntKeyKind::Timestamp,
                        entries: Vec::new(),
                        table: SaltedHashTable::with_capacity(64),
                        null_group: None,
                        group_keys: Vec::new(),
                    };
                }
                _ => {}
            }
        }
        Self::Multi {
            sqlite_mode,
            entries: Vec::new(),
            table: SaltedHashTable::with_capacity(64),
            group_keys: Vec::new(),
            probe_buf: Vec::with_capacity(group_cols.len()),
        }
    }

    fn num_groups(&self) -> usize {
        match self {
            Self::Global => 1,
            Self::SingleStr { group_keys, .. } => group_keys.len(),
            Self::SingleInt { group_keys, .. } => group_keys.len(),
            Self::Multi { group_keys, .. } => group_keys.len(),
        }
    }

    /// Promotes a specialized single-column directory to `Multi` on dynamic type mismatch
    /// (e.g. `SQLite` flexible typing inserting an integer into a `TEXT` column).
    fn promote_to_multi(&mut self, sqlite_mode: bool) {
        let prev = std::mem::replace(self, Self::Global);
        let group_keys: Vec<Vec<Value>> = match prev {
            Self::SingleStr {
                arena, group_keys, ..
            } => group_keys
                .into_iter()
                .map(|opt| match opt {
                    Some(cs) => vec![Value::Str(cs.to_utf8_string(&arena))],
                    None => vec![Value::Null],
                })
                .collect(),
            Self::SingleInt {
                kind, group_keys, ..
            } => group_keys
                .into_iter()
                .map(|opt| match opt {
                    Some(k) => vec![kind.to_value(k)],
                    None => vec![Value::Null],
                })
                .collect(),
            other => {
                *self = other;
                return;
            }
        };
        let mut table = SaltedHashTable::with_capacity(group_keys.len().max(64));
        let mut entries: Vec<(Vec<Value>, u64, usize)> = Vec::with_capacity(group_keys.len());
        for (gidx, key_vec) in group_keys.iter().enumerate() {
            let h = hash_group_values(key_vec, sqlite_mode);
            let ei = entries.len();
            entries.push((key_vec.clone(), h, gidx));
            table.insert_unique(h, ei, |i| entries[i].1);
        }
        *self = Self::Multi {
            sqlite_mode,
            entries,
            table,
            group_keys,
            probe_buf: Vec::with_capacity(1),
        };
    }

    #[allow(clippy::too_many_lines)]
    fn get_or_insert_indexed(
        &mut self,
        group_cols: &[usize],
        iv: &IndexedRowView<'_>,
        sqlite_mode: bool,
        agg_specs: &[FastAggKind],
        states: &mut Vec<AggState>,
    ) -> Result<usize, HpqlError> {
        match self {
            Self::Global => Ok(0),
            Self::SingleStr {
                arena,
                entries,
                table,
                null_group,
                group_keys,
            } => match iv.col_ref(group_cols[0])? {
                ValueRef::Str(s) => {
                    let bytes = s.as_bytes();
                    let h = hash_bytes_salted(bytes);
                    if let Some(ei) = table.find(h, |i| entries[i].0.eq_bytes(bytes, arena)) {
                        return Ok(entries[ei].2);
                    }
                    let gidx = group_keys.len();
                    let cs = arena.intern(bytes);
                    let ei = entries.len();
                    entries.push((cs, h, gidx));
                    table.insert_unique(h, ei, |i| entries[i].1);
                    group_keys.push(Some(cs));
                    charge(64 + bytes.len() + agg_specs.len() * 32, 1)?;
                    for &k in agg_specs {
                        states.push(AggState::new(k));
                    }
                    Ok(gidx)
                }
                ValueRef::Null => {
                    if let Some(gidx) = *null_group {
                        return Ok(gidx);
                    }
                    let gidx = group_keys.len();
                    *null_group = Some(gidx);
                    group_keys.push(None);
                    charge(64 + agg_specs.len() * 32, 1)?;
                    for &k in agg_specs {
                        states.push(AggState::new(k));
                    }
                    Ok(gidx)
                }
                _ => {
                    self.promote_to_multi(sqlite_mode);
                    self.get_or_insert_indexed(group_cols, iv, sqlite_mode, agg_specs, states)
                }
            },
            Self::SingleInt {
                kind,
                entries,
                table,
                null_group,
                group_keys,
            } => {
                let vref = iv.col_ref(group_cols[0])?;
                let key_opt = match (*kind, vref) {
                    (_, ValueRef::Null) => Some(None),
                    (IntKeyKind::I32 | IntKeyKind::I64, ValueRef::I32(n))
                    | (IntKeyKind::Date, ValueRef::Date(n)) => Some(Some(i64::from(n))),
                    (IntKeyKind::I64, ValueRef::I64(n))
                    | (IntKeyKind::Timestamp, ValueRef::Timestamp(n)) => Some(Some(n)),
                    _ => None,
                };
                let Some(opt_k) = key_opt else {
                    self.promote_to_multi(sqlite_mode);
                    return self.get_or_insert_indexed(
                        group_cols,
                        iv,
                        sqlite_mode,
                        agg_specs,
                        states,
                    );
                };
                if let Some(k) = opt_k {
                    let h = hash_u64_salted(k.cast_unsigned());
                    if let Some(ei) = table.find(h, |i| entries[i].0 == k) {
                        return Ok(entries[ei].2);
                    }
                    let gidx = group_keys.len();
                    let ei = entries.len();
                    entries.push((k, h, gidx));
                    table.insert_unique(h, ei, |i| entries[i].1);
                    group_keys.push(Some(k));
                    charge(48 + agg_specs.len() * 32, 1)?;
                    for &ak in agg_specs {
                        states.push(AggState::new(ak));
                    }
                    Ok(gidx)
                } else if let Some(gidx) = *null_group {
                    Ok(gidx)
                } else {
                    let gidx = group_keys.len();
                    *null_group = Some(gidx);
                    group_keys.push(None);
                    charge(48 + agg_specs.len() * 32, 1)?;
                    for &ak in agg_specs {
                        states.push(AggState::new(ak));
                    }
                    Ok(gidx)
                }
            }
            Self::Multi {
                sqlite_mode: sm,
                entries,
                table,
                group_keys,
                probe_buf,
            } => {
                probe_buf.clear();
                let mut all_reflexive = true;
                for &ci in group_cols {
                    let v = iv.decode_col(ci)?;
                    if !v.eq(&v) {
                        all_reflexive = false;
                    }
                    probe_buf.push(v);
                }
                if all_reflexive {
                    let h = hash_group_values(probe_buf, *sm);
                    if let Some(ei) =
                        table.find(h, |i| group_keys_equal(&entries[i].0, probe_buf, *sm))
                    {
                        return Ok(entries[ei].2);
                    }
                    let gidx = group_keys.len();
                    let key_vec = probe_buf.clone();
                    let key_bytes: usize = key_vec.iter().map(heap_bytes).sum();
                    let ei = entries.len();
                    entries.push((key_vec.clone(), h, gidx));
                    table.insert_unique(h, ei, |i| entries[i].1);
                    group_keys.push(key_vec);
                    charge(64 + key_bytes + agg_specs.len() * 32, 1)?;
                    for &ak in agg_specs {
                        states.push(AggState::new(ak));
                    }
                    Ok(gidx)
                } else {
                    let gidx = group_keys.len();
                    let key_vec = probe_buf.clone();
                    group_keys.push(key_vec);
                    charge(64 + agg_specs.len() * 32, 1)?;
                    for &ak in agg_specs {
                        states.push(AggState::new(ak));
                    }
                    Ok(gidx)
                }
            }
        }
    }

    fn get_or_insert_slice(
        &mut self,
        group_cols: &[usize],
        row: &[Value],
        sqlite_mode: bool,
        agg_specs: &[FastAggKind],
        states: &mut Vec<AggState>,
    ) -> Result<usize, HpqlError> {
        if matches!(self, Self::Global) {
            return Ok(0);
        }
        if !matches!(self, Self::Multi { .. }) {
            self.promote_to_multi(sqlite_mode);
        }
        let Self::Multi {
            sqlite_mode: sm,
            entries,
            table,
            group_keys,
            probe_buf,
        } = self
        else {
            unreachable!()
        };
        probe_buf.clear();
        let mut all_reflexive = true;
        for &ci in group_cols {
            let v = row.get(ci).cloned().unwrap_or(Value::Null);
            if !v.eq(&v) {
                all_reflexive = false;
            }
            probe_buf.push(v);
        }
        if all_reflexive {
            let h = hash_group_values(probe_buf, *sm);
            if let Some(ei) = table.find(h, |i| group_keys_equal(&entries[i].0, probe_buf, *sm)) {
                return Ok(entries[ei].2);
            }
            let gidx = group_keys.len();
            let key_vec = probe_buf.clone();
            let key_bytes: usize = key_vec.iter().map(heap_bytes).sum();
            let ei = entries.len();
            entries.push((key_vec.clone(), h, gidx));
            table.insert_unique(h, ei, |i| entries[i].1);
            group_keys.push(key_vec);
            charge(64 + key_bytes + agg_specs.len() * 32, 1)?;
            for &ak in agg_specs {
                states.push(AggState::new(ak));
            }
            Ok(gidx)
        } else {
            let gidx = group_keys.len();
            group_keys.push(probe_buf.clone());
            charge(64 + agg_specs.len() * 32, 1)?;
            for &ak in agg_specs {
                states.push(AggState::new(ak));
            }
            Ok(gidx)
        }
    }

    fn take_group_key_val(&mut self, gidx: usize, key_pos: usize) -> Value {
        match self {
            Self::Global => Value::Null,
            Self::SingleStr {
                arena, group_keys, ..
            } => match group_keys[gidx] {
                Some(cs) => Value::Str(cs.to_utf8_string(arena)),
                None => Value::Null,
            },
            Self::SingleInt {
                kind, group_keys, ..
            } => match group_keys[gidx] {
                Some(k) => kind.to_value(k),
                None => Value::Null,
            },
            Self::Multi { group_keys, .. } => group_keys[gidx]
                .get(key_pos)
                .cloned()
                .unwrap_or(Value::Null),
        }
    }
}

impl Engine {
    /// Zero-`RowMap` streaming single-table `GROUP BY` and global aggregate fast path.
    ///
    /// Streams raw rows directly from storage blocks, filters via `IndexedRowView`,
    /// probes compact `SaltedHashTable` + `StringArena` group tables, and updates flat
    /// contiguous `AggState` accumulators in-place without ever building `RowMap`s.
    #[allow(clippy::too_many_lines)]
    pub(super) fn try_exec_fast_group_by(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        params: &Params,
    ) -> Result<Option<QueryResult>, HpqlError> {
        if !crate::opt::fast_read_enabled()
            || tbl.has_virtual_generated_columns()
            || tbl.ttl_column.is_some()
            || q.derived.is_some()
            || q.table_func.is_some()
            || !q.joins.is_empty()
            || q.grouping == Grouping::Rollup
            || q.having.is_some()
            || q.for_update
            || q.after.is_some()
            || q.near.is_some()
            || super::has_window_functions(&q.select)
            || q.filter.as_ref().is_some_and(expr_has_subquery)
            || q.order_by.iter().any(|o| expr_has_subquery(&o.expr))
        {
            return Ok(None);
        }
        if !matches!(
            plan,
            AccessPlan::PkLookup { .. }
                | AccessPlan::PkMultiLookup { .. }
                | AccessPlan::PkPrefixScan { .. }
                | AccessPlan::PkRangeScan { .. }
                | AccessPlan::IndexScan { .. }
                | AccessPlan::IndexRangeScan { .. }
                | AccessPlan::IndexMultiScan { .. }
                | AccessPlan::FullScan
        ) {
            return Ok(None);
        }

        // Compile WHERE filter into zero-RowMap PosPreds.
        let mut preds = Vec::new();
        if let Some(filter) = &q.filter
            && !compile_filter(tbl, q, filter, params, &mut preds)?
        {
            return Ok(None);
        }

        // Resolve GROUP BY terms to table column indices (rejecting COLLATE NOCASE / expressions).
        let mut group_cols: Vec<usize> = Vec::with_capacity(q.group_by.len());
        for term in &q.group_by {
            let resolved_expr = if let Expr::Int(ord) = term
                && *ord >= 1
                && let Ok(idx) = usize::try_from(*ord - 1)
                && let Some(SelectItem::Expr { expr, .. }) = q.select.get(idx)
            {
                expr
            } else if let Expr::Col(col) = term
                && col.qualifier.is_none()
                && tbl.resolve_column_index(&col.name).is_none()
                && let Some(expr) = q.select.iter().find_map(|s| match s {
                    SelectItem::Expr {
                        expr,
                        alias: Some(a),
                    } if a == &col.name => Some(expr),
                    _ => None,
                })
            {
                expr
            } else {
                term
            };
            let Expr::Col(col) = resolved_expr else {
                return Ok(None);
            };
            let Some(ci) = col_pos(tbl, q, col) else {
                return Ok(None);
            };
            if tbl.columns[ci].collate_nocase {
                return Ok(None);
            }
            group_cols.push(ci);
        }

        // Compile SELECT list into GroupKey / FastAggKind outputs.
        let mut columns: Vec<String> = Vec::with_capacity(q.select.len());
        let mut outputs: Vec<FastGroupOut> = Vec::with_capacity(q.select.len());
        let mut agg_specs: Vec<FastAggKind> = Vec::new();
        for (idx, item) in q.select.iter().enumerate() {
            let SelectItem::Expr { expr, alias } = item else {
                return Ok(None);
            };
            let col_name = match (alias, expr) {
                (Some(a), _) => a.clone(),
                (None, Expr::Col(c)) => c.name.clone(),
                (None, Expr::FuncCall { name, .. }) => name.to_ascii_lowercase(),
                _ => format!("col_{idx}"),
            };
            match expr {
                Expr::Col(c) => {
                    let Some(ci) = col_pos(tbl, q, c) else {
                        return Ok(None);
                    };
                    let Some(gpos) = group_cols.iter().position(|&gc| gc == ci) else {
                        // Bare non-GROUP-BY column: fall back to exec_grouped (handles SQLite MIN/MAX bare-col semantics).
                        return Ok(None);
                    };
                    outputs.push(FastGroupOut::GroupKey(gpos));
                }
                Expr::FuncCall {
                    name,
                    distinct: false,
                    args,
                } => {
                    let kind = if name.eq_ignore_ascii_case("COUNT") {
                        match args.as_slice() {
                            [] => FastAggKind::CountStar,
                            [Expr::Str(s)] if s == "*" => FastAggKind::CountStar,
                            [Expr::Col(c)] => {
                                let Some(ci) = col_pos(tbl, q, c) else {
                                    return Ok(None);
                                };
                                FastAggKind::CountCol(ci)
                            }
                            _ => return Ok(None),
                        }
                    } else if name.eq_ignore_ascii_case("SUM") {
                        let [Expr::Col(c)] = args.as_slice() else {
                            return Ok(None);
                        };
                        let Some(ci) = col_pos(tbl, q, c) else {
                            return Ok(None);
                        };
                        FastAggKind::Sum(ci)
                    } else if name.eq_ignore_ascii_case("TOTAL") {
                        let [Expr::Col(c)] = args.as_slice() else {
                            return Ok(None);
                        };
                        let Some(ci) = col_pos(tbl, q, c) else {
                            return Ok(None);
                        };
                        FastAggKind::Total(ci)
                    } else if name.eq_ignore_ascii_case("AVG") {
                        let [Expr::Col(c)] = args.as_slice() else {
                            return Ok(None);
                        };
                        let Some(ci) = col_pos(tbl, q, c) else {
                            return Ok(None);
                        };
                        FastAggKind::Avg(ci)
                    } else if name.eq_ignore_ascii_case("MIN") {
                        let [Expr::Col(c)] = args.as_slice() else {
                            return Ok(None);
                        };
                        let Some(ci) = col_pos(tbl, q, c) else {
                            return Ok(None);
                        };
                        if tbl.columns[ci].collate_nocase {
                            return Ok(None);
                        }
                        FastAggKind::Min(ci)
                    } else if name.eq_ignore_ascii_case("MAX") {
                        let [Expr::Col(c)] = args.as_slice() else {
                            return Ok(None);
                        };
                        let Some(ci) = col_pos(tbl, q, c) else {
                            return Ok(None);
                        };
                        if tbl.columns[ci].collate_nocase {
                            return Ok(None);
                        }
                        FastAggKind::Max(ci)
                    } else {
                        return Ok(None);
                    };
                    let agg_idx = agg_specs.len();
                    agg_specs.push(kind);
                    outputs.push(FastGroupOut::Agg(agg_idx));
                }
                _ => return Ok(None),
            }
            columns.push(col_name);
        }

        // Compile ORDER BY into output column indices (rejecting COLLATE NOCASE or unprojected exprs).
        let mut order_spec: Vec<(usize, SortOrder)> = Vec::with_capacity(q.order_by.len());
        for item in &q.order_by {
            if matches!(item.expr, Expr::Collate { nocase: true, .. })
                || item.has_non_default_nulls()
            {
                return Ok(None);
            }
            let out_idx = if let Expr::Int(ord) = &item.expr
                && *ord >= 1
                && let Ok(i) = usize::try_from(*ord - 1)
                && i < q.select.len()
            {
                Some(i)
            } else {
                q.select.iter().enumerate().find_map(|(i, sel)| {
                    if let SelectItem::Expr { expr, alias } = sel {
                        if expr == &item.expr {
                            return Some(i);
                        }
                        if let Expr::Col(ColRef {
                            qualifier: None,
                            name,
                        }) = &item.expr
                            && alias.as_ref() == Some(name)
                        {
                            return Some(i);
                        }
                        if let (Expr::Col(a), Expr::Col(b)) = (expr, &item.expr)
                            && col_pos(tbl, q, a).is_some()
                            && col_pos(tbl, q, a) == col_pos(tbl, q, b)
                        {
                            return Some(i);
                        }
                    }
                    None
                })
            };
            let Some(i) = out_idx else {
                return Ok(None);
            };
            order_spec.push((i, item.order));
        }

        let sqlite_mode = crate::eval::is_sqlite_mode();
        let aggs_per_group = agg_specs.len();
        let mut dir = GroupDir::new(&group_cols, tbl, sqlite_mode);
        let mut states: Vec<AggState> = if group_cols.is_empty() {
            agg_specs.iter().map(|&k| AggState::new(k)).collect()
        } else {
            Vec::new()
        };

        let view = session.view(self);
        let db = &session.database;
        let mut visit = |raw: &[u8]| -> Result<bool, HpqlError> {
            charge(0, 1)?;
            if let Some(iv) = IndexedRowView::parse(raw) {
                if !preds.is_empty() && !matches_preds_indexed(&preds, &iv)? {
                    return Ok(true);
                }
                let gidx = dir.get_or_insert_indexed(
                    &group_cols,
                    &iv,
                    sqlite_mode,
                    &agg_specs,
                    &mut states,
                )?;
                let base = gidx * aggs_per_group;
                for (a_i, &kind) in agg_specs.iter().enumerate() {
                    states[base + a_i].update_indexed(kind, &iv, sqlite_mode)?;
                }
            } else {
                let vals = decode_positional_for_table(tbl, raw)?;
                if !preds.is_empty() && !matches_preds_slice(&preds, &vals)? {
                    return Ok(true);
                }
                let gidx = dir.get_or_insert_slice(
                    &group_cols,
                    &vals,
                    sqlite_mode,
                    &agg_specs,
                    &mut states,
                )?;
                let base = gidx * aggs_per_group;
                for (a_i, &kind) in agg_specs.iter().enumerate() {
                    states[base + a_i].update_slice(kind, &vals, sqlite_mode)?;
                }
            }
            Ok(true)
        };
        walk_plan_raw(view, db, tbl, q, plan, params, true, &mut visit)?;

        let num_groups = dir.num_groups();
        let mut out_rows: Vec<Row> = Vec::with_capacity(num_groups);
        let mut state_iter = states.into_iter();
        let mut group_agg_vals: Vec<Value> = Vec::with_capacity(aggs_per_group);
        for gidx in 0..num_groups {
            group_agg_vals.clear();
            for &kind in &agg_specs {
                let st = state_iter.next().expect("aligned flat agg state");
                group_agg_vals.push(st.finalize(kind)?);
            }
            let mut values = Vec::with_capacity(outputs.len());
            for &out in &outputs {
                match out {
                    FastGroupOut::GroupKey(kpos) => {
                        values.push(dir.take_group_key_val(gidx, kpos));
                    }
                    FastGroupOut::Agg(a_i) => {
                        let v = std::mem::replace(&mut group_agg_vals[a_i], Value::Null);
                        values.push(v);
                    }
                }
            }
            charge_row_mem(&values)?;
            out_rows.push(Row { values });
        }
        drop(dir);

        if !order_spec.is_empty() && out_rows.len() > 1 {
            let n = out_rows.len();
            charge(
                n.saturating_mul(32),
                n.saturating_mul(order_spec.len())
                    .saturating_mul(n.ilog2().max(1) as usize),
            )?;
            out_rows.sort_by(|a, b| {
                for &(ci, ord_dir) in &order_spec {
                    let ord = compare_values(&a.values[ci], &b.values[ci]);
                    let directed = match ord_dir {
                        SortOrder::Asc => ord,
                        SortOrder::Desc => ord.reverse(),
                    };
                    if directed != Ordering::Equal {
                        return directed;
                    }
                }
                Ordering::Equal
            });
        }

        if q.distinct {
            deduplicate(&mut out_rows, None)?;
        }
        let offset = q.offset.unwrap_or_default().min(out_rows.len());
        if offset > 0 {
            out_rows.drain(..offset);
        }
        if let Some(limit) = q.limit {
            out_rows.truncate(limit);
        }
        Ok(Some(QueryResult::Rows {
            columns,
            rows: out_rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        }))
    }
}

// ============================================================================
// 2. Zero-RowMap Streaming Single-Table Equijoin (INNER / LEFT JOIN)
// ============================================================================

#[derive(Clone, Copy)]
enum JoinColSrc {
    Left(usize),
    Right(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JoinKeyDomain {
    Int,
    Date,
    Timestamp,
    Str,
}

fn col_type_join_domain(ty: &ColumnType) -> Option<JoinKeyDomain> {
    match ty {
        ColumnType::I16 | ColumnType::U32 | ColumnType::I32 | ColumnType::I64 => {
            Some(JoinKeyDomain::Int)
        }
        ColumnType::Date => Some(JoinKeyDomain::Date),
        ColumnType::Timestamp => Some(JoinKeyDomain::Timestamp),
        ColumnType::Str { .. }
        | ColumnType::Char(_)
        | ColumnType::MediumText
        | ColumnType::LongText
        | ColumnType::Enum(_) => Some(JoinKeyDomain::Str),
        _ => None,
    }
}

fn resolve_join_col(
    col: &ColRef,
    left_tbl: &TableDef,
    left_alias: Option<&str>,
    right_tbl: &TableDef,
    right_alias: Option<&str>,
) -> Option<JoinColSrc> {
    if let Some(qual) = col.qualifier.as_deref() {
        let m_left = qualifier_matches_table(Some(qual), &left_tbl.name, left_alias);
        let m_right = qualifier_matches_table(Some(qual), &right_tbl.name, right_alias);
        if m_left && m_right {
            return None;
        }
        if m_left {
            return left_tbl
                .resolve_column_index(&col.name)
                .map(JoinColSrc::Left);
        }
        if m_right {
            return right_tbl
                .resolve_column_index(&col.name)
                .map(JoinColSrc::Right);
        }
        return None;
    }
    let l = left_tbl.resolve_column_index(&col.name);
    let r = right_tbl.resolve_column_index(&col.name);
    match (l, r) {
        (Some(li), None) => Some(JoinColSrc::Left(li)),
        (None, Some(ri)) => Some(JoinColSrc::Right(ri)),
        _ => None,
    }
}

/// Extracts a pure `left_col = right_col` equijoin pair from `on`, returning `None` if
/// any non-equality or residual predicate exists in `on`.
fn extract_pure_equijoin_pair(
    on: &Expr,
    left_tbl: &TableDef,
    left_alias: Option<&str>,
    right_tbl: &TableDef,
    right_alias: Option<&str>,
) -> Option<(usize, usize)> {
    let Expr::Binary {
        left,
        op: BinOp::Eq,
        right,
    } = on
    else {
        return None;
    };
    let (Expr::Col(a), Expr::Col(b)) = (left.as_ref(), right.as_ref()) else {
        return None;
    };
    let sa = resolve_join_col(a, left_tbl, left_alias, right_tbl, right_alias)?;
    let sb = resolve_join_col(b, left_tbl, left_alias, right_tbl, right_alias)?;
    match (sa, sb) {
        (JoinColSrc::Left(li), JoinColSrc::Right(ri))
        | (JoinColSrc::Right(ri), JoinColSrc::Left(li)) => Some((li, ri)),
        _ => None,
    }
}

/// Partitions AND-conjuncts of `expr` into pure left-table and pure right-table `PosPred`s.
#[allow(clippy::too_many_arguments)]
fn partition_join_filter(
    expr: &Expr,
    left_tbl: &TableDef,
    left_alias: Option<&str>,
    right_tbl: &TableDef,
    right_alias: Option<&str>,
    params: &Params,
    left_preds: &mut Vec<PosPred>,
    right_preds: &mut Vec<PosPred>,
) -> Result<bool, HpqlError> {
    let mut conjuncts = Vec::new();
    super::collect_and_conjuncts(expr, &mut conjuncts);
    for c in conjuncts {
        let mut refs_left = false;
        let mut refs_right = false;
        let mut ok = true;
        classify_expr_sides(
            c,
            left_tbl,
            left_alias,
            right_tbl,
            right_alias,
            &mut refs_left,
            &mut refs_right,
            &mut ok,
        );
        if !ok || (refs_left && refs_right) {
            return Ok(false);
        }
        if refs_left {
            if !compile_filter_for_alias(left_tbl, left_alias, c, params, left_preds)? {
                return Ok(false);
            }
        } else if refs_right {
            if !compile_filter_for_alias(right_tbl, right_alias, c, params, right_preds)? {
                return Ok(false);
            }
        } else {
            // Constant expression: fall back cleanly.
            return Ok(false);
        }
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn classify_expr_sides(
    expr: &Expr,
    left_tbl: &TableDef,
    left_alias: Option<&str>,
    right_tbl: &TableDef,
    right_alias: Option<&str>,
    refs_left: &mut bool,
    refs_right: &mut bool,
    ok: &mut bool,
) {
    match expr {
        Expr::Col(c) => match resolve_join_col(c, left_tbl, left_alias, right_tbl, right_alias) {
            Some(JoinColSrc::Left(_)) => *refs_left = true,
            Some(JoinColSrc::Right(_)) => *refs_right = true,
            None => *ok = false,
        },
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::Param(_) => {}
        Expr::Not(e) | Expr::IsNull { expr: e, .. } => {
            classify_expr_sides(
                e,
                left_tbl,
                left_alias,
                right_tbl,
                right_alias,
                refs_left,
                refs_right,
                ok,
            );
        }
        Expr::Binary { left, right, .. } => {
            classify_expr_sides(
                left,
                left_tbl,
                left_alias,
                right_tbl,
                right_alias,
                refs_left,
                refs_right,
                ok,
            );
            classify_expr_sides(
                right,
                left_tbl,
                left_alias,
                right_tbl,
                right_alias,
                refs_left,
                refs_right,
                ok,
            );
        }
        Expr::InList { expr, list, .. } => {
            classify_expr_sides(
                expr,
                left_tbl,
                left_alias,
                right_tbl,
                right_alias,
                refs_left,
                refs_right,
                ok,
            );
            for item in list {
                classify_expr_sides(
                    item,
                    left_tbl,
                    left_alias,
                    right_tbl,
                    right_alias,
                    refs_left,
                    refs_right,
                    ok,
                );
            }
        }
        Expr::FuncCall { args, .. } => {
            for a in args {
                classify_expr_sides(
                    a,
                    left_tbl,
                    left_alias,
                    right_tbl,
                    right_alias,
                    refs_left,
                    refs_right,
                    ok,
                );
            }
        }
        _ => *ok = false,
    }
}

/// Compact, zero-per-bucket-Vec build index over right-table rows (`0..num_right`).
enum FlatJoinBuildIndex {
    PerfectInt(PerfectHashIndex),
    SaltedInt {
        entries: Vec<(i64, u64)>,
        table: SaltedHashTable,
        head: Vec<u32>,
        next: Vec<u32>,
    },
    SaltedStr {
        arena: StringArena,
        entries: Vec<(CompactStr, u64)>,
        table: SaltedHashTable,
        head: Vec<u32>,
        next: Vec<u32>,
    },
}

struct ChainIter<'a> {
    next: &'a [u32],
    cur: u32,
}

impl Iterator for ChainIter<'_> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == EMPTY_SLOT {
            return None;
        }
        let idx = self.cur as usize;
        self.cur = self.next[idx];
        Some(idx)
    }
}

impl FlatJoinBuildIndex {
    fn build_int(keys: &[Option<i64>], min_k: i64, max_k: i64, non_nulls: usize) -> Option<Self> {
        if non_nulls > 0
            && let Some(phi) = PerfectHashIndex::build(min_k, max_k, keys)
        {
            return Some(Self::PerfectInt(phi));
        }
        let mut table = SaltedHashTable::with_capacity(non_nulls.max(16));
        let mut entries: Vec<(i64, u64)> = Vec::new();
        let mut head: Vec<u32> = Vec::new();
        let mut next = vec![EMPTY_SLOT; keys.len()];
        // Reverse prepend preserves exact forward right-table encounter order!
        for (ridx, opt_k) in keys.iter().enumerate().rev() {
            let Some(k) = *opt_k else {
                continue;
            };
            let h = hash_u64_salted(k.cast_unsigned());
            let bucket = if let Some(ei) = table.find(h, |i| entries[i].0 == k) {
                ei
            } else {
                let ei = entries.len();
                entries.push((k, h));
                head.push(EMPTY_SLOT);
                table.insert_unique(h, ei, |i| entries[i].1);
                ei
            };
            let ridx_u32 = u32::try_from(ridx).ok()?;
            next[ridx] = head[bucket];
            head[bucket] = ridx_u32;
        }
        Some(Self::SaltedInt {
            entries,
            table,
            head,
            next,
        })
    }

    fn build_str(arena: StringArena, keys: &[Option<CompactStr>]) -> Option<Self> {
        let mut table = SaltedHashTable::with_capacity(keys.len().max(16));
        let mut entries: Vec<(CompactStr, u64)> = Vec::new();
        let mut head: Vec<u32> = Vec::new();
        let mut next = vec![EMPTY_SLOT; keys.len()];
        let mut tmp = Vec::new();
        for (ridx, opt_cs) in keys.iter().enumerate().rev() {
            let Some(cs) = *opt_cs else {
                continue;
            };
            tmp.clear();
            cs.copy_into(&arena, &mut tmp);
            let h = hash_bytes_salted(&tmp);
            let bucket = if let Some(ei) = table.find(h, |i| entries[i].0.eq_in(cs, &arena)) {
                ei
            } else {
                let ei = entries.len();
                entries.push((cs, h));
                head.push(EMPTY_SLOT);
                table.insert_unique(h, ei, |i| entries[i].1);
                ei
            };
            let ridx_u32 = u32::try_from(ridx).ok()?;
            next[ridx] = head[bucket];
            head[bucket] = ridx_u32;
        }
        Some(Self::SaltedStr {
            arena,
            entries,
            table,
            head,
            next,
        })
    }
}

enum IntJoinExtract {
    Val(i64),
    Null,
    Mismatch,
}

#[inline]
fn extract_int_join_ref(domain: JoinKeyDomain, vref: ValueRef<'_>) -> IntJoinExtract {
    match (domain, vref) {
        (_, ValueRef::Null) => IntJoinExtract::Null,
        (JoinKeyDomain::Int, ValueRef::I64(n))
        | (JoinKeyDomain::Timestamp, ValueRef::Timestamp(n)) => IntJoinExtract::Val(n),
        (JoinKeyDomain::Int, ValueRef::I32(n)) | (JoinKeyDomain::Date, ValueRef::Date(n)) => {
            IntJoinExtract::Val(i64::from(n))
        }
        _ => IntJoinExtract::Mismatch,
    }
}

#[inline]
fn extract_int_join_val(domain: JoinKeyDomain, v: &Value) -> IntJoinExtract {
    match (domain, v) {
        (_, Value::Null) => IntJoinExtract::Null,
        (JoinKeyDomain::Int, Value::I64(n)) | (JoinKeyDomain::Timestamp, Value::Timestamp(n)) => {
            IntJoinExtract::Val(*n)
        }
        (JoinKeyDomain::Int, Value::I32(n)) | (JoinKeyDomain::Date, Value::Date(n)) => {
            IntJoinExtract::Val(i64::from(*n))
        }
        _ => IntJoinExtract::Mismatch,
    }
}

#[inline]
fn remap_pos_pred(pred: &PosPred, needed: &mut Vec<usize>) -> Option<PosPred> {
    let mut add = |c: usize| -> usize {
        if let Some(pos) = needed.iter().position(|&x| x == c) {
            pos
        } else {
            let pos = needed.len();
            needed.push(c);
            pos
        }
    };
    Some(match pred {
        PosPred::Bin { col, op, rhs } => PosPred::Bin {
            col: add(*col),
            op: *op,
            rhs: rhs.clone(),
        },
        PosPred::IsNull { col, negated } => PosPred::IsNull {
            col: add(*col),
            negated: *negated,
        },
        PosPred::InList {
            col,
            negated,
            values,
        } => PosPred::InList {
            col: add(*col),
            negated: *negated,
            values: values.clone(),
        },
        PosPred::ColTruthy(col) => PosPred::ColTruthy(add(*col)),
        PosPred::Const(v) => PosPred::Const(*v),
        PosPred::Not(inner) => PosPred::Not(Box::new(remap_pos_pred(inner, needed)?)),
        PosPred::And(l, r) => PosPred::And(
            Box::new(remap_pos_pred(l, needed)?),
            Box::new(remap_pos_pred(r, needed)?),
        ),
        PosPred::Or(l, r) => PosPred::Or(
            Box::new(remap_pos_pred(l, needed)?),
            Box::new(remap_pos_pred(r, needed)?),
        ),
        PosPred::Expr { .. } => return None,
    })
}

impl Engine {
    /// Zero-`RowMap` streaming single-table `INNER` / `LEFT` equijoin executor.
    ///
    /// Builds a flat contiguous projected right-table array (`right_vals: Vec<Value>`)
    /// indexed by a zero-bucket-alloc `PerfectHashIndex` or `SaltedHashTable` + intrusive
    /// chain, then streams left-table rows directly from storage blocks with ZERO left-row
    /// buffering and ZERO `RowMap` allocations.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(super) fn try_exec_fast_join(
        &self,
        session: &Session,
        tbl: &TableDef,
        q: &GetQuery,
        plan: &AccessPlan,
        effective_scan: bool,
        need_cursor: bool,
        params: &Params,
    ) -> Result<Option<QueryResult>, HpqlError> {
        if !crate::opt::fast_read_enabled()
            || (need_cursor && q.limit.is_some())
            || tbl.has_virtual_generated_columns()
            || tbl.ttl_column.is_some()
            || q.derived.is_some()
            || q.table_func.is_some()
            || q.joins.len() != 1
            || !q.group_by.is_empty()
            || q.having.is_some()
            || q.for_update
            || q.after.is_some()
            || q.near.is_some()
            || has_aggregates(&q.select)
            || super::has_window_functions(&q.select)
            || q.filter.as_ref().is_some_and(expr_has_subquery)
            || q.order_by.iter().any(|o| expr_has_subquery(&o.expr))
        {
            return Ok(None);
        }
        if !matches!(
            plan,
            AccessPlan::PkLookup { .. }
                | AccessPlan::PkMultiLookup { .. }
                | AccessPlan::PkPrefixScan { .. }
                | AccessPlan::PkRangeScan { .. }
                | AccessPlan::IndexScan { .. }
                | AccessPlan::IndexRangeScan { .. }
                | AccessPlan::IndexMultiScan { .. }
                | AccessPlan::FullScan
        ) {
            return Ok(None);
        }

        let join = &q.joins[0];
        if !matches!(join.kind, JoinKind::Inner | JoinKind::Left)
            || join.subquery.is_some()
            || join.table_func.is_some()
            || join.index_hint.is_some()
            || expr_has_subquery(&join.on)
        {
            return Ok(None);
        }
        let Ok(right_tbl) = self.session_table(session, &session.database, &join.table) else {
            return Ok(None);
        };
        if right_tbl.has_virtual_generated_columns() || right_tbl.ttl_column.is_some() {
            return Ok(None);
        }

        let left_alias = q.alias.as_deref();
        let right_alias = join.alias.as_deref();
        let left_qual = left_alias.unwrap_or(&tbl.name);
        let right_qual = right_alias.unwrap_or(&right_tbl.name);
        if left_qual == right_qual {
            return Ok(None);
        }

        let Some((left_join_col, right_join_col)) =
            extract_pure_equijoin_pair(&join.on, tbl, left_alias, &right_tbl, right_alias)
        else {
            return Ok(None);
        };

        // Respect strict_indexes mode identically to `load_join_right_rows`.
        if !effective_scan
            && session.strict_indexes
            && !super::join::has_index(&right_tbl, &right_tbl.columns[right_join_col].name)
        {
            return Ok(None);
        }

        if tbl.columns[left_join_col].collate_nocase
            || right_tbl.columns[right_join_col].collate_nocase
        {
            return Ok(None);
        }
        let Some(left_dom) = col_type_join_domain(&tbl.columns[left_join_col].col_type) else {
            return Ok(None);
        };
        let Some(right_dom) = col_type_join_domain(&right_tbl.columns[right_join_col].col_type)
        else {
            return Ok(None);
        };
        if left_dom != right_dom {
            return Ok(None);
        }
        let domain = left_dom;

        // Partition WHERE conjuncts into pure left & pure right PosPreds.
        let mut left_preds = Vec::new();
        let mut right_preds = Vec::new();
        if let Some(filter) = &q.filter
            && !partition_join_filter(
                filter,
                tbl,
                left_alias,
                &right_tbl,
                right_alias,
                params,
                &mut left_preds,
                &mut right_preds,
            )?
        {
            return Ok(None);
        }

        // Compile SELECT projection into compact (col_name, JoinColSrc) pairs.
        let mut columns = Vec::new();
        let mut proj_raw: Vec<JoinColSrc> = Vec::new();
        for item in &q.select {
            match item {
                SelectItem::Star => {
                    for (i, c) in tbl.columns.iter().enumerate() {
                        if !c.hidden {
                            columns.push(c.name.clone());
                            proj_raw.push(JoinColSrc::Left(i));
                        }
                    }
                    for (i, c) in right_tbl.columns.iter().enumerate() {
                        if !c.hidden && !join.using_cols.contains(&c.name) {
                            columns.push(c.name.clone());
                            proj_raw.push(JoinColSrc::Right(i));
                        }
                    }
                }
                SelectItem::TableStar(ts) => {
                    let m_l = qualifier_matches_table(Some(ts.as_str()), &tbl.name, left_alias);
                    let m_r =
                        qualifier_matches_table(Some(ts.as_str()), &right_tbl.name, right_alias);
                    if m_l && !m_r {
                        for (i, c) in tbl.columns.iter().enumerate() {
                            if !c.hidden {
                                columns.push(c.name.clone());
                                proj_raw.push(JoinColSrc::Left(i));
                            }
                        }
                    } else if m_r && !m_l {
                        for (i, c) in right_tbl.columns.iter().enumerate() {
                            if !c.hidden {
                                columns.push(c.name.clone());
                                proj_raw.push(JoinColSrc::Right(i));
                            }
                        }
                    } else {
                        return Ok(None);
                    }
                }
                SelectItem::Expr {
                    expr: Expr::Col(c),
                    alias,
                } => {
                    let Some(src) = resolve_join_col(c, tbl, left_alias, &right_tbl, right_alias)
                    else {
                        return Ok(None);
                    };
                    columns.push(alias.clone().unwrap_or_else(|| c.name.clone()));
                    proj_raw.push(src);
                }
                SelectItem::Expr { .. } | SelectItem::Nested(_) => return Ok(None),
            }
        }
        if columns.is_empty() {
            return Ok(None);
        }

        // Compile ORDER BY into output column positions.
        let mut order_spec: Vec<(usize, SortOrder)> = Vec::with_capacity(q.order_by.len());
        for item in &q.order_by {
            if matches!(item.expr, Expr::Collate { nocase: true, .. })
                || item.has_non_default_nulls()
            {
                return Ok(None);
            }
            let out_idx = if let Expr::Int(ord) = &item.expr
                && *ord >= 1
                && let Ok(i) = usize::try_from(*ord - 1)
                && i < proj_raw.len()
            {
                Some(i)
            } else if let Expr::Col(c) = &item.expr {
                let alias_hit = if c.qualifier.is_none() {
                    q.select.iter().enumerate().find_map(|(i, s)| match s {
                        SelectItem::Expr { alias: Some(a), .. } if a == &c.name => Some(i),
                        _ => None,
                    })
                } else {
                    None
                };
                alias_hit.or_else(|| {
                    let src = resolve_join_col(c, tbl, left_alias, &right_tbl, right_alias)?;
                    proj_raw.iter().position(|p| match (*p, src) {
                        (JoinColSrc::Left(a), JoinColSrc::Left(b))
                        | (JoinColSrc::Right(a), JoinColSrc::Right(b)) => a == b,
                        _ => false,
                    })
                })
            } else {
                None
            };
            let Some(i) = out_idx else {
                return Ok(None);
            };
            let col_nocase = match proj_raw[i] {
                JoinColSrc::Left(ci) => tbl.columns[ci].collate_nocase,
                JoinColSrc::Right(ci) => right_tbl.columns[ci].collate_nocase,
            };
            if col_nocase {
                return Ok(None);
            }
            order_spec.push((i, item.order));
        }

        // Compute minimal left & right column subsets and remap projections + LEFT JOIN post-preds.
        let mut left_needed: Vec<usize> = Vec::new();
        let mut right_needed: Vec<usize> = Vec::new();
        let mut add_left = |c: usize| -> usize {
            if let Some(pos) = left_needed.iter().position(|&x| x == c) {
                pos
            } else {
                let pos = left_needed.len();
                left_needed.push(c);
                pos
            }
        };
        let mut add_right = |c: usize| -> usize {
            if let Some(pos) = right_needed.iter().position(|&x| x == c) {
                pos
            } else {
                let pos = right_needed.len();
                right_needed.push(c);
                pos
            }
        };
        let proj_mapped: Vec<JoinColSrc> = proj_raw
            .iter()
            .map(|&src| match src {
                JoinColSrc::Left(c) => JoinColSrc::Left(add_left(c)),
                JoinColSrc::Right(c) => JoinColSrc::Right(add_right(c)),
            })
            .collect();

        let is_left_join = join.kind == JoinKind::Left;
        let mut post_right_preds: Vec<PosPred> = Vec::new();
        if is_left_join && !right_preds.is_empty() {
            for p in &right_preds {
                let Some(remapped) = remap_pos_pred(p, &mut right_needed) else {
                    return Ok(None);
                };
                post_right_preds.push(remapped);
            }
        }

        let offset = q.offset.unwrap_or_default();
        let limit = q.limit;
        let can_stream_limit = order_spec.is_empty() && !q.distinct;
        if limit == Some(0) {
            return Ok(Some(QueryResult::Rows {
                columns,
                rows: Vec::new(),
                next_cursor: None,
                affected: 0,
                last_insert_id: None,
            }));
        }

        let view = session.view(self);
        let db = &session.database;
        let right_data = Self::data_table_name(db, &right_tbl.name);
        let right_stride = right_needed.len();

        // Strategy 1: Direct right-PK point-lookup streaming join when left is selective
        // (`PkLookup`/`PkMultiLookup`) or `LIMIT` is small (<= 256) with no ORDER BY/DISTINCT.
        let right_is_single_pk =
            !right_tbl.is_composite_pk() && right_tbl.columns[right_join_col].primary_key;
        let prefer_pk_probe = right_is_single_pk
            && (matches!(
                plan,
                AccessPlan::PkLookup { .. } | AccessPlan::PkMultiLookup { .. }
            ) || (can_stream_limit && limit.is_some_and(|l| offset.saturating_add(l) <= 256)));
        // Never downgrade a selective left access plan (e.g. `PkLookup`/`IndexScan`) into a
        // full right-table scan when the right join column is indexed (let bounded index probe run).
        if !prefer_pk_probe
            && !matches!(plan, AccessPlan::FullScan)
            && super::join::has_index(&right_tbl, &right_tbl.columns[right_join_col].name)
        {
            return Ok(None);
        }
        if prefer_pk_probe {
            let null_right_slice: Vec<Value> = if is_left_join {
                vec![Value::Null; right_stride]
            } else {
                Vec::new()
            };
            let null_right_passes = if is_left_join && !post_right_preds.is_empty() {
                matches_preds_slice(&post_right_preds, &null_right_slice)?
            } else {
                true
            };
            let right_pk_type = &right_tbl.columns[right_join_col].col_type;
            let mut out_rows: Vec<Row> = Vec::with_capacity(limit.map_or(16, |l| l.min(256)));
            let mut left_buf: Vec<Value> = Vec::with_capacity(left_needed.len());
            let mut right_buf: Vec<Value> = Vec::with_capacity(right_needed.len());
            let mut pk_buf: Vec<u8> = Vec::with_capacity(32);
            let mut skip = if can_stream_limit { offset } else { 0 };
            let stream_limit = if can_stream_limit { limit } else { None };
            let mut left_type_mismatch = false;

            let mut visit_left_pk = |raw: &[u8]| -> Result<bool, HpqlError> {
                charge(0, 1)?;
                let (left_val_opt, has_iv) = if let Some(iv) = IndexedRowView::parse(raw) {
                    if !left_preds.is_empty() && !matches_preds_indexed(&left_preds, &iv)? {
                        return Ok(true);
                    }
                    let vref = iv.col_ref(left_join_col)?;
                    let jv = match (domain, vref) {
                        (_, ValueRef::Null) => None,
                        (JoinKeyDomain::Int, ValueRef::I64(n)) => Some(Value::I64(n)),
                        (JoinKeyDomain::Int, ValueRef::I32(n)) => Some(Value::I32(n)),
                        (JoinKeyDomain::Date, ValueRef::Date(n)) => Some(Value::Date(n)),
                        (JoinKeyDomain::Timestamp, ValueRef::Timestamp(n)) => {
                            Some(Value::Timestamp(n))
                        }
                        (JoinKeyDomain::Str, ValueRef::Str(s)) => Some(Value::Str(s.to_owned())),
                        _ => {
                            left_type_mismatch = true;
                            return Ok(false);
                        }
                    };
                    (jv, Some(iv))
                } else {
                    let full_left = decode_positional_for_table(tbl, raw)?;
                    if !left_preds.is_empty() && !matches_preds_slice(&left_preds, &full_left)? {
                        return Ok(true);
                    }
                    let ljv = full_left.get(left_join_col).unwrap_or(&Value::Null);
                    let jv = match (domain, ljv) {
                        (_, Value::Null) => None,
                        (JoinKeyDomain::Int, Value::I64(_) | Value::I32(_))
                        | (JoinKeyDomain::Date, Value::Date(_))
                        | (JoinKeyDomain::Timestamp, Value::Timestamp(_))
                        | (JoinKeyDomain::Str, Value::Str(_)) => Some(ljv.clone()),
                        _ => {
                            left_type_mismatch = true;
                            return Ok(false);
                        }
                    };
                    left_buf.clear();
                    for &ci in &left_needed {
                        left_buf.push(full_left.get(ci).cloned().unwrap_or(Value::Null));
                    }
                    (jv, None)
                };

                let mut matched_right = false;
                let mut cont = true;
                if let Some(jv) = left_val_opt
                    && super::join::probe_key_for_pk_into(&jv, right_pk_type, &mut pk_buf)
                {
                    let _ = view.get_with(&right_data, &pk_buf, &mut |rraw| {
                        let right_ok = if let Some(riv) = IndexedRowView::parse(rraw) {
                            if !is_left_join
                                && !right_preds.is_empty()
                                && !matches_preds_indexed(&right_preds, &riv)?
                            {
                                false
                            } else {
                                riv.decode_selected_into(&right_needed, &mut right_buf)?;
                                true
                            }
                        } else {
                            let rfull = decode_positional_for_table(&right_tbl, rraw)?;
                            if !is_left_join
                                && !right_preds.is_empty()
                                && !matches_preds_slice(&right_preds, &rfull)?
                            {
                                false
                            } else {
                                right_buf.clear();
                                for &ci in &right_needed {
                                    right_buf.push(rfull.get(ci).cloned().unwrap_or(Value::Null));
                                }
                                true
                            }
                        };
                        if right_ok {
                            matched_right = true;
                            if post_right_preds.is_empty()
                                || matches_preds_slice(&post_right_preds, &right_buf)?
                            {
                                if skip > 0 {
                                    skip -= 1;
                                } else {
                                    if let Some(iv) = has_iv {
                                        iv.decode_selected_into(&left_needed, &mut left_buf)?;
                                    }
                                    let mut values = Vec::with_capacity(proj_mapped.len());
                                    for &src in &proj_mapped {
                                        match src {
                                            JoinColSrc::Left(li) => {
                                                values.push(left_buf[li].clone());
                                            }
                                            JoinColSrc::Right(ri) => {
                                                values.push(right_buf[ri].clone());
                                            }
                                        }
                                    }
                                    charge_row_mem(&values)?;
                                    out_rows.push(Row { values });
                                    if stream_limit.is_some_and(|lim| out_rows.len() >= lim) {
                                        cont = false;
                                    }
                                }
                            }
                        }
                        Ok(())
                    })?;
                }
                if cont && is_left_join && !matched_right && null_right_passes {
                    if skip > 0 {
                        skip -= 1;
                    } else {
                        if let Some(iv) = has_iv {
                            iv.decode_selected_into(&left_needed, &mut left_buf)?;
                        }
                        let mut values = Vec::with_capacity(proj_mapped.len());
                        for &src in &proj_mapped {
                            match src {
                                JoinColSrc::Left(li) => values.push(left_buf[li].clone()),
                                JoinColSrc::Right(_) => values.push(Value::Null),
                            }
                        }
                        charge_row_mem(&values)?;
                        out_rows.push(Row { values });
                        if stream_limit.is_some_and(|lim| out_rows.len() >= lim) {
                            cont = false;
                        }
                    }
                }
                Ok(cont)
            };
            walk_plan_raw(view, db, tbl, q, plan, params, false, &mut visit_left_pk)?;
            if left_type_mismatch {
                return Ok(None);
            }
            if !order_spec.is_empty() && out_rows.len() > 1 {
                out_rows.sort_by(|a, b| {
                    for &(ci, ord_dir) in &order_spec {
                        let ord = compare_values(&a.values[ci], &b.values[ci]);
                        let directed = match ord_dir {
                            SortOrder::Asc => ord,
                            SortOrder::Desc => ord.reverse(),
                        };
                        if directed != Ordering::Equal {
                            return directed;
                        }
                    }
                    Ordering::Equal
                });
            }
            if q.distinct {
                deduplicate(&mut out_rows, None)?;
            }
            if !can_stream_limit {
                let off = offset.min(out_rows.len());
                if off > 0 {
                    out_rows.drain(..off);
                }
                if let Some(lim) = limit {
                    out_rows.truncate(lim);
                }
            }
            return Ok(Some(QueryResult::Rows {
                columns,
                rows: out_rows,
                next_cursor: None,
                affected: 0,
                last_insert_id: None,
            }));
        }

        // Strategy 2: Compact flat right-table storage + zero-bucket-alloc hash/perfect index.
        let mut right_vals: Vec<Value> = Vec::new();
        let mut right_int_keys: Vec<Option<i64>> = Vec::new();
        let mut right_str_arena = StringArena::new();
        let mut right_str_keys: Vec<Option<CompactStr>> = Vec::new();
        let mut min_k = i64::MAX;
        let mut max_k = i64::MIN;
        let mut non_null_ints = 0usize;
        let mut type_mismatch = false;

        let right_zone = if is_left_join {
            None
        } else {
            q.filter.as_ref().and_then(|f| {
                Self::extract_zone_predicate(&right_tbl, right_alias, f, params, false)
            })
        };
        let mut visit_right = |_: &[u8], raw: &[u8]| -> Result<bool, HpqlError> {
            charge(0, 1)?;
            if let Some(iv) = IndexedRowView::parse(raw) {
                if !is_left_join
                    && !right_preds.is_empty()
                    && !matches_preds_indexed(&right_preds, &iv)?
                {
                    return Ok(true);
                }
                match domain {
                    JoinKeyDomain::Int | JoinKeyDomain::Date | JoinKeyDomain::Timestamp => {
                        let vref = iv.col_ref(right_join_col)?;
                        let k = match extract_int_join_ref(domain, vref) {
                            IntJoinExtract::Val(k) => k,
                            IntJoinExtract::Null => return Ok(true),
                            IntJoinExtract::Mismatch => {
                                type_mismatch = true;
                                return Ok(false);
                            }
                        };
                        min_k = min_k.min(k);
                        max_k = max_k.max(k);
                        non_null_ints += 1;
                        right_int_keys.push(Some(k));
                    }
                    JoinKeyDomain::Str => {
                        let vref = iv.col_ref(right_join_col)?;
                        match vref {
                            ValueRef::Str(s) => {
                                let cs = right_str_arena.intern(s.as_bytes());
                                right_str_keys.push(Some(cs));
                            }
                            ValueRef::Null => {
                                return Ok(true);
                            }
                            _ => {
                                type_mismatch = true;
                                return Ok(false);
                            }
                        }
                    }
                }
                for &ci in &right_needed {
                    let v = iv.decode_col(ci)?;
                    charge(size_of::<Value>() + heap_bytes(&v), 0)?;
                    right_vals.push(v);
                }
            } else {
                let vals = decode_positional_for_table(&right_tbl, raw)?;
                if !is_left_join
                    && !right_preds.is_empty()
                    && !matches_preds_slice(&right_preds, &vals)?
                {
                    return Ok(true);
                }
                let jv = vals.get(right_join_col).unwrap_or(&Value::Null);
                match domain {
                    JoinKeyDomain::Int | JoinKeyDomain::Date | JoinKeyDomain::Timestamp => {
                        let k = match extract_int_join_val(domain, jv) {
                            IntJoinExtract::Val(k) => k,
                            IntJoinExtract::Null => return Ok(true),
                            IntJoinExtract::Mismatch => {
                                type_mismatch = true;
                                return Ok(false);
                            }
                        };
                        min_k = min_k.min(k);
                        max_k = max_k.max(k);
                        non_null_ints += 1;
                        right_int_keys.push(Some(k));
                    }
                    JoinKeyDomain::Str => match jv {
                        Value::Str(s) => {
                            let cs = right_str_arena.intern(s.as_bytes());
                            right_str_keys.push(Some(cs));
                        }
                        Value::Null => {
                            return Ok(true);
                        }
                        _ => {
                            type_mismatch = true;
                            return Ok(false);
                        }
                    },
                }
                for &ci in &right_needed {
                    let v = vals.get(ci).cloned().unwrap_or(Value::Null);
                    charge(size_of::<Value>() + heap_bytes(&v), 0)?;
                    right_vals.push(v);
                }
            }
            Ok(true)
        };
        if let Some(ref pred) = right_zone {
            let stats = view.walk_rows_pruned(
                RowScan {
                    data: &right_data,
                    index: None,
                    reverse: false,
                },
                pred,
                &mut visit_right,
            )?;
            crate::opt::record_zonemap_stats(stats);
        } else {
            view.walk_rows(
                RowScan {
                    data: &right_data,
                    index: None,
                    reverse: false,
                },
                &mut visit_right,
            )?;
        }
        if type_mismatch {
            return Ok(None);
        }

        // Empty build side + INNER JOIN -> zero output rows without even touching left table!
        let right_count = match domain {
            JoinKeyDomain::Int | JoinKeyDomain::Date | JoinKeyDomain::Timestamp => {
                right_int_keys.len()
            }
            JoinKeyDomain::Str => right_str_keys.len(),
        };
        if !is_left_join && right_count == 0 {
            return Ok(Some(QueryResult::Rows {
                columns,
                rows: Vec::new(),
                next_cursor: None,
                affected: 0,
                last_insert_id: None,
            }));
        }

        let build_index = match domain {
            JoinKeyDomain::Int | JoinKeyDomain::Date | JoinKeyDomain::Timestamp => {
                let Some(idx) =
                    FlatJoinBuildIndex::build_int(&right_int_keys, min_k, max_k, non_null_ints)
                else {
                    return Ok(None);
                };
                drop(right_int_keys);
                idx
            }
            JoinKeyDomain::Str => {
                let Some(idx) = FlatJoinBuildIndex::build_str(right_str_arena, &right_str_keys)
                else {
                    return Ok(None);
                };
                drop(right_str_keys);
                idx
            }
        };

        // Stream left side directly from storage blocks (zero left-row buffering!).
        let null_right_slice: Vec<Value> = if is_left_join {
            vec![Value::Null; right_stride]
        } else {
            Vec::new()
        };
        let null_right_passes = if is_left_join && !post_right_preds.is_empty() {
            matches_preds_slice(&post_right_preds, &null_right_slice)?
        } else {
            true
        };

        let mut out_rows: Vec<Row> = Vec::with_capacity(limit.map_or(64, |l| l.min(4096)));
        let mut left_buf: Vec<Value> = Vec::with_capacity(left_needed.len());
        let mut skip = if can_stream_limit { offset } else { 0 };
        let stream_limit = if can_stream_limit { limit } else { None };
        let mut left_type_mismatch = false;

        let emit_pair = |left_vals: &[Value],
                         right_slice: Option<&[Value]>,
                         out_rows: &mut Vec<Row>,
                         skip: &mut usize|
         -> Result<bool, HpqlError> {
            charge(0, 1)?;
            if let Some(rs) = right_slice {
                if !post_right_preds.is_empty() && !matches_preds_slice(&post_right_preds, rs)? {
                    return Ok(true);
                }
            } else if !null_right_passes {
                return Ok(true);
            }
            if *skip > 0 {
                *skip -= 1;
                return Ok(true);
            }
            let mut values = Vec::with_capacity(proj_mapped.len());
            for &src in &proj_mapped {
                match src {
                    JoinColSrc::Left(li) => values.push(left_vals[li].clone()),
                    JoinColSrc::Right(ri) => {
                        values.push(right_slice.map_or(Value::Null, |rs| rs[ri].clone()));
                    }
                }
            }
            charge_row_mem(&values)?;
            out_rows.push(Row { values });
            Ok(stream_limit.is_none_or(|lim| out_rows.len() < lim))
        };

        let mut visit_left = |raw: &[u8]| -> Result<bool, HpqlError> {
            charge(0, 1)?;
            if let Some(iv) = IndexedRowView::parse(raw) {
                if !left_preds.is_empty() && !matches_preds_indexed(&left_preds, &iv)? {
                    return Ok(true);
                }
                let mut matched_any = false;
                let mut left_decoded = false;
                match &build_index {
                    FlatJoinBuildIndex::PerfectInt(phi) => {
                        let vref = iv.col_ref(left_join_col)?;
                        match extract_int_join_ref(domain, vref) {
                            IntJoinExtract::Val(k) => {
                                for ridx in phi.matches(k) {
                                    matched_any = true;
                                    if !left_decoded {
                                        iv.decode_selected_into(&left_needed, &mut left_buf)?;
                                        left_decoded = true;
                                    }
                                    let rs =
                                        &right_vals[ridx * right_stride..(ridx + 1) * right_stride];
                                    if !emit_pair(&left_buf, Some(rs), &mut out_rows, &mut skip)? {
                                        return Ok(false);
                                    }
                                }
                            }
                            IntJoinExtract::Null => {}
                            IntJoinExtract::Mismatch => {
                                left_type_mismatch = true;
                                return Ok(false);
                            }
                        }
                    }
                    FlatJoinBuildIndex::SaltedInt {
                        entries,
                        table,
                        head,
                        next,
                    } => {
                        let vref = iv.col_ref(left_join_col)?;
                        match extract_int_join_ref(domain, vref) {
                            IntJoinExtract::Val(k) => {
                                let h = hash_u64_salted(k.cast_unsigned());
                                if let Some(bi) = table.find(h, |i| entries[i].0 == k) {
                                    let iter = ChainIter {
                                        next,
                                        cur: head[bi],
                                    };
                                    for ridx in iter {
                                        matched_any = true;
                                        if !left_decoded {
                                            iv.decode_selected_into(&left_needed, &mut left_buf)?;
                                            left_decoded = true;
                                        }
                                        let rs = &right_vals
                                            [ridx * right_stride..(ridx + 1) * right_stride];
                                        if !emit_pair(
                                            &left_buf,
                                            Some(rs),
                                            &mut out_rows,
                                            &mut skip,
                                        )? {
                                            return Ok(false);
                                        }
                                    }
                                }
                            }
                            IntJoinExtract::Null => {}
                            IntJoinExtract::Mismatch => {
                                left_type_mismatch = true;
                                return Ok(false);
                            }
                        }
                    }
                    FlatJoinBuildIndex::SaltedStr {
                        arena,
                        entries,
                        table,
                        head,
                        next,
                    } => {
                        let vref = iv.col_ref(left_join_col)?;
                        match vref {
                            ValueRef::Str(s) => {
                                let bytes = s.as_bytes();
                                let h = hash_bytes_salted(bytes);
                                if let Some(bi) =
                                    table.find(h, |i| entries[i].0.eq_bytes(bytes, arena))
                                {
                                    let iter = ChainIter {
                                        next,
                                        cur: head[bi],
                                    };
                                    for ridx in iter {
                                        matched_any = true;
                                        if !left_decoded {
                                            iv.decode_selected_into(&left_needed, &mut left_buf)?;
                                            left_decoded = true;
                                        }
                                        let rs = &right_vals
                                            [ridx * right_stride..(ridx + 1) * right_stride];
                                        if !emit_pair(
                                            &left_buf,
                                            Some(rs),
                                            &mut out_rows,
                                            &mut skip,
                                        )? {
                                            return Ok(false);
                                        }
                                    }
                                }
                            }
                            ValueRef::Null => {}
                            _ => {
                                left_type_mismatch = true;
                                return Ok(false);
                            }
                        }
                    }
                }
                if is_left_join && !matched_any && null_right_passes {
                    iv.decode_selected_into(&left_needed, &mut left_buf)?;
                    if !emit_pair(&left_buf, None, &mut out_rows, &mut skip)? {
                        return Ok(false);
                    }
                }
            } else {
                let full_left = decode_positional_for_table(tbl, raw)?;
                if !left_preds.is_empty() && !matches_preds_slice(&left_preds, &full_left)? {
                    return Ok(true);
                }
                let ljv = full_left.get(left_join_col).unwrap_or(&Value::Null);
                let mut matched_any = false;
                let mut left_decoded = false;
                let copy_left_cols = |buf: &mut Vec<Value>| {
                    buf.clear();
                    for &ci in &left_needed {
                        buf.push(full_left.get(ci).cloned().unwrap_or(Value::Null));
                    }
                };
                match &build_index {
                    FlatJoinBuildIndex::PerfectInt(phi) => {
                        match extract_int_join_val(domain, ljv) {
                            IntJoinExtract::Val(k) => {
                                for ridx in phi.matches(k) {
                                    matched_any = true;
                                    if !left_decoded {
                                        copy_left_cols(&mut left_buf);
                                        left_decoded = true;
                                    }
                                    let rs =
                                        &right_vals[ridx * right_stride..(ridx + 1) * right_stride];
                                    if !emit_pair(&left_buf, Some(rs), &mut out_rows, &mut skip)? {
                                        return Ok(false);
                                    }
                                }
                            }
                            IntJoinExtract::Null => {}
                            IntJoinExtract::Mismatch => {
                                left_type_mismatch = true;
                                return Ok(false);
                            }
                        }
                    }
                    FlatJoinBuildIndex::SaltedInt {
                        entries,
                        table,
                        head,
                        next,
                    } => match extract_int_join_val(domain, ljv) {
                        IntJoinExtract::Val(k) => {
                            let h = hash_u64_salted(k.cast_unsigned());
                            if let Some(bi) = table.find(h, |i| entries[i].0 == k) {
                                let iter = ChainIter {
                                    next,
                                    cur: head[bi],
                                };
                                for ridx in iter {
                                    matched_any = true;
                                    if !left_decoded {
                                        copy_left_cols(&mut left_buf);
                                        left_decoded = true;
                                    }
                                    let rs =
                                        &right_vals[ridx * right_stride..(ridx + 1) * right_stride];
                                    if !emit_pair(&left_buf, Some(rs), &mut out_rows, &mut skip)? {
                                        return Ok(false);
                                    }
                                }
                            }
                        }
                        IntJoinExtract::Null => {}
                        IntJoinExtract::Mismatch => {
                            left_type_mismatch = true;
                            return Ok(false);
                        }
                    },
                    FlatJoinBuildIndex::SaltedStr {
                        arena,
                        entries,
                        table,
                        head,
                        next,
                    } => match ljv {
                        Value::Str(s) => {
                            let bytes = s.as_bytes();
                            let h = hash_bytes_salted(bytes);
                            if let Some(bi) = table.find(h, |i| entries[i].0.eq_bytes(bytes, arena))
                            {
                                let iter = ChainIter {
                                    next,
                                    cur: head[bi],
                                };
                                for ridx in iter {
                                    matched_any = true;
                                    if !left_decoded {
                                        copy_left_cols(&mut left_buf);
                                        left_decoded = true;
                                    }
                                    let rs =
                                        &right_vals[ridx * right_stride..(ridx + 1) * right_stride];
                                    if !emit_pair(&left_buf, Some(rs), &mut out_rows, &mut skip)? {
                                        return Ok(false);
                                    }
                                }
                            }
                        }
                        Value::Null => {}
                        _ => {
                            left_type_mismatch = true;
                            return Ok(false);
                        }
                    },
                }
                if is_left_join && !matched_any && null_right_passes {
                    copy_left_cols(&mut left_buf);
                    if !emit_pair(&left_buf, None, &mut out_rows, &mut skip)? {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        };
        walk_plan_raw(view, db, tbl, q, plan, params, false, &mut visit_left)?;

        // Drop right-side build structures immediately before sorting / deduplicating output!
        drop(build_index);
        drop(right_vals);
        if left_type_mismatch {
            return Ok(None);
        }

        if !order_spec.is_empty() && out_rows.len() > 1 {
            let n = out_rows.len();
            charge(
                n.saturating_mul(32),
                n.saturating_mul(order_spec.len())
                    .saturating_mul(n.ilog2().max(1) as usize),
            )?;
            out_rows.sort_by(|a, b| {
                for &(ci, ord_dir) in &order_spec {
                    let ord = compare_values(&a.values[ci], &b.values[ci]);
                    let directed = match ord_dir {
                        SortOrder::Asc => ord,
                        SortOrder::Desc => ord.reverse(),
                    };
                    if directed != Ordering::Equal {
                        return directed;
                    }
                }
                Ordering::Equal
            });
        }

        if q.distinct {
            deduplicate(&mut out_rows, None)?;
        }
        if !can_stream_limit {
            let off = offset.min(out_rows.len());
            if off > 0 {
                out_rows.drain(..off);
            }
            if let Some(lim) = limit {
                out_rows.truncate(lim);
            }
        }
        Ok(Some(QueryResult::Rows {
            columns,
            rows: out_rows,
            next_cursor: None,
            affected: 0,
            last_insert_id: None,
        }))
    }
}

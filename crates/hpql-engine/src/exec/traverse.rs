//! Bounded breadth-first traversal over an ordinary, versioned edge table.
use super::search::{column, filters, invalid, matches, response, scalar, value};
use super::{
    BTreeMap, BTreeSet, Engine, HpqlError, QueryResult, RowScan, Session, TableDef, charge,
    decode_row_for_table, now_micros,
};
use hpql_core::search::Scalar;
use serde::Deserialize;
use serde_json::json;
use std::collections::VecDeque;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Traverse {
    #[serde(default)]
    dependencies: Vec<hpql_core::search::Dependency>,
    start: Scalar,
    source: String,
    target: String,
    direction: Direction,
    filter: BTreeMap<String, Scalar>,
    kind: String,
    types: Vec<Scalar>,
    max_hops: usize,
    fan_out: usize,
    max_visited: usize,
    valid_at: Option<i64>,
    valid_from: Option<String>,
    valid_to: Option<String>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Direction {
    In,
    Out,
    Both,
}

fn check_non_null_subset(e: &hpql_lang::ast::Expr, allowed: &[&str]) -> bool {
    match e {
        hpql_lang::ast::Expr::Binary {
            left,
            op: hpql_lang::ast::BinOp::And,
            right,
        } => check_non_null_subset(left, allowed) && check_non_null_subset(right, allowed),
        hpql_lang::ast::Expr::IsNull {
            expr: inner,
            negated: true,
        } => matches!(
            inner.as_ref(),
            hpql_lang::ast::Expr::Col(c) if allowed.iter().any(|&a| a == c.name)
        ),
        _ => false,
    }
}

fn where_is_non_null_subset(where_sql: Option<&str>, allowed_cols: &[&str]) -> bool {
    let Some(sql) = where_sql else {
        return true;
    };
    let Ok(expr) = hpql_lang::parse_expr(sql) else {
        return false;
    };
    check_non_null_subset(&expr, allowed_cols)
}

fn endpoint(d: &TableDef, key: &str) -> Result<String, HpqlError> {
    Engine::all_indexes(d)
        .into_iter()
        .filter(|idx| {
            where_is_non_null_subset(idx.where_sql.as_deref(), &[key])
                && idx.columns.first().is_some_and(|(k, _)| k == key)
        })
        .max_by_key(|idx| idx.where_sql.is_some())
        .map(|idx| idx.name)
        .ok_or_else(|| HpqlError::UnindexedQuery {
            table: d.name.clone(),
            hint: format!("index edge endpoint {key}"),
        })
}

impl Engine {
    #[allow(clippy::too_many_lines)]
    pub(super) fn traverse(
        &self,
        s: &Session,
        table: &str,
        q: &Traverse,
    ) -> Result<QueryResult, HpqlError> {
        if !(1..=16).contains(&q.max_hops)
            || !(1..=1024).contains(&q.fan_out)
            || !(1..=100_000).contains(&q.max_visited)
            || q.types.is_empty()
        {
            return Err(invalid("invalid traversal limits or missing edge types"));
        }
        let tbl = self.get_table(&s.database, table)?;
        let pk = &Self::pk_col(&tbl)?.name;
        if column(&tbl, &q.source)?.col_type != column(&tbl, &q.target)?.col_type {
            return Err(invalid("incompatible endpoints"));
        }
        let data = Self::data_table_name(&s.database, table);
        let filter = filters(&tbl, &q.filter)?;
        if tbl.columns.iter().any(|c| c.name == "owner_id") && !q.filter.contains_key("owner_id") {
            return Err(invalid("owner_id equality filter required"));
        }
        let fences = self.fences(s, &tbl, &q.dependencies)?;
        if tbl.columns.iter().any(|c| c.name == "status") && !q.filter.contains_key("status") {
            return Err(invalid("explicit edge status required"));
        }
        let kinds = q
            .types
            .iter()
            .map(|t| value(&tbl, &q.kind, t))
            .collect::<Result<Vec<_>, _>>()?;
        let mut dirs = Vec::new();
        if matches!(q.direction, Direction::Out | Direction::Both) {
            dirs.push((&q.source, &q.target, endpoint(&tbl, &q.source)?));
        }
        if matches!(q.direction, Direction::In | Direction::Both) {
            dirs.push((&q.target, &q.source, endpoint(&tbl, &q.target)?));
        }
        let start = scalar(&value(&tbl, &q.source, &q.start)?)?;
        let mut seen = BTreeSet::from([start.clone()]);
        let mut queue = VecDeque::from([(vec![start], Vec::<Scalar>::new())]);
        let mut paths = Vec::new();
        let mut visited = 0;
        let mut truncated = false;
        let now = now_micros();
        while let Some((path, edges)) = queue.pop_front() {
            let mut fan = 0;
            if edges.len() >= q.max_hops {
                continue;
            }
            for (from, to, index) in &dirs {
                if fan >= q.fan_out || visited >= q.max_visited {
                    truncated = true;
                    break;
                }
                let node = value(&tbl, from, path.last().expect("nonempty path"))?;
                let prefix = Self::encode_index_prefix_vals(
                    &[node],
                    &Self::index_column_orders(&tbl, index),
                );
                let idx = Self::idx_table_name(&s.database, table, index);
                let scan = RowScan {
                    data: &data,
                    index: Some((&idx, &prefix)),
                    reverse: false,
                };
                s.view(self).walk_rows(scan, &mut |_, raw| {
                    if visited >= q.max_visited || fan >= q.fan_out {
                        truncated = true;
                        return Ok(false);
                    }
                    visited += 1;
                    let row = decode_row_for_table(&tbl, raw)?;
                    if Self::is_expired(&tbl, &row, now)
                        || !matches(&row, &filter)
                        || !self.fresh(s, &row, &fences)?
                        || !row.get(&q.kind).is_some_and(|v| kinds.contains(v))
                    {
                        return Ok(true);
                    }
                    if !super::search::valid(
                        &row,
                        q.valid_at,
                        q.valid_from.as_deref(),
                        q.valid_to.as_deref(),
                    )? {
                        return Ok(true);
                    }
                    let next = scalar(&row[*to])?;
                    if seen.insert(next.clone()) {
                        charge((path.len() + 1) * 384, 1)?;
                        let mut nodes = path.clone();
                        nodes.push(next);
                        let mut links = edges.clone();
                        links.push(scalar(&row[pk])?);
                        paths.push(json!({"nodes":nodes,"edges":links}));
                        queue.push_back((nodes, links));
                        fan += 1;
                    }
                    Ok(true)
                })?;
            }
            if visited >= q.max_visited && !queue.is_empty() {
                truncated = true;
                break;
            }
        }
        response(
            &json!({"paths":paths,"visited":visited,"truncated":truncated,"boundary":s.pinned()?.id}),
        )
    }

    /// Pre-compiles a zero-JSON integer-endpoint traversal plan so repeated traversals
    /// avoid catalog lookups, index metadata scans, and table-name allocations.
    pub fn prepare_traverse_i64(
        &self,
        db: &str,
        table: &str,
        source_col: &str,
        target_col: &str,
        kind_col: Option<&str>,
    ) -> Result<PreparedTraverseI64, HpqlError> {
        let schema_generation = self.schema_generation();
        let tbl = self.get_table(db, table)?;
        // Prefer an index on `source_col` whose `INCLUDE` covers `target_col` (and `kind_col`).
        let all_idx = Self::all_indexes(&tbl);
        let chosen_idx = all_idx
            .iter()
            .filter(|idx| {
                where_is_non_null_subset(idx.where_sql.as_deref(), &[source_col, target_col])
                    && idx.columns.first().is_some_and(|(k, _)| k == source_col)
            })
            .max_by_key(|idx| {
                let has_tgt = idx.include.iter().any(|c| c == target_col);
                let has_kind = kind_col.is_none_or(|kc| idx.include.iter().any(|c| c == kc));
                (has_tgt && has_kind, has_tgt, idx.where_sql.is_some())
            })
            .ok_or_else(|| HpqlError::UnindexedQuery {
                table: tbl.name.clone(),
                hint: format!("index edge endpoint {source_col}"),
            })?;
        let src_order = chosen_idx
            .columns
            .first()
            .map_or(hpql_core::SortOrder::Asc, |(_, o)| *o);
        let idx_tbl = Self::idx_table_name(db, table, &chosen_idx.name);
        let data_tbl = Self::data_table_name(db, table);
        let tgt_pos = tbl
            .columns
            .iter()
            .position(|c| c.name == target_col)
            .ok_or_else(|| invalid("unknown target column"))?;
        let kind_pos = kind_col
            .map(|k| {
                tbl.columns
                    .iter()
                    .position(|c| c.name == k)
                    .ok_or_else(|| invalid("unknown kind column"))
            })
            .transpose()?;
        let covering_cols = chosen_idx
            .include
            .iter()
            .position(|c| c == target_col)
            .and_then(|t_inc| {
                let k_inc = match kind_col {
                    Some(kc) => Some(chosen_idx.include.iter().position(|c| c == kc)?),
                    None => None,
                };
                Some((t_inc, k_inc))
            });
        Ok(PreparedTraverseI64 {
            schema_generation,
            database: db.to_owned(),
            table_name: table.to_owned(),
            source_col: source_col.to_owned(),
            target_col: target_col.to_owned(),
            kind_col: kind_col.map(str::to_owned),
            table: tbl,
            data_tbl,
            idx_tbl,
            src_order,
            tgt_pos,
            kind_pos,
            covering_cols,
        })
    }

    /// Executes a pre-compiled [`PreparedTraverseI64`] with zero catalog lookups,
    /// stack-encoded `i64` prefixes, and zero-copy `IndexedRowView` filtering (and
    /// zero data-table lookups when the source index has `INCLUDE` covering columns).
    #[allow(clippy::too_many_lines)]
    pub fn execute_traverse_i64(
        &self,
        plan: &PreparedTraverseI64,
        start: i64,
        allowed_kind: Option<&str>,
        max_hops: usize,
        fan_out: usize,
        max_visited: usize,
    ) -> Result<Vec<(i64, usize)>, HpqlError> {
        if self.schema_generation() != plan.schema_generation {
            let fresh = self.prepare_traverse_i64(
                &plan.database,
                &plan.table_name,
                &plan.source_col,
                &plan.target_col,
                plan.kind_col.as_deref(),
            )?;
            return self.execute_traverse_i64(
                &fresh,
                start,
                allowed_kind,
                max_hops,
                fan_out,
                max_visited,
            );
        }
        let view = self.storage.as_ref();
        let cap = max_visited.min(32);
        let mut seen_vec: Vec<i64> = Vec::with_capacity(cap);
        seen_vec.push(start);
        let mut seen_set: Option<std::collections::HashSet<i64>> = None;
        let mut queue: VecDeque<(i64, usize)> = VecDeque::with_capacity(cap);
        queue.push_back((start, 0));
        let mut out = Vec::with_capacity(cap);

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_hops || seen_vec.len() >= max_visited {
                continue;
            }
            let (prefix_buf, prefix_len) = encode_i64_index_prefix(cur, plan.src_order);
            let prefix = &prefix_buf[..prefix_len];
            let mut fan = 0usize;
            if let Some((tgt_inc, kind_inc)) = plan.covering_cols {
                view.walk_prefix_raw(&plan.idx_tbl, prefix, false, &mut |_, idx_val| {
                    if fan >= fan_out || seen_vec.len() >= max_visited {
                        return Ok(false);
                    }
                    let Some(payload) = hpql_storage::index_value_covering_payload(idx_val) else {
                        return Ok(true);
                    };
                    let Some(iv) = super::row_codec::IndexedRowView::parse(payload) else {
                        return Ok(true);
                    };
                    if let (Some(kp), Some(want)) = (kind_inc, allowed_kind)
                        && !iv.col_str_eq(kp, want)?
                    {
                        return Ok(true);
                    }
                    if let Some(next) = iv.col_i64(tgt_inc)? {
                        let is_new = if let Some(ref mut set) = seen_set {
                            if set.insert(next) {
                                seen_vec.push(next);
                                true
                            } else {
                                false
                            }
                        } else if seen_vec.contains(&next) {
                            false
                        } else {
                            seen_vec.push(next);
                            if seen_vec.len() >= 32 {
                                seen_set = Some(seen_vec.iter().copied().collect());
                            }
                            true
                        };
                        if is_new {
                            out.push((next, depth + 1));
                            queue.push_back((next, depth + 1));
                            fan += 1;
                        }
                    }
                    Ok(true)
                })?;
                continue;
            }
            view.walk_rows(
                RowScan {
                    data: &plan.data_tbl,
                    index: Some((&plan.idx_tbl, prefix)),
                    reverse: false,
                },
                &mut |_, raw| {
                    if fan >= fan_out || seen_vec.len() >= max_visited {
                        return Ok(false);
                    }
                    let next_opt = if let Some(iv) = super::row_codec::IndexedRowView::parse(raw) {
                        if let (Some(kp), Some(want)) = (plan.kind_pos, allowed_kind)
                            && !iv.col_str_eq(kp, want)?
                        {
                            return Ok(true);
                        }
                        iv.col_i64(plan.tgt_pos)?
                    } else {
                        let vals = super::decode_positional_for_table(&plan.table, raw)?;
                        if let (Some(kp), Some(want)) = (plan.kind_pos, allowed_kind)
                            && !matches!(vals.get(kp), Some(hpql_core::Value::Str(s)) if s == want)
                        {
                            return Ok(true);
                        }
                        match vals.get(plan.tgt_pos) {
                            Some(hpql_core::Value::I64(n)) => Some(*n),
                            _ => None,
                        }
                    };
                    if let Some(next) = next_opt {
                        let is_new = if let Some(ref mut set) = seen_set {
                            if set.insert(next) {
                                seen_vec.push(next);
                                true
                            } else {
                                false
                            }
                        } else if seen_vec.contains(&next) {
                            false
                        } else {
                            seen_vec.push(next);
                            if seen_vec.len() >= 32 {
                                seen_set = Some(seen_vec.iter().copied().collect());
                            }
                            true
                        };
                        if is_new {
                            out.push((next, depth + 1));
                            queue.push_back((next, depth + 1));
                            fan += 1;
                        }
                    }
                    Ok(true)
                },
            )?;
        }
        Ok(out)
    }

    /// Zero-JSON, O(1) selective-column multi-hop BFS over an integer-endpoint edge table.
    ///
    /// Returns `(reached_node_id, hop_depth)` pairs (excluding `start`) using `IndexedRowView`
    /// (`0x04`) so unprojected edge metadata columns are never decoded.
    #[allow(clippy::too_many_arguments)]
    pub fn traverse_i64(
        &self,
        db: &str,
        table: &str,
        start: i64,
        source_col: &str,
        target_col: &str,
        kind_col: Option<&str>,
        allowed_kind: Option<&str>,
        max_hops: usize,
        fan_out: usize,
        max_visited: usize,
    ) -> Result<Vec<(i64, usize)>, HpqlError> {
        let plan = self.prepare_traverse_i64(db, table, source_col, target_col, kind_col)?;
        self.execute_traverse_i64(&plan, start, allowed_kind, max_hops, fan_out, max_visited)
    }
}

/// Pre-compiled integer-endpoint BFS traversal plan.
#[derive(Debug, Clone)]
pub struct PreparedTraverseI64 {
    schema_generation: u64,
    database: String,
    table_name: String,
    source_col: String,
    target_col: String,
    kind_col: Option<String>,
    table: std::sync::Arc<TableDef>,
    data_tbl: String,
    idx_tbl: String,
    src_order: hpql_core::SortOrder,
    tgt_pos: usize,
    kind_pos: Option<usize>,
    covering_cols: Option<(usize, Option<usize>)>,
}

#[inline]
fn encode_i64_index_prefix(val: i64, order: hpql_core::SortOrder) -> ([u8; 20], usize) {
    let mut raw = [0u8; 9];
    raw[0] = 0x03; // I64 tag in encode_key_value
    let bits = u64::from_be_bytes(val.to_be_bytes()) ^ 0x8000_0000_0000_0000;
    raw[1..9].copy_from_slice(&bits.to_be_bytes());
    let mut out = [0u8; 20];
    let mut len = 0usize;
    for byte in raw {
        if byte == 0x00 {
            out[len] = 0x00;
            out[len + 1] = 0xFF;
            len += 2;
        } else {
            out[len] = byte;
            len += 1;
        }
    }
    out[len] = 0x00;
    out[len + 1] = 0x00;
    len += 2;
    if order == hpql_core::SortOrder::Desc {
        for b in &mut out[..len] {
            *b = !*b;
        }
    }
    (out, len)
}

//! Bounded breadth-first traversal over an ordinary, versioned edge table.
//!
//! For high-throughput integer-endpoint graphs (`PreparedTraverseI64`), BFS expands
//! **level-by-level with sorted frontier batching** (so consecutive prefix probes walk
//! `PackedStorage` blocks in monotonic L1-friendly order), shares a single reusable
//! [`hpql_storage::PointCursor`] across each non-covering hop, and caches low-degree
//! (`<= 32` neighbors) adjacency lists inline in a write-generation-coherent
//! [`StickyAdjacencyCache`] while sticky-spilling supernodes (`> 32` neighbors) so
//! high-degree hubs never thrash cache memory.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, RwLock};

use hpql_core::search::Scalar;
use hpql_storage::{PointCursor, ReadView};
use serde::Deserialize;
use serde_json::json;

use super::search::{column, filters, invalid, matches, response, scalar, value};
use super::{
    BTreeMap, BTreeSet, Engine, HpqlError, QueryResult, RowScan, Session, TableDef, charge,
    decode_row_for_table, now_micros,
};

/// Maximum out-degree cached inline per node before sticky-spilling as a supernode.
const INLINE_EDGE_CAP: usize = 32;

/// Hard memory budget per prepared traversal plan's sticky adjacency cache (256 KiB).
const MAX_ADJ_CACHE_BYTES: usize = 256 * 1024;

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

/// Diagnostic snapshot of a [`PreparedTraverseI64`]'s inline/sticky-spilled adjacency cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TraverseCacheStats {
    pub write_generation: u64,
    pub inline_nodes: usize,
    pub spilled_nodes: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone)]
enum CachedAdjacency {
    /// Complete adjacency list for a low-degree node (`<= INLINE_EDGE_CAP` edges).
    Inline(Arc<[i64]>),
    /// Sticky marker for a supernode (`> INLINE_EDGE_CAP` edges) streamed directly on demand.
    Spilled,
}

#[derive(Debug, Default)]
struct StickyAdjacencyCache {
    write_generation: u64,
    /// Per-`allowed_kind` adjacency maps (small Vec avoids `String` allocations on lookup).
    buckets: Vec<(Option<String>, HashMap<i64, CachedAdjacency>)>,
    inline_nodes: usize,
    spilled_nodes: usize,
    bytes: usize,
}

impl StickyAdjacencyCache {
    fn reset(&mut self, write_generation: u64) {
        self.write_generation = write_generation;
        self.buckets.clear();
        self.inline_nodes = 0;
        self.spilled_nodes = 0;
        self.bytes = 0;
    }

    fn bucket(&self, kind: Option<&str>) -> Option<&HashMap<i64, CachedAdjacency>> {
        self.buckets
            .iter()
            .find(|(k, _)| k.as_deref() == kind)
            .map(|(_, m)| m)
    }

    fn bucket_mut(&mut self, kind: Option<&str>) -> &mut HashMap<i64, CachedAdjacency> {
        if let Some(pos) = self.buckets.iter().position(|(k, _)| k.as_deref() == kind) {
            return &mut self.buckets[pos].1;
        }
        self.buckets.push((kind.map(str::to_owned), HashMap::new()));
        let last = self.buckets.len() - 1;
        &mut self.buckets[last].1
    }

    fn insert(&mut self, kind: Option<&str>, src: i64, entry: CachedAdjacency) {
        let entry_bytes = match &entry {
            CachedAdjacency::Inline(v) => 32 + v.len() * std::mem::size_of::<i64>(),
            CachedAdjacency::Spilled => 24,
        };
        if self.bytes.saturating_add(entry_bytes) > MAX_ADJ_CACHE_BYTES {
            return;
        }
        let is_spilled = matches!(entry, CachedAdjacency::Spilled);
        let bucket = self.bucket_mut(kind);
        if let Some(prev) = bucket.insert(src, entry) {
            match prev {
                CachedAdjacency::Inline(v) => {
                    self.inline_nodes = self.inline_nodes.saturating_sub(1);
                    self.bytes = self
                        .bytes
                        .saturating_sub(32 + v.len() * std::mem::size_of::<i64>());
                }
                CachedAdjacency::Spilled => {
                    self.spilled_nodes = self.spilled_nodes.saturating_sub(1);
                    self.bytes = self.bytes.saturating_sub(24);
                }
            }
        }
        if is_spilled {
            self.spilled_nodes += 1;
        } else {
            self.inline_nodes += 1;
        }
        self.bytes = self.bytes.saturating_add(entry_bytes);
    }

    fn stats(&self) -> TraverseCacheStats {
        TraverseCacheStats {
            write_generation: self.write_generation,
            inline_nodes: self.inline_nodes,
            spilled_nodes: self.spilled_nodes,
            bytes: self.bytes,
        }
    }
}

struct SeenTracker {
    vec: Vec<i64>,
    set: Option<HashSet<i64>>,
}

impl SeenTracker {
    fn new(start: i64, cap: usize) -> Self {
        let mut vec = Vec::with_capacity(cap);
        vec.push(start);
        Self { vec, set: None }
    }

    #[inline]
    fn len(&self) -> usize {
        self.vec.len()
    }

    #[inline]
    fn insert(&mut self, node: i64) -> bool {
        if let Some(ref mut set) = self.set {
            if set.insert(node) {
                self.vec.push(node);
                true
            } else {
                false
            }
        } else if self.vec.contains(&node) {
            false
        } else {
            self.vec.push(node);
            if self.vec.len() >= 32 {
                self.set = Some(self.vec.iter().copied().collect());
            }
            true
        }
    }
}

fn decode_target_from_row(
    plan: &PreparedTraverseI64,
    raw: &[u8],
    allowed_kind: Option<&str>,
) -> Result<Option<i64>, HpqlError> {
    if let Some(iv) = super::row_codec::IndexedRowView::parse(raw) {
        if let (Some(kp), Some(want)) = (plan.kind_pos, allowed_kind)
            && !iv.col_str_eq(kp, want)?
        {
            return Ok(None);
        }
        return iv.col_i64(plan.tgt_pos);
    }
    let vals = super::decode_positional_for_table(&plan.table, raw)?;
    if let (Some(kp), Some(want)) = (plan.kind_pos, allowed_kind)
        && !matches!(vals.get(kp), Some(hpql_core::Value::Str(s)) if s == want)
    {
        return Ok(None);
    }
    Ok(match vals.get(plan.tgt_pos) {
        Some(hpql_core::Value::I64(n)) => Some(*n),
        _ => None,
    })
}

/// Probes `src`'s sorted adjacency prefix up to `INLINE_EDGE_CAP + 1` matching edges.
/// Nodes with `<= INLINE_EDGE_CAP` edges return `Inline`; larger hubs return `Spilled`.
fn probe_node_adjacency(
    view: &dyn ReadView,
    plan: &PreparedTraverseI64,
    src: i64,
    allowed_kind: Option<&str>,
    data_cursor: &mut Option<PointCursor<'_>>,
) -> Result<CachedAdjacency, HpqlError> {
    let (prefix_buf, prefix_len) = encode_i64_index_prefix(src, plan.src_order);
    let prefix = &prefix_buf[..prefix_len];
    let mut neighbors = Vec::with_capacity(8);
    let mut spilled = false;

    if let Some((tgt_inc, kind_inc)) = plan.covering_cols {
        view.walk_prefix_raw(&plan.idx_tbl, prefix, false, &mut |_, idx_val| {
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
                if neighbors.len() >= INLINE_EDGE_CAP {
                    spilled = true;
                    return Ok(false);
                }
                neighbors.push(next);
            }
            Ok(true)
        })?;
    } else if let Some(cursor) = data_cursor.as_mut() {
        view.walk_prefix_raw(&plan.idx_tbl, prefix, false, &mut |_, idx_val| {
            let pk = hpql_storage::index_value_pk(idx_val);
            let mut found_next: Option<i64> = None;
            let _ = cursor.get_with(pk, &mut |raw| {
                found_next = decode_target_from_row(plan, raw, allowed_kind)?;
                Ok(())
            })?;
            if let Some(next) = found_next {
                if neighbors.len() >= INLINE_EDGE_CAP {
                    spilled = true;
                    return Ok(false);
                }
                neighbors.push(next);
            }
            Ok(true)
        })?;
    }

    if spilled {
        Ok(CachedAdjacency::Spilled)
    } else {
        Ok(CachedAdjacency::Inline(Arc::from(neighbors)))
    }
}

/// Streams a sticky-spilled supernode (`> INLINE_EDGE_CAP` edges) directly from storage
/// while respecting `fan_out` and `max_visited` without retaining its neighbor list in cache.
#[allow(clippy::too_many_arguments)]
fn expand_spilled_node(
    view: &dyn ReadView,
    plan: &PreparedTraverseI64,
    src: i64,
    depth: usize,
    allowed_kind: Option<&str>,
    fan_out: usize,
    max_visited: usize,
    seen: &mut SeenTracker,
    out: &mut Vec<(i64, usize)>,
    next_frontier: &mut Vec<i64>,
    data_cursor: &mut Option<PointCursor<'_>>,
) -> Result<(), HpqlError> {
    let (prefix_buf, prefix_len) = encode_i64_index_prefix(src, plan.src_order);
    let prefix = &prefix_buf[..prefix_len];
    let mut fan = 0usize;

    if let Some((tgt_inc, kind_inc)) = plan.covering_cols {
        view.walk_prefix_raw(&plan.idx_tbl, prefix, false, &mut |_, idx_val| {
            if fan >= fan_out || seen.len() >= max_visited {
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
            if let Some(next) = iv.col_i64(tgt_inc)?
                && seen.insert(next)
            {
                out.push((next, depth + 1));
                next_frontier.push(next);
                fan += 1;
            }
            Ok(true)
        })?;
    } else if let Some(cursor) = data_cursor.as_mut() {
        view.walk_prefix_raw(&plan.idx_tbl, prefix, false, &mut |_, idx_val| {
            if fan >= fan_out || seen.len() >= max_visited {
                return Ok(false);
            }
            let pk = hpql_storage::index_value_pk(idx_val);
            let mut found_next: Option<i64> = None;
            let _ = cursor.get_with(pk, &mut |raw| {
                found_next = decode_target_from_row(plan, raw, allowed_kind)?;
                Ok(())
            })?;
            if let Some(next) = found_next
                && seen.insert(next)
            {
                out.push((next, depth + 1));
                next_frontier.push(next);
                fan += 1;
            }
            Ok(true)
        })?;
    }
    Ok(())
}

/// Resolves all nodes in a BFS frontier hop via [`StickyAdjacencyCache`] + sorted
/// batch probing of cache misses in monotonic index-key order.
fn resolve_frontier_hop<'a>(
    view: &'a dyn ReadView,
    plan: &'a PreparedTraverseI64,
    frontier: &[i64],
    allowed_kind: Option<&str>,
    write_gen: u64,
    data_cursor: &mut Option<PointCursor<'a>>,
) -> Result<Vec<Option<CachedAdjacency>>, HpqlError> {
    let mut resolved: Vec<Option<CachedAdjacency>> = vec![None; frontier.len()];
    let mut misses: Vec<i64> = Vec::new();
    {
        let guard = plan
            .adj_cache
            .read()
            .map_err(|_| HpqlError::Storage("traverse cache lock poisoned".into()))?;
        if guard.write_generation == write_gen
            && let Some(bucket) = guard.bucket(allowed_kind)
        {
            for (slot, &src) in frontier.iter().enumerate() {
                if let Some(hit) = bucket.get(&src) {
                    resolved[slot] = Some(hit.clone());
                } else {
                    misses.push(src);
                }
            }
        } else {
            misses.extend_from_slice(frontier);
        }
    }

    if misses.is_empty() {
        return Ok(resolved);
    }

    if plan.src_order == hpql_core::SortOrder::Asc {
        misses.sort_unstable();
    } else {
        misses.sort_unstable_by(|a, b| b.cmp(a));
    }
    misses.dedup();
    if plan.covering_cols.is_none() && data_cursor.is_none() {
        *data_cursor = Some(hpql_storage::open_point_cursor(view, &plan.data_tbl)?);
    }
    let mut fetched: Vec<(i64, CachedAdjacency)> = Vec::with_capacity(misses.len());
    for src in misses {
        let entry = probe_node_adjacency(view, plan, src, allowed_kind, data_cursor)?;
        fetched.push((src, entry));
    }

    {
        let mut guard = plan
            .adj_cache
            .write()
            .map_err(|_| HpqlError::Storage("traverse cache lock poisoned".into()))?;
        if guard.write_generation != write_gen {
            guard.reset(write_gen);
        }
        for (src, entry) in &fetched {
            guard.insert(allowed_kind, *src, entry.clone());
        }
    }

    for (slot, &src) in frontier.iter().enumerate() {
        if resolved[slot].is_none() {
            let idx = if plan.src_order == hpql_core::SortOrder::Asc {
                fetched.binary_search_by_key(&src, |(k, _)| *k)
            } else {
                fetched.binary_search_by(|(k, _)| src.cmp(k))
            };
            if let Ok(pos) = idx {
                resolved[slot] = Some(fetched[pos].1.clone());
            }
        }
    }
    Ok(resolved)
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
        let tbl = self.session_table(s, &s.database, table)?;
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
    /// avoid catalog lookups, index metadata scans, and table-name allocations, and share
    /// a write-generation-coherent `StickyAdjacencyCache`.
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
            engine_id: self.id,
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
            adj_cache: Arc::new(RwLock::new(StickyAdjacencyCache {
                write_generation: self.write_generation(),
                ..StickyAdjacencyCache::default()
            })),
        })
    }

    /// Executes a pre-compiled [`PreparedTraverseI64`] inside `session`, enforcing engine
    /// ownership, tenant/database scoping, and live `Privilege::Read` grants.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_traverse_i64_in_session(
        &self,
        session: &Session,
        plan: &PreparedTraverseI64,
        start: i64,
        allowed_kind: Option<&str>,
        max_hops: usize,
        fan_out: usize,
        max_visited: usize,
    ) -> Result<Vec<(i64, usize)>, HpqlError> {
        if plan.engine_id != self.id {
            return Err(HpqlError::TransactionState(
                "prepared traverse plan belongs to another engine",
            ));
        }
        if plan.database != session.database {
            return Err(HpqlError::PermissionDenied(format!(
                "prepared traverse plan targets database `{}` but session is bound to `{}`",
                plan.database, session.database
            )));
        }
        self.authorize_session_table_privilege(
            session,
            &session.database,
            &plan.table_name,
            super::Privilege::Read,
        )?;
        self.execute_traverse_i64(plan, start, allowed_kind, max_hops, fan_out, max_visited)
    }

    /// Executes a pre-compiled [`PreparedTraverseI64`] using sorted frontier batching,
    /// reusable point cursors, and inline/sticky-spilled adjacency caching.
    pub fn execute_traverse_i64(
        &self,
        plan: &PreparedTraverseI64,
        start: i64,
        allowed_kind: Option<&str>,
        max_hops: usize,
        fan_out: usize,
        max_visited: usize,
    ) -> Result<Vec<(i64, usize)>, HpqlError> {
        if plan.engine_id != self.id {
            return Err(HpqlError::TransactionState(
                "prepared traverse plan belongs to another engine",
            ));
        }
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
        if max_hops == 0 || fan_out == 0 || max_visited <= 1 {
            return Ok(Vec::new());
        }

        let view = self.storage.as_ref();
        let write_gen = self.write_generation();
        let cap = max_visited.min(32);
        let mut seen = SeenTracker::new(start, cap);
        let mut frontier: Vec<i64> = Vec::with_capacity(cap);
        frontier.push(start);
        let mut next_frontier: Vec<i64> = Vec::with_capacity(cap);
        let mut out = Vec::with_capacity(cap);
        let mut data_cursor: Option<PointCursor<'_>> = None;

        for depth in 0..max_hops {
            hpql_core::budget::charge(0, 1)?;
            if frontier.is_empty() || seen.len() >= max_visited {
                break;
            }
            next_frontier.clear();
            let resolved = resolve_frontier_hop(
                view,
                plan,
                &frontier,
                allowed_kind,
                write_gen,
                &mut data_cursor,
            )?;

            // Expand frontier in exact FIFO order (preserving BFS determinism & fan_out).
            for (src, entry) in frontier.iter().copied().zip(resolved) {
                hpql_core::budget::charge(0, 1)?;
                if seen.len() >= max_visited {
                    break;
                }
                match entry {
                    Some(CachedAdjacency::Inline(neighbors)) => {
                        let mut fan = 0usize;
                        for &next in neighbors.iter() {
                            hpql_core::budget::charge(24, 1)?;
                            if fan >= fan_out || seen.len() >= max_visited {
                                break;
                            }
                            if seen.insert(next) {
                                out.push((next, depth + 1));
                                next_frontier.push(next);
                                fan += 1;
                            }
                        }
                    }
                    Some(CachedAdjacency::Spilled) | None => {
                        if plan.covering_cols.is_none() && data_cursor.is_none() {
                            data_cursor =
                                Some(hpql_storage::open_point_cursor(view, &plan.data_tbl)?);
                        }
                        expand_spilled_node(
                            view,
                            plan,
                            src,
                            depth,
                            allowed_kind,
                            fan_out,
                            max_visited,
                            &mut seen,
                            &mut out,
                            &mut next_frontier,
                            &mut data_cursor,
                        )?;
                    }
                }
            }

            std::mem::swap(&mut frontier, &mut next_frontier);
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

/// Pre-compiled integer-endpoint BFS traversal plan with an attached
/// write-generation-coherent `StickyAdjacencyCache`.
#[derive(Debug, Clone)]
pub struct PreparedTraverseI64 {
    engine_id: u64,
    schema_generation: u64,
    database: String,
    table_name: String,
    source_col: String,
    target_col: String,
    kind_col: Option<String>,
    table: Arc<TableDef>,
    data_tbl: String,
    idx_tbl: String,
    src_order: hpql_core::SortOrder,
    tgt_pos: usize,
    kind_pos: Option<usize>,
    covering_cols: Option<(usize, Option<usize>)>,
    adj_cache: Arc<RwLock<StickyAdjacencyCache>>,
}

impl PreparedTraverseI64 {
    /// Returns the logical database name this traversal plan was compiled against.
    #[must_use]
    pub fn database(&self) -> &str {
        &self.database
    }

    /// Returns the edge table name this traversal plan was compiled against.
    #[must_use]
    pub fn table(&self) -> &str {
        &self.table_name
    }

    /// Returns a snapshot of inline-cached vs sticky-spilled nodes held by this plan.
    #[must_use]
    pub fn cache_stats(&self) -> TraverseCacheStats {
        self.adj_cache.read().map(|g| g.stats()).unwrap_or_default()
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Engine, Params, Session};
    use hpql_storage::PackedStorage;

    #[test]
    fn frontier_batching_sticky_cache_supernode_and_write_invalidation() -> Result<(), HpqlError> {
        let storage = Arc::new(PackedStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        let p = Params::new();

        // Test BOTH covering (`INCLUDE`) and non-covering indexes!
        engine.execute_str(
            &mut s,
            "TABLE edges_cov {
                id i64 PRIMARY KEY,
                src i64,
                dst i64,
                kind str,
                INDEX idx_src (src) INCLUDE (dst, kind)
            };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "TABLE edges_plain {
                id i64 PRIMARY KEY,
                src i64,
                dst i64,
                kind str,
                INDEX idx_src (src)
            };",
            &p,
        )?;

        let mut eid = 1i64;
        let mut add_edge = |src: i64, dst: i64, kind: &str| -> Result<(), HpqlError> {
            for tbl in ["edges_cov", "edges_plain"] {
                engine.execute_str(
                    &mut s,
                    &format!("PUT {tbl} {{ id: {eid}, src: {src}, dst: {dst}, kind: '{kind}' }};"),
                    &p,
                )?;
            }
            eid += 1;
            Ok(())
        };

        // Low-degree multi-hop DAG with unsorted frontier IDs (50, 10, 30) -> (200, 100, 300).
        add_edge(1, 50, "calls")?;
        add_edge(1, 10, "calls")?;
        add_edge(1, 30, "calls")?;
        add_edge(1, 99, "imports")?; // filtered out
        add_edge(50, 200, "calls")?;
        add_edge(10, 100, "calls")?;
        add_edge(30, 300, "calls")?;
        // Hub supernode 500 with 40 outgoing edges (> INLINE_EDGE_CAP = 32).
        for dst in 1000..1040 {
            add_edge(500, dst, "calls")?;
        }

        for tbl in ["edges_cov", "edges_plain"] {
            let plan = engine.prepare_traverse_i64("default", tbl, "src", "dst", Some("kind"))?;
            let r1 = engine.execute_traverse_i64(&plan, 1, Some("calls"), 2, 64, 100)?;
            assert_eq!(
                r1,
                vec![(50, 1), (10, 1), (30, 1), (200, 2), (100, 2), (300, 2)]
            );
            let stats1 = plan.cache_stats();
            assert_eq!(stats1.inline_nodes, 4); // nodes 1, 10, 30, 50
            assert_eq!(stats1.spilled_nodes, 0);

            // Second execution hits StickyAdjacencyCache cleanly with identical results.
            let r2 = engine.execute_traverse_i64(&plan, 1, Some("calls"), 2, 64, 100)?;
            assert_eq!(r2, r1);

            // Supernode 500 (> 32 edges) sticky-spills while still returning all 40 neighbors!
            let hub = engine.execute_traverse_i64(&plan, 500, Some("calls"), 1, 64, 100)?;
            assert_eq!(hub.len(), 40);
            assert_eq!(plan.cache_stats().spilled_nodes, 1);
            // Repeated hub traversal stays spilled and returns exact 40 neighbors.
            let hub2 = engine.execute_traverse_i64(&plan, 500, Some("calls"), 1, 64, 100)?;
            assert_eq!(hub2, hub);
            assert_eq!(plan.cache_stats().spilled_nodes, 1);

            // Mutating an edge bumps write_generation and invalidates the inline cache cleanly.
            let gen_before = plan.cache_stats().write_generation;
            engine.execute_str(
                &mut s,
                &format!("PUT {tbl} {{ id: 99999, src: 30, dst: 301, kind: 'calls' }};"),
                &p,
            )?;
            let r3 = engine.execute_traverse_i64(&plan, 1, Some("calls"), 2, 64, 100)?;
            assert_eq!(
                r3,
                vec![
                    (50, 1),
                    (10, 1),
                    (30, 1),
                    (200, 2),
                    (100, 2),
                    (300, 2),
                    (301, 2)
                ]
            );
            assert!(plan.cache_stats().write_generation > gen_before);
        }
        Ok(())
    }
}

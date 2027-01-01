//! Typed, snapshot-scoped batch retrieval. Exact search shares one eligibility
//! scan and retains only a bounded set of winners per input.
mod lexical;
mod packed;
use super::{
    AccessPlan, BTreeMap, BTreeSet, ColumnDef, Engine, HashMap, HpqlError, Params, QueryResult,
    Row, RowMap, Session, TableDef, Value, charge, coerce_value, heap_bytes,
    select_best_index_plan, vector,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hpql_core::search::{Cost, Hit, Lexical, Matches, Mode, Scalar, Search, SearchResult};
use hpql_storage::vector::{PreparedVector, VectorSnapshot};
use lexical::Inverted;
pub(super) use packed::Scopes;
use std::time::{Duration, Instant};

pub(super) fn invalid(message: impl Into<String>) -> HpqlError {
    HpqlError::Syntax {
        offset: 0,
        message: message.into(),
    }
}

pub(super) fn request<T: serde::de::DeserializeOwned>(
    params: &Params,
    name: &str,
) -> Result<T, HpqlError> {
    let Some(Value::Json(json) | Value::Str(json)) = params.get(name) else {
        return Err(invalid("expected a bound JSON request"));
    };
    charge(json.len().saturating_mul(2), json.len() / 64)?;
    serde_json::from_str(json).map_err(|e| {
        invalid(format!(
            "invalid request at line {}, column {}",
            e.line(),
            e.column()
        ))
    })
}

pub(super) fn response(value: &impl serde::Serialize) -> Result<QueryResult, HpqlError> {
    let mut buffer = Vec::new();
    let mut writer = hpql_core::budget::PayloadWriter::new(&mut buffer);
    serde_json::to_writer(&mut writer, value)
        .map_err(|_| HpqlError::ResourceLimit("retrieval response exceeds frame limit".into()))?;
    charge(buffer.len(), 1)?;
    let json = String::from_utf8(buffer).map_err(|_| invalid("invalid response"))?;
    Ok(QueryResult::Rows {
        columns: vec!["result".into()],
        rows: vec![Row {
            values: vec![Value::Json(json)],
        }],
        next_cursor: None,
        affected: 0,
        last_insert_id: None,
    })
}

pub(super) fn scalar(value: &Value) -> Result<Scalar, HpqlError> {
    match value {
        Value::Bool(v) => Ok(Scalar::Bool(*v)),
        Value::I32(v) | Value::Date(v) => Ok(Scalar::Integer(i64::from(*v))),
        Value::I64(v) | Value::Timestamp(v) => Ok(Scalar::Integer(*v)),
        Value::Uuid(v) => Ok(Scalar::Text(v.to_string())),
        Value::Str(v) => Ok(Scalar::Text(v.clone())),
        _ => Err(invalid(
            "expected a non-null integer, string, UUID, date, timestamp or boolean",
        )),
    }
}

pub(super) fn column<'a>(table: &'a TableDef, name: &str) -> Result<&'a ColumnDef, HpqlError> {
    table
        .columns
        .iter()
        .find(|c| c.name == name)
        .ok_or_else(|| invalid(format!("unknown column {name}")))
}

pub(super) fn value(table: &TableDef, name: &str, raw: &Scalar) -> Result<Value, HpqlError> {
    let col = column(table, name)?;
    let v = match raw {
        Scalar::Bool(b) => Value::Bool(*b),
        Scalar::Integer(i) => Value::I64(*i),
        Scalar::Text(s) => Value::Str(s.clone()),
    };
    coerce_value(v, &col.col_type, false, name)
}

pub(super) fn filters(
    table: &TableDef,
    filter: &BTreeMap<String, Scalar>,
) -> Result<Vec<(String, Value)>, HpqlError> {
    filter
        .iter()
        .map(|(k, v)| Ok((k.clone(), value(table, k, v)?)))
        .collect()
}

pub(super) fn matches(row: &RowMap, filters: &[(String, Value)]) -> bool {
    filters.iter().all(|(k, v)| row.get(k) == Some(v))
}

/// All retrieval paths interpret validity the same way. A null endpoint
/// is open. An absent validity request leaves the recorded dates untouched.
pub(super) fn valid(
    row: &RowMap,
    at: Option<i64>,
    from: Option<&str>,
    to: Option<&str>,
) -> Result<bool, HpqlError> {
    let Some(at) = at else {
        return if from.is_none() && to.is_none() {
            Ok(true)
        } else {
            Err(invalid("valid_at is required for a validity filter"))
        };
    };
    let bound = |field: Option<&str>| match field.and_then(|k| row.get(k)) {
        Some(Value::I64(t) | Value::Timestamp(t)) => Ok(Some(*t)),
        Some(Value::Date(t)) => Ok(Some(i64::from(*t))),
        Some(Value::Null) => Ok(None),
        _ => Err(invalid("expected named validity bounds")),
    };
    let (start, end) = (bound(from)?, bound(to)?);
    Ok(start.is_none_or(|t| t <= at) && end.is_none_or(|t| at < t))
}

pub(super) fn source(
    table: &TableDef,
    filters: &[(String, Value)],
) -> Result<AccessPlan, HpqlError> {
    let pk = &Engine::pk_col(table)?.name;
    if let Some((_, key_val)) = filters.iter().find(|(k, _)| k == pk) {
        return Ok(AccessPlan::PkLookup {
            key_val: key_val.clone(),
        });
    }
    Ok(select_best_index_plan(
        table,
        None,
        None,
        None,
        filters,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        None,
        None,
        None,
    )?
    .map_or(AccessPlan::FullScan, |(plan, _)| plan))
}

struct Doc {
    id: Scalar,
    group: Scalar,
    row: RowMap,
}

#[derive(Clone, Copy, Debug)]
struct Candidate {
    doc: usize,
    distance: Option<f64>,
    vector_rank: Option<usize>,
    text_rank: Option<usize>,
    score: Option<f64>,
}

impl Candidate {
    fn new(doc: usize, distance: Option<f64>) -> Self {
        Self {
            doc,
            distance,
            vector_rank: None,
            text_rank: None,
            score: None,
        }
    }

    fn cmp(&self, other: &Self, docs: &[Doc]) -> std::cmp::Ordering {
        let rank = |c: &Self| {
            c.score
                .map_or_else(|| c.distance.unwrap_or(f64::INFINITY), |v| -v)
        };
        let (a, b) = (&docs[self.doc], &docs[other.doc]);
        rank(self)
            .total_cmp(&rank(other))
            .then_with(|| a.group.cmp(&b.group))
            .then_with(|| a.id.cmp(&b.id))
    }
}

// Evicted group minima can never re-enter unless a better row appears, since
// the worst accepted distance only decreases. No fixed overfetch is needed.
fn offer(best: &mut Vec<Candidate>, item: Candidate, docs: &[Doc], limit: usize, per_group: usize) {
    if best.len() == limit && !item.cmp(&best[limit - 1], docs).is_lt() {
        return;
    }
    let insert = best.partition_point(|old| old.cmp(&item, docs).is_le());
    if per_group < limit {
        let mut count = 0;
        for i in (0..best.len()).rev() {
            if docs[best[i].doc].group == docs[item.doc].group {
                count += 1;
            }
        }
        if count >= per_group
            && let Some(worst) = best
                .iter()
                .rposition(|old| docs[old.doc].group == docs[item.doc].group)
        {
            if insert > worst {
                return;
            }
            best.remove(worst);
        }
    }
    if best.len() == limit {
        best.pop();
    }
    best.insert(insert, item);
}

fn fuse(vector: Vec<Candidate>, text: Vec<Candidate>, rrf: usize) -> Vec<Candidate> {
    let mut unique = BTreeMap::new();
    for (i, mut item) in vector.into_iter().enumerate() {
        item.vector_rank = Some(i + 1);
        unique.insert(item.doc, item);
    }
    for (i, item) in text.into_iter().enumerate() {
        unique.entry(item.doc).or_insert(item).text_rank = Some(i + 1);
    }
    unique
        .into_values()
        .map(|mut c| {
            c.score = Some(
                [c.vector_rank, c.text_rank]
                    .into_iter()
                    .flatten()
                    .map(|r| 1.0 / f64::from(u32::try_from(rrf + r).unwrap_or(u32::MAX)))
                    .sum(),
            );
            c
        })
        .collect()
}

fn micros(since: Instant) -> u64 {
    duration_us(since.elapsed())
}

fn duration_us(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

// Retain one extra item per component so an exactly full list can be
// distinguished from a truncated one. Widen from the same ranked lists,
// without rescanning the vectors or repeating term lookups.
fn depths(req: &Search) -> (usize, usize) {
    req.lexical.as_ref().map_or((req.limit, req.limit), |l| {
        let first = if l.depth == 0 { 80 } else { l.depth };
        (first, first.max(l.max_depth))
    })
}

fn combine(
    req: &Search,
    docs: &[Doc],
    vector: Vec<Candidate>,
    text: &[Candidate],
    result: &mut Matches,
) -> Result<Vec<Candidate>, HpqlError> {
    let Some(lex) = &req.lexical else {
        return Ok(vector);
    };
    let (mut depth, max) = depths(req);
    loop {
        result.vector_truncated = vector.len() > depth;
        result.text_truncated = text.len() > depth;
        result.depth_used = depth;
        let items = |list: &[Candidate]| list.iter().take(depth).copied().collect();
        charge(0, vector.len().min(depth) + text.len().min(depth))?;
        let fused = fuse(
            items(&vector),
            items(text),
            if lex.rrf_k == 0 { 60 } else { lex.rrf_k },
        );
        let mut best = Vec::new();
        for item in fused {
            offer(&mut best, item, docs, depth, req.max_per_group.unwrap_or(1));
        }
        if best.len() >= req.limit
            || depth == max
            || !(result.vector_truncated || result.text_truncated)
        {
            return Ok(best);
        }
        depth = max.min(depth * 2);
    }
}

fn materialize(req: &Search, d: &Doc, c: Candidate) -> Result<Hit, HpqlError> {
    let bytes = |s: &Scalar| if let Scalar::Text(t) = s { t.len() } else { 0 };
    charge(
        bytes(&d.group)
            + bytes(&d.id)
            + req
                .version
                .as_ref()
                .and_then(|k| d.row.get(k))
                .map_or(0, heap_bytes),
        1,
    )?;
    let mut fields = BTreeMap::new();
    for name in &req.fields {
        if let Some(v) = d.row.get(name)
            && !matches!(v, Value::Null)
        {
            charge(128 + name.len() + heap_bytes(v), 1)?;
            fields.insert(name.clone(), scalar(v)?);
        }
    }
    let version = req
        .version
        .as_ref()
        .map(|col| scalar(d.row.get(col).unwrap_or(&Value::Null)))
        .transpose()?;
    Ok(Hit {
        group: d.group.clone(),
        id: d.id.clone(),
        version,
        distance: c.distance,
        vector_rank: c.vector_rank,
        text_rank: c.text_rank,
        score: c.score,
        fields,
    })
}

fn cost(spec: &Cost, d: &Doc) -> Result<(bool, u64), HpqlError> {
    let Some(Value::I64(n)) = d.row.get(&spec.column) else {
        return Err(invalid("cost column must contain i64 values"));
    };
    let required = match spec.required.as_ref().map(|c| d.row.get(c)) {
        None => false,
        Some(Some(Value::Bool(b))) => *b,
        _ => return Err(invalid("required must name a bool column")),
    };
    Ok((
        required,
        u64::try_from(*n).map_err(|_| invalid("negative cost"))?,
    ))
}

fn expand(req: &Search) -> bool {
    req.group_by.is_some()
        && req
            .cost
            .as_ref()
            .is_some_and(|c| c.required.is_some() || req.family_limit != 0)
}

fn finish(
    req: &Search,
    docs: &[Doc],
    mut best: Vec<Candidate>,
    input_id: String,
) -> Result<Matches, HpqlError> {
    let mut result = Matches {
        input_id,
        ..Matches::default()
    };
    let budget = req.cost.as_ref().map_or(u64::MAX, |c| c.budget);
    let mut context = Vec::new();
    // Corrections of a selected source may fall outside both retrieval
    // lists. Resolve them on this same eligible view, before optional hits.
    if let Some(spec) = &req.cost
        && expand(req)
    {
        result.omitted += best.len().saturating_sub(req.limit);
        best.truncate(req.limit);
        let groups: BTreeSet<_> = best
            .iter()
            .take(req.limit)
            .map(|c| &docs[c.doc].group)
            .collect();
        let ranked: BTreeSet<_> = best.iter().map(|c| c.doc).collect();
        let mut linked = Vec::new();
        charge(0, docs.len())?;
        for (i, d) in docs.iter().enumerate() {
            if groups.contains(&d.group) && !ranked.contains(&i) {
                let (required, n) = cost(spec, d)?;
                if required {
                    charge(16, 1)?;
                    linked.push(i);
                } else if req.family_limit > 0 {
                    charge(32, 1)?;
                    context.push((i, n));
                }
            }
        }
        linked.sort_unstable_by_key(|&i| (&docs[i].group, &docs[i].id));
        let correction_limit = req.limit * req.family_limit.max(1);
        for i in linked {
            let (_, n) = cost(spec, &docs[i])?;
            if n > budget - result.used_cost || result.corrections.len() == correction_limit {
                result.incomplete = true;
                result.omitted += 1;
            } else {
                charge(320, 1)?;
                result.used_cost += n;
                result
                    .corrections
                    .push(materialize(req, &docs[i], Candidate::new(i, None))?);
            }
        }
    }
    let mut costs = Vec::new();
    for item in best {
        let doc = &docs[item.doc];
        let (required, n) = req
            .cost
            .as_ref()
            .map(|c| cost(c, doc))
            .transpose()?
            .unwrap_or_default();
        costs.push((!required, n, item));
    }
    costs.sort_by_key(|c| c.0);
    for (optional, n, item) in costs {
        if n > budget - result.used_cost || result.hits.len() >= req.limit {
            result.omitted += 1;
            result.incomplete |= !optional;
        } else {
            result.used_cost += n;
            result.hits.push(materialize(req, &docs[item.doc], item)?);
        }
    }
    // Spend any remaining budget on optional context only for winners that
    // actually fit. Never displace a required correction with extra context.
    if !context.is_empty() {
        let mut counts = BTreeMap::new();
        for hit in &result.hits {
            *counts.entry(&hit.group).or_insert(0usize) += 1;
        }
        for correction in &result.corrections {
            if let Some(n) = counts.get_mut(&correction.group) {
                *n += 1;
            }
        }
        context.sort_unstable_by_key(|&(i, _)| (&docs[i].group, &docs[i].id));
        for (i, n) in context {
            let Some(size) = counts.get_mut(&docs[i].group) else {
                continue;
            };
            if *size >= req.family_limit {
                continue;
            }
            if n > budget - result.used_cost {
                result.omitted += 1;
                continue;
            }
            charge(320, 1)?;
            result
                .context
                .push(materialize(req, &docs[i], Candidate::new(i, None))?);
            result.used_cost += n;
            *size += 1;
        }
    }
    Ok(result)
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), HpqlError> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(HpqlError::ResourceLimit("search deadline exceeded".into()));
    }
    Ok(())
}

fn unpack(req: &mut Search, index: Option<&VectorSnapshot>) -> Result<(), HpqlError> {
    if let Some(encoded) = req.packed_f32_le.take() {
        let dim = index
            .ok_or_else(|| invalid("packed search requires a vector index"))?
            .dimension();
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| invalid("invalid base64 f32 payload"))?;
        if bytes.len() != req.inputs.len().saturating_mul(dim).saturating_mul(4)
            || req.inputs.iter().any(|i| !i.vector.is_empty())
        {
            return Err(invalid("invalid packed vector shape"));
        }
        for (i, part) in req.inputs.iter_mut().zip(bytes.chunks_exact(dim * 4)) {
            i.vector = part
                .as_chunks::<4>()
                .0
                .iter()
                .map(|x| f32::from_le_bytes(*x))
                .collect();
        }
    }
    Ok(())
}

impl Engine {
    #[allow(clippy::too_many_lines)]
    pub(super) fn search(
        &self,
        session: &Session,
        table: &str,
        mut req: Search,
    ) -> Result<QueryResult, HpqlError> {
        let start = Instant::now();
        let deadline = req
            .timeout_ms
            .map(|n| start + Duration::from_millis(u64::from(n)));
        let _slot = req
            .background
            .then(|| {
                self.background_search
                    .try_lock()
                    .map_err(|_| HpqlError::ResourceLimit("background search busy".into()))
            })
            .transpose()?;
        let background = req.background;
        let slice = std::cell::Cell::new(start);
        let check = || {
            // Background work gives up its CPU after each millisecond of
            // computation. It holds a snapshot, never the publication lock.
            if background && slice.get().elapsed() >= Duration::from_millis(1) {
                std::thread::sleep(Duration::from_millis(1));
                slice.set(Instant::now());
            }
            check_deadline(deadline)
        };
        check()?;
        let tbl = self.session_table(session, &session.database, table)?;
        let pin = session.pinned()?;
        let pk = &Self::pk_col(&tbl)?.name;
        if !(1..=128).contains(&req.inputs.len())
            || !(1..=1024).contains(&req.limit)
            || req.max_per_group == Some(0)
        {
            return Err(invalid(
                "expected 1..128 inputs, 1..1024 results and positive group cap",
            ));
        }
        let mut ids = BTreeSet::new();
        for input in &req.inputs {
            if input.id.is_empty() || !ids.insert(&input.id) {
                return Err(invalid("provide unique nonempty input IDs"));
            }
        }
        for name in req
            .fields
            .iter()
            .chain(req.version.iter())
            .chain(req.group_by.iter())
        {
            column(&tbl, name)?;
        }
        if let Some(lex) = &req.lexical {
            if !matches!(
                column(&tbl, &lex.column)?.col_type,
                super::ColumnType::Str { .. }
                    | super::ColumnType::MediumText
                    | super::ColumnType::LongText
                    | super::ColumnType::Char(_)
                    | super::ColumnType::Enum(_)
            ) {
                return Err(invalid("lexical column must be text"));
            }
            if lex.depth > 4096
                || lex.max_depth > 4096
                || (lex.max_depth != 0 && lex.max_depth < depths(&req).0)
                || lex.rrf_k > 1_000_000
            {
                return Err(invalid("lexical depth or RRF constant too large"));
            }
        }
        if req.family_limit > 1024
            || (req.family_limit > 0 && (req.cost.is_none() || req.group_by.is_none()))
        {
            return Err(invalid(
                "family_limit requires cost and group_by and may not exceed 1024",
            ));
        }
        if let Some(c) = &req.cost {
            column(&tbl, &c.column)?;
            if let Some(name) = &c.required {
                column(&tbl, name)?;
            }
            if c.profile.is_empty() {
                return Err(invalid("cost profile required"));
            }
        }
        if tbl.columns.iter().any(|c| c.name == "owner_id") && !req.filter.contains_key("owner_id")
        {
            return Err(invalid("owner_id equality filter required"));
        }
        let profile = if tbl.columns.iter().any(|c| c.name == "profile_id") {
            if req
                .profile_column
                .as_deref()
                .is_some_and(|c| c != "profile_id")
            {
                return Err(invalid("profile_id cannot be overridden"));
            }
            Some("profile_id")
        } else {
            req.profile_column.as_deref()
        };
        if let Some(name) = profile {
            let shared = req
                .filter
                .get(name)
                .ok_or_else(|| invalid("profile equality filter required"))?;
            if req
                .inputs
                .iter()
                .any(|i| i.profile.as_ref() != Some(shared))
            {
                return Err(invalid("incompatible search profile"));
            }
        } else if req.inputs.iter().any(|i| i.profile.is_some()) {
            return Err(invalid("missing profile column"));
        }
        let index = if req.column.is_empty() && req.lexical.is_some() {
            None
        } else {
            Some(
                pin.indexes
                    .get(&(table.into(), req.column.clone()))
                    .ok_or_else(|| invalid("unknown vector index"))?,
            )
        };
        unpack(&mut req, index)?;
        let scorers = index
            .map(|idx| {
                req.inputs
                    .iter()
                    .map(|i| idx.scorer(&i.vector))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        if index.is_none() && req.inputs.iter().any(|i| !i.vector.is_empty()) {
            return Err(invalid("missing vector column"));
        }
        let fences = self.fences(session, &tbl, &req.dependencies)?;
        let eq = filters(&tbl, &req.filter)?;
        let mut plan = source(&tbl, &eq)?;
        self.refine_prefix(session, &tbl, &mut plan, &eq)?;
        let mut out = SearchResult {
            packed_supported: true,
            scope_cache_limit_bytes: self.scopes.lock().map_err(vector::poisoned)?.limit(),
            boundary: pin.id.to_string(),
            generation: index.map(|i| i.generation),
            index_bytes: index.map_or(0, |idx| idx.len().saturating_mul(idx.dimension() * 4 + 24)),
            plan: vector::describe(&plan),
            ..SearchResult::default()
        };
        if let Some(idx) = index {
            out.indexed_vectors = idx.len();
            (out.graph_bytes, out.building_rows) = idx.graph_status()?;
        }
        let depth = depths(&req).1 + usize::from(req.lexical.is_some());
        if req.estimate_only {
            return self.estimate_search(
                session, &tbl, &req, index, &eq, &plan, &fences, &mut out, start, check,
            );
        }
        let cap = req.max_per_group.unwrap_or(1);
        charge(
            req.inputs.len() * depth.max(req.limit) * 320,
            req.inputs.len(),
        )?;
        let clean = session.tx.as_ref().is_none_or(|tx| tx.vectors.is_empty());
        if let Some(idx) = index
            && clean
            && eq.is_empty()
            && req.valid_at.is_none()
            && req.valid_from.is_none()
            && req.valid_to.is_none()
            && fences.is_empty()
            && req.lexical.is_none()
            && req.group_by.is_none()
            && tbl.ttl_column.is_none()
            && req.cost.is_none()
        {
            if let Some(tx) = &session.tx {
                tx.data
                    .watch_prefix(&Self::data_table_name(&session.database, table), &[])?;
            }
            let degree = if req.degree == 0 { 8 } else { req.degree };
            let effort = if req.build_effort == 0 {
                64
            } else {
                req.build_effort
            };
            let ready = if req.mode == Mode::Auto
                && req.allow_approximate
                && req.effort > 0
                && idx.len() >= 100_000
            {
                idx.with_ready_graph(degree, effort)
            } else {
                None
            };
            let approx = matches!(req.mode, Mode::Approximate) || ready.is_some();
            out.plan = if approx {
                "HNSW + EXACT RESCORE"
            } else {
                "PACKED_FLAT EXACT"
            }
            .into();
            out.eligible_keys = idx.len();
            let scoring = Instant::now();
            let mut exact = if approx {
                Vec::new()
            } else {
                let batch = idx.batch(&scorers, req.limit, &HashMap::new(), check)?;
                out.whole_index_passes = usize::from(!idx.is_empty());
                out.vectors_scored = batch.scored;
                out.vectors_visited = idx.len();
                batch.hits
            }
            .into_iter();
            out.timings.scoring_us += micros(scoring);
            for input in &req.inputs {
                check()?;
                let scoring = Instant::now();
                let hits = if approx {
                    let result = ready.as_ref().unwrap_or(idx).approximate(
                        &input.vector,
                        req.limit,
                        req.effort.max(req.limit).max(16),
                        degree,
                        effort,
                        check,
                    )?;
                    out.graph_bytes = result.bytes;
                    out.build_comparisons += result.build_comparisons;
                    out.vectors_scored += result.comparisons;
                    out.vectors_visited += result.comparisons;
                    result.hits
                } else {
                    exact.next().expect("one heap per input")
                };
                out.timings.scoring_us += micros(scoring);
                let fetch = Instant::now();
                let mut result = Matches {
                    input_id: input.id.clone(),
                    ..Matches::default()
                };
                for (key, d) in hits {
                    if req.max_distance.is_some_and(|max| d > max) {
                        continue;
                    }
                    let row = Self::fetch_row_by_pk_bytes(
                        session.view(self),
                        &session.database,
                        &tbl,
                        &key,
                    )?
                    .ok_or_else(|| HpqlError::Storage("inconsistent vector snapshot".into()))?;
                    out.rows_fetched += 1;
                    let id = scalar(&row[pk])?;
                    let doc = Doc {
                        group: id.clone(),
                        id,
                        row,
                    };
                    result
                        .hits
                        .push(materialize(&req, &doc, Candidate::new(0, Some(d)))?);
                }
                out.results.push(result);
                out.timings.fetch_us += micros(fetch);
            }
            check()?;
            out.work_charged = hpql_core::budget::work_used();
            out.engine_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            return response(&out);
        }
        if let Some(idx) = index
            && let Some(answer) = self.packed_scope(
                session, &tbl, &req, idx, &eq, &plan, &fences, &scorers, &mut out, start, check,
            )?
        {
            return Ok(answer);
        }
        if index.is_none() {
            out.fallback_reason = Some("text_only".into());
        }
        if expand(&req) {
            out.family_plan = Some("ELIGIBLE_ROWS".into());
        }
        out.plan.push_str(" EXACT");
        let mut docs = Vec::new();
        let mut top = vec![Vec::<Candidate>::new(); req.inputs.len()];
        let groups = if req.lexical.is_some() { depth } else { cap };
        let retained: BTreeSet<_> = req
            .fields
            .iter()
            .chain(req.version.iter())
            .chain(req.lexical.iter().map(|l| &l.column))
            .chain(req.cost.iter().map(|c| &c.column))
            .chain(req.cost.iter().filter_map(|c| c.required.as_ref()))
            .collect();
        let selection = Instant::now();
        let mut dependencies = Duration::ZERO;
        let mut scoring = Duration::ZERO;
        let mut collection = Duration::ZERO;
        self.visit_eligible(session, &tbl, &plan, |mut row| {
            if out.rows_fetched.is_multiple_of(64) {
                check()?;
            }
            out.rows_fetched += 1;
            if !matches(&row, &eq)
                || !valid(
                    &row,
                    req.valid_at,
                    req.valid_from.as_deref(),
                    req.valid_to.as_deref(),
                )?
            {
                return Ok(());
            }
            if !fences.is_empty() {
                let t = Instant::now();
                let accepted = self.fresh(session, &row, &fences)?;
                dependencies += t.elapsed();
                out.dependency_checks += 1;
                if !accepted {
                    out.dependency_rejections += 1;
                    return Ok(());
                }
            }
            let Some(group) = row.get(req.group_by.as_ref().unwrap_or(pk)) else {
                return Ok(());
            };
            if matches!(group, Value::Null) {
                return Ok(());
            }
            let j = docs.len();
            charge(192 + heap_bytes(group) + heap_bytes(&row[pk]), 1)?;
            let id = scalar(&row[pk])?;
            let group = scalar(group)?;
            let vector = row.remove(&req.column);
            row.retain(|name, _| retained.contains(name));
            charge(super::row_bytes(&row), 1)?;
            docs.push(Doc { id, group, row });
            if let Some(Value::VecF32(v)) = vector {
                out.vectors_visited += 1;
                charge(0, v.len().saturating_mul(scorers.len()))?;
                let t = Instant::now();
                let prepared = PreparedVector::new(&v, v.len())?;
                scoring += t.elapsed();
                for (best, scorer) in top.iter_mut().zip(&scorers) {
                    let t = Instant::now();
                    let d = prepared.score(scorer)?;
                    scoring += t.elapsed();
                    out.vectors_scored += 1;
                    if req.max_distance.is_none_or(|max| d <= max) {
                        let t = Instant::now();
                        offer(best, Candidate::new(j, Some(d)), &docs, depth, groups);
                        collection += t.elapsed();
                    }
                }
            }
            Ok(())
        })?;
        out.timings.dependencies_us = duration_us(dependencies);
        out.timings.scoring_us = duration_us(scoring);
        out.timings.collection_us = duration_us(collection);
        out.timings.selection_us = duration_us(
            selection
                .elapsed()
                .saturating_sub(dependencies + scoring + collection),
        );
        out.eligible_keys = docs.len();
        let lexical = Instant::now();
        let inverted = req
            .lexical
            .as_ref()
            .map(|l| Inverted::build(&docs, l, &check))
            .transpose()?;
        if inverted.is_some() {
            out.timings.lexical_us += micros(lexical);
            out.plan.push_str(" + BM25 + RRF");
        }
        for (input, best) in req.inputs.iter().zip(top) {
            check()?;
            let mut details = Matches::default();
            let best = if let (Some(lex), Some(inverted)) = (&req.lexical, &inverted) {
                let t = Instant::now();
                let text = inverted.rank(&input.text, lex, &docs, depth, &check)?;
                out.timings.lexical_us += micros(t);
                let t = Instant::now();
                let fused = combine(&req, &docs, best, &text, &mut details)?;
                out.timings.collection_us += micros(t);
                fused
            } else {
                best
            };
            let t = Instant::now();
            let mut result = finish(&req, &docs, best, input.id.clone())?;
            result.vector_truncated = details.vector_truncated;
            result.text_truncated = details.text_truncated;
            result.depth_used = details.depth_used;
            out.results.push(result);
            out.timings.collection_us += micros(t);
        }
        check()?;
        out.work_charged = hpql_core::budget::work_used();
        out.engine_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        response(&out)
    }
}

pub(super) struct Fence<'a> {
    table: std::sync::Arc<TableDef>,
    dependency: &'a hpql_core::search::Dependency,
    filter: Vec<(String, Value)>,
}

impl Engine {
    pub(super) fn fences<'a>(
        &self,
        s: &Session,
        table: &TableDef,
        deps: &'a [hpql_core::search::Dependency],
    ) -> Result<Vec<Fence<'a>>, HpqlError> {
        if deps.len() > 16 {
            return Err(invalid("too many dependencies"));
        }
        let mut fences = Vec::new();
        for dependency in deps {
            {
                let cat = self
                    .catalog
                    .read()
                    .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
                if let Some(user) = s.user(&cat)? {
                    Self::authorize_table_privilege(
                        user,
                        &s.database,
                        &dependency.table,
                        super::Privilege::Read,
                    )?;
                }
            }
            let source = self.session_table(s, &s.database, &dependency.table)?;
            if column(table, &dependency.source_id)?.col_type != Self::pk_col(&source)?.col_type
                || column(table, &dependency.source_version)?.col_type
                    != column(&source, &dependency.version)?.col_type
            {
                return Err(invalid("incompatible source key or version"));
            }
            if source.columns.iter().any(|c| c.name == "owner_id")
                && !table.columns.iter().any(|c| c.name == "owner_id")
                && !dependency.filter.contains_key("owner_id")
            {
                return Err(invalid("source owner_id equality filter required"));
            }
            let filter = filters(&source, &dependency.filter)?;
            fences.push(Fence {
                table: source,
                dependency,
                filter,
            });
        }
        Ok(fences)
    }

    pub(super) fn fresh(
        &self,
        s: &Session,
        row: &RowMap,
        fences: &[Fence<'_>],
    ) -> Result<bool, HpqlError> {
        for fence in fences {
            let dep = fence.dependency;
            let (Some(key), Some(version)) =
                (row.get(&dep.source_id), row.get(&dep.source_version))
            else {
                return Ok(false);
            };
            if matches!(version, Value::Null) || matches!(key, Value::Null) {
                return Ok(false);
            }
            let Some(source) = hpql_core::budget::temporary(|| {
                Self::fetch_row_by_pk_bytes(
                    s.view(self),
                    &s.database,
                    &fence.table,
                    &super::encode_key_value(key),
                )
            })?
            else {
                return Ok(false);
            };
            if source.get(&dep.version) != Some(version)
                || !matches(&source, &fence.filter)
                || row
                    .get("owner_id")
                    .zip(source.get("owner_id"))
                    .is_some_and(|(a, b)| a != b)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

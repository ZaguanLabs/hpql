//! An exact plan for broad scopes. Slots and scalar columns travel together
//! through block copies, replacement and swap-removal. No row bytes or
//! coordinates are retained in a prepared scope.
mod parents;

use super::lexical::Segment;
use super::{
    AccessPlan, Candidate, Doc, Engine, Fence, HpqlError, Inverted, Matches, QueryResult, RowMap,
    Search, SearchResult, Session, TableDef, Value, VectorSnapshot, charge, combine, depths,
    duration_us, heap_bytes, invalid, materialize, micros, offer, response, scalar, vector,
};
use hpql_core::search::SearchEstimate;
use hpql_storage::vector::{Scorer, SlotMask};
use parents::Parents;
use std::collections::VecDeque;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

const DEFAULT_CACHE: usize = 64 << 20;
const TILE: usize = 128;

// Allow only one wide foreground batch at a time to use spare cores. All
// storage reads, budget charges, deadline checks and admissions stay on the
// request thread. Workers only fill disjoint parts of a bounded score tile.
static WIDE_BATCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
const MAX_TILE: usize = 4096;

fn score_tile(
    index: &VectorSnapshot,
    scorers: &[Scorer<'_>],
    slots: &[usize],
    distances: &mut [f64],
    workers: usize,
) -> Result<(), HpqlError> {
    let fill = |ids: &[usize], dst: &mut [f64]| -> Result<(), HpqlError> {
        for (&slot, chunk) in ids.iter().zip(dst.chunks_exact_mut(scorers.len())) {
            for (d, q) in chunk.iter_mut().zip(scorers) {
                *d = index.score_slot(slot, q)?;
            }
        }
        Ok(())
    };
    if workers == 1 || slots.len() < TILE {
        return fill(slots, distances);
    }
    let stride = slots.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let mut jobs = Vec::new();
        let mut pieces = slots
            .chunks(stride)
            .zip(distances.chunks_mut(stride * scorers.len()));
        let (first, dst) = pieces.next().expect("nonempty tile");
        for (ids, target) in pieces {
            jobs.push(
                std::thread::Builder::new()
                    .spawn_scoped(scope, move || fill(ids, target))
                    .map_err(|_| HpqlError::ResourceLimit("no scoring worker available".into()))?,
            );
        }
        fill(first, dst)?;
        for job in jobs {
            job.join()
                .map_err(|_| HpqlError::Storage("scoring worker failed".into()))??;
        }
        Ok(())
    })
}

#[derive(Default)]
struct Scope {
    slots: Vec<usize>,
    docs: Vec<Doc>,
    lexical: Option<Inverted>,
    text_bytes: usize,
    bytes: usize,
}

impl Scope {
    fn segments(&self) -> impl Iterator<Item = &Arc<Segment>> {
        self.lexical.iter().flat_map(Inverted::segments)
    }
    fn posting_bytes(&self) -> usize {
        self.lexical.as_ref().map_or(0, |l| l.posting_bytes)
    }
}

/// Only affirmative dependency checks can be reused across scopes. The
/// new reader still applies every scalar, group and time predicate itself.
struct Verified {
    key: String,
    sources: Vec<String>,
    mask: SlotMask,
    parents: Option<Arc<Parents>>,
}

impl Verified {
    fn bytes(&self) -> usize {
        128 + self.key.capacity()
            + self.mask.bytes()
            + self.parents.as_ref().map_or(0, |p| p.bytes)
            + self.sources.capacity() * size_of::<String>()
            + self.sources.iter().map(String::capacity).sum::<usize>()
    }
}

struct Entry {
    key: String,
    tables: Vec<String>,
    scope: Arc<Scope>,
    // A scope can survive a source write only with its own complete proof.
    // Eviction of the proof must release its memory even if scopes survive.
    parents: Weak<Parents>,
}

/// Do not share a projection across a concurrent publication. Invalidation
/// happens before commit. Neither a racing pin nor a delayed builder can
/// repopulate the cache with the old view. Unrelated commits can reuse it.
pub(in crate::exec) struct Scopes {
    limit: usize,
    postings: VecDeque<Arc<Segment>>,
    verified: Option<Verified>,
    serial: u64,
    writers: usize,
    entries: VecDeque<Entry>,
}

impl Default for Scopes {
    fn default() -> Self {
        Self {
            limit: DEFAULT_CACHE,
            postings: VecDeque::new(),
            verified: None,
            entries: VecDeque::new(),
            serial: 0,
            writers: 0,
        }
    }
}

impl Scopes {
    pub(in crate::exec) fn limit(&self) -> usize {
        self.limit
    }

    fn segments(&self, key: &str) -> Vec<Arc<Segment>> {
        self.postings
            .iter()
            .filter(|s| s.key == key)
            .cloned()
            .collect()
    }

    pub(in crate::exec) fn stamp(&self) -> Option<u64> {
        (self.writers == 0).then_some(self.serial)
    }

    pub(in crate::exec) fn start_write(&mut self, data: &hpql_storage::Transaction) {
        let mut unchanged = None;
        if let Some(v) = &mut self.verified
            && v.sources.iter().any(|name| data.modifies(name))
        {
            match v
                .parents
                .as_ref()
                .and_then(|p| p.invalidate(data, &v.sources, &mut v.mask))
            {
                Some(false) => unchanged = v.parents.as_ref().map(Arc::downgrade),
                Some(true) => {}
                None => self.verified = None,
            }
        }
        self.writers += 1;
        self.serial = self.serial.wrapping_add(1);
        self.entries.retain(|entry| {
            !data.modifies(&entry.tables[0])
                && (!entry.tables[1..].iter().any(|name| data.modifies(name))
                    || unchanged.as_ref().is_some_and(|p| p.ptr_eq(&entry.parents)))
        });
    }

    pub(in crate::exec) fn end_write(&mut self) {
        self.writers = self.writers.saturating_sub(1);
    }

    pub(in crate::exec) fn invalidate_all(&mut self) {
        self.serial = self.serial.wrapping_add(1);
        self.entries.clear();
        self.verified = None;
    }

    fn get(&mut self, stamp: Option<u64>, key: &str) -> Option<Arc<Scope>> {
        if stamp.is_none() || stamp != self.stamp() {
            return None;
        }
        let pos = self.entries.iter().position(|e| e.key == key)?;
        let entry = self.entries.remove(pos)?;
        let scope = Arc::clone(&entry.scope);
        self.entries.push_front(entry);
        Some(scope)
    }

    // One byte ceiling covers both caches. Evict old eligibility lists first.
    // Segments shared by multiple scopes count once and remain available
    // after a write invalidates every eligibility list referencing the table.
    fn put(
        &mut self,
        stamp: Option<u64>,
        entry: Entry,
        verified: Option<Verified>,
    ) -> Option<&'static str> {
        if self.limit == 0 {
            return Some("disabled");
        }
        if stamp.is_none() || stamp != self.stamp() {
            return Some("snapshot_changed");
        }
        let bytes = entry.scope.bytes + entry.scope.posting_bytes();
        if bytes > self.limit {
            return Some("oversized");
        }
        self.entries.retain(|e| e.key != entry.key);
        let promoting: std::collections::HashSet<_> =
            entry.scope.segments().map(Arc::as_ptr).collect();
        if !promoting.is_empty() {
            self.postings
                .retain(|s| !promoting.contains(&Arc::as_ptr(s)));
            for s in entry.scope.segments() {
                self.postings.push_front(Arc::clone(s));
            }
        }
        let mut used = self.postings.iter().map(|s| s.bytes).sum::<usize>()
            + self.entries.iter().map(|e| e.scope.bytes).sum::<usize>()
            + entry.scope.bytes;
        while !self.entries.is_empty() && (self.entries.len() >= 16 || used > self.limit) {
            used -= self.entries.pop_back().expect("nonempty").scope.bytes;
        }
        while used > self.limit {
            used -= self.postings.pop_back().expect("old posting").bytes;
        }
        if let Some(new) = verified {
            self.verified = Some(new);
        }
        if let Some(v) = &mut self.verified
            && v.bytes() > self.limit - used
        {
            v.parents = None;
            if v.bytes() > self.limit - used {
                self.verified = None;
            }
        }
        self.entries.push_front(entry);
        None
    }
}

impl Engine {
    /// Set the byte allowance for shared SEARCH scopes and lexical postings.
    /// The engine must still be exclusively owned. Zero disables admission.
    pub fn set_search_cache_bytes(&mut self, bytes: usize) {
        self.scopes = std::sync::Mutex::new(Scopes {
            limit: bytes,
            ..Scopes::default()
        });
    }
}

struct Filter<'a> {
    eq: Vec<(usize, &'a Value)>,
    group: usize,
    pk: usize,
    validity: Option<(i64, usize, usize)>,
    body: Option<usize>,
    dependencies: Vec<(String, usize)>,
}

fn position(table: &TableDef, name: &str) -> Option<usize> {
    table.columns.iter().position(|c| c.name == name)
}

impl<'a> Filter<'a> {
    fn new(
        table: &TableDef,
        idx: &VectorSnapshot,
        req: &Search,
        eq: &'a [(String, Value)],
    ) -> Option<Self> {
        if table.columns[position(table, &req.column)?].nullable {
            return None;
        }
        let field = |name: &str| position(table, name).filter(|&i| idx.projected(i));
        let pk = field(&Engine::pk_col(table).ok()?.name)?;
        let group = match &req.group_by {
            Some(name) => field(name)?,
            None => pk,
        };
        let eq = eq
            .iter()
            .map(|(k, v)| Some((field(k)?, v)))
            .collect::<Option<Vec<_>>>()?;
        let validity = match (
            req.valid_at,
            req.valid_from.as_deref(),
            req.valid_to.as_deref(),
        ) {
            (None, None, None) => None,
            (Some(t), Some(lo), Some(hi)) => Some((t, field(lo)?, field(hi)?)),
            _ => return None,
        };
        let body = match &req.lexical {
            Some(lex) => Some(position(table, &lex.column)?),
            None => None,
        };
        let mut dependencies = Vec::new();
        if !req.dependencies.is_empty() {
            if let Some(owner) = position(table, "owner_id") {
                if !idx.projected(owner) {
                    return None;
                }
                dependencies.push(("owner_id".into(), owner));
            }
            for d in &req.dependencies {
                for name in [&d.source_id, &d.source_version] {
                    dependencies.push((name.clone(), field(name)?));
                }
            }
        }
        Some(Self {
            eq,
            group,
            pk,
            validity,
            body,
            dependencies,
        })
    }

    fn accepts(&self, idx: &VectorSnapshot, slot: usize) -> Result<bool, HpqlError> {
        if self.eq.iter().any(|&(i, v)| idx.field(slot, i) != Some(v))
            || matches!(idx.field(slot, self.group), None | Some(Value::Null))
        {
            return Ok(false);
        }
        if let Some((at, lo, hi)) = self.validity {
            let time = |i| match idx.field(slot, i) {
                Some(Value::I64(t) | Value::Timestamp(t)) => Ok(Some(*t)),
                Some(Value::Date(t)) => Ok(Some(i64::from(*t))),
                Some(Value::Null) => Ok(None),
                _ => Err(invalid("expected named validity bounds")),
            };
            let (start, end) = (time(lo)?, time(hi)?);
            if start.is_some_and(|t| t > at) || end.is_some_and(|t| at >= t) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn source_fields(&self, idx: &VectorSnapshot, slot: usize) -> RowMap {
        self.dependencies
            .iter()
            .map(|(name, i)| {
                (
                    name.clone(),
                    idx.field(slot, *i).expect("projected dependency").clone(),
                )
            })
            .collect()
    }
}

fn posting_key(s: &Session, tbl: &TableDef, req: &Search) -> Result<String, HpqlError> {
    let lex = req.lexical.as_ref().expect("lexical request");
    serde_json::to_string(&(
        &s.database,
        &tbl.name,
        &req.column,
        &lex.column,
        lex.keep_punctuation,
        req.filter.get("owner_id"),
    ))
    .map_err(|e| HpqlError::Storage(e.to_string()))
}

fn scope_key(
    s: &Session,
    tbl: &TableDef,
    req: &Search,
    idx: &VectorSnapshot,
    fences: &[Fence<'_>],
) -> Result<(Vec<String>, Option<u64>, String), HpqlError> {
    let mut tables = vec![Engine::data_table_name(&s.database, &tbl.name)];
    for f in fences {
        tables.push(Engine::data_table_name(&s.database, &f.table.name));
    }
    if let Some(tx) = &s.tx {
        for table in &tables {
            tx.data.watch_prefix(table, &[])?;
        }
    }
    let stamp = if fences.iter().any(|f| f.table.ttl_column.is_some()) {
        None
    } else {
        s.pinned()?.scope_stamp
    };
    let key = serde_json::to_string(&(
        &s.database,
        &tbl.name,
        s.pinned()?.schema_generation,
        &req.column,
        idx.generation,
        &req.filter,
        &req.group_by,
        req.valid_at,
        &req.valid_from,
        &req.valid_to,
        &req.dependencies,
        req.lexical
            .as_ref()
            .map(|l| (&l.column, l.keep_punctuation)),
    ))
    .map_err(|e| HpqlError::Storage(e.to_string()))?;
    Ok((tables, stamp, key))
}

impl Engine {
    fn verified_slots(
        &self,
        s: &Session,
        req: &Search,
        idx: &VectorSnapshot,
        tables: &[String],
        stamp: Option<u64>,
    ) -> Result<Option<Verified>, HpqlError> {
        if stamp.is_none() || req.lexical.is_none() || req.dependencies.is_empty() {
            return Ok(None);
        }
        let key = serde_json::to_string(&(
            tables,
            s.pinned()?.schema_generation,
            &req.column,
            &req.dependencies,
        ))
        .map_err(|e| HpqlError::Storage(e.to_string()))?;
        let cache = self.scopes.lock().map_err(vector::poisoned)?;
        if cache.limit == 0 || cache.stamp() != stamp {
            return Ok(None);
        }
        let previous = cache.verified.as_ref().filter(|v| v.key == key);
        Ok(Some(Verified {
            key,
            sources: tables[1..].to_vec(),
            mask: idx.slot_mask(previous.map(|v| &v.mask))?,
            parents: previous.and_then(|v| v.parents.clone()),
        }))
    }

    fn packed_fallback(
        &self,
        s: &Session,
        tbl: &TableDef,
        req: &Search,
        plan: &AccessPlan,
    ) -> Result<Option<&'static str>, HpqlError> {
        let reason = if tbl.ttl_column.is_some() {
            Some("ttl")
        } else if s.tx.as_ref().is_some_and(|tx| tx.data.has_writes()) {
            Some("transaction_writes")
        } else if matches!(plan, AccessPlan::PkLookup { .. }) {
            Some("primary_key")
        } else if tbl
            .columns
            .iter()
            .any(|c| c.name == req.column && c.nullable)
        {
            Some("nullable_vector")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Ok(Some(reason));
        }

        if let AccessPlan::IndexScan {
            index_name,
            prefix_vals,
            ..
        } = plan
        {
            let raw = Self::encode_index_prefix_vals(
                prefix_vals,
                &Self::index_column_orders(tbl, index_name),
            );
            let name = Self::idx_table_name(&s.database, &tbl.name, index_name);
            let view =
                s.tx.as_ref()
                    .map_or_else(|| s.view(self), |tx| tx.data.snapshot());
            if view
                .estimate_prefix(&name, &raw, 129)?
                .is_some_and(|n| n <= 128)
            {
                return Ok(Some("selective_prefix"));
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn estimate_search(
        &self,
        session: &Session,
        table: &TableDef,
        req: &Search,
        index: Option<&VectorSnapshot>,
        eq: &[(String, Value)],
        plan: &AccessPlan,
        fences: &[Fence<'_>],
        out: &mut SearchResult,
        start: Instant,
        check: impl Fn() -> Result<(), HpqlError>,
    ) -> Result<QueryResult, HpqlError> {
        let mut exact = false;
        let mut rows = 0;
        let mut text_bytes = None;
        let mut pending = None;
        let mut admission = "bypassed";
        let lexical = req.lexical.is_some();
        if let Some(idx) = index
            && table.ttl_column.is_none()
            && session.tx.as_ref().is_none_or(|tx| !tx.data.has_writes())
            && let Some(filter) = Filter::new(table, idx, req, eq)
        {
            let packed = self.packed_fallback(session, table, req, plan)?.is_none();
            let (tables, stamp, key) = scope_key(session, table, req, idx, fences)?;
            let cached = if packed {
                admission = if stamp.is_none() {
                    "bypassed"
                } else if out.scope_cache_limit_bytes == 0 {
                    "disabled"
                } else {
                    "unknown"
                };
                self.scopes
                    .lock()
                    .map_err(vector::poisoned)?
                    .get(stamp, &key)
            } else {
                None
            };
            if let Some(scope) = cached {
                admission = "hit";
                rows = scope.slots.len();
                if lexical {
                    text_bytes = Some(scope.text_bytes);
                    pending = Some(0);
                }
            } else {
                // Inspect only the text metadata for rows passing all fences.
                // Do not fetch a body, tokenize, or warm a cache on preflight.
                let verified = self.verified_slots(session, req, idx, &tables, stamp)?;
                let mut known = std::collections::HashSet::new();
                if lexical && packed {
                    let key = posting_key(session, table, req)?;
                    let segments = self.scopes.lock().map_err(vector::poisoned)?.segments(&key);
                    for segment in segments {
                        check()?;
                        charge(segment.revisions.len() * 32, segment.revisions.len())?;
                        known.extend(segment.revisions.iter().copied());
                    }
                }
                let mut cold = 0usize;
                let mut missing = 0usize;
                for i in 0..idx.len() {
                    if i.is_multiple_of(TILE) {
                        check()?;
                        charge(0, (idx.len() - i).min(TILE))?;
                    }
                    if !filter.accepts(idx, i)? {
                        continue;
                    }
                    if let Some(body) = filter.body {
                        if !fences.is_empty()
                            && !verified.as_ref().is_some_and(|v| v.mask.contains(i))
                            && !self.fresh(session, &filter.source_fields(idx, i), fences)?
                        {
                            continue;
                        }
                        if let Some((revision, len)) = idx.text_revision(i, body) {
                            cold = cold.saturating_add(len);
                            if !known.contains(&revision) {
                                missing = missing.saturating_add(len);
                            }
                        }
                    }
                    rows += 1;
                }
                if lexical {
                    text_bytes = Some(cold);
                    pending = Some(missing);
                }
                if admission == "unknown"
                    && rows.saturating_mul(size_of::<Doc>() + size_of::<usize>())
                        > out.scope_cache_limit_bytes
                {
                    admission = "oversized";
                }
            }
            exact = fences.is_empty() || lexical;
        } else {
            let data = Self::data_table_name(&session.database, &table.name);
            rows = usize::try_from(session.view(self).row_count(&data)?).unwrap_or(usize::MAX);
            if matches!(plan, AccessPlan::PkLookup { .. }) {
                rows = rows.min(1);
            }
        }
        let work = rows.saturating_mul(index.map_or(1, VectorSnapshot::dimension));
        let fixed = 4096usize.saturating_add(if admission == "hit" {
            0
        } else {
            index.map_or(rows, VectorSnapshot::len).saturating_mul(2)
        });
        let preparation = match pending {
            _ if !lexical => "none",
            None => "excluded",
            Some(0) => "reusable",
            Some(_) if pending == text_bytes => "cold",
            Some(_) => "partial",
        };
        let missing = pending.unwrap_or_default();
        let cold_work = if exact {
            Some(work.saturating_add(text_bytes.unwrap_or_default()))
        } else {
            None
        };
        let memory = depths(req).1.max(req.limit * req.family_limit.max(1)) * 320
            + index.map_or(0, VectorSnapshot::dimension) * 32
            + MAX_TILE * 8;
        let allowance = hpql_core::budget::allowances();
        let suggested_inputs = allowance.map_or(128, |(w, _, available)| {
            (w.saturating_sub(fixed).saturating_sub(missing) / work.max(1))
                .min(available / memory)
                .min(128)
        });
        out.plan = "ESTIMATE SEARCH".into();
        out.timings.selection_us = micros(start);
        out.estimate = Some(SearchEstimate {
            eligible_text_bytes: text_bytes,
            cold_work_lower_bound: cold_work,
            lexical_work_lower_bound: pending,
            lexical_preparation: preparation.into(),
            cache_admission: admission.into(),
            scope_cache_limit_bytes: out.scope_cache_limit_bytes,
            single_input_exceeds_work_limit: allowance
                .is_some_and(|(w, _, _)| work.saturating_add(missing) > w),
            rows,
            work_per_input: work,
            fixed_work: fixed,
            memory_per_input: memory,
            work_limit: allowance.map(|a| a.0),
            memory_limit: allowance.map(|a| a.1),
            suggested_inputs,
            exact_scope: exact,
        });
        out.work_charged = hpql_core::budget::work_used();
        out.engine_us = micros(start);
        response(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_scope(
        &self,
        s: &Session,
        tbl: &TableDef,
        req: &Search,
        idx: &VectorSnapshot,
        filter: &Filter<'_>,
        fences: &[Fence<'_>],
        mut verified: Option<&mut Verified>,
        out: &mut SearchResult,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<Scope, HpqlError> {
        let mut scope = Scope::default();
        let mut dependencies = Duration::ZERO;
        let selection = Instant::now();
        for slot in 0..idx.len() {
            if slot.is_multiple_of(TILE) {
                check()?;
                charge(0, (idx.len() - slot).min(TILE))?;
            }
            if !filter.accepts(idx, slot)? {
                continue;
            }
            if verified.as_ref().is_some_and(|v| v.mask.contains(slot)) {
                out.dependency_reused += 1;
            } else if !out.eligibility_deferred && !fences.is_empty() {
                let t = Instant::now();
                let accepted = self.fresh(s, &filter.source_fields(idx, slot), fences)?;
                out.dependency_checks += 1;
                dependencies += t.elapsed();
                if !accepted {
                    out.dependency_rejections += 1;
                    continue;
                }
                if let Some(v) = &mut verified {
                    v.mask.insert(slot);
                }
            }
            if scope.slots.len() == scope.slots.capacity() {
                let growth = scope.slots.capacity().max(4) * size_of::<usize>();
                charge(growth, 0)?;
                scope.bytes += growth;
            }
            scope.slots.push(slot);
        }
        let doc_bytes = scope.slots.len() * size_of::<Doc>();
        charge(doc_bytes, scope.slots.len())?;
        scope.bytes += doc_bytes;
        scope.docs = Vec::with_capacity(scope.slots.len());
        for &slot in &scope.slots {
            let key = idx.field(slot, filter.pk).expect("projected primary key");
            let group = idx.field(slot, filter.group).expect("projected group");
            let bytes = heap_bytes(key) + heap_bytes(group);
            charge(bytes, 0)?;
            scope.bytes += bytes;
            scope.docs.push(Doc {
                id: scalar(key)?,
                group: scalar(group)?,
                row: RowMap::new(),
            });
        }
        out.timings.dependencies_us = duration_us(dependencies);
        out.timings.selection_us += duration_us(selection.elapsed().saturating_sub(dependencies));
        if let Some(body) = filter.body {
            let start = Instant::now();
            scope.text_bytes = scope
                .slots
                .iter()
                .filter_map(|&slot| idx.text_revision(slot, body))
                .map(|(_, n)| n)
                .sum();
            let index = self.prepare_text(s, tbl, req, idx, body, &scope.slots, out, check)?;
            out.timings.lexical_us = micros(start).saturating_sub(out.timings.fetch_us);
            scope.bytes += index.mapping_bytes;
            scope.lexical = Some(index);
        }
        Ok(scope)
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_text(
        &self,
        s: &Session,
        tbl: &TableDef,
        req: &Search,
        idx: &VectorSnapshot,
        body: usize,
        slots: &[usize],
        out: &mut SearchResult,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<Inverted, HpqlError> {
        let lex = req.lexical.as_ref().expect("lexical filter");
        let key = posting_key(s, tbl, req)?;
        let segments = self.scopes.lock().map_err(vector::poisoned)?.segments(&key);
        let mut index = Inverted::default();
        charge(slots.len() * size_of::<u64>(), slots.len())?;
        let mut revisions: Vec<_> = slots
            .iter()
            .map(|&slot| idx.text_revision(slot, body).map_or(0, |(rev, _)| rev))
            .collect();
        out.text_rows_reused = index.reuse(segments, &mut revisions, check)?;
        // A transaction already watches this entire prefix. Avoid retaining
        // an OCC key per body while reading the same immutable snapshot.
        let view =
            s.tx.as_ref()
                .map_or_else(|| s.view(self), |tx| tx.data.snapshot());
        let mut pending = revisions
            .iter()
            .enumerate()
            .filter(|(_, r)| **r != 0)
            .peekable();
        let mut fetch = Duration::ZERO;
        while pending.peek().is_some() {
            index.extend(|| {
                let mut segment = Segment::new(key.clone());
                let mut rows = Vec::new();
                let mut bytes = 0;
                for (i, &revision) in pending.by_ref() {
                    if rows.len() % TILE == 0 {
                        check()?;
                    }
                    let slot = slots[i];
                    let owned;
                    let field = if let Some(value) = idx.field(slot, body) {
                        value
                    } else {
                        let before = Instant::now();
                        let pk = idx.get(slot).expect("pinned slot").0;
                        owned = hpql_core::budget::temporary(|| {
                            let mut row = Self::fetch_row_by_pk_bytes(view, &s.database, tbl, pk)?
                                .ok_or_else(|| {
                                    HpqlError::Storage("inconsistent vector snapshot".into())
                                })?;
                            Ok(row.remove(&lex.column).unwrap_or(Value::Null))
                        })?;
                        fetch += before.elapsed();
                        out.rows_fetched += 1;
                        out.text_rows_fetched += 1;
                        &owned
                    };
                    let Value::Str(text) = field else {
                        return Err(HpqlError::Storage("inconsistent text projection".into()));
                    };
                    segment.append(revision, text, lex.keep_punctuation)?;
                    out.text_rows_indexed += 1;
                    rows.push(i);
                    bytes += text.len();
                    if bytes >= 16 << 20 || rows.len() >= 16384 {
                        break;
                    }
                }
                Ok((segment, rows))
            })?;
        }
        out.timings.fetch_us += duration_us(fetch);
        Ok(index)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn packed_scope(
        &self,
        s: &Session,
        tbl: &TableDef,
        req: &Search,
        idx: &VectorSnapshot,
        eq: &[(String, Value)],
        plan: &AccessPlan,
        fences: &[Fence<'_>],
        scorers: &[Scorer<'_>],
        out: &mut SearchResult,
        start: Instant,
        check: impl Fn() -> Result<(), HpqlError>,
    ) -> Result<Option<QueryResult>, HpqlError> {
        let selection = Instant::now();
        if let Some(reason) = self.packed_fallback(s, tbl, req, plan)? {
            out.fallback_reason = Some(reason.into());
            return Ok(None);
        }
        let Some(filter) = Filter::new(tbl, idx, req, eq) else {
            out.fallback_reason = Some("missing_scalar_projection".into());
            return Ok(None);
        };
        // BM25's document frequencies require the entire verified corpus.
        // Pure ranking can check a fence when a row first challenges a winner.
        out.eligibility_deferred = !fences.is_empty() && req.lexical.is_none() && idx.len() > 256;
        let (tables, stamp, key) = scope_key(s, tbl, req, idx, fences)?;
        let cached = self
            .scopes
            .lock()
            .map_err(vector::poisoned)?
            .get(stamp, &key);
        out.timings.selection_us += micros(selection);
        let mut verified = None;
        let scope = if let Some(value) = cached {
            out.scope_cached = true;
            out.scope_admitted = true;
            if let Some(index) = &value.lexical {
                out.text_rows_reused = index.documents;
            }
            value
        } else {
            verified = self.verified_slots(s, req, idx, &tables, stamp)?;
            let mut scope = self.prepare_scope(
                s,
                tbl,
                req,
                idx,
                &filter,
                fences,
                verified.as_mut(),
                out,
                &check,
            )?;
            scope.bytes += key.len() + tables.iter().map(String::len).sum::<usize>();
            Arc::new(scope)
        };
        out.postings_bytes = scope.posting_bytes();
        out.scope_bytes = scope.bytes + out.postings_bytes;
        out.plan = if req.lexical.is_some() {
            "PACKED_SCOPE EXACT + BM25 + RRF"
        } else {
            "PACKED_SCOPE EXACT"
        }
        .into();
        out.eligible_keys = scope.slots.len();
        let depth = depths(req).1 + usize::from(req.lexical.is_some());
        let cap = if req.lexical.is_some() {
            depth
        } else {
            req.max_per_group.unwrap_or(1)
        };
        let mut top = vec![Vec::<Candidate>::new(); scorers.len()];
        let per_slot = scorers.len() * idx.dimension();
        let wide = (!req.background
            && scorers.len() >= 8
            && scope.slots.len().saturating_mul(per_slot) >= 16_000_000)
            .then(|| WIDE_BATCH.try_lock().ok())
            .flatten();
        let workers = if wide.is_some() {
            std::thread::available_parallelism().map_or(1, |n| n.get().min(6))
        } else {
            1
        };
        let tile_size = if workers > 1 {
            (40_000_000 / per_slot).clamp(TILE, MAX_TILE)
        } else {
            TILE
        };
        charge(tile_size * scorers.len() * 8, 0)?;
        let mut distances = vec![0.0; tile_size * scorers.len()];
        let mut dependencies = Duration::ZERO;
        let mut score_time = Duration::ZERO;
        let mut collection = Duration::ZERO;
        for (tile, slots) in scope.slots.chunks(tile_size).enumerate() {
            check()?;
            charge(0, slots.len() * scorers.len() * idx.dimension())?;
            let scoring = Instant::now();
            score_tile(
                idx,
                scorers,
                slots,
                &mut distances[..slots.len() * scorers.len()],
                workers,
            )?;
            score_time += scoring.elapsed();
            out.vectors_visited += slots.len();
            out.vectors_scored += slots.len() * scorers.len();
            let collecting = Instant::now();
            for (i, &slot) in slots.iter().enumerate() {
                let doc = tile * tile_size + i;
                let mut checked = false;
                for (best, &d) in top.iter_mut().zip(&distances[i * scorers.len()..]) {
                    if req.max_distance.is_some_and(|max| d > max) {
                        continue;
                    }
                    let item = Candidate::new(doc, Some(d));
                    if best.len() == depth && !item.cmp(&best[depth - 1], &scope.docs).is_lt() {
                        continue;
                    }
                    if out.eligibility_deferred && !checked {
                        let t = Instant::now();
                        let accepted = self.fresh(s, &filter.source_fields(idx, slot), fences)?;
                        out.dependency_checks += 1;
                        dependencies += t.elapsed();
                        if !accepted {
                            out.dependency_rejections += 1;
                            break;
                        }
                        checked = true;
                    }
                    offer(best, item, &scope.docs, depth, cap);
                }
            }
            collection += collecting.elapsed();
        }
        drop(wide);
        out.timings.scoring_us = duration_us(score_time);
        out.timings.dependencies_us += duration_us(dependencies);
        out.timings.collection_us = duration_us(collection.saturating_sub(dependencies));
        for (input, vector) in req.inputs.iter().zip(top) {
            check()?;
            let mut m = Matches {
                input_id: input.id.clone(),
                ..Matches::default()
            };
            let mut best = vector;
            if let (Some(lex), Some(inverted)) = (&req.lexical, &scope.lexical) {
                let t = Instant::now();
                let text = inverted.rank(&input.text, lex, &scope.docs, depth, &check)?;
                out.timings.lexical_us += micros(t);
                let t = Instant::now();
                best = combine(req, &scope.docs, best, &text, &mut m)?;
                out.timings.collection_us += micros(t);
            }
            if req.cost.is_some() {
                let mut packet = self.account_winners(
                    s, tbl, req, idx, &scope, &filter, fences, best, m.input_id, out, &check,
                )?;
                packet.vector_truncated = m.vector_truncated;
                packet.text_truncated = m.text_truncated;
                packet.depth_used = m.depth_used;
                out.results.push(packet);
                continue;
            }
            let t = Instant::now();
            m.omitted = best.len().saturating_sub(req.limit);
            for item in best.into_iter().take(req.limit) {
                let d = &scope.docs[item.doc];
                let key = idx.get(scope.slots[item.doc]).expect("pinned slot").0;
                let row = Self::fetch_row_by_pk_bytes(s.view(self), &s.database, tbl, key)?
                    .ok_or_else(|| HpqlError::Storage("inconsistent vector snapshot".into()))?;
                out.rows_fetched += 1;
                let doc = Doc {
                    id: d.id.clone(),
                    group: d.group.clone(),
                    row,
                };
                m.hits.push(materialize(req, &doc, item)?);
            }
            out.timings.fetch_us += micros(t);
            out.results.push(m);
        }
        // Prepare optional invalidation metadata only after ranking and
        // evidence assembly have consumed their share of the query budget.
        if !out.scope_cached {
            let mut parents = Weak::new();
            if let Some(v) = &mut verified {
                let columns = req
                    .dependencies
                    .iter()
                    .map(|d| position(tbl, &d.source_id).expect("projected dependency"))
                    .collect::<Vec<_>>();
                v.parents = hpql_core::budget::temporary(|| {
                    Parents::build(
                        v.parents.as_ref(),
                        idx,
                        &columns,
                        out.scope_cache_limit_bytes.saturating_sub(out.scope_bytes),
                        &check,
                    )
                })?;
                if let Some(index) = &v.parents {
                    parents = Arc::downgrade(index);
                }
            }
            let miss = self.scopes.lock().map_err(vector::poisoned)?.put(
                stamp,
                Entry {
                    key,
                    tables,
                    scope,
                    parents,
                },
                verified,
            );
            out.scope_admitted = miss.is_none();
            out.scope_miss_reason = Some(
                if fences.iter().any(|f| f.table.ttl_column.is_some()) {
                    "ttl"
                } else {
                    miss.unwrap_or("cold")
                }
                .into(),
            );
        }
        check()?;
        out.engine_us = micros(start);
        out.work_charged = hpql_core::budget::work_used();
        Ok(Some(response(out)?))
    }
}

impl Engine {
    /// Resolve only the ranked families. Keep the original ranking (including
    /// component ranks) and use the same budget policy as the row executor.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn account_winners(
        &self,
        s: &Session,
        tbl: &TableDef,
        req: &Search,
        idx: &VectorSnapshot,
        scope: &Scope,
        filter: &Filter<'_>,
        fences: &[Fence<'_>],
        mut best: Vec<Candidate>,
        input: String,
        out: &mut SearchResult,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<Matches, HpqlError> {
        use std::collections::BTreeMap;
        if best.is_empty() {
            return Ok(Matches {
                input_id: input,
                ..Matches::default()
            });
        }
        let t = Instant::now();
        let expand = super::expand(req);
        let mut omitted = 0;
        if expand {
            omitted = best.len().saturating_sub(req.limit);
            best.truncate(req.limit);
        }
        let groups: BTreeMap<_, _> = best
            .iter()
            .map(|c| {
                let slot = scope.slots[c.doc];
                (
                    &scope.docs[c.doc].group,
                    idx.field(slot, filter.group).expect("projected group"),
                )
            })
            .collect();
        let mut winners: BTreeMap<_, _> =
            best.iter().map(|c| (&scope.docs[c.doc].id, None)).collect();
        let column = &tbl.columns[filter.group].name;
        let pk = &tbl.columns[filter.pk].name;
        let family_index = Self::all_indexes(tbl)
            .into_iter()
            .find(|i| i.columns.first().is_some_and(|(k, _)| k == column));
        let spec = req.cost.as_ref().expect("costed request");
        let mut docs = Vec::new();
        let mut dependencies = Duration::ZERO;
        let checked_scope = !out.eligibility_deferred
            && !fences.is_empty()
            && fences.iter().all(|f| f.table.ttl_column.is_none());
        let directory = if checked_scope && family_index.is_some() && expand {
            let key = (s.database.clone(), tbl.name.clone(), req.column.clone());
            self.vectors
                .read()
                .map_err(vector::poisoned)?
                .get(&key)
                .cloned()
        } else {
            None
        };
        let mut collect = |mut row: RowMap, from_scope: bool| -> Result<(), HpqlError> {
            out.rows_fetched += 1;
            if expand {
                out.family_rows_fetched += 1;
            }
            if out.rows_fetched.is_multiple_of(TILE) {
                check()?;
            }
            // Even the indexed path must respect the other equalities, time,
            // source version, ownership and visibility on this same view.
            if filter
                .eq
                .iter()
                .any(|&(i, v)| row.get(&tbl.columns[i].name) != Some(v))
                || !super::valid(
                    &row,
                    req.valid_at,
                    req.valid_from.as_deref(),
                    req.valid_to.as_deref(),
                )?
            {
                return Ok(());
            }
            let Some(value) = row.get(column).filter(|v| !matches!(v, Value::Null)) else {
                return Ok(());
            };
            let group = scalar(value)?;
            if !groups.contains_key(&group) {
                return Ok(());
            }
            let key_bytes = heap_bytes(value) + heap_bytes(&row[pk]);
            let id = scalar(&row[pk])?;
            let winner = winners.get_mut(&id);
            if winner.is_none() && !fences.is_empty() && !(checked_scope && from_scope) {
                let start = Instant::now();
                // A verified scope contains every eligible slot in ascending
                // order, including siblings outside the ranking depth. An old
                // directory cannot resolve the pinned row, so check it directly.
                let accepted = if let Some(directory) = &directory
                    && let Some(slot) =
                        directory.slot_in(idx, &crate::eval::encode_key_value(&row[pk]))?
                {
                    scope.slots.binary_search(&slot).is_ok()
                } else {
                    out.dependency_checks += 1;
                    let fresh = self.fresh(s, &row, fences)?;
                    if !fresh {
                        out.dependency_rejections += 1;
                    }
                    fresh
                };
                dependencies += start.elapsed();
                if !accepted {
                    return Ok(());
                }
            }
            row.retain(|name, _| {
                req.fields.contains(name)
                    || req.version.as_ref() == Some(name)
                    || *name == spec.column
                    || spec.required.as_ref() == Some(name)
            });
            let doc = Doc { id, group, row };
            if let Some(pos) = winner {
                *pos = Some(docs.len());
            } else if req.family_limit == 0 && !super::cost(spec, &doc)?.0 {
                return Ok(());
            }
            charge(192 + super::super::row_bytes(&doc.row) + key_bytes, 1)?;
            docs.push(doc);
            Ok(())
        };

        if expand
            && filter.group != filter.pk
            && let Some(index) = family_index
        {
            out.family_plan = Some(format!("INDEX_SCAN USING {}", index.name));
            for value in groups.values() {
                check()?;
                let plan = AccessPlan::IndexScan {
                    index_name: index.name.clone(),
                    ordered: None,
                    prefix_vals: vec![(*value).clone()],
                };
                self.visit_eligible(s, tbl, &plan, &mut |row| collect(row, false))?;
            }
        } else {
            let fetch = |doc: usize| {
                let key = idx.get(scope.slots[doc]).expect("pinned slot").0;
                hpql_core::budget::temporary(|| {
                    Self::fetch_row_by_pk_bytes(s.view(self), &s.database, tbl, key)?
                        .ok_or_else(|| HpqlError::Storage("inconsistent vector snapshot".into()))
                })
            };
            if expand && filter.group != filter.pk {
                out.family_plan = Some("PACKED_SCOPE SCAN".into());
                out.fallback_reason = Some("missing_family_index".into());
                charge(0, scope.docs.len())?;
                for (i, d) in scope.docs.iter().enumerate() {
                    if i.is_multiple_of(TILE) {
                        check()?;
                    }
                    if groups.contains_key(&d.group) {
                        collect(fetch(i)?, true)?;
                    }
                }
            } else {
                if expand {
                    out.family_plan = Some("PK_LOOKUP".into());
                }
                for c in &best {
                    collect(fetch(c.doc)?, true)?;
                }
            }
        }
        for item in &mut best {
            item.doc = winners[&scope.docs[item.doc].id]
                .ok_or_else(|| HpqlError::Storage("ranked row missing from evidence".into()))?;
        }
        out.timings.dependencies_us += duration_us(dependencies);
        out.timings.fetch_us += duration_us(t.elapsed().saturating_sub(dependencies));
        let t = Instant::now();
        let mut result = super::finish(req, &docs, best, input)?;
        result.omitted += omitted;
        out.timings.collection_us += micros(t);
        Ok(result)
    }
}

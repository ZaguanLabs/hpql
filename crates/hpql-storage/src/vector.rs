#![forbid(unsafe_code)]

//! Packed, copy-on-write vector blocks. Snapshots share unmodified blocks and
//! never hold a lock while scoring. Only the writer needs the key directory.

mod graph;
pub use graph::GraphResult;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicU64, Ordering as AtomicOrdering},
};

use crate::VectorIndex;
use hpql_core::{HpqlError, Value, VectorMetric, budget::charge};

const BLOCK: usize = 128;

/// Aligned scalar data. Repeated scope values cost one cell per block.
/// None means the column cannot be served from this projection.
#[derive(Debug, Clone)]
enum Field {
    Uniform(Option<Value>),
    Dense {
        values: Vec<Option<Value>>,
        missing: usize,
    },
}

impl Field {
    fn get(&self, slot: usize) -> Option<&Value> {
        match self {
            Self::Uniform(v) => v.as_ref(),
            Self::Dense { values, .. } => values[slot].as_ref(),
        }
    }

    fn set(&mut self, slot: usize, len: usize, v: Option<Value>) {
        if let Self::Uniform(old) = self {
            if *old == v {
                return;
            }
            *self = Self::Dense {
                values: vec![old.clone(); len],
                missing: if old.is_none() { len } else { 0 },
            };
        }
        if let Self::Dense { values, missing } = self {
            *missing += usize::from(v.is_none());
            if slot == values.len() {
                values.push(v);
            } else {
                *missing -= usize::from(values[slot].is_none());
                values[slot] = v;
            }
        }
    }

    fn pop(&mut self) -> Option<Value> {
        match self {
            Self::Uniform(v) => v.clone(),
            Self::Dense { values, missing } => {
                let v = values.pop().expect("aligned field");
                *missing -= usize::from(v.is_none());
                v
            }
        }
    }
}

/// Text identities are local to this process, like the in-memory postings.
/// They never depend on an application version, a hash, a PK or a vector slot.
#[derive(Debug, Clone)]
pub struct TextField {
    column: usize,
    bytes: usize,
    revision: u64,
}

impl TextField {
    pub fn new(column: usize, bytes: usize, unchanged: bool) -> Self {
        Self {
            column,
            bytes,
            revision: if unchanged { 0 } else { next_revision() },
        }
    }
}

fn next_revision() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, AtomicOrdering::Relaxed)
}

#[derive(Debug, Clone, Default)]
pub struct Projection {
    pub fields: Vec<Option<Value>>,
    pub text: Vec<TextField>,
}

#[derive(Debug, Clone, Default)]
struct Block {
    revision: u64,
    text: Vec<Vec<TextField>>,
    fields: Vec<Field>,
    keys: Vec<Arc<[u8]>>,
    norms: Vec<f64>,
    values: Vec<f32>,
}

impl Block {
    fn with_capacity(dim: usize) -> Self {
        Self {
            revision: 0,
            text: Vec::with_capacity(BLOCK),
            fields: Vec::new(),
            keys: Vec::with_capacity(BLOCK),
            norms: Vec::with_capacity(BLOCK),
            values: Vec::with_capacity(BLOCK * dim),
        }
    }

    fn set_fields(&mut self, slot: usize, len: usize, values: Vec<Option<Value>>) {
        if len == 0 {
            self.fields = values.into_iter().map(Field::Uniform).collect();
        } else {
            debug_assert_eq!(self.fields.len(), values.len());
            for (field, v) in self.fields.iter_mut().zip(values) {
                field.set(slot, len, v);
            }
        }
    }
}

#[derive(Debug, Default)]
struct Directory {
    positions: HashMap<Arc<[u8]>, usize>,
    blocks: Arc<Vec<Arc<Block>>>,
    generation: u64,
    graph: Arc<graph::Cache>,
}

#[derive(Debug)]
pub struct FlatVectorIndex {
    dim: usize,
    metric: VectorMetric,
    directory: RwLock<Directory>,
}

#[derive(Debug, Clone)]
pub struct VectorSnapshot {
    blocks: Arc<Vec<Arc<Block>>>,
    dim: usize,
    metric: VectorMetric,
    len: usize,
    pub generation: u64,
    graph: Arc<graph::Cache>,
}

/// Prepared once per input, including validation and the cosine norm.
#[derive(Debug, Clone, Copy)]
pub struct Scorer<'a> {
    query: &'a [f32],
    norm: f64,
    metric: VectorMetric,
}

fn validate(v: &[f32], dim: usize) -> Result<(), HpqlError> {
    if dim == 0 || v.len() != dim || !v.iter().all(|x| x.is_finite()) {
        return Err(HpqlError::TypeMismatch {
            expected: format!("finite vec<f32, {dim}>"),
            actual: format!("invalid vector of dimension {}", v.len()),
        });
    }
    Ok(())
}

// Independent f64 accumulators let LLVM vectorize without relaxing IEEE
// arithmetic or overflowing on large, finite f32 coordinates.
#[inline]
fn product<const L2: bool>(a: &[f32], b: &[f32]) -> f64 {
    let mut lanes = [0.0; 8];
    let (a, ax) = a.as_chunks::<8>();
    let (b, bx) = b.as_chunks::<8>();
    for (x, y) in a.iter().zip(b) {
        for i in 0..8 {
            let (x, y) = (f64::from(x[i]), f64::from(y[i]));
            lanes[i] += if L2 { (x - y) * (x - y) } else { x * y };
        }
    }
    let mut sum = lanes.iter().sum::<f64>();
    for (&x, &y) in ax.iter().zip(bx) {
        let (x, y) = (f64::from(x), f64::from(y));
        sum += if L2 { (x - y) * (x - y) } else { x * y };
    }
    sum
}

fn norm(v: &[f32]) -> f64 {
    product::<false>(v, v).sqrt()
}

impl<'a> Scorer<'a> {
    pub fn new(metric: VectorMetric, dim: usize, query: &'a [f32]) -> Result<Self, HpqlError> {
        validate(query, dim)?;
        Ok(Self {
            query,
            metric,
            norm: norm(query),
        })
    }

    pub fn score(&self, v: &[f32]) -> Result<f64, HpqlError> {
        validate(v, self.query.len())?;
        self.score_cached(v, norm(v))
    }

    #[inline]
    fn score_cached(&self, v: &[f32], norm: f64) -> Result<f64, HpqlError> {
        Ok(match self.metric {
            VectorMetric::Cosine if norm == 0.0 || self.norm == 0.0 => 1.0,
            VectorMetric::Cosine => {
                1.0 - (product::<false>(self.query, v) / (self.norm * norm)).clamp(-1.0, 1.0)
            }
            VectorMetric::L2 => product::<true>(self.query, v).sqrt(),
            VectorMetric::Dot => -product::<false>(self.query, v),
            _ => return Err(HpqlError::Storage("unsupported vector metric".into())),
        })
    }
}

struct Hit<'a>(f64, &'a [u8]);
impl PartialEq for Hit<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Hit<'_> {}
impl PartialOrd for Hit<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Hit<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0).then_with(|| self.1.cmp(other.1))
    }
}

/// Positive membership on a specific vector projection. Only a block whose
/// coordinates, slot order and metadata are unchanged can inherit any bits.
#[derive(Debug, Default)]
pub struct SlotMask(Vec<(u64, u128)>);

impl SlotMask {
    pub fn contains(&self, slot: usize) -> bool {
        self.0[slot / BLOCK].1 & (1u128 << (slot % BLOCK)) != 0
    }

    pub fn insert(&mut self, slot: usize) {
        self.0[slot / BLOCK].1 |= 1u128 << (slot % BLOCK);
    }

    pub fn remove(&mut self, slot: usize) {
        self.0[slot / BLOCK].1 &= !(1u128 << (slot % BLOCK));
    }

    pub fn bytes(&self) -> usize {
        self.0.capacity() * size_of::<(u64, u128)>()
    }
}

impl VectorSnapshot {
    /// A block revision identifies the projected fields and slot order as
    /// well as the vectors. A swap or append also replaces the revision.
    pub fn projection_blocks(
        &self,
    ) -> impl ExactSizeIterator<Item = (u64, std::ops::Range<usize>)> {
        self.blocks.iter().enumerate().map(|(i, b)| {
            let start = i * BLOCK;
            (b.revision, start..start + b.keys.len())
        })
    }

    pub fn slot_mask(&self, previous: Option<&SlotMask>) -> Result<SlotMask, HpqlError> {
        const {
            assert!(BLOCK <= 128);
        }
        charge(
            self.blocks.len() * size_of::<(u64, u128)>(),
            self.blocks.len(),
        )?;
        Ok(SlotMask(
            self.blocks
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    let bits = previous
                        .and_then(|m| m.0.get(i))
                        .filter(|(rev, _)| *rev == b.revision)
                        .map_or(0, |(_, bits)| *bits);
                    (b.revision, bits)
                })
                .collect(),
        ))
    }

    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn dimension(&self) -> usize {
        self.dim
    }
    pub fn scorer<'a>(&self, query: &'a [f32]) -> Result<Scorer<'a>, HpqlError> {
        Scorer::new(self.metric, self.dim, query)
    }

    /// Identity and UTF-8 length at this exact snapshot, including long text
    /// that cannot be served by the inline scalar projection.
    pub fn text_revision(&self, id: usize, column: usize) -> Option<(u64, usize)> {
        self.blocks
            .get(id / BLOCK)?
            .text
            .get(id % BLOCK)?
            .iter()
            .find(|f| f.column == column)
            .map(|f| (f.revision, f.bytes))
    }

    pub fn projected(&self, column: usize) -> bool {
        self.blocks
            .iter()
            .all(|block| match block.fields.get(column) {
                Some(Field::Uniform(v)) => v.is_some(),
                Some(Field::Dense { missing, .. }) => *missing == 0,
                None => false,
            })
    }

    pub fn field(&self, id: usize, column: usize) -> Option<&Value> {
        if id >= self.len {
            return None;
        }
        self.blocks[id / BLOCK].fields.get(column)?.get(id % BLOCK)
    }

    /// Score already validated coordinates without copying or recomputing norms.
    #[inline]
    pub fn score_slot(&self, id: usize, scorer: &Scorer<'_>) -> Result<f64, HpqlError> {
        if id >= self.len || scorer.metric != self.metric || scorer.query.len() != self.dim {
            return Err(HpqlError::Storage("incompatible vector slot".into()));
        }
        let block = &self.blocks[id / BLOCK];
        let i = id % BLOCK;
        scorer.score_cached(
            &block.values[i * self.dim..(i + 1) * self.dim],
            block.norms[i],
        )
    }

    pub fn get(&self, id: usize) -> Option<(&[u8], &[f32])> {
        let block = self.blocks.get(id / BLOCK)?;
        let slot = id % BLOCK;
        Some((
            block.keys.get(slot)?,
            &block.values[slot * self.dim..(slot + 1) * self.dim],
        ))
    }

    pub fn search(
        &self,
        query: &[f32],
        limit: usize,
        deltas: &HashMap<&[u8], Option<&[f32]>>,
    ) -> Result<Vec<(Vec<u8>, f64)>, HpqlError> {
        let result = self.batch(&[self.scorer(query)?], limit, deltas, || Ok(()))?;
        Ok(result.hits.into_iter().next().unwrap_or_default())
    }

    /// Keep a bounded heap per input. The outer loop reads each vector once
    /// and reuses the same cache lines for all inputs in the batch.
    pub fn batch(
        &self,
        scorers: &[Scorer<'_>],
        limit: usize,
        deltas: &HashMap<&[u8], Option<&[f32]>>,
        check: impl Fn() -> Result<(), HpqlError>,
    ) -> Result<BatchResult, HpqlError> {
        if scorers
            .iter()
            .any(|q| q.query.len() != self.dim || q.metric != self.metric)
        {
            return Err(HpqlError::Storage("incompatible vector scorer".into()));
        }
        let cap = self.len.saturating_add(deltas.len()).min(limit);
        let mut result = BatchResult::default();
        if cap == 0 || scorers.is_empty() {
            result.hits = vec![Vec::new(); scorers.len()];
            return Ok(result);
        }
        let per_row = self.dim.saturating_mul(scorers.len());
        charge(cap.saturating_mul(64).saturating_mul(scorers.len()), 0)?;
        let mut heaps: Vec<_> = scorers
            .iter()
            .map(|_| BinaryHeap::with_capacity(cap))
            .collect();
        let mut score = |key, v: &[f32], n| -> Result<(), HpqlError> {
            for (heap, scorer) in heaps.iter_mut().zip(scorers) {
                let hit = Hit(scorer.score_cached(v, n)?, key);
                if heap.len() < cap {
                    heap.push(hit);
                } else if let Some(mut worst) = heap.peek_mut()
                    && hit < *worst
                {
                    *worst = hit;
                }
            }
            result.scored += scorers.len();
            Ok(())
        };
        for block in self.blocks.iter() {
            check()?;
            if deltas.is_empty() {
                charge(0, per_row.saturating_mul(block.keys.len()))?;
            }
            for ((key, &n), v) in block
                .keys
                .iter()
                .zip(&block.norms)
                .zip(block.values.chunks_exact(self.dim))
            {
                if !deltas.is_empty() {
                    if deltas.contains_key(key.as_ref()) {
                        continue;
                    }
                    charge(0, per_row)?;
                }
                score(key.as_ref(), v, n)?;
            }
        }
        for (&key, vector) in deltas {
            if let Some(v) = vector {
                charge(0, per_row)?;
                validate(v, self.dim)?;
                score(key, v, norm(v))?;
            }
        }
        for heap in heaps {
            let hits = heap
                .into_sorted_vec()
                .into_iter()
                .map(|Hit(d, k)| {
                    charge(k.len(), 1)?;
                    Ok((k.to_vec(), d))
                })
                .collect::<Result<Vec<_>, HpqlError>>()?;
            result.hits.push(hits);
        }
        Ok(result)
    }
}

#[derive(Default, Debug)]
pub struct BatchResult {
    pub hits: Vec<Vec<(Vec<u8>, f64)>>,
    pub scored: usize,
}

/// Validate an eligible stored vector once for every input sharing the row.
#[derive(Debug)]
pub struct PreparedVector<'a> {
    v: &'a [f32],
    norm: f64,
}

impl<'a> PreparedVector<'a> {
    pub fn new(v: &'a [f32], dim: usize) -> Result<Self, HpqlError> {
        validate(v, dim)?;
        Ok(Self { v, norm: norm(v) })
    }

    pub fn score(&self, query: &Scorer<'_>) -> Result<f64, HpqlError> {
        if self.v.len() != query.query.len() {
            return Err(HpqlError::Storage("incompatible vector dimensions".into()));
        }
        query.score_cached(self.v, self.norm)
    }
}

fn poisoned<T>(_: std::sync::PoisonError<T>) -> HpqlError {
    HpqlError::Storage("vector index lock poisoned".into())
}

impl FlatVectorIndex {
    pub fn new(dim: usize, metric: VectorMetric) -> Self {
        Self {
            dim,
            metric,
            directory: RwLock::default(),
        }
    }

    /// Consult the writer's directory only while it describes these exact
    /// blocks. The pinned blocks remain immutable after releasing the guard.
    /// Older snapshots and missing keys require a row-based lookup.
    pub fn slot_in(
        &self,
        snapshot: &VectorSnapshot,
        key: &[u8],
    ) -> Result<Option<usize>, HpqlError> {
        let data = self.directory.read().map_err(poisoned)?;
        Ok(if Arc::ptr_eq(&data.blocks, &snapshot.blocks) {
            data.positions.get(key).copied()
        } else {
            None
        })
    }

    pub fn snapshot(&self) -> Result<VectorSnapshot, HpqlError> {
        let data = self.directory.read().map_err(poisoned)?;
        Ok(VectorSnapshot {
            dim: self.dim,
            metric: self.metric,
            generation: data.generation,
            graph: Arc::clone(&data.graph),
            len: data.positions.len(),
            blocks: Arc::clone(&data.blocks),
        })
    }

    pub fn len(&self) -> usize {
        self.directory.read().map_or(0, |d| d.positions.len())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[allow(clippy::cast_possible_truncation)]
    pub fn score_pair(&self, a: &[f32], b: &[f32]) -> Result<f32, HpqlError> {
        Ok(Scorer::new(self.metric, self.dim, a)?.score(b)? as f32)
    }

    #[allow(clippy::cast_possible_truncation)]
    pub fn search_with_deltas(
        &self,
        query: &[f32],
        limit: usize,
        deltas: &HashMap<&[u8], Option<&[f32]>>,
    ) -> Result<Vec<(Vec<u8>, f32)>, HpqlError> {
        Ok(self
            .snapshot()?
            .search(query, limit, deltas)?
            .into_iter()
            .map(|(k, d)| (k, d as f32))
            .collect())
    }
}

impl FlatVectorIndex {
    pub fn upsert_projected(
        &self,
        key: &[u8],
        vector: &[f32],
        projection: Projection,
    ) -> Result<(), HpqlError> {
        let Projection { fields, mut text } = projection;
        validate(vector, self.dim)?;
        let n = norm(vector);
        let mut writer = self.directory.write().map_err(poisoned)?;
        if writer
            .blocks
            .first()
            .is_some_and(|b| b.fields.len() != fields.len())
        {
            return Err(HpqlError::Storage("incompatible vector projection".into()));
        }
        let Directory {
            positions,
            blocks,
            generation,
            graph,
        } = &mut *writer;
        *generation = generation.wrapping_add(1);
        let next_len = if positions.contains_key(key) {
            positions.len()
        } else {
            positions.len() + 1
        };
        if Arc::strong_count(graph) > 1 || graph.cached() {
            *graph = graph.carry_continuity(next_len);
        }
        let previous = positions
            .get(key)
            .map(|&id| &blocks[id / BLOCK].text[id % BLOCK]);
        for field in &mut text {
            if field.revision == 0 {
                field.revision = previous
                    .and_then(|old| old.iter().find(|f| f.column == field.column))
                    .map_or_else(next_revision, |f| f.revision);
            }
        }
        let blocks = Arc::make_mut(blocks);
        if let Some(&id) = positions.get(key) {
            let b = Arc::make_mut(&mut blocks[id / BLOCK]);
            let i = id % BLOCK;
            b.revision = next_revision();
            b.values[i * self.dim..(i + 1) * self.dim].copy_from_slice(vector);
            b.norms[i] = n;
            b.text[i] = text;
            b.set_fields(i, b.keys.len(), fields);
        } else {
            let id = positions.len();
            if id % BLOCK == 0 {
                blocks.push(Arc::new(Block::with_capacity(self.dim)));
            }
            let b = Arc::make_mut(&mut blocks[id / BLOCK]);
            let key: Arc<[u8]> = key.into();
            positions.insert(Arc::clone(&key), id);
            b.set_fields(b.keys.len(), b.keys.len(), fields);
            b.revision = next_revision();
            b.text.push(text);
            b.keys.push(key);
            b.norms.push(n);
            b.values.extend_from_slice(vector);
        }
        Ok(())
    }
}

impl VectorIndex for FlatVectorIndex {
    fn upsert(&self, key: &[u8], vector: &[f32]) -> Result<(), HpqlError> {
        self.upsert_projected(key, vector, Projection::default())
    }

    fn remove(&self, key: &[u8]) -> Result<(), HpqlError> {
        let mut writer = self.directory.write().map_err(poisoned)?;
        let Directory {
            positions,
            blocks,
            generation,
            graph,
        } = &mut *writer;
        let Some(id) = positions.remove(key) else {
            return Ok(());
        };
        *generation = generation.wrapping_add(1);
        if Arc::strong_count(graph) > 1 || graph.cached() {
            *graph = Arc::default();
        }
        let blocks = Arc::make_mut(blocks);
        let last_block_idx = positions.len() / BLOCK;
        let last = Arc::make_mut(&mut blocks[last_block_idx]);
        last.revision = next_revision();
        let text = last.text.pop().expect("directory text");
        let moved = last.keys.pop().expect("directory slot");
        let n = last.norms.pop().expect("directory norm");
        let fields = last.fields.iter_mut().map(Field::pop).collect();
        let cut = last.values.len() - self.dim;
        if id == positions.len() {
            last.values.truncate(cut);
            if last.keys.is_empty() {
                blocks.pop();
            }
        } else if id / BLOCK == last_block_idx {
            let i = id % BLOCK;
            positions.insert(Arc::clone(&moved), id);
            last.keys[i] = moved;
            last.text[i] = text;
            last.set_fields(i, last.keys.len(), fields);
            last.norms[i] = n;
            last.values.copy_within(cut..cut + self.dim, i * self.dim);
            last.values.truncate(cut);
        } else {
            let last_is_empty = last.keys.is_empty();
            let dst_block_idx = id / BLOCK;
            let i = id % BLOCK;
            positions.insert(Arc::clone(&moved), id);
            // Copy tail vector slice directly between distinct blocks without heap alloc.
            let (first, second) = blocks.split_at_mut(last_block_idx);
            let dst = Arc::make_mut(&mut first[dst_block_idx]);
            let src = Arc::make_mut(&mut second[0]);
            dst.revision = next_revision();
            dst.keys[i] = moved;
            dst.text[i] = text;
            dst.set_fields(i, dst.keys.len(), fields);
            dst.norms[i] = n;
            dst.values[i * self.dim..(i + 1) * self.dim].copy_from_slice(&src.values[cut..]);
            src.values.truncate(cut);
            if last_is_empty {
                blocks.pop();
            }
        }
        Ok(())
    }

    fn search(&self, query: &[f32], limit: usize) -> Result<Vec<(Vec<u8>, f32)>, HpqlError> {
        self.search_with_deltas(query, limit, &HashMap::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projections_follow_swapped_slots_and_pinned_generations() {
        let index = FlatVectorIndex::new(1, VectorMetric::Dot);
        let write = |id: u16, label| {
            index
                .upsert_projected(
                    &id.to_be_bytes(),
                    &[f32::from(id)],
                    Projection {
                        fields: vec![Some(Value::I64(i64::from(id))), label],
                        text: vec![TextField::new(1, usize::from(id), false)],
                    },
                )
                .unwrap();
        };
        for id in 0..260 {
            write(id, Some(Value::Bool(true)));
        }
        let pinned = index.snapshot().unwrap();
        assert_eq!(
            index.slot_in(&pinned, &5u16.to_be_bytes()).unwrap(),
            Some(5)
        );
        let mut mask = pinned.slot_mask(None).unwrap();
        for i in [5, 128, 259] {
            mask.insert(i);
        }
        write(259, None);
        let updated = index.snapshot().unwrap().slot_mask(Some(&mask)).unwrap();
        assert!(updated.contains(5));
        assert!(!updated.contains(259));
        assert!(pinned.projected(1));
        assert!(!index.snapshot().unwrap().projected(1));
        assert_eq!(index.slot_in(&pinned, &5u16.to_be_bytes()).unwrap(), None);
        index.remove(&5u16.to_be_bytes()).unwrap();
        let moved = index.snapshot().unwrap();
        assert_eq!(moved.field(5, 0), Some(&Value::I64(259)));
        assert_eq!(moved.field(5, 1), None);
        let swapped = moved.slot_mask(Some(&updated)).unwrap();
        assert!(!swapped.contains(5));
        assert!(swapped.contains(128));
        assert_eq!(moved.text_revision(5, 1).unwrap().1, 259);
        assert_eq!(pinned.text_revision(5, 1).unwrap().1, 5);
        assert_ne!(pinned.text_revision(259, 1), moved.text_revision(5, 1));
        assert_eq!(pinned.field(5, 0), Some(&Value::I64(5)));
        write(259, Some(Value::Bool(false)));
        assert!(index.snapshot().unwrap().projected(1));
        index.remove(&257u16.to_be_bytes()).unwrap();
        let last = index.snapshot().unwrap();
        assert_eq!(last.field(257, 0), Some(&Value::I64(258)));
        assert_eq!(last.field(5, 1), Some(&Value::Bool(false)));
        assert!(last.projected(1));
    }

    fn reference(a: &[f32], b: &[f32], metric: VectorMetric) -> f64 {
        let dot = |x: &[f32], y: &[f32]| {
            x.iter()
                .zip(y)
                .map(|(&l, &r)| f64::from(l) * f64::from(r))
                .sum::<f64>()
        };
        match metric {
            VectorMetric::Cosine => {
                let scale = dot(a, a).sqrt() * dot(b, b).sqrt();
                if scale == 0.0 {
                    1.0
                } else {
                    1.0 - (dot(a, b) / scale).clamp(-1.0, 1.0)
                }
            }
            VectorMetric::Dot => -dot(a, b),
            VectorMetric::L2 => a
                .iter()
                .zip(b)
                .map(|(&l, &r)| (f64::from(l) - f64::from(r)).powi(2))
                .sum::<f64>()
                .sqrt(),
            _ => unreachable!(),
        }
    }

    #[test]
    fn packed_heaps_match_exhaustive_f64_across_blocks_and_tails() {
        let mut seed = 891u32;
        let mut vector = |n| {
            (0..n)
                .map(|_| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    f32::from(i16::from_be_bytes(
                        seed.to_be_bytes()[..2].try_into().unwrap(),
                    )) / 8192.0
                })
                .collect::<Vec<_>>()
        };
        for dim in [7, 16, 29, 384] {
            let mut rows = (0..260).map(|_| vector(dim)).collect::<Vec<_>>();
            rows[0].fill(0.0);
            rows[128] = rows[1].clone();
            rows[129] = rows[1].clone();
            rows[129][0] += 0.000_1;
            for metric in [VectorMetric::Cosine, VectorMetric::L2, VectorMetric::Dot] {
                let index = FlatVectorIndex::new(dim, metric);
                let key = |i: usize| i.to_be_bytes();
                for (i, row) in rows.iter().enumerate() {
                    index.upsert(&key(i), row).unwrap();
                }
                let view = index.snapshot().unwrap();
                index.remove(&key(1)).unwrap();
                let queries = rows[..8]
                    .iter()
                    .map(|q| view.scorer(q).unwrap())
                    .collect::<Vec<_>>();
                let result = view
                    .batch(&queries, 17, &HashMap::new(), || Ok(()))
                    .unwrap();
                assert_eq!(result.scored, 8 * rows.len());
                for (q, hits) in rows.iter().zip(result.hits) {
                    let mut oracle = rows
                        .iter()
                        .enumerate()
                        .map(|(i, row)| (reference(q, row, metric), key(i)))
                        .collect::<Vec<_>>();
                    oracle.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
                    assert_eq!(hits.len(), 17);
                    for ((k, d), (expected, id)) in hits.iter().zip(oracle) {
                        assert_eq!(k, &id);
                        assert!((d - expected).abs() < 1e-11);
                    }
                }
            }
        }
    }
}

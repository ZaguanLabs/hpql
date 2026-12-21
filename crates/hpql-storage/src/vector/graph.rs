//! HNSW over immutable packed slots. Neighbor lists contain slot IDs only.
//! A failed or interrupted build never replaces a usable graph.
use super::{HpqlError, Scorer, VectorSnapshot, charge, poisoned};
use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrder};
use std::sync::{Arc, Mutex};

#[derive(Debug, Default)]
pub(super) struct Cache {
    graph: Mutex<Option<Arc<Graph>>>,
    building: Mutex<()>,
    built: AtomicUsize,
}

#[derive(Debug)]
struct Graph {
    layers: Vec<Vec<Vec<usize>>>,
    entry: usize,
    degree: usize,
    effort: usize,
    bytes: usize,
}

#[derive(Debug, Default)]
pub struct GraphResult {
    pub hits: Vec<(Vec<u8>, f64)>,
    pub comparisons: usize,
    pub build_comparisons: usize,
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug)]
struct Neighbor(f64, usize);
impl PartialEq for Neighbor {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Neighbor {}
impl PartialOrd for Neighbor {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Neighbor {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0).then(self.1.cmp(&other.1))
    }
}

struct Probe<'a> {
    index: &'a VectorSnapshot,
    scorer: Scorer<'a>,
    count: usize,
}

impl<'a> Probe<'a> {
    fn new(index: &'a VectorSnapshot, q: &'a [f32]) -> Result<Self, HpqlError> {
        Ok(Self {
            index,
            scorer: index.scorer(q)?,
            count: 0,
        })
    }

    fn distance(&mut self, slot: usize) -> Result<Neighbor, HpqlError> {
        charge(0, self.index.dim)?;
        self.count += 1;
        let (_, v) = self
            .index
            .get(slot)
            .expect("graph slot belongs to snapshot");
        let n = self.index.blocks[slot / super::BLOCK].norms[slot % super::BLOCK];
        Ok(Neighbor(self.scorer.score_cached(v, n)?, slot))
    }

    // Greedy descent alone can repeatedly enter the same tight cluster.
    // Probe one reproducible slot per stratum before searching the base
    // layer. During insertion, only sample already connected vertices.
    fn entry(&mut self, start: usize, len: usize, effort: usize) -> Result<usize, HpqlError> {
        let count = (effort * 4).min(512).min(len / 2);
        let mut best = self.distance(start)?;
        let mut random = 0xd1b5_4a32_d192_ed03u64 ^ len as u64;
        for i in 0..count {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let left = i * len / count;
            let width = (i + 1) * len / count - left;
            let slot = left + usize::try_from(random % width as u64).expect("bounded slot");
            best = best.min(self.distance(slot)?);
        }
        Ok(best.1)
    }

    fn layer(
        &mut self,
        graph: &Graph,
        from: usize,
        level: usize,
        ef: usize,
    ) -> Result<Vec<Neighbor>, HpqlError> {
        let mut visited = HashSet::from([from]);
        let start = self.distance(from)?;
        let mut frontier = BinaryHeap::from([Reverse(start)]);
        let mut best = BinaryHeap::from([start]);
        while let Some(Reverse(head)) = frontier.pop() {
            if best.len() == ef && best.peek().is_some_and(|last| head > *last) {
                break;
            }
            for &slot in &graph.layers[head.1][level] {
                if !visited.insert(slot) {
                    continue;
                }
                let item = self.distance(slot)?;
                if best.len() < ef || best.peek().is_some_and(|last| item < *last) {
                    frontier.push(Reverse(item));
                    best.push(item);
                    if best.len() > ef {
                        best.pop();
                    }
                }
            }
        }
        Ok(best.into_sorted_vec())
    }
}

impl Graph {
    fn build(
        index: &VectorSnapshot,
        degree: usize,
        effort: usize,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<(Self, usize), HpqlError> {
        let bytes = index.len.saturating_mul(160 + 32 * degree);
        charge(bytes, index.len)?;
        let mut graph = Self {
            layers: Vec::with_capacity(index.len),
            entry: 0,
            degree,
            effort,
            bytes,
        };
        let mut comparisons = 0;
        // Reproducible, geometrically distributed levels from a fixed PRNG.
        let mut random = 0x9e37_79b9_7f4a_7c15u64;
        for id in 0..index.len {
            if id % 32 == 0 {
                index.graph.built.store(id, AtomicOrder::Relaxed);
                check()?;
                std::thread::yield_now();
            }
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let level = (random.trailing_zeros() / degree.ilog2()).min(16) as usize;
            graph.layers.push(vec![Vec::new(); level + 1]);
            if id == 0 {
                continue;
            }
            let mut probe = Probe::new(index, index.get(id).expect("slot").1)?;
            let mut entry = graph.entry;
            let highest = graph.layers[entry].len() - 1;
            for l in (0..=highest).rev() {
                if l == 0 {
                    entry = probe.entry(entry, id, effort)?;
                }
                let neighbors =
                    probe.layer(&graph, entry, l, if l > level { 1 } else { effort })?;
                entry = neighbors[0].1;
                if l > level {
                    continue;
                }
                let m = if l == 0 { degree * 2 } else { degree };
                for Neighbor(_, other) in neighbors.into_iter().take(m) {
                    graph.layers[id][l].push(other);
                    let links = &mut graph.layers[other][l];
                    links.push(id);
                    if links.len() > m {
                        let mut reverse = Probe::new(index, index.get(other).expect("neighbor").1)?;
                        let mut worst = (0, Neighbor(f64::NEG_INFINITY, 0));
                        for (i, &slot) in links.iter().enumerate() {
                            let item = reverse.distance(slot)?;
                            if item > worst.1 {
                                worst = (i, item);
                            }
                        }
                        links.swap_remove(worst.0);
                        comparisons += reverse.count;
                    }
                }
            }
            if level > highest {
                graph.entry = id;
            }
            comparisons += probe.count;
        }
        // A nearest-only prune can leave a whole cluster unreachable
        // once its internal degree exceeds M. Reserve two base-layer
        // neighbors for a deterministic, bidirectional spanning cycle.
        // Shuffle independently of slot order to bridge clustered imports.
        let mut cycle: Vec<usize> = (0..index.len).collect();
        for i in (1..cycle.len()).rev() {
            if i.is_multiple_of(1024) {
                check()?;
            }
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let j = usize::try_from(random % (i as u64 + 1)).expect("bounded slot");
            cycle.swap(i, j);
        }
        for (i, &id) in cycle.iter().enumerate() {
            if i.is_multiple_of(1024) {
                check()?;
            }
            let links = &mut graph.layers[id][0];
            let prev = cycle[(i + cycle.len() - 1) % cycle.len()];
            let next = cycle[(i + 1) % cycle.len()];
            links.retain(|&slot| slot != prev && slot != next);
            links.truncate(degree * 2 - 2);
            if prev != id {
                links.push(prev);
            }
            if next != prev {
                links.push(next);
            }
        }
        check()?;
        Ok((graph, comparisons))
    }
}

impl VectorSnapshot {
    /// Report resident graph bytes and progress, without waiting for a builder.
    pub fn graph_status(&self) -> Result<(usize, Option<usize>), HpqlError> {
        let bytes = self
            .graph
            .graph
            .lock()
            .map_err(poisoned)?
            .as_ref()
            .map_or(0, |g| g.bytes);
        let building = self.graph.building.try_lock().is_err();
        Ok((
            bytes,
            building.then(|| self.graph.built.load(AtomicOrder::Relaxed)),
        ))
    }

    /// Keep a ready graph pinned for automatic planning. A concurrent change
    /// of build parameters must never start a cold build on the auto path.
    pub fn with_ready_graph(&self, degree: usize, effort: usize) -> Option<Self> {
        let graph = self.graph.graph.lock().ok()?.clone()?;
        if graph.degree != degree || graph.effort != effort {
            return None;
        }
        Some(Self {
            graph: Arc::new(Cache {
                graph: Mutex::new(Some(graph)),
                ..Cache::default()
            }),
            ..self.clone()
        })
    }

    /// Search an immutable HNSW generation. A fresh generation is built on
    /// demand. Only one builder per snapshot runs at a time.
    pub fn approximate(
        &self,
        query: &[f32],
        k: usize,
        ef: usize,
        degree: usize,
        build_effort: usize,
        check: impl Fn() -> Result<(), HpqlError>,
    ) -> Result<GraphResult, HpqlError> {
        let mut probe = Probe::new(self, query)?;
        if !(2..=48).contains(&degree)
            || !(degree..=512).contains(&build_effort)
            || !(k..=4096).contains(&ef)
        {
            return Err(HpqlError::ResourceLimit(
                "invalid HNSW degree or effort".into(),
            ));
        }
        let mut out = GraphResult::default();
        if self.is_empty() || k == 0 {
            return Ok(out);
        }
        charge((ef + build_effort) * degree * 192, 1)?;
        let existing = self.graph.graph.lock().map_err(poisoned)?.clone();
        let graph =
            if let Some(g) = existing.filter(|g| g.degree == degree && g.effort == build_effort) {
                g
            } else {
                let _builder = self
                    .graph
                    .building
                    .try_lock()
                    .map_err(|_| HpqlError::ResourceLimit("HNSW build in progress".into()))?;
                let (g, n) = Graph::build(self, degree, build_effort, &check)?;
                out.build_comparisons = n;
                let g = Arc::new(g);
                *self.graph.graph.lock().map_err(poisoned)? = Some(Arc::clone(&g));
                g
            };
        let mut entry = graph.entry;
        for layer in (1..graph.layers[entry].len()).rev() {
            check()?;
            entry = probe.layer(&graph, entry, layer, ef.min(16))?[0].1;
        }
        entry = probe.entry(entry, self.len, ef)?;
        let shortlist = probe.layer(&graph, entry, 0, ef)?;
        let mut hits = Vec::new();
        for Neighbor(_, slot) in shortlist {
            let key = self.get(slot).expect("finalist").0;
            charge(key.len() + 32, 1)?;
            hits.push((key.to_vec(), probe.distance(slot)?.0));
        }
        hits.sort_unstable_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        hits.truncate(k);
        out.hits = hits;
        out.comparisons = probe.count;
        out.bytes = graph.bytes;
        Ok(out)
    }
}

impl Cache {
    pub(super) fn cached(&self) -> bool {
        self.graph.lock().map_or(true, |g| g.is_some())
    }
}

#![forbid(unsafe_code)]

//! Pure-Rust native vector similarity index (`Cosine`, `L2`, `Dot`).

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::sync::RwLock;

use hpql_core::{HpqlError, VectorMetric};

use crate::VectorIndex;

/// Pure-Rust in-memory vector index supporting `Cosine`, `L2`, and `Dot` metrics.
#[derive(Debug)]
pub struct FlatVectorIndex {
    dim: usize,
    metric: VectorMetric,
    vectors: RwLock<HashMap<Vec<u8>, Vec<f32>>>,
}

struct HeapEntry<'a> {
    dist: f64,
    key: &'a [u8],
}

impl PartialEq for HeapEntry<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.dist.to_bits() == other.dist.to_bits() && self.key == other.key
    }
}

impl Eq for HeapEntry<'_> {}

impl PartialOrd for HeapEntry<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapEntry<'_> {
    // Max-heap by (distance, key) so peek() holds the worst item in the top-K set.
    fn cmp(&self, other: &Self) -> Ordering {
        self.dist
            .total_cmp(&other.dist)
            .then_with(|| self.key.cmp(other.key))
    }
}

fn validate_finite(vector: &[f32], dim: usize) -> Result<(), HpqlError> {
    if dim == 0 {
        return Err(HpqlError::Storage(
            "vector dimension must be > 0".to_owned(),
        ));
    }
    if vector.len() != dim {
        return Err(HpqlError::TypeMismatch {
            expected: format!("vec<f32, {dim}>"),
            actual: format!("vec<f32, {}>", vector.len()),
        });
    }
    if vector.iter().any(|x| !x.is_finite()) {
        return Err(HpqlError::TypeMismatch {
            expected: format!("finite vec<f32, {dim}>"),
            actual: "vector contains NaN or Infinity".to_owned(),
        });
    }
    Ok(())
}

impl FlatVectorIndex {
    /// Creates a new vector index with fixed dimension `dim` and distance `metric`.
    #[must_use]
    pub fn new(dim: usize, metric: VectorMetric) -> Self {
        Self {
            dim,
            metric,
            vectors: RwLock::new(HashMap::new()),
        }
    }

    /// Returns the number of vectors currently indexed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.vectors.read().map_or(0, |guard| guard.len())
    }

    /// Returns `true` if no vectors are indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Computes exact metric distance between two vectors after finite validation.
    pub fn score_pair(&self, a: &[f32], b: &[f32]) -> Result<f32, HpqlError> {
        validate_finite(a, self.dim)?;
        validate_finite(b, self.dim)?;
        let d = self.distance(a, b);
        if !d.is_finite() {
            return Err(HpqlError::Storage("non-finite vector distance".to_owned()));
        }
        #[allow(clippy::cast_possible_truncation)]
        Ok(d as f32)
    }

    /// Searches the committed index with an in-transaction delta overlay (`None` = deleted,
    /// `Some(vec)` = inserted/updated) without scanning the table or rebuilding the index.
    pub fn search_with_deltas(
        &self,
        query: &[f32],
        limit: usize,
        deltas: &HashMap<&[u8], Option<&[f32]>>,
    ) -> Result<Vec<(Vec<u8>, f32)>, HpqlError> {
        validate_finite(query, self.dim)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let guard = self
            .vectors
            .read()
            .map_err(|_| HpqlError::Storage("vector index lock poisoned".to_owned()))?;

        let total = guard.len().saturating_add(deltas.len());
        let cap = limit.min(total);
        hpql_core::budget::charge(
            cap.saturating_mul(32),
            total.saturating_mul(self.dim.max(1)),
        )?;

        let mut heap: BinaryHeap<HeapEntry<'_>> = BinaryHeap::with_capacity(cap);
        for (k, v) in &*guard {
            if deltas.contains_key(k.as_slice()) || v.iter().any(|x| !x.is_finite()) {
                continue;
            }
            let dist = self.distance(query, v);
            if !dist.is_finite() {
                continue;
            }
            push_top_k(&mut heap, limit, HeapEntry { dist, key: k });
        }
        for (&k, opt_v) in deltas {
            let Some(v) = opt_v else {
                continue;
            };
            if v.len() != self.dim || v.iter().any(|x| !x.is_finite()) {
                continue;
            }
            let dist = self.distance(query, v);
            if !dist.is_finite() {
                continue;
            }
            push_top_k(&mut heap, limit, HeapEntry { dist, key: k });
        }

        let mut out: Vec<(Vec<u8>, f64)> = Vec::with_capacity(heap.len());
        for entry in heap {
            hpql_core::budget::charge(entry.key.len(), 1)?;
            out.push((entry.key.to_vec(), entry.dist));
        }
        out.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        #[allow(clippy::cast_possible_truncation)]
        Ok(out.into_iter().map(|(k, d)| (k, d as f32)).collect())
    }

    fn distance(&self, a: &[f32], b: &[f32]) -> f64 {
        match self.metric {
            VectorMetric::Cosine => {
                let mut dot = 0.0_f64;
                let mut na = 0.0_f64;
                let mut nb = 0.0_f64;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    let xf = f64::from(x);
                    let yf = f64::from(y);
                    dot += xf * yf;
                    na += xf * xf;
                    nb += yf * yf;
                }
                let denom = na.sqrt() * nb.sqrt();
                if denom == 0.0 || !denom.is_finite() {
                    1.0
                } else {
                    1.0 - (dot / denom)
                }
            }
            VectorMetric::L2 => a
                .iter()
                .zip(b.iter())
                .map(|(&x, &y)| {
                    let d = f64::from(x) - f64::from(y);
                    d * d
                })
                .sum::<f64>()
                .sqrt(),
            VectorMetric::Dot => -a
                .iter()
                .zip(b.iter())
                .map(|(&x, &y)| f64::from(x) * f64::from(y))
                .sum::<f64>(),
            _ => f64::INFINITY,
        }
    }
}

fn push_top_k<'a>(heap: &mut BinaryHeap<HeapEntry<'a>>, limit: usize, entry: HeapEntry<'a>) {
    if heap.len() < limit {
        heap.push(entry);
    } else if let Some(worst) = heap.peek()
        && entry < *worst
    {
        let _ = heap.pop();
        heap.push(entry);
    }
}

impl VectorIndex for FlatVectorIndex {
    fn upsert(&self, key: &[u8], vector: &[f32]) -> Result<(), HpqlError> {
        validate_finite(vector, self.dim)?;
        let mut guard = self
            .vectors
            .write()
            .map_err(|_| HpqlError::Storage("vector index lock poisoned".to_owned()))?;
        guard.insert(key.to_vec(), vector.to_vec());
        Ok(())
    }

    fn remove(&self, key: &[u8]) -> Result<(), HpqlError> {
        let mut guard = self
            .vectors
            .write()
            .map_err(|_| HpqlError::Storage("vector index lock poisoned".to_owned()))?;
        guard.remove(key);
        Ok(())
    }

    fn search(&self, query: &[f32], limit: usize) -> Result<Vec<(Vec<u8>, f32)>, HpqlError> {
        self.search_with_deltas(query, limit, &HashMap::new())
    }
}

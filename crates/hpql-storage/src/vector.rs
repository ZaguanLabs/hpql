#![forbid(unsafe_code)]

//! Pure-Rust native vector similarity index (`Cosine`, `L2`, `Dot`).

use std::collections::HashMap;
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

    fn distance(&self, a: &[f32], b: &[f32]) -> f32 {
        match self.metric {
            VectorMetric::Cosine => {
                let mut dot = 0.0_f32;
                let mut na = 0.0_f32;
                let mut nb = 0.0_f32;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    dot += x * y;
                    na += x * x;
                    nb += y * y;
                }
                let denom = na.sqrt() * nb.sqrt();
                if denom == 0.0 {
                    1.0
                } else {
                    1.0 - (dot / denom)
                }
            }
            VectorMetric::L2 => a
                .iter()
                .zip(b.iter())
                .map(|(&x, &y)| {
                    let d = x - y;
                    d * d
                })
                .sum::<f32>()
                .sqrt(),
            VectorMetric::Dot => -a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum::<f32>(),
            _ => f32::INFINITY,
        }
    }
}

impl VectorIndex for FlatVectorIndex {
    fn upsert(&self, key: &[u8], vector: &[f32]) -> Result<(), HpqlError> {
        if vector.len() != self.dim {
            return Err(HpqlError::TypeMismatch {
                expected: format!("vec<f32, {}>", self.dim),
                actual: format!("vec<f32, {}>", vector.len()),
            });
        }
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
        if query.len() != self.dim {
            return Err(HpqlError::TypeMismatch {
                expected: format!("vec<f32, {}>", self.dim),
                actual: format!("vec<f32, {}>", query.len()),
            });
        }
        let guard = self
            .vectors
            .read()
            .map_err(|_| HpqlError::Storage("vector index lock poisoned".to_owned()))?;

        hpql_core::budget::charge(
            guard.len().saturating_mul(32),
            guard.len().saturating_mul(self.dim.max(1)),
        )?;
        let mut scored = Vec::with_capacity(guard.len());
        for (k, v) in &*guard {
            hpql_core::budget::charge(k.len(), 1)?;
            scored.push((k.clone(), self.distance(query, v)));
        }
        scored.sort_by(|a, b| a.1.total_cmp(&b.1));
        scored.truncate(limit);
        Ok(scored)
    }
}

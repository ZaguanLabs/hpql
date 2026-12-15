#![forbid(unsafe_code)]

//! Swappable storage and vector index traits for `hpql`.
//!
//! MVP backends use proven pure-Rust libraries (`redb` + encrypted page backend + HNSW)
//! behind clean traits so custom storage engines can be swapped in later without changing
//! the language, wire protocol, or clients.

use hpql_core::HpqlError;

/// Key-value storage engine abstraction supporting ordered scans and ACID writes.
pub trait StorageEngine: Send + Sync {
    /// Fetches a single value by key from a named logical table.
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError>;

    /// Inserts or replaces a key-value pair in a named logical table.
    fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), HpqlError>;

    /// Deletes a key from a named logical table, returning whether a key existed.
    fn delete(&self, table: &str, key: &[u8]) -> Result<bool, HpqlError>;
}

/// Native approximate nearest-neighbor vector index abstraction.
pub trait VectorIndex: Send + Sync {
    /// Inserts or updates a vector associated with a row identifier.
    fn upsert(&self, row_id: u64, vector: &[f32]) -> Result<(), HpqlError>;

    /// Removes a vector by row identifier.
    fn remove(&self, row_id: u64) -> Result<(), HpqlError>;

    /// Returns up to `limit` `(row_id, distance)` pairs nearest to `query`.
    fn search(&self, query: &[f32], limit: usize) -> Result<Vec<(u64, f32)>, HpqlError>;
}

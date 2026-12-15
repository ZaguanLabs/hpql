#![forbid(unsafe_code)]

//! Swappable storage and vector index traits for `hpql`.
//!
//! MVP backends use proven pure-Rust libraries (`redb` + encrypted page backend + pure-Rust
//! vector index) behind clean traits so custom storage engines can be swapped in later without
//! changing the language, wire protocol, or clients.

pub mod encrypted;
pub mod redb_backend;
pub mod vector;

use hpql_core::HpqlError;

pub use encrypted::EncryptedFileBackend;
pub use redb_backend::RedbStorage;
pub use vector::FlatVectorIndex;

/// Ordered list of raw key-value byte pairs returned by range/prefix scans.
pub type KvPairs = Vec<(Vec<u8>, Vec<u8>)>;

/// Single mutation inside an atomic [`StorageEngine::apply_batch`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOp {
    Put {
        table: String,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        table: String,
        key: Vec<u8>,
    },
}

/// Key-value storage engine abstraction supporting ordered scans and atomic batches.
pub trait StorageEngine: Send + Sync {
    /// Fetches a single value by key from a named logical table.
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError>;

    /// Fetches multiple values by key from `table` in a single read transaction.
    fn get_many(&self, table: &str, keys: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, HpqlError> {
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(v) = self.get(table, k)? {
                out.push(v);
            }
        }
        Ok(out)
    }

    /// Inserts or replaces a key-value pair in a named logical table.
    fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), HpqlError>;

    /// Deletes a key from a named logical table, returning whether a key existed.
    fn delete(&self, table: &str, key: &[u8]) -> Result<bool, HpqlError>;

    /// Scans all key-value pairs whose key starts with `prefix`, in lexicographic order.
    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError>;

    /// Scans `index_table` for entries starting with `prefix` (stopping early after `limit`
    /// matched rows if specified) and fetches the corresponding row payloads from `data_table`
    /// in a single consistent read transaction.
    fn scan_index_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefix: &[u8],
        limit: Option<usize>,
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        let entries = self.scan_prefix(index_table, prefix)?;
        let cap = limit.map_or(entries.len(), |l| l.min(entries.len()));
        let mut rows = Vec::with_capacity(cap);
        for (_, pk_bytes) in entries {
            if let Some(lim) = limit
                && rows.len() >= lim
            {
                break;
            }
            if let Some(raw) = self.get(data_table, &pk_bytes)? {
                rows.push(raw);
            }
        }
        Ok(rows)
    }

    /// Scans `index_table` for multiple prefixes (e.g., `WHERE col IN (...)` or composite
    /// `(repo_id = ?, sha IN (...))`) and fetches the matching row payloads from `data_table`
    /// in a single consistent read transaction.
    fn scan_index_multi_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefixes: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        let mut out = Vec::new();
        for prefix in prefixes {
            out.extend(self.scan_index_lookup(index_table, data_table, prefix, None)?);
        }
        Ok(out)
    }

    /// Scans all key-value pairs in a logical table, in lexicographic order.
    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError>;

    /// Scans a `[offset .. offset + limit)` window of key-value pairs in lexicographic key order,
    /// avoiding value allocation/copying for skipped leading entries.
    fn scan_window(
        &self,
        table: &str,
        offset: usize,
        limit: usize,
    ) -> Result<KvPairs, HpqlError> {
        let all = self.scan_all(table)?;
        Ok(all.into_iter().skip(offset).take(limit).collect())
    }

    /// Atomically applies a batch of puts and deletes across one or more logical tables.
    fn apply_batch(&self, ops: &[BatchOp]) -> Result<(), HpqlError>;
}

/// Native approximate nearest-neighbor vector index abstraction.
pub trait VectorIndex: Send + Sync {
    /// Inserts or updates a vector associated with a primary key.
    fn upsert(&self, key: &[u8], vector: &[f32]) -> Result<(), HpqlError>;

    /// Removes a vector by primary key.
    fn remove(&self, key: &[u8]) -> Result<(), HpqlError>;

    /// Returns up to `limit` `(primary_key, distance)` pairs nearest to `query`.
    fn search(&self, query: &[f32], limit: usize) -> Result<Vec<(Vec<u8>, f32)>, HpqlError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpql_core::VectorMetric;
    use hpql_crypto::MasterKey;

    #[test]
    fn encrypted_redb_persists_across_reopen_and_hides_plaintext() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("giggin.hpqldb");
        let key = MasterKey::generate();

        let secret_payload = b"super-secret-giggin-finance-record-12345";
        {
            let store = RedbStorage::open_encrypted(&db_path, &key)?;
            store.apply_batch(&[
                BatchOp::Put {
                    table: "users".to_owned(),
                    key: b"user:1".to_vec(),
                    value: secret_payload.to_vec(),
                },
                BatchOp::Put {
                    table: "users".to_owned(),
                    key: b"user:2".to_vec(),
                    value: b"alice".to_vec(),
                },
            ])?;
        }

        // Verify plaintext never appears anywhere in the encrypted file on disk.
        let raw_disk = std::fs::read(&db_path)?;
        assert!(
            !raw_disk
                .windows(secret_payload.len())
                .any(|w| w == secret_payload),
            "plaintext leaked to disk!"
        );

        // Reopen with the same master key and verify data + prefix scan.
        let reopened = RedbStorage::open_encrypted(&db_path, &key)?;
        assert_eq!(
            reopened.get("users", b"user:1")?,
            Some(secret_payload.to_vec())
        );
        let rows = reopened.scan_prefix("users", b"user:")?;
        assert_eq!(rows.len(), 2);

        // Reopen with a different key must fail authentication.
        let wrong_key = MasterKey::generate();
        assert!(RedbStorage::open_encrypted(&db_path, &wrong_key).is_err());
        Ok(())
    }

    #[test]
    fn vector_index_cosine_search() -> Result<(), HpqlError> {
        let idx = FlatVectorIndex::new(3, VectorMetric::Cosine);
        idx.upsert(b"p1", &[1.0, 0.0, 0.0])?;
        idx.upsert(b"p2", &[0.0, 1.0, 0.0])?;
        idx.upsert(b"p3", &[0.9, 0.1, 0.0])?;

        let hits = idx.search(&[1.0, 0.0, 0.0], 2)?;
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].0, b"p1");
        assert_eq!(hits[1].0, b"p3");
        Ok(())
    }
}

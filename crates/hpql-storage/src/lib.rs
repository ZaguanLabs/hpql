#![forbid(unsafe_code)]

//! Swappable storage and vector index traits for `hpql`.
//!
//! MVP backends use proven pure-Rust libraries (`redb` + encrypted page backend + pure-Rust
//! vector index) behind clean traits so custom storage engines can be swapped in later without
//! changing the language, wire protocol, or clients.

mod disk;
pub use disk::DiskReserve;
pub mod encrypted;
pub mod multi_db;
pub mod redb_backend;
mod transaction;
pub mod vector;

pub use transaction::Transaction;

use hpql_core::HpqlError;

pub use encrypted::{EncryptedFileBackend, ReplacementGuard};
pub use multi_db::{
    DATABASES_DIR, LEGACY_DB_FILE, MultiDbStorage, SYSTEM_DB_FILE, storage_table_db,
};
pub use redb_backend::RedbStorage;
pub use vector::FlatVectorIndex;

/// Ordered list of raw key-value byte pairs returned by range/prefix scans.
pub type KvPairs = Vec<(Vec<u8>, Vec<u8>)>;
pub type Visitor<'a> = dyn FnMut(&[u8], &[u8]) -> Result<(), HpqlError> + 'a;

/// The visitor receives the primary key and borrowed row. Return false to stop.
pub type RowVisitor<'a> = dyn FnMut(&[u8], &[u8]) -> Result<bool, HpqlError> + 'a;

/// A full primary traversal or an equality prefix on a secondary index.
#[derive(Debug, Clone, Copy)]
pub struct RowScan<'a> {
    pub data: &'a str,
    pub index: Option<(&'a str, &'a [u8])>,
    pub reverse: bool,
}

impl RowScan<'_> {
    fn materialized(
        self,
        view: &(impl ReadView + ?Sized),
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let (table, prefix) = self.index.unwrap_or((self.data, &[]));
        let mut entries = view.scan_prefix(table, prefix)?;
        if self.reverse {
            entries.reverse();
        }
        for (key, value) in entries {
            if self.index.is_some() {
                if let Some(raw) = view.get(self.data, &value)?
                    && !visitor(&value, &raw)?
                {
                    break;
                }
            } else if !visitor(&key, &value)? {
                break;
            }
        }
        Ok(())
    }
}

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

/// Ordered reads from live storage, a pinned snapshot or a transaction.
pub trait ReadView: Send + Sync {
    /// Fetches a single value by key from a named logical table.
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError>;

    /// Compare a snapshot value without copying its payload when supported.
    fn matches_value(
        &self,
        table: &str,
        key: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        Ok(self.get(table, key)?.as_deref() == expected)
    }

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

    /// Scans all key-value pairs whose key starts with `prefix`, in lexicographic order.
    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError>;

    /// Optional planner estimate. Read at most `cap` index entries without
    /// fetching data rows. Never use estimates to exclude a result.
    fn estimate_prefix(
        &self,
        _table: &str,
        _prefix: &[u8],
        _cap: usize,
    ) -> Result<Option<usize>, HpqlError> {
        Ok(None)
    }

    /// Stop as soon as the visitor has enough matching rows. The secondary
    /// index and data rows must come from the same snapshot.
    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        scan.materialized(self, visitor)
    }

    /// Physical row count. The caller must handle TTL and logical filters.
    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        let mut count = 0;
        self.visit(table, &mut |_, _| {
            count += 1;
            Ok(())
        })?;
        Ok(count)
    }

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
        let mut seen = std::collections::HashSet::new();
        for prefix in prefixes {
            for (_, pk) in self.scan_prefix(index_table, prefix)? {
                if seen.insert(pk.clone())
                    && let Some(raw) = self.get(data_table, &pk)?
                {
                    out.push(raw);
                }
            }
        }
        Ok(out)
    }

    /// Scans all key-value pairs in a logical table, in lexicographic order.
    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError>;

    /// Visit a prefix in key order without retaining a second validation copy.
    fn visit_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        visitor: &mut Visitor<'_>,
    ) -> Result<(), HpqlError> {
        for (key, value) in self.scan_prefix(table, prefix)? {
            visitor(&key, &value)?;
        }
        Ok(())
    }

    /// Visit rows in key order. Disk snapshots override this to borrow one row at a time.
    fn visit(&self, table: &str, visitor: &mut Visitor<'_>) -> Result<(), HpqlError> {
        for (key, value) in self.scan_all(table)? {
            visitor(&key, &value)?;
        }
        Ok(())
    }

    /// Scans a `[offset .. offset + limit)` window of key-value pairs in lexicographic key order,
    /// avoiding value allocation/copying for skipped leading entries.
    fn scan_window(&self, table: &str, offset: usize, limit: usize) -> Result<KvPairs, HpqlError> {
        let all = self.scan_all(table)?;
        Ok(all.into_iter().skip(offset).take(limit).collect())
    }

    #[doc(hidden)]
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
}

/// Key-value storage engine supporting ordered reads and atomic writes.
pub trait StorageEngine: ReadView {
    /// False if a background writer failed or exited unexpectedly.
    fn writer_healthy(&self) -> bool {
        true
    }

    /// Returns `true` when logical databases live in separate isolated storage files.
    fn is_multi_db(&self) -> bool {
        false
    }

    /// Returns `(database_name, reason)` for any database currently quarantined/degraded.
    fn degraded_databases(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// Ensures physical storage exists for logical database `db`.
    fn create_database(&self, db: &str) -> Result<(), HpqlError> {
        let _ = db;
        Ok(())
    }

    /// Closes and removes physical storage for logical database `db`.
    fn drop_database(&self, db: &str) -> Result<(), HpqlError> {
        let _ = db;
        Ok(())
    }

    /// Pins the committed state used for the lifetime of a transaction.
    fn begin_transaction(&self) -> Result<Transaction, HpqlError>;

    /// Pins the committed state for a transaction scoped to logical database `db`.
    fn begin_db_transaction(&self, db: &str) -> Result<Transaction, HpqlError> {
        let _ = db;
        self.begin_transaction()
    }

    /// Validates the read set and publishes all changes in the same writer transaction.
    fn commit(&self, tx: Transaction) -> Result<(), HpqlError>;

    /// Inserts or replaces a key-value pair in a named logical table.
    fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), HpqlError>;

    /// Deletes a key from a named logical table, returning whether a key existed.
    fn delete(&self, table: &str, key: &[u8]) -> Result<bool, HpqlError>;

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
    fn encrypted_redb_persists_across_reopen_and_hides_plaintext()
    -> Result<(), Box<dyn std::error::Error>> {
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
        drop(reopened);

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

        // Reject NaN/Inf on ingest and query, and handle huge f32 norms without overflow.
        assert!(idx.upsert(b"nan", &[f32::NAN, 0.0, 0.0]).is_err());
        assert!(idx.upsert(b"inf", &[f32::INFINITY, 0.0, 0.0]).is_err());
        assert!(idx.search(&[f32::NAN, 0.0, 0.0], 2).is_err());
        idx.upsert(b"huge", &[1e25, 0.0, 0.0])?;
        let huge_hits = idx.search(&[1e25, 0.0, 0.0], 1)?;
        assert_eq!(huge_hits.len(), 1);
        assert!(huge_hits[0].1.is_finite());
        assert!(idx.search(&[1.0, 0.0, 0.0], 0)?.is_empty());
        Ok(())
    }

    #[test]
    fn transaction_stage_is_atomic_on_budget_failure() -> Result<(), HpqlError> {
        use hpql_core::budget::QueryLimits;
        let store = RedbStorage::in_memory()?;
        let limits = QueryLimits::new(1024 * 1024, 512, 100_000);
        let mut tx = store.begin_transaction()?;
        let (_budget, res) = limits.start().run(|| {
            tx.stage(vec![
                BatchOp::Put {
                    table: "t".into(),
                    key: b"k1".to_vec(),
                    value: vec![1u8; 64],
                },
                BatchOp::Put {
                    table: "t".into(),
                    key: b"k2".to_vec(),
                    value: vec![2u8; 4096],
                },
            ])
        });
        assert!(matches!(res, Err(HpqlError::ResourceLimit(_))));
        assert!(!tx.has_writes(), "partial write leaked on failed stage()");
        Ok(())
    }
}

#[cfg(test)]
mod recovery_tests;

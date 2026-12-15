#![forbid(unsafe_code)]

//! `redb`-backed implementation of [`StorageEngine`] supporting both
//! encrypted on-disk persistence and in-memory testing.

use std::path::Path;

use hpql_core::HpqlError;
use hpql_crypto::MasterKey;
use redb::{Database, TableDefinition, backends::InMemoryBackend};

use crate::{BatchOp, KvPairs, StorageEngine, encrypted::EncryptedFileBackend};

/// `redb`-backed ACID storage engine.
pub struct RedbStorage {
    db: Database,
}

impl std::fmt::Debug for RedbStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbStorage").finish_non_exhaustive()
    }
}

impl RedbStorage {
    /// Opens or creates an **encrypted-at-rest** `redb` database at `path` with a bounded cache.
    pub fn open_encrypted_with_cache(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        cache_bytes: usize,
    ) -> Result<Self, HpqlError> {
        let backend = EncryptedFileBackend::open(path, master_key)
            .map_err(|e| HpqlError::Storage(format!("failed to open encrypted backend: {e}")))?;
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .create_with_backend(backend)
            .map_err(|e| HpqlError::Storage(format!("failed to open encrypted database: {e}")))?;
        Ok(Self { db })
    }

    /// Opens or creates an **encrypted-at-rest** `redb` database at `path` (default 64 MiB cache).
    pub fn open_encrypted(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
    ) -> Result<Self, HpqlError> {
        Self::open_encrypted_with_cache(path, master_key, 64 * 1024 * 1024)
    }

    /// Creates an ephemeral in-memory `redb` database (ideal for unit/integration tests).
    pub fn in_memory() -> Result<Self, HpqlError> {
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(|e| HpqlError::Storage(format!("failed to create in-memory database: {e}")))?;
        Ok(Self { db })
    }
}

impl StorageEngine for RedbStorage {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError> {
        let read_tx = self
            .db
            .begin_read()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match read_tx.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let value = tbl
            .get(key)
            .map_err(|e| HpqlError::Storage(e.to_string()))?
            .map(|guard| guard.value().to_vec());
        Ok(value)
    }

    fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), HpqlError> {
        let write_tx = self
            .db
            .begin_write()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        {
            let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
            let mut tbl = write_tx
                .open_table(def)
                .map_err(|e| HpqlError::Storage(e.to_string()))?;
            tbl.insert(key, value)
                .map_err(|e| HpqlError::Storage(e.to_string()))?;
        }
        write_tx
            .commit()
            .map_err(|e| HpqlError::Storage(e.to_string()))
    }

    fn delete(&self, table: &str, key: &[u8]) -> Result<bool, HpqlError> {
        let write_tx = self
            .db
            .begin_write()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        let existed = {
            let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
            let mut tbl = write_tx
                .open_table(def)
                .map_err(|e| HpqlError::Storage(e.to_string()))?;
            tbl.remove(key)
                .map_err(|e| HpqlError::Storage(e.to_string()))?
                .is_some()
        };
        write_tx
            .commit()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        Ok(existed)
    }

    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError> {
        let read_tx = self
            .db
            .begin_read()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match read_tx.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };

        let mut results = Vec::new();
        let iter = tbl
            .range(prefix..)
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        for entry in iter {
            let (k, v) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            let k_bytes = k.value();
            if !k_bytes.starts_with(prefix) {
                break;
            }
            results.push((k_bytes.to_vec(), v.value().to_vec()));
        }
        Ok(results)
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.scan_prefix(table, &[])
    }

    fn apply_batch(&self, ops: &[BatchOp]) -> Result<(), HpqlError> {
        if ops.is_empty() {
            return Ok(());
        }
        let write_tx = self
            .db
            .begin_write()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        for op in ops {
            match op {
                BatchOp::Put { table, key, value } => {
                    let def: TableDefinition<'_, &[u8], &[u8]> =
                        TableDefinition::new(table.as_str());
                    let mut tbl = write_tx
                        .open_table(def)
                        .map_err(|e| HpqlError::Storage(e.to_string()))?;
                    tbl.insert(key.as_slice(), value.as_slice())
                        .map_err(|e| HpqlError::Storage(e.to_string()))?;
                }
                BatchOp::Delete { table, key } => {
                    let def: TableDefinition<'_, &[u8], &[u8]> =
                        TableDefinition::new(table.as_str());
                    let mut tbl = write_tx
                        .open_table(def)
                        .map_err(|e| HpqlError::Storage(e.to_string()))?;
                    tbl.remove(key.as_slice())
                        .map_err(|e| HpqlError::Storage(e.to_string()))?;
                }
            }
        }
        write_tx
            .commit()
            .map_err(|e| HpqlError::Storage(e.to_string()))
    }
}

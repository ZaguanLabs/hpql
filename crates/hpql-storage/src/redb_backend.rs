#![forbid(unsafe_code)]

//! `redb`-backed implementation of [`StorageEngine`] supporting encrypted on-disk
//! persistence, in-memory testing, and **group-commit write batching**.
//!
//! Concurrent writers enqueue batches to a single dedicated commit thread that drains
//! all pending batches into one `redb::WriteTransaction` and a single `fsync`, drastically
//! reducing encrypted page write amplification while preserving full ACID durability.

use std::path::Path;
use std::sync::{Arc, mpsc};
use std::thread;

use hpql_core::HpqlError;
use hpql_crypto::MasterKey;
use redb::{Database, ReadableTable, TableDefinition, backends::InMemoryBackend};

use crate::{BatchOp, KvPairs, StorageEngine, encrypted::EncryptedFileBackend};

const MAX_GROUP_COMMIT_BATCH: usize = 64;

struct CommitRequest {
    ops: Vec<BatchOp>,
    reply: mpsc::SyncSender<Result<(), HpqlError>>,
}

/// `redb`-backed ACID storage engine with group-commit write batching.
pub struct RedbStorage {
    db: Arc<Database>,
    writer_tx: Option<mpsc::Sender<CommitRequest>>,
    writer_handle: Option<thread::JoinHandle<()>>,
}

impl Drop for RedbStorage {
    fn drop(&mut self) {
        // Signal the group-commit worker to exit and join it BEFORE `self.db` drops,
        // ensuring `redb::Database::drop` marks the database header cleanly closed
        // and avoids expensive crash-recovery scans on the next open.
        let _ = self.writer_tx.take();
        if let Some(handle) = self.writer_handle.take() {
            let _ = handle.join();
        }
    }
}

impl std::fmt::Debug for RedbStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbStorage").finish_non_exhaustive()
    }
}

impl RedbStorage {
    fn from_database(db: Database) -> Self {
        let db = Arc::new(db);
        let (writer_tx, writer_rx) = mpsc::channel::<CommitRequest>();
        let writer_db = Arc::clone(&db);

        let writer_handle = thread::Builder::new()
            .name("hpql-group-commit".to_owned())
            .spawn(move || group_commit_loop(&writer_db, &writer_rx))
            .ok();

        Self {
            db,
            writer_tx: Some(writer_tx),
            writer_handle,
        }
    }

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
        Ok(Self::from_database(db))
    }

    /// Opens or creates an **encrypted-at-rest** `redb` database at `path` (default 64 MiB cache).
    pub fn open_encrypted(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
    ) -> Result<Self, HpqlError> {
        Self::open_encrypted_with_cache(path, master_key, 64 * 1024 * 1024)
    }

    /// Compacts an encrypted `redb` database file in place, reclaiming `CoW` B-tree slack pages
    /// and shrinking the underlying encrypted file via `set_len`.
    ///
    /// Must be called offline (not concurrently with another open handle on `path`).
    pub fn compact_encrypted(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
    ) -> Result<bool, HpqlError> {
        let backend = EncryptedFileBackend::open(path, master_key)
            .map_err(|e| HpqlError::Storage(format!("failed to open encrypted backend: {e}")))?;
        let mut db = Database::builder()
            .set_cache_size(64 * 1024 * 1024)
            .create_with_backend(backend)
            .map_err(|e| HpqlError::Storage(format!("failed to open encrypted database: {e}")))?;
        let mut compacted_any = false;
        // `redb::Database::compact` may take up to two passes to reclaim freed CoW regions.
        for _ in 0..2 {
            let did_work = db
                .compact()
                .map_err(|e| HpqlError::Storage(format!("compaction failed: {e}")))?;
            if did_work {
                compacted_any = true;
            } else {
                break;
            }
        }
        Ok(compacted_any)
    }

    /// Creates an ephemeral in-memory `redb` database (ideal for unit/integration tests).
    pub fn in_memory() -> Result<Self, HpqlError> {
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(|e| HpqlError::Storage(format!("failed to create in-memory database: {e}")))?;
        Ok(Self::from_database(db))
    }
}

fn group_commit_loop(db: &Database, rx: &mpsc::Receiver<CommitRequest>) {
    let mut group: Vec<CommitRequest> = Vec::with_capacity(MAX_GROUP_COMMIT_BATCH);

    while let Ok(first) = rx.recv() {
        group.clear();
        group.push(first);
        while group.len() < MAX_GROUP_COMMIT_BATCH {
            match rx.try_recv() {
                Ok(req) => group.push(req),
                Err(_) => break,
            }
        }

        let res = apply_group_tx(db, &group);
        for req in group.drain(..) {
            let outcome = match &res {
                Ok(()) => Ok(()),
                Err(msg) => Err(HpqlError::Storage(msg.clone())),
            };
            let _ = req.reply.send(outcome);
        }
    }
}

fn apply_group_tx(db: &Database, group: &[CommitRequest]) -> Result<(), String> {
    let write_tx = db.begin_write().map_err(|e| e.to_string())?;
    for req in group {
        for op in &req.ops {
            match op {
                BatchOp::Put { table, key, value } => {
                    let def: TableDefinition<'_, &[u8], &[u8]> =
                        TableDefinition::new(table.as_str());
                    let mut tbl = write_tx.open_table(def).map_err(|e| e.to_string())?;
                    tbl.insert(key.as_slice(), value.as_slice())
                        .map_err(|e| e.to_string())?;
                }
                BatchOp::Delete { table, key } => {
                    let def: TableDefinition<'_, &[u8], &[u8]> =
                        TableDefinition::new(table.as_str());
                    let mut tbl = write_tx.open_table(def).map_err(|e| e.to_string())?;
                    tbl.remove(key.as_slice()).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    write_tx.commit().map_err(|e| e.to_string())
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

    fn get_many(&self, table: &str, keys: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, HpqlError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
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
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(v) = tbl
                .get(k.as_slice())
                .map_err(|e| HpqlError::Storage(e.to_string()))?
            {
                out.push(v.value().to_vec());
            }
        }
        Ok(out)
    }

    fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), HpqlError> {
        self.apply_batch(&[BatchOp::Put {
            table: table.to_owned(),
            key: key.to_vec(),
            value: value.to_vec(),
        }])
    }

    fn delete(&self, table: &str, key: &[u8]) -> Result<bool, HpqlError> {
        let existed = self.get(table, key)?.is_some();
        if existed {
            self.apply_batch(&[BatchOp::Delete {
                table: table.to_owned(),
                key: key.to_vec(),
            }])?;
        }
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

    fn scan_index_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefix: &[u8],
        limit: Option<usize>,
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        if limit == Some(0) {
            return Ok(Vec::new());
        }
        let read_tx = self
            .db
            .begin_read()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        let idx_def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(index_table);
        let idx_tbl = match read_tx.open_table(idx_def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let data_def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(data_table);
        let data_tbl = match read_tx.open_table(data_def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };

        let mut rows = Vec::with_capacity(limit.unwrap_or(32).min(4096));
        let iter = idx_tbl
            .range(prefix..)
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        for entry in iter {
            let (k, pk) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            if !k.value().starts_with(prefix) {
                break;
            }
            if let Some(raw) = data_tbl
                .get(pk.value())
                .map_err(|e| HpqlError::Storage(e.to_string()))?
            {
                rows.push(raw.value().to_vec());
                if let Some(lim) = limit
                    && rows.len() >= lim
                {
                    break;
                }
            }
        }
        Ok(rows)
    }

    fn scan_index_multi_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefixes: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        if prefixes.is_empty() {
            return Ok(Vec::new());
        }
        let read_tx = self
            .db
            .begin_read()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        let idx_def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(index_table);
        let idx_tbl = match read_tx.open_table(idx_def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let data_def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(data_table);
        let data_tbl = match read_tx.open_table(data_def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };

        let mut rows = Vec::with_capacity(prefixes.len());
        let mut seen_pks = std::collections::HashSet::new();
        for prefix in prefixes {
            let iter = idx_tbl
                .range(prefix.as_slice()..)
                .map_err(|e| HpqlError::Storage(e.to_string()))?;
            for entry in iter {
                let (k, pk) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
                if !k.value().starts_with(prefix) {
                    break;
                }
                let pk_bytes = pk.value();
                if seen_pks.insert(pk_bytes.to_vec())
                    && let Some(raw) = data_tbl
                        .get(pk_bytes)
                        .map_err(|e| HpqlError::Storage(e.to_string()))?
                {
                    rows.push(raw.value().to_vec());
                }
            }
        }
        Ok(rows)
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.scan_prefix(table, &[])
    }

    fn scan_window(
        &self,
        table: &str,
        offset: usize,
        limit: usize,
    ) -> Result<KvPairs, HpqlError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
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
        let mut results = Vec::with_capacity(limit.min(4096));
        let iter = tbl.iter().map_err(|e| HpqlError::Storage(e.to_string()))?;
        for entry in iter.skip(offset).take(limit) {
            let (k, v) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            results.push((k.value().to_vec(), v.value().to_vec()));
        }
        Ok(results)
    }

    fn apply_batch(&self, ops: &[BatchOp]) -> Result<(), HpqlError> {
        if ops.is_empty() {
            return Ok(());
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let tx = self
            .writer_tx
            .as_ref()
            .ok_or_else(|| HpqlError::Storage("group-commit writer shutting down".to_owned()))?;
        tx.send(CommitRequest {
            ops: ops.to_vec(),
            reply: reply_tx,
        })
        .map_err(|_| HpqlError::Storage("group-commit writer thread stopped".to_owned()))?;
        reply_rx
            .recv()
            .map_err(|_| HpqlError::Storage("group-commit writer dropped reply".to_owned()))?
    }
}

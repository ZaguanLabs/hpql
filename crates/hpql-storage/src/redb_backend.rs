#![forbid(unsafe_code)]

//! `redb`-backed implementation of [`StorageEngine`] supporting encrypted on-disk
//! persistence, in-memory testing, and **group-commit write batching**.
//!
//! Concurrent writers enqueue batches to a single dedicated commit thread that drains
//! all pending batches into one `redb::WriteTransaction` and a single `fsync`, drastically
//! reducing encrypted page write amplification while preserving full ACID durability.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use hpql_core::HpqlError;
use hpql_core::budget::charge;
use hpql_crypto::MasterKey;
use redb::{
    Database, ReadableTable, ReadableTableMetadata, StorageBackend, TableDefinition,
    backends::InMemoryBackend,
};

use crate::{
    BatchOp, DiskReserve, HeaderFeatures, KvPairs, ReadView, RowScan, RowVisitor, StorageEngine,
    Transaction,
    encrypted::{EncryptedFileBackend, SharedEncryptedBackend, has_encrypted_magic},
    transaction::Read,
};

/// Commit durability policy for [`RedbStorage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Durability {
    /// Strict crash-safe durability (`fsync` on every commit group; default).
    #[default]
    Full,
    /// Eventual durability (equivalent to `SQLite` WAL `synchronous=NORMAL`).
    /// Survives process crashes; recent commits may be lost on sudden power loss.
    Normal,
    /// No per-commit `fsync` (fastest for disposable caches or shadow cold-builds).
    None,
}

impl Durability {
    pub(crate) const fn to_u8(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::Normal => 1,
            Self::None => 2,
        }
    }

    pub(crate) const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Normal,
            2 => Self::None,
            _ => Self::Full,
        }
    }

    const fn to_redb(self) -> redb::Durability {
        match self {
            Self::Full => redb::Durability::Immediate,
            Self::Normal => redb::Durability::Eventual,
            Self::None => redb::Durability::None,
        }
    }
}

const MAX_GROUP_COMMIT_BATCH: usize = 64;
const MAX_VALIDATE_STEPS: usize = 5_000_000;

enum Batch {
    Direct(Vec<BatchOp>),
    Checked(Transaction),
    BulkSorted(Vec<(String, KvPairs)>),
    BulkFlatSorted(Vec<(String, crate::FlatKvTable)>),
}

struct CommitRequest {
    batch: Batch,
    conflict: bool,
    limit_exceeded: Option<&'static str>,
    reply: mpsc::SyncSender<Result<(), HpqlError>>,
}

/// `redb`-backed ACID storage engine with group-commit write batching.
pub struct RedbStorage {
    db: Arc<Database>,
    encrypted: Option<Arc<EncryptedFileBackend>>,
    revision: Arc<AtomicU64>,
    durability: Arc<AtomicU8>,
    writer_tx: Option<mpsc::Sender<CommitRequest>>,
    writer_handle: Option<thread::JoinHandle<()>>,
    writer_failed: Arc<AtomicBool>,
    commit_unknown: Arc<AtomicBool>,
    disk: Option<Arc<DiskReserve>>,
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
    fn from_database(
        db: Database,
        encrypted: Option<Arc<EncryptedFileBackend>>,
    ) -> Result<Self, HpqlError> {
        Self::start_writer_with_durability(db, encrypted, None, Durability::Full)
    }

    fn start_writer(
        db: Database,
        encrypted: Option<Arc<EncryptedFileBackend>>,
        disk: Option<Arc<DiskReserve>>,
    ) -> Result<Self, HpqlError> {
        Self::start_writer_with_durability(db, encrypted, disk, Durability::Full)
    }

    fn start_writer_with_durability(
        db: Database,
        encrypted: Option<Arc<EncryptedFileBackend>>,
        disk: Option<Arc<DiskReserve>>,
        durability: Durability,
    ) -> Result<Self, HpqlError> {
        let guard = disk.clone();
        let db = Arc::new(db);
        let (writer_tx, writer_rx) = mpsc::channel::<CommitRequest>();
        let writer_db = Arc::clone(&db);
        let revision = Arc::new(AtomicU64::new(0));
        let writer_revision = Arc::clone(&revision);
        let durability_flag = Arc::new(AtomicU8::new(durability.to_u8()));
        let writer_durability = Arc::clone(&durability_flag);
        let writer_failed = Arc::new(AtomicBool::new(false));
        let failed = Arc::clone(&writer_failed);
        let commit_unknown = Arc::new(AtomicBool::new(false));
        let unknown = Arc::clone(&commit_unknown);

        let writer_handle = thread::Builder::new()
            .name("hpql-group-commit".to_owned())
            .spawn(move || {
                group_commit_loop(
                    &writer_db,
                    &writer_rx,
                    &writer_revision,
                    &writer_durability,
                    &failed,
                    &unknown,
                    guard.as_deref(),
                );
            })
            .map_err(|e| HpqlError::Storage(format!("failed to start group commit writer: {e}")))?;

        Ok(Self {
            db,
            encrypted,
            revision,
            durability: durability_flag,
            writer_tx: Some(writer_tx),
            writer_handle: Some(writer_handle),
            writer_failed,
            commit_unknown,
            disk,
        })
    }

    /// Returns the active commit durability mode.
    #[must_use]
    pub fn durability(&self) -> Durability {
        Durability::from_u8(self.durability.load(Ordering::Acquire))
    }

    /// Updates the commit durability mode for subsequent commits.
    pub fn set_durability(&self, durability: Durability) {
        self.durability.store(durability.to_u8(), Ordering::Release);
    }

    /// Opens or creates an **encrypted-at-rest** `redb` database at `path` with a bounded cache.
    pub fn open_encrypted_with_cache(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        cache_bytes: usize,
    ) -> Result<Self, HpqlError> {
        Self::open_encrypted_with_options(path, master_key, cache_bytes, Durability::Full)
    }

    /// Opens or creates an **encrypted-at-rest** `redb` database with explicit cache and durability.
    pub fn open_encrypted_with_options(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        cache_bytes: usize,
        durability: Durability,
    ) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(EncryptedFileBackend::open(path, master_key), cache_bytes)?;
        Self::start_writer_with_durability(db, Some(enc), None, durability)
    }

    /// Opens an existing encrypted `redb` database with explicit cache and durability.
    pub fn open_existing_encrypted_with_options(
        path: &Path,
        master_key: &MasterKey,
        cache_bytes: usize,
        durability: Durability,
    ) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(
            EncryptedFileBackend::existing(path, master_key),
            cache_bytes,
        )?;
        Self::start_writer_with_durability(db, Some(enc), None, durability)
    }

    /// Opens or creates a **passphrase-protected** `HPQLENC2` database with explicit cache and durability.
    pub fn open_with_passphrase_options(
        path: impl AsRef<Path>,
        passphrase: &[u8],
        cache_bytes: usize,
        durability: Durability,
    ) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(
            EncryptedFileBackend::open_with_passphrase(path, passphrase),
            cache_bytes,
        )?;
        Self::start_writer_with_durability(db, Some(enc), None, durability)
    }

    /// Opens an existing passphrase-protected `HPQLENC2` database with explicit cache and durability.
    pub fn open_existing_with_passphrase_options(
        path: &Path,
        passphrase: &[u8],
        cache_bytes: usize,
        durability: Durability,
    ) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(
            EncryptedFileBackend::existing_with_passphrase(path, passphrase),
            cache_bytes,
        )?;
        Self::start_writer_with_durability(db, Some(enc), None, durability)
    }

    /// Opens or creates an **unencrypted** local `redb` database at `path`.
    ///
    /// Fails closed if `path` contains an HPQL encrypted header (`HPQLENC1`/`HPQLENC2`).
    pub fn open_unencrypted_with_options(
        path: impl AsRef<Path>,
        cache_bytes: usize,
        durability: Durability,
    ) -> Result<Self, HpqlError> {
        let path = path.as_ref();
        if has_encrypted_magic(path)
            .map_err(|e| HpqlError::Storage(format!("failed to inspect database file: {e}")))?
        {
            return Err(HpqlError::Storage(
                "database is encrypted; supply a master key or passphrase to open it".into(),
            ));
        }
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .create(path)
            .map_err(|e| HpqlError::Storage(format!("failed to open unencrypted database: {e}")))?;
        Self::start_writer_with_durability(db, None, None, durability)
    }

    /// Opens an existing **unencrypted** local `redb` database without creating a missing file.
    pub fn open_existing_unencrypted_with_options(
        path: &Path,
        cache_bytes: usize,
        durability: Durability,
    ) -> Result<Self, HpqlError> {
        if has_encrypted_magic(path)
            .map_err(|e| HpqlError::Storage(format!("failed to inspect database file: {e}")))?
        {
            return Err(HpqlError::Storage(
                "database is encrypted; supply a master key or passphrase to open it".into(),
            ));
        }
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .open(path)
            .map_err(|e| HpqlError::Storage(format!("failed to open unencrypted database: {e}")))?;
        Self::start_writer_with_durability(db, None, None, durability)
    }

    /// Opens or creates an **unencrypted** local `redb` database (default 16 MiB cache, `Full` durability).
    pub fn open_unencrypted(path: impl AsRef<Path>) -> Result<Self, HpqlError> {
        Self::open_unencrypted_with_options(path, 16 * 1024 * 1024, Durability::Full)
    }

    /// Checks the database filesystem once per commit group before opening
    /// the write transaction, including direct writes to the catalog.
    pub fn open_encrypted_guarded(
        path: &Path,
        master_key: &MasterKey,
        cache_bytes: usize,
        minimum_free_bytes: u64,
    ) -> Result<Self, HpqlError> {
        let disk = Arc::new(DiskReserve::new(path, minimum_free_bytes)?);
        Self::open_encrypted_with_disk(path, master_key, cache_bytes, Some(disk))
    }

    pub(crate) fn open_encrypted_with_disk(
        path: &Path,
        master_key: &MasterKey,
        cache_bytes: usize,
        disk: Option<Arc<DiskReserve>>,
    ) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(EncryptedFileBackend::open(path, master_key), cache_bytes)?;
        Self::start_writer(db, Some(enc), disk)
    }

    pub(crate) fn open_existing_with_disk(
        path: &Path,
        master_key: &MasterKey,
        cache_bytes: usize,
        disk: Option<Arc<DiskReserve>>,
    ) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(
            EncryptedFileBackend::existing(path, master_key),
            cache_bytes,
        )?;
        Self::start_writer(db, Some(enc), disk)
    }

    pub fn disk_reserve(&self) -> Option<Arc<DiskReserve>> {
        self.disk.clone()
    }

    fn database(
        backend: std::io::Result<EncryptedFileBackend>,
        cache_bytes: usize,
    ) -> Result<(Database, Arc<EncryptedFileBackend>), HpqlError> {
        let backend = Arc::new(
            backend.map_err(|e| {
                HpqlError::Storage(format!("failed to open encrypted backend: {e}"))
            })?,
        );
        // redb expects complete pages, including when reconstructing its layout
        // after an interrupted shutdown. Reject a partial length before repair.
        let len = backend
            .len()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        if len % 4096 != 0 {
            return Err(HpqlError::Storage("incomplete database page".into()));
        }
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .create_with_backend(SharedEncryptedBackend(Arc::clone(&backend)))
            .map_err(|e| HpqlError::Storage(format!("failed to open encrypted database: {e}")))?;
        Ok((db, backend))
    }

    /// Open an existing database for offline maintenance. Never initialize a missing file.
    pub fn open_existing(path: &Path, key: &MasterKey) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(EncryptedFileBackend::existing(path, key), 64 * 1024 * 1024)?;
        Self::from_database(db, Some(enc))
    }

    /// Initialize an empty, private staging file supplied by the caller.
    pub fn initialize_encrypted(file: std::fs::File, key: &MasterKey) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(
            EncryptedFileBackend::initialize(file, key),
            64 * 1024 * 1024,
        )?;
        Self::from_database(db, Some(enc))
    }

    /// Reopen a closed staging database and verify the committed tree before publication.
    pub fn verify_staged(path: &Path, key: &MasterKey) -> Result<(), HpqlError> {
        let (mut db, _enc) =
            Self::database(EncryptedFileBackend::existing(path, key), 64 * 1024 * 1024)?;
        if !db
            .check_integrity()
            .map_err(|e| HpqlError::Storage(e.to_string()))?
        {
            return Err(HpqlError::Storage("staged database required repair".into()));
        }
        Ok(())
    }

    /// Opens or creates an encrypted `redb` database on a simulated [`crate::fault_sim::FaultFs`].
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn open_encrypted_sim(
        fs: &crate::fault_sim::FaultFs,
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        cache_bytes: usize,
        durability: Durability,
    ) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(
            EncryptedFileBackend::open_sim(fs, path, master_key),
            cache_bytes,
        )?;
        Self::start_writer_with_durability(db, Some(enc), None, durability)
    }

    /// Opens an existing encrypted `redb` database on a simulated [`crate::fault_sim::FaultFs`].
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn open_existing_encrypted_sim(
        fs: &crate::fault_sim::FaultFs,
        path: &Path,
        master_key: &MasterKey,
        cache_bytes: usize,
        durability: Durability,
    ) -> Result<Self, HpqlError> {
        let (db, enc) = Self::database(
            EncryptedFileBackend::existing_sim(fs, path, master_key),
            cache_bytes,
        )?;
        Self::start_writer_with_durability(db, Some(enc), None, durability)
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
        let (mut db, _enc) = Self::database(
            EncryptedFileBackend::existing(path.as_ref(), master_key),
            64 * 1024 * 1024,
        )?;
        Self::compact_database(&mut db)
    }

    /// Compacts a passphrase-protected `HPQLENC2` database file in place.
    ///
    /// Must be called offline (not concurrently with another open handle on `path`).
    pub fn compact_with_passphrase(
        path: impl AsRef<Path>,
        passphrase: &[u8],
    ) -> Result<bool, HpqlError> {
        let (mut db, _enc) = Self::database(
            EncryptedFileBackend::existing_with_passphrase(path.as_ref(), passphrase),
            64 * 1024 * 1024,
        )?;
        Self::compact_database(&mut db)
    }

    /// Compacts an unencrypted `redb` database file in place, reclaiming `CoW` slack pages.
    ///
    /// Must be called offline (not concurrently with another open handle on `path`).
    pub fn compact_unencrypted(path: impl AsRef<Path>) -> Result<bool, HpqlError> {
        let path = path.as_ref();
        if has_encrypted_magic(path)
            .map_err(|e| HpqlError::Storage(format!("failed to inspect database file: {e}")))?
        {
            return Err(HpqlError::Storage(
                "database is encrypted; supply a master key or passphrase to compact it".into(),
            ));
        }
        let mut db = Database::builder()
            .set_cache_size(64 * 1024 * 1024)
            .open(path)
            .map_err(|e| HpqlError::Storage(format!("failed to open unencrypted database: {e}")))?;
        Self::compact_database(&mut db)
    }

    fn compact_database(db: &mut Database) -> Result<bool, HpqlError> {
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
        Self::from_database(db, None)
    }
}

#[derive(Debug)]
enum GroupTxError {
    /// Failed before `write_tx.commit()` began: no durable commit was published.
    PreCommit(String),
    /// Failed during `write_tx.commit()`: changes may already be persisted on disk
    /// and reappear after restart/reopen.
    CommitUnknown(String),
}

fn group_commit_loop(
    db: &Database,
    rx: &mpsc::Receiver<CommitRequest>,
    revision: &Arc<AtomicU64>,
    durability: &Arc<AtomicU8>,
    failed: &AtomicBool,
    commit_unknown: &AtomicBool,
    disk: Option<&DiskReserve>,
) {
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

        if failed.load(Ordering::Acquire) {
            for req in group.drain(..) {
                let _ = req.reply.send(Err(HpqlError::Storage(
                    "storage writer halted after previous I/O failure; reopen required".into(),
                )));
            }
            continue;
        }
        if let Some(disk) = disk
            && let Err(reason) = disk.check_group(group.len())
        {
            // No write has started. Do not poison the writer or advance its
            // revision. Every later group gets a fresh filesystem check.
            for req in group.drain(..) {
                let _ = req.reply.send(Err(HpqlError::ResourceLimit(reason.into())));
            }
            continue;
        }
        let active_durability = Durability::from_u8(durability.load(Ordering::Acquire));
        let res = apply_group_tx(db, &mut group, revision, active_durability);
        // A failed publish may have an uncertain durable outcome. Conflicts
        // and per-request limits are individual outcomes and never set these flags.
        if matches!(res, Err(GroupTxError::CommitUnknown(_))) {
            commit_unknown.store(true, Ordering::Release);
        }
        if res.is_err() && !failed.swap(true, Ordering::AcqRel) {
            tracing::error!(
                "storage commit failed, readiness disabled until reopen. Check space and storage I/O before restarting"
            );
        }
        // Only this thread can publish a commit. Mark the new revision after
        // publishing and before accepting another group, even on an I/O error.
        revision.fetch_add(1, Ordering::Release);
        for req in group.drain(..) {
            // Requests that were already rejected during OCC validation never entered
            // `write_tx.commit()`, so preserve their definite outcome even if the group failed.
            let outcome = if let Some(msg) = req.limit_exceeded {
                Err(HpqlError::ResourceLimit(msg.into()))
            } else if req.conflict {
                Err(HpqlError::TransactionConflict)
            } else {
                match &res {
                    Ok(()) => Ok(()),
                    Err(GroupTxError::PreCommit(msg)) => Err(HpqlError::Storage(msg.clone())),
                    Err(GroupTxError::CommitUnknown(msg)) => {
                        Err(HpqlError::CommitOutcomeUnknown(msg.clone()))
                    }
                }
            };
            let _ = req.reply.send(outcome);
        }
    }
}

// A table opened for a group sees every previous accepted mutation. Keep the
// handle until commit so validation and writes share the same tree.
type WriteTable<'t> = redb::Table<'t, &'static [u8], &'static [u8]>;

struct GroupTables<'t> {
    writer: &'t redb::WriteTransaction,
    existing: std::collections::BTreeSet<String>,
    open: BTreeMap<String, WriteTable<'t>>,
}

impl<'t> GroupTables<'t> {
    fn new(writer: &'t redb::WriteTransaction) -> Result<Self, String> {
        use redb::TableHandle as _;
        let mut existing = std::collections::BTreeSet::new();
        for handle in writer.list_tables().map_err(|e| e.to_string())? {
            existing.insert(handle.name().to_owned());
        }
        Ok(Self {
            writer,
            existing,
            open: BTreeMap::new(),
        })
    }

    fn open_existing(&mut self, name: &str) -> Result<Option<&mut WriteTable<'t>>, String> {
        if !self.open.contains_key(name) {
            if !self.existing.contains(name) {
                return Ok(None);
            }
            let def = TableDefinition::new(name);
            let table = self.writer.open_table(def).map_err(|e| e.to_string())?;
            self.open.insert(name.to_owned(), table);
        }
        Ok(self.open.get_mut(name))
    }

    fn table(&mut self, name: &str) -> Result<&mut WriteTable<'t>, String> {
        if !self.open.contains_key(name) {
            let def = TableDefinition::new(name);
            let table = self.writer.open_table(def).map_err(|e| e.to_string())?;
            self.existing.insert(name.to_owned());
            self.open.insert(name.to_owned(), table);
        }
        Ok(self.open.get_mut(name).expect("opened table"))
    }
}

enum ValidationOutcome {
    Valid,
    Conflict,
    LimitExceeded,
}

// The write transaction includes prior accepted requests in this group. Check
// every dependency before modifying any table on behalf of this request.
fn validate(
    tables: &mut GroupTables<'_>,
    tx: &mut Transaction,
) -> Result<ValidationOutcome, String> {
    if !tx.track_reads {
        return Ok(ValidationOutcome::Conflict);
    }
    let reads = tx.reads.get_mut().map_err(|e| e.to_string())?;
    let mut steps = 0usize;
    for read in &reads.entries {
        steps = steps.saturating_add(1);
        if steps > MAX_VALIDATE_STEPS {
            return Ok(ValidationOutcome::LimitExceeded);
        }
        let name = match read {
            Read::Key(name, _) | Read::Prefix(name, _) => name,
        };
        let Some(table) = tables.open_existing(name)? else {
            match read {
                Read::Key(_, key) => {
                    if !tx
                        .snapshot
                        .matches_value(name, key, None)
                        .map_err(|e| e.to_string())?
                    {
                        return Ok(ValidationOutcome::Conflict);
                    }
                }
                Read::Prefix(_, prefix) => {
                    let check = tx.snapshot.visit_prefix(name, prefix, &mut |_, _| {
                        Err(HpqlError::TransactionConflict)
                    });
                    match check {
                        Err(HpqlError::TransactionConflict) => {
                            return Ok(ValidationOutcome::Conflict);
                        }
                        Err(e) => return Err(e.to_string()),
                        Ok(()) => {}
                    }
                }
            }
            continue;
        };
        match read {
            Read::Key(_, key) => {
                let current = table.get(key.as_slice()).map_err(|e| e.to_string())?;
                let value = current.as_ref().map(redb::AccessGuard::value);
                if !tx
                    .snapshot
                    .matches_value(name, key, value)
                    .map_err(|e| e.to_string())?
                {
                    return Ok(ValidationOutcome::Conflict);
                }
            }
            Read::Prefix(_, prefix) => {
                let mut live = table
                    .range(prefix.as_slice()..)
                    .map_err(|e| e.to_string())?;
                let comparison = tx.snapshot.visit_prefix(name, prefix, &mut |key, value| {
                    steps = steps.saturating_add(1);
                    if steps > MAX_VALIDATE_STEPS {
                        return Err(HpqlError::ResourceLimit(
                            "commit validation step limit exceeded".into(),
                        ));
                    }
                    let Some(entry) = live.next() else {
                        return Err(HpqlError::TransactionConflict);
                    };
                    let (k, v) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
                    if k.value() != key || v.value() != value {
                        return Err(HpqlError::TransactionConflict);
                    }
                    Ok(())
                });
                match comparison {
                    Err(HpqlError::TransactionConflict) => {
                        return Ok(ValidationOutcome::Conflict);
                    }
                    Err(HpqlError::ResourceLimit(_)) => {
                        return Ok(ValidationOutcome::LimitExceeded);
                    }
                    Err(e) => return Err(e.to_string()),
                    Ok(()) => {}
                }
                if let Some((key, _)) = live.next().transpose().map_err(|e| e.to_string())?
                    && key.value().starts_with(prefix)
                {
                    return Ok(ValidationOutcome::Conflict);
                }
            }
        }
    }
    Ok(ValidationOutcome::Valid)
}

fn apply_group_tx(
    db: &Database,
    group: &mut [CommitRequest],
    revision: &Arc<AtomicU64>,
    durability: Durability,
) -> Result<(), GroupTxError> {
    let mut write_tx = db
        .begin_write()
        .map_err(|e| GroupTxError::PreCommit(e.to_string()))?;
    write_tx.set_durability(durability.to_redb());
    let mut tables = GroupTables::new(&write_tx).map_err(GroupTxError::PreCommit)?;
    for (position, req) in group.iter_mut().enumerate() {
        match std::mem::replace(&mut req.batch, Batch::Direct(Vec::new())) {
            Batch::Direct(ops) => {
                for op in ops {
                    match op {
                        BatchOp::Put { table, key, value } => {
                            let t = tables.table(&table).map_err(GroupTxError::PreCommit)?;
                            apply_changes(t, [(key, Some(value))])
                                .map_err(GroupTxError::PreCommit)?;
                        }
                        BatchOp::Delete { table, key } => {
                            if let Some(t) = tables
                                .open_existing(&table)
                                .map_err(GroupTxError::PreCommit)?
                            {
                                apply_changes(t, [(key, None)]).map_err(GroupTxError::PreCommit)?;
                            }
                        }
                    }
                }
            }
            Batch::BulkSorted(table_batches) => {
                for (table, pairs) in table_batches {
                    if pairs.is_empty() {
                        continue;
                    }
                    let t = tables.table(&table).map_err(GroupTxError::PreCommit)?;
                    for (key, value) in pairs {
                        t.insert(key.as_slice(), value.as_slice())
                            .map_err(|e| GroupTxError::PreCommit(e.to_string()))?;
                    }
                }
            }
            Batch::BulkFlatSorted(table_batches) => {
                for (table, flat) in table_batches {
                    if flat.is_empty() {
                        continue;
                    }
                    let t = tables.table(&table).map_err(GroupTxError::PreCommit)?;
                    for i in 0..flat.len() {
                        let (key, value) = flat.pair(i);
                        t.insert(key, value)
                            .map_err(|e| GroupTxError::PreCommit(e.to_string()))?;
                    }
                }
            }
            Batch::Checked(mut tx) => {
                // A snapshot pinned since the last published group is still
                // current only for the first request. Later requests must see
                // the preceding writes, including newly occupied unique keys.
                let current = position == 0
                    && tx.revision.as_ref().is_some_and(|(source, pinned)| {
                        Arc::ptr_eq(source, revision) && *pinned == revision.load(Ordering::Acquire)
                    });
                if !current {
                    match validate(&mut tables, &mut tx).map_err(GroupTxError::PreCommit)? {
                        ValidationOutcome::Valid => {}
                        ValidationOutcome::Conflict => {
                            req.conflict = true;
                            continue;
                        }
                        ValidationOutcome::LimitExceeded => {
                            req.limit_exceeded = Some("commit validation work limit exceeded");
                            continue;
                        }
                    }
                }
                for (table, staged) in tx.changes {
                    let has_puts = staged.has_puts();
                    if has_puts {
                        let t = tables.table(&table).map_err(GroupTxError::PreCommit)?;
                        apply_staged_changes(t, &staged).map_err(GroupTxError::PreCommit)?;
                    } else if let Some(t) = tables
                        .open_existing(&table)
                        .map_err(GroupTxError::PreCommit)?
                    {
                        apply_staged_changes(t, &staged).map_err(GroupTxError::PreCommit)?;
                    }
                }
            }
        }
    }
    drop(tables);
    if group
        .iter()
        .all(|request| request.conflict || request.limit_exceeded.is_some())
    {
        return write_tx
            .abort()
            .map_err(|e| GroupTxError::PreCommit(e.to_string()));
    }
    write_tx
        .commit()
        .map_err(|e| GroupTxError::CommitUnknown(e.to_string()))
}

fn apply_staged_changes(
    table: &mut WriteTable<'_>,
    staged: &crate::transaction::StagedTable,
) -> Result<(), String> {
    for (key, value) in staged.iter_range(&[], None, false) {
        if let Some(value) = value {
            table.insert(key, value).map_err(|e| e.to_string())?;
        } else {
            table.remove(key).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn apply_changes(
    table: &mut WriteTable<'_>,
    rows: impl IntoIterator<Item = (Vec<u8>, Option<Vec<u8>>)>,
) -> Result<(), String> {
    for (key, value) in rows {
        if let Some(value) = value {
            table
                .insert(key.as_slice(), value.as_slice())
                .map_err(|e| e.to_string())?;
        } else {
            table.remove(key.as_slice()).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

// The exclusive upper bound allows a reverse iterator to start on the last
// matching key without walking unrelated entries after the prefix.
fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|b| *b != u8::MAX)?;
    let mut end = prefix[..=last].to_vec();
    end[last] += 1;
    Some(end)
}

impl ReadView for redb::ReadTransaction {
    fn matches_value(
        &self,
        table: &str,
        key: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        charge(0, 1)?;
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let table = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(expected.is_none()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let old = table
            .get(key)
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        Ok(old.as_ref().map(redb::AccessGuard::value) == expected)
    }

    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError> {
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let value = tbl
            .get(key)
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        charge(value.as_ref().map_or(0, |v| v.value().len()), 1)?;
        Ok(value.map(|guard| guard.value().to_vec()))
    }

    fn get_with(
        &self,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let Some(guard) = tbl
            .get(key)
            .map_err(|e| HpqlError::Storage(e.to_string()))?
        else {
            return Ok(false);
        };
        let bytes = guard.value();
        charge(bytes.len(), 1)?;
        visitor(bytes)?;
        Ok(true)
    }

    fn prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let mut iter = tbl
            .range(prefix..)
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        if let Some(entry) = iter.next() {
            charge(0, 1)?;
            let (k, _) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            return Ok(k.value().starts_with(prefix));
        }
        Ok(false)
    }

    fn count_prefix(&self, table: &str, prefix: &[u8]) -> Result<u64, HpqlError> {
        if prefix.is_empty() {
            return self.row_count(table);
        }
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let mut count = 0_u64;
        for entry in tbl
            .range(prefix..)
            .map_err(|e| HpqlError::Storage(e.to_string()))?
        {
            charge(0, 1)?;
            let (k, _) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            if !k.value().starts_with(prefix) {
                break;
            }
            count += 1;
        }
        Ok(count)
    }

    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let end = prefix_end(prefix);
        let bounds = (Included(prefix), end.as_deref().map_or(Unbounded, Excluded));
        let mut entries = tbl
            .range::<&[u8]>(bounds)
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        while let Some(entry) = if reverse {
            entries.next_back()
        } else {
            entries.next()
        } {
            charge(0, 1)?;
            let (k, v) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            if !visitor(k.value(), v.value())? {
                break;
            }
        }
        Ok(())
    }

    fn get_many(&self, table: &str, keys: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, HpqlError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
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
                charge(32 + v.value().len(), 1)?;
                out.push(v.value().to_vec());
            }
        }
        Ok(out)
    }

    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError> {
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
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
            charge(64 + k_bytes.len() + v.value().len(), 1)?;
            results.push((k_bytes.to_vec(), v.value().to_vec()));
        }
        Ok(results)
    }

    fn estimate_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        cap: usize,
    ) -> Result<Option<usize>, HpqlError> {
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Some(0)),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let iter = tbl
            .range(prefix..)
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        let mut count = 0;
        for entry in iter.take(cap) {
            charge(0, 1)?;
            let (k, _) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            if !k.value().starts_with(prefix) {
                break;
            }
            count += 1;
        }
        Ok(Some(count))
    }

    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        charge(0, 1)?;
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        match self.open_table(def) {
            Ok(t) => t.len().map_err(|e| HpqlError::Storage(e.to_string())),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(0),
            Err(e) => Err(HpqlError::Storage(e.to_string())),
        }
    }

    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(scan.data);
        let data = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let index;
        let (source, prefix) = if let Some((table, prefix)) = scan.index {
            let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
            index = match self.open_table(def) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
                Err(e) => return Err(HpqlError::Storage(e.to_string())),
            };
            (&index, prefix)
        } else {
            (&data, &[][..])
        };
        let end = prefix_end(prefix);
        let bounds = (Included(prefix), end.as_deref().map_or(Unbounded, Excluded));
        let mut entries = source
            .range::<&[u8]>(bounds)
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        while let Some(entry) = if scan.reverse {
            entries.next_back()
        } else {
            entries.next()
        } {
            charge(0, 1)?;
            let (k, v) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            if scan.index.is_some() {
                let pk_bytes = crate::index_value_pk(v.value());
                if let Some(raw) = data
                    .get(pk_bytes)
                    .map_err(|e| HpqlError::Storage(e.to_string()))?
                    && !visitor(pk_bytes, raw.value())?
                {
                    break;
                }
            } else if !visitor(k.value(), v.value())? {
                break;
            }
        }
        Ok(())
    }

    fn walk_rows_range(
        &self,
        scan: crate::RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        if let Some(end) = scan.end_key
            && scan.start_key >= end
        {
            return Ok(());
        }
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(scan.data);
        let data = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let index;
        let source = if let Some(table) = scan.index {
            let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
            index = match self.open_table(def) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
                Err(e) => return Err(HpqlError::Storage(e.to_string())),
            };
            &index
        } else {
            &data
        };
        let bounds = (
            Included(scan.start_key),
            scan.end_key.map_or(Unbounded, Excluded),
        );
        let mut entries = source
            .range::<&[u8]>(bounds)
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        while let Some(entry) = if scan.reverse {
            entries.next_back()
        } else {
            entries.next()
        } {
            charge(0, 1)?;
            let (k, v) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            if scan.index.is_some() {
                let pk_bytes = crate::index_value_pk(v.value());
                if let Some(raw) = data
                    .get(pk_bytes)
                    .map_err(|e| HpqlError::Storage(e.to_string()))?
                    && !visitor(pk_bytes, raw.value())?
                {
                    break;
                }
            } else if !visitor(k.value(), v.value())? {
                break;
            }
        }
        Ok(())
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
        let idx_def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(index_table);
        let idx_tbl = match self.open_table(idx_def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let data_def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(data_table);
        let data_tbl = match self.open_table(data_def) {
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
            let pk_bytes = crate::index_value_pk(pk.value());
            if let Some(raw) = data_tbl
                .get(pk_bytes)
                .map_err(|e| HpqlError::Storage(e.to_string()))?
            {
                charge(32 + raw.value().len(), 1)?;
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
        let idx_def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(index_table);
        let idx_tbl = match self.open_table(idx_def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let data_def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(data_table);
        let data_tbl = match self.open_table(data_def) {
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
                let pk_bytes = crate::index_value_pk(pk.value());
                charge(64 + pk_bytes.len(), 1)?;
                if seen_pks.insert(pk_bytes.to_vec())
                    && let Some(raw) = data_tbl
                        .get(pk_bytes)
                        .map_err(|e| HpqlError::Storage(e.to_string()))?
                {
                    charge(32 + raw.value().len(), 1)?;
                    rows.push(raw.value().to_vec());
                }
            }
        }
        Ok(rows)
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.scan_prefix(table, &[])
    }

    fn visit(&self, table: &str, visitor: &mut crate::Visitor<'_>) -> Result<(), HpqlError> {
        self.visit_prefix(table, &[], visitor)
    }

    fn visit_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        visitor: &mut crate::Visitor<'_>,
    ) -> Result<(), HpqlError> {
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        for row in tbl
            .range(prefix..)
            .map_err(|e| HpqlError::Storage(e.to_string()))?
        {
            let (k, v) = row.map_err(|e| HpqlError::Storage(e.to_string()))?;
            if !k.value().starts_with(prefix) {
                break;
            }
            visitor(k.value(), v.value())?;
        }
        Ok(())
    }

    fn scan_window(&self, table: &str, offset: usize, limit: usize) -> Result<KvPairs, HpqlError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table);
        let tbl = match self.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(HpqlError::Storage(e.to_string())),
        };
        let mut results = Vec::with_capacity(limit.min(4096));
        let iter = tbl.iter().map_err(|e| HpqlError::Storage(e.to_string()))?;
        let mut iter = iter;
        for entry in iter.by_ref().take(offset) {
            charge(0, 1)?;
            entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
        }
        for entry in iter.take(limit) {
            let (k, v) = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            charge(64 + k.value().len() + v.value().len(), 1)?;
            results.push((k.value().to_vec(), v.value().to_vec()));
        }
        Ok(results)
    }
}

impl ReadView for RedbStorage {
    fn estimate_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        cap: usize,
    ) -> Result<Option<usize>, HpqlError> {
        self.read()?.estimate_prefix(table, prefix, cap)
    }

    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError> {
        self.read()?.get(table, key)
    }

    fn get_with(
        &self,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        self.read()?.get_with(table, key, visitor)
    }

    fn matches_value(
        &self,
        table: &str,
        key: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        self.read()?.matches_value(table, key, expected)
    }

    fn prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        self.read()?.prefix_exists(table, prefix)
    }

    fn count_prefix(&self, table: &str, prefix: &[u8]) -> Result<u64, HpqlError> {
        self.read()?.count_prefix(table, prefix)
    }

    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.read()?.walk_prefix_raw(table, prefix, reverse, visitor)
    }

    fn visit(&self, table: &str, visitor: &mut crate::Visitor<'_>) -> Result<(), HpqlError> {
        self.read()?.visit(table, visitor)
    }

    fn visit_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        visitor: &mut crate::Visitor<'_>,
    ) -> Result<(), HpqlError> {
        self.read()?.visit_prefix(table, prefix, visitor)
    }

    fn get_many(&self, table: &str, keys: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, HpqlError> {
        self.read()?.get_many(table, keys)
    }

    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError> {
        self.read()?.scan_prefix(table, prefix)
    }

    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        self.read()?.walk_rows(scan, visitor)
    }

    fn walk_rows_range(
        &self,
        scan: crate::RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.read()?.walk_rows_range(scan, visitor)
    }

    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        self.read()?.row_count(table)
    }

    fn scan_index_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefix: &[u8],
        limit: Option<usize>,
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        self.read()?
            .scan_index_lookup(index_table, data_table, prefix, limit)
    }

    fn scan_index_multi_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefixes: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        self.read()?
            .scan_index_multi_lookup(index_table, data_table, prefixes)
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.read()?.scan_all(table)
    }

    fn scan_window(&self, table: &str, offset: usize, limit: usize) -> Result<KvPairs, HpqlError> {
        self.read()?.scan_window(table, offset, limit)
    }
}

impl StorageEngine for RedbStorage {
    fn writer_healthy(&self) -> bool {
        self.writer_handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
            && !self.writer_failed.load(Ordering::Acquire)
            && self.disk.as_deref().is_none_or(DiskReserve::ready)
    }

    fn header_features(&self) -> HeaderFeatures {
        self.encrypted
            .as_deref()
            .map_or(HeaderFeatures::ZERO, EncryptedFileBackend::header_features)
    }

    fn ensure_header_features(&self, required: HeaderFeatures) -> Result<(), HpqlError> {
        let Some(ref enc) = self.encrypted else {
            return Ok(());
        };
        if !self.writer_healthy() {
            return Err(HpqlError::Storage(
                "storage writer halted after previous I/O failure; reopen required".into(),
            ));
        }
        if let Err(e) = enc.ensure_header_features(required) {
            self.writer_failed.store(true, Ordering::Release);
            return Err(HpqlError::Storage(format!(
                "encrypted header feature upgrade failed: {e}"
            )));
        }
        Ok(())
    }

    fn begin_transaction(&self) -> Result<Transaction, HpqlError> {
        // Read the revision BEFORE pinning. Racing a commit can only cause
        // extra validation, never label an old snapshot with a newer revision.
        let pinned = self.revision.load(Ordering::Acquire);
        let mut tx = Transaction::new(Box::new(self.read()?));
        tx.revision = Some((Arc::clone(&self.revision), pinned));
        Ok(tx)
    }

    fn commit(&self, tx: Transaction) -> Result<(), HpqlError> {
        if !tx.has_writes() {
            return Ok(());
        }
        self.submit(Batch::Checked(tx))
    }

    fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), HpqlError> {
        self.submit(Batch::Direct(vec![BatchOp::Put {
            table: table.to_owned(),
            key: key.to_vec(),
            value: value.to_vec(),
        }]))
    }

    fn delete(&self, table: &str, key: &[u8]) -> Result<bool, HpqlError> {
        let existed = self.get_with(table, key, &mut |_| Ok(()))?;
        if existed {
            self.submit(Batch::Direct(vec![BatchOp::Delete {
                table: table.to_owned(),
                key: key.to_vec(),
            }]))?;
        }
        Ok(existed)
    }

    fn apply_batch(&self, ops: &[BatchOp]) -> Result<(), HpqlError> {
        if ops.is_empty() {
            return Ok(());
        }
        self.submit(Batch::Direct(ops.to_vec()))
    }

    fn bulk_put_sorted(&self, tables: Vec<(String, KvPairs)>) -> Result<(), HpqlError> {
        if tables.iter().all(|(_, pairs)| pairs.is_empty()) {
            return Ok(());
        }
        self.submit(Batch::BulkSorted(tables))
    }

    fn bulk_put_flat_sorted(
        &self,
        tables: Vec<(String, crate::FlatKvTable)>,
    ) -> Result<(), HpqlError> {
        if tables.iter().all(|(_, flat)| flat.is_empty()) {
            return Ok(());
        }
        self.submit(Batch::BulkFlatSorted(tables))
    }
}

impl RedbStorage {
    /// Returns `true` after a failed `write_tx.commit()` whose on-disk state may diverge
    /// from the live in-memory header until reopen/recovery.
    pub(crate) fn commit_outcome_unknown(&self) -> bool {
        self.commit_unknown.load(Ordering::Acquire)
    }

    /// Pre-flights writer health and disk reserve before a multi-file commit mutates any file.
    pub(crate) fn check_writable(&self) -> Result<(), HpqlError> {
        if self
            .writer_handle
            .as_ref()
            .is_none_or(thread::JoinHandle::is_finished)
            || self.writer_failed.load(Ordering::Acquire)
        {
            return Err(HpqlError::Storage(
                "storage writer halted after previous I/O failure; reopen required".into(),
            ));
        }
        if let Some(disk) = &self.disk {
            disk.check_group(1)
                .map_err(|reason| HpqlError::ResourceLimit(reason.into()))?;
        }
        Ok(())
    }

    fn read(&self) -> Result<redb::ReadTransaction, HpqlError> {
        if self.commit_unknown.load(Ordering::Acquire) {
            return Err(HpqlError::CommitOutcomeUnknown(
                "database state uncertain after failed commit; reopen required".into(),
            ));
        }
        self.db
            .begin_read()
            .map_err(|e| HpqlError::Storage(e.to_string()))
    }

    fn submit(&self, batch: Batch) -> Result<(), HpqlError> {
        if self.writer_failed.load(Ordering::Acquire) {
            return Err(HpqlError::Storage(
                "storage writer halted after previous I/O failure; reopen required".to_owned(),
            ));
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let tx = self
            .writer_tx
            .as_ref()
            .ok_or_else(|| HpqlError::Storage("group-commit writer shutting down".to_owned()))?;
        tx.send(CommitRequest {
            batch,
            conflict: false,
            limit_exceeded: None,
            reply: reply_tx,
        })
        .map_err(|_| HpqlError::Storage("group-commit writer thread stopped".to_owned()))?;
        reply_rx
            .recv()
            .map_err(|_| HpqlError::Storage("group-commit writer dropped reply".to_owned()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default)]
    struct SyncProbe {
        inner: InMemoryBackend,
        state: Arc<AtomicU64>,
    }

    impl StorageBackend for SyncProbe {
        fn len(&self) -> std::io::Result<u64> {
            self.inner.len()
        }

        fn read(&self, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
            self.inner.read(offset, len)
        }

        fn set_len(&self, len: u64) -> std::io::Result<()> {
            self.inner.set_len(len)
        }

        fn write(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
            self.inner.write(offset, data)
        }

        fn sync_data(&self, eventual: bool) -> std::io::Result<()> {
            if self.state.load(Ordering::Acquire) == u64::MAX {
                return Err(std::io::Error::other("injected sync failure"));
            }
            if !eventual {
                self.state.fetch_add(1, Ordering::Release);
            }
            self.inner.sync_data(eventual)
        }
    }

    fn probed() -> (RedbStorage, Arc<AtomicU64>) {
        let backend = SyncProbe::default();
        let state = Arc::clone(&backend.state);
        let db = Database::builder().create_with_backend(backend).unwrap();
        (RedbStorage::from_database(db, None).unwrap(), state)
    }

    #[test]
    fn unavailable_space_measurement_only_pauses_the_current_group() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("space-probe");
        std::fs::write(&marker, []).unwrap();
        let disk = Arc::new(DiskReserve::new(&marker, 1).unwrap());
        let database = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .unwrap();
        let db = RedbStorage::start_writer(database, None, Some(disk)).unwrap();
        db.put("t", b"key", b"first").unwrap();
        std::fs::remove_file(&marker).unwrap();
        assert!(!db.writer_healthy());
        let mut tx = db.begin_transaction().unwrap();
        tx.stage(vec![BatchOp::Delete {
            table: "t".into(),
            key: b"key".to_vec(),
        }])
        .unwrap();
        assert!(matches!(db.commit(tx), Err(HpqlError::ResourceLimit(_))));
        assert_eq!(db.get("t", b"key").unwrap().unwrap(), b"first");
        std::fs::write(&marker, []).unwrap();
        assert!(db.writer_healthy());
        db.put("t", b"key", b"last").unwrap();
        assert_eq!(db.get("t", b"key").unwrap().unwrap(), b"last");
    }

    #[test]
    fn writer_does_not_acknowledge_a_failed_durable_sync() {
        let (db, state) = probed();
        let before = state.load(Ordering::Acquire);
        db.put("items", b"key", b"saved").unwrap();
        assert!(state.load(Ordering::Acquire) > before);
        state.store(u64::MAX, Ordering::Release);
        let mut tx = db.begin_transaction().unwrap();
        tx.stage(vec![BatchOp::Put {
            table: "items".into(),
            key: b"key".to_vec(),
            value: b"new".to_vec(),
        }])
        .unwrap();
        let err = db.commit(tx).unwrap_err();
        assert!(!db.writer_healthy());
        assert!(
            matches!(err, HpqlError::CommitOutcomeUnknown(_)),
            "expected CommitOutcomeUnknown on sync failure, got {err:?}"
        );
        assert!(err.to_string().contains("injected sync failure"), "{err}");
        // Live reads MUST fail closed once commit outcome is unknown so callers
        // cannot read stale pre-commit state and duplicate writes before reopen.
        assert!(matches!(
            db.get("items", b"key"),
            Err(HpqlError::CommitOutcomeUnknown(_))
        ));
        assert!(db.put("items", b"key", b"retry").is_err());
    }

    #[test]
    fn group_sync_failure_preserves_definite_conflict_for_rejected_peer() {
        let (db, state) = probed();
        db.put("items", b"shared", b"v0").unwrap();
        let mut conflicting = db.begin_transaction().unwrap();
        assert_eq!(conflicting.get("items", b"shared").unwrap().unwrap(), b"v0");
        conflicting
            .stage(vec![BatchOp::Put {
                table: "items".into(),
                key: b"conflict_key".to_vec(),
                value: b"never".to_vec(),
            }])
            .unwrap();
        // Advance `shared` so `conflicting` is guaranteed to fail OCC validation.
        db.put("items", b"shared", b"v1").unwrap();

        let mut valid = db.begin_transaction().unwrap();
        valid
            .stage(vec![BatchOp::Put {
                table: "items".into(),
                key: b"valid_key".to_vec(),
                value: b"maybe".to_vec(),
            }])
            .unwrap();

        state.store(u64::MAX, Ordering::Release);
        let mut group = [
            CommitRequest {
                batch: Batch::Checked(conflicting),
                conflict: false,
                limit_exceeded: None,
                reply: mpsc::sync_channel(1).0,
            },
            CommitRequest {
                batch: Batch::Checked(valid),
                conflict: false,
                limit_exceeded: None,
                reply: mpsc::sync_channel(1).0,
            },
        ];
        let res = apply_group_tx(&db.db, &mut group, &db.revision, Durability::Full);
        assert!(matches!(res, Err(GroupTxError::CommitUnknown(_))));
        assert!(group[0].conflict);
        assert!(!group[1].conflict);
    }

    #[test]
    fn a_conflict_only_group_does_not_sync_or_publish_partial_data() {
        let (db, state) = probed();
        db.put("items", b"existing", b"first").unwrap();
        let mut tx = db.begin_transaction().unwrap();
        assert_eq!(tx.get("items", b"existing").unwrap().unwrap(), b"first");
        tx.stage(vec![BatchOp::Put {
            table: "items".into(),
            key: b"other".to_vec(),
            value: b"private".to_vec(),
        }])
        .unwrap();
        db.put("items", b"existing", b"changed").unwrap();
        let before = state.load(Ordering::Acquire);
        assert!(matches!(db.commit(tx), Err(HpqlError::TransactionConflict)));
        assert!(db.writer_healthy());
        assert_eq!(state.load(Ordering::Acquire), before);
        assert_eq!(db.get("items", b"existing").unwrap().unwrap(), b"changed");
        assert!(db.get("items", b"other").unwrap().is_none());
    }

    #[test]
    fn one_group_can_accept_a_writer_reject_a_phantom_and_accept_an_independent_writer() {
        let db = RedbStorage::in_memory().unwrap();
        let request = |key: &[u8]| {
            let mut tx = db.begin_transaction().unwrap();
            if key == b"dependent" {
                assert!(tx.scan_prefix("items", b"prefix").unwrap().is_empty());
            }
            tx.stage(vec![BatchOp::Put {
                table: "items".into(),
                key: key.to_vec(),
                value: b"value".to_vec(),
            }])
            .unwrap();
            CommitRequest {
                batch: Batch::Checked(tx),
                conflict: false,
                limit_exceeded: None,
                reply: mpsc::sync_channel(1).0,
            }
        };
        let mut group = [
            request(b"prefix1"),
            request(b"dependent"),
            request(b"other"),
        ];
        apply_group_tx(&db.db, &mut group, &db.revision, Durability::Full).unwrap();
        assert!(!group[0].conflict);
        assert!(group[1].conflict);
        assert!(!group[2].conflict);
        let rows = db.scan_all("items").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, b"other");
        assert_eq!(rows[1].0, b"prefix1");
    }

    #[test]
    fn writer_halts_subsequent_writes_after_durable_sync_failure() {
        let (db, state) = probed();
        db.put("items", b"k1", b"v1").unwrap();
        state.store(u64::MAX, Ordering::Release);
        assert!(db.put("items", b"k2", b"v2").is_err());
        assert!(!db.writer_healthy());
        // Even if the underlying I/O device recovers, the writer stays halted until reopen.
        state.store(0, Ordering::Release);
        assert!(matches!(
            db.put("items", b"k3", b"v3"),
            Err(HpqlError::Storage(_))
        ));
    }
}

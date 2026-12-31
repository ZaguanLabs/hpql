#![forbid(unsafe_code)]

//! Per-database isolated encrypted storage (`system.hpqldb` + `databases/<db>.hpqldb`).
//!
//! Each logical database lives in its own independent `HPQLENC2` encrypted file with a
//! distinct random `db_id`, derived subkeys, `flock`, `redb` tree, and writer thread.
//! Corruption or I/O failure in one user database quarantines only that database while
//! `system.hpqldb` and all other databases remain online.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use hpql_core::HpqlError;
use hpql_crypto::MasterKey;

use crate::transaction::{Read, StagedTable};
use crate::{
    BatchOp, DiskReserve, HeaderFeatures, KvPairs, ReadView, RedbStorage, RowScan, RowVisitor,
    StorageEngine, Transaction,
};

/// Filename for the internal system catalog/auth database inside a data directory.
pub const SYSTEM_DB_FILE: &str = "system.hpqldb";
/// Subdirectory holding one encrypted `.hpqldb` file per logical user database.
pub const DATABASES_DIR: &str = "databases";
/// Legacy single-file database filename detected to prevent silent empty reinitialization.
pub const LEGACY_DB_FILE: &str = "hpql.hpqldb";

const SYSTEM_CACHE_CAP: usize = 8 * 1024 * 1024;
const MIN_DB_CACHE: usize = 4 * 1024 * 1024;

/// Routes a logical storage table name (`db:<name>:tbl:...`, `db:<name>:idx:...`, or
/// `db:<name>:fts:...`) to its logical database name, or `None` for internal system tables
/// (`__hpql_meta`).
#[must_use]
pub fn storage_table_db(table: &str) -> Option<&str> {
    let rest = table.strip_prefix("db:")?;
    let (db, suffix) = rest.split_once(':')?;
    if db.is_empty()
        || !(suffix.starts_with("tbl:")
            || suffix.starts_with("idx:")
            || suffix.starts_with("fts:")
            || suffix.starts_with("vec:"))
    {
        return None;
    }
    Some(db)
}

fn validate_db_filename(db: &str) -> Result<(), HpqlError> {
    if db.is_empty()
        || db.len() > 64
        || !db
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(HpqlError::InvalidIdentifier(db.to_owned()));
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<(), HpqlError> {
    fs::create_dir_all(path).map_err(|e| {
        HpqlError::Storage(format!(
            "failed to create directory `{}`: {e}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
            HpqlError::Storage(format!(
                "failed to secure directory `{}`: {e}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

#[derive(Debug)]
enum DbSlot {
    Open(Arc<RedbStorage>),
    Faulted(String),
}

#[derive(Debug)]
struct MultiDbInner {
    data_dir: PathBuf,
    databases_dir: PathBuf,
    master_key: MasterKey,
    db_cache_bytes: usize,
    disk: Option<Arc<DiskReserve>>,
    system: Arc<RedbStorage>,
    dbs: RwLock<HashMap<String, DbSlot>>,
}

impl MultiDbInner {
    fn db_path(&self, db: &str) -> Result<PathBuf, HpqlError> {
        validate_db_filename(db)?;
        Ok(self.databases_dir.join(format!("{db}.hpqldb")))
    }

    fn store_for_table(
        &self,
        table: &str,
        create_missing: bool,
    ) -> Result<Arc<RedbStorage>, HpqlError> {
        match storage_table_db(table) {
            None => Ok(Arc::clone(&self.system)),
            Some(db) => self.get_or_open_db(db, create_missing),
        }
    }

    fn get_or_open_db(
        &self,
        db: &str,
        create_missing: bool,
    ) -> Result<Arc<RedbStorage>, HpqlError> {
        validate_db_filename(db)?;
        {
            let guard = self
                .dbs
                .read()
                .map_err(|_| HpqlError::Storage("database registry lock poisoned".into()))?;
            if let Some(slot) = guard.get(db) {
                return match slot {
                    DbSlot::Open(store) => Ok(Arc::clone(store)),
                    DbSlot::Faulted(reason) => Err(HpqlError::Storage(format!(
                        "database `{db}` is quarantined due to storage error: {reason}"
                    ))),
                };
            }
        }
        let mut guard = self
            .dbs
            .write()
            .map_err(|_| HpqlError::Storage("database registry lock poisoned".into()))?;
        if let Some(slot) = guard.get(db) {
            return match slot {
                DbSlot::Open(store) => Ok(Arc::clone(store)),
                DbSlot::Faulted(reason) => Err(HpqlError::Storage(format!(
                    "database `{db}` is quarantined due to storage error: {reason}"
                ))),
            };
        }
        let path = self.db_path(db)?;
        let exists = path
            .try_exists()
            .map_err(|e| HpqlError::Storage(e.to_string()))?;
        if !exists {
            if !create_missing {
                return Err(HpqlError::Storage(format!(
                    "database file for `{db}` does not exist"
                )));
            }
            if let Some(disk) = &self.disk
                && !disk.ready()
            {
                return Err(HpqlError::ResourceLimit(
                    "cannot verify sufficient disk space for database creation".into(),
                ));
            }
        }
        let opened = if exists {
            RedbStorage::open_existing_with_disk(
                &path,
                &self.master_key,
                self.db_cache_bytes,
                self.disk.clone(),
            )
        } else {
            RedbStorage::open_encrypted_with_disk(
                &path,
                &self.master_key,
                self.db_cache_bytes,
                self.disk.clone(),
            )
        };
        match opened {
            Ok(store) => {
                if !exists {
                    let sys_features = self.system.header_features();
                    if sys_features != HeaderFeatures::ZERO {
                        store.ensure_header_features(sys_features)?;
                    }
                }
                let arc = Arc::new(store);
                guard.insert(db.to_owned(), DbSlot::Open(Arc::clone(&arc)));
                Ok(arc)
            }
            Err(err) => {
                let reason = err.to_string();
                if exists {
                    tracing::error!(database = %db, error = %reason, "quarantining corrupt database file");
                    guard.insert(db.to_owned(), DbSlot::Faulted(reason));
                }
                Err(err)
            }
        }
    }

    fn open_all_existing_dbs(&self) -> Result<(), HpqlError> {
        let entries = fs::read_dir(&self.databases_dir).map_err(|e| {
            HpqlError::Storage(format!(
                "failed to scan databases directory `{}`: {e}",
                self.databases_dir.display()
            ))
        })?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            let Some(db) = name.strip_suffix(".hpqldb") else {
                continue;
            };
            if db.starts_with('.') || validate_db_filename(db).is_err() {
                continue;
            }
            names.push((db.to_owned(), entry.path()));
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));

        let mut guard = self
            .dbs
            .write()
            .map_err(|_| HpqlError::Storage("database registry lock poisoned".into()))?;
        for (db, path) in names {
            match RedbStorage::open_existing_with_disk(
                &path,
                &self.master_key,
                self.db_cache_bytes,
                self.disk.clone(),
            ) {
                Ok(store) => {
                    guard.insert(db, DbSlot::Open(Arc::new(store)));
                }
                Err(err) => {
                    let reason = err.to_string();
                    tracing::error!(
                        database = %db,
                        path = %path.display(),
                        error = %reason,
                        "database file failed to open; quarantining database while healthy databases remain online"
                    );
                    guard.insert(db, DbSlot::Faulted(reason));
                }
            }
        }
        Ok(())
    }
}

/// Multi-file encrypted storage engine with a dedicated internal system database
/// (`system.hpqldb`) and isolated per-database files (`databases/<db>.hpqldb`).
#[derive(Debug)]
pub struct MultiDbStorage {
    inner: Arc<MultiDbInner>,
}

impl MultiDbStorage {
    /// Opens or creates a multi-database data directory with a shared disk reserve guard.
    ///
    /// Fails closed if a legacy single-file `hpql.hpqldb` is present without `system.hpqldb`
    /// so an existing database is never silently ignored.
    pub fn open_encrypted_guarded(
        data_dir: &Path,
        master_key: &MasterKey,
        total_cache_bytes: usize,
        minimum_free_bytes: u64,
    ) -> Result<Self, HpqlError> {
        ensure_private_dir(data_dir)?;
        let system_path = data_dir.join(SYSTEM_DB_FILE);
        let legacy_path = data_dir.join(LEGACY_DB_FILE);
        if !system_path
            .try_exists()
            .map_err(|e| HpqlError::Storage(e.to_string()))?
            && legacy_path
                .try_exists()
                .map_err(|e| HpqlError::Storage(e.to_string()))?
        {
            return Err(HpqlError::Storage(format!(
                "legacy single-file database `{}` found without `{SYSTEM_DB_FILE}`; run `hpql migrate-layout` to split into per-database files",
                legacy_path.display()
            )));
        }
        let databases_dir = data_dir.join(DATABASES_DIR);
        ensure_private_dir(&databases_dir)?;

        let disk = Arc::new(DiskReserve::new(&system_path, minimum_free_bytes)?);
        let system_cache = total_cache_bytes.clamp(MIN_DB_CACHE, SYSTEM_CACHE_CAP);
        let db_cache_bytes = (total_cache_bytes / 4).max(MIN_DB_CACHE);
        let system = Arc::new(RedbStorage::open_encrypted_with_disk(
            &system_path,
            master_key,
            system_cache,
            Some(Arc::clone(&disk)),
        )?);
        let inner = Arc::new(MultiDbInner {
            data_dir: data_dir.to_owned(),
            databases_dir,
            master_key: master_key.duplicate(),
            db_cache_bytes,
            disk: Some(disk),
            system,
            dbs: RwLock::new(HashMap::new()),
        });
        inner.open_all_existing_dbs()?;
        Ok(Self { inner })
    }

    /// Opens an existing multi-database directory for offline maintenance without creating
    /// a new `system.hpqldb` if absent.
    pub fn open_existing(data_dir: &Path, master_key: &MasterKey) -> Result<Self, HpqlError> {
        let system_path = data_dir.join(SYSTEM_DB_FILE);
        let databases_dir = data_dir.join(DATABASES_DIR);
        let system = Arc::new(RedbStorage::open_existing(&system_path, master_key)?);
        ensure_private_dir(&databases_dir)?;
        let inner = Arc::new(MultiDbInner {
            data_dir: data_dir.to_owned(),
            databases_dir,
            master_key: master_key.duplicate(),
            db_cache_bytes: 32 * 1024 * 1024,
            disk: None,
            system,
            dbs: RwLock::new(HashMap::new()),
        });
        inner.open_all_existing_dbs()?;
        Ok(Self { inner })
    }

    /// Opens or initializes a fresh multi-database directory (without disk reserve guard).
    pub fn open_encrypted(
        data_dir: &Path,
        master_key: &MasterKey,
        total_cache_bytes: usize,
    ) -> Result<Self, HpqlError> {
        ensure_private_dir(data_dir)?;
        let system_path = data_dir.join(SYSTEM_DB_FILE);
        let databases_dir = data_dir.join(DATABASES_DIR);
        ensure_private_dir(&databases_dir)?;
        let system_cache = total_cache_bytes.clamp(MIN_DB_CACHE, SYSTEM_CACHE_CAP);
        let db_cache_bytes = (total_cache_bytes / 4).max(MIN_DB_CACHE);
        let system = Arc::new(RedbStorage::open_encrypted_with_cache(
            &system_path,
            master_key,
            system_cache,
        )?);
        let inner = Arc::new(MultiDbInner {
            data_dir: data_dir.to_owned(),
            databases_dir,
            master_key: master_key.duplicate(),
            db_cache_bytes,
            disk: None,
            system,
            dbs: RwLock::new(HashMap::new()),
        });
        inner.open_all_existing_dbs()?;
        Ok(Self { inner })
    }

    /// Returns the shared filesystem disk reserve guard, if configured.
    pub fn disk_reserve(&self) -> Option<Arc<DiskReserve>> {
        self.inner.disk.clone()
    }

    /// Returns the root data directory path.
    pub fn data_dir(&self) -> &Path {
        &self.inner.data_dir
    }

    /// Returns the number of currently open healthy user databases.
    pub fn open_database_count(&self) -> usize {
        self.inner.dbs.read().map_or(0, |guard| {
            guard
                .values()
                .filter(|slot| matches!(slot, DbSlot::Open(_)))
                .count()
        })
    }

    /// Verifies `system.hpqldb` and every database file in `data_dir` offline via `redb::check_integrity`.
    pub fn verify_staged_dir(data_dir: &Path, master_key: &MasterKey) -> Result<(), HpqlError> {
        RedbStorage::verify_staged(&data_dir.join(SYSTEM_DB_FILE), master_key)?;
        let dbs_dir = data_dir.join(DATABASES_DIR);
        if dbs_dir
            .try_exists()
            .map_err(|e| HpqlError::Storage(e.to_string()))?
        {
            for entry in fs::read_dir(&dbs_dir).map_err(|e| HpqlError::Storage(e.to_string()))? {
                let entry = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n.ends_with(".hpqldb"))
                {
                    RedbStorage::verify_staged(&entry.path(), master_key)?;
                }
            }
        }
        Ok(())
    }

    /// Compacts `system.hpqldb` and either all user databases (`target = None`) or one
    /// specific database (`target = Some(db)`) offline.
    pub fn compact_dir(
        data_dir: &Path,
        master_key: &MasterKey,
        target: Option<&str>,
    ) -> Result<Vec<(String, bool)>, HpqlError> {
        let mut results = Vec::new();
        if let Some(db) = target {
            validate_db_filename(db)?;
            let path = data_dir.join(DATABASES_DIR).join(format!("{db}.hpqldb"));
            let changed = RedbStorage::compact_encrypted(&path, master_key)?;
            results.push((db.to_owned(), changed));
            return Ok(results);
        }
        let sys_changed =
            RedbStorage::compact_encrypted(data_dir.join(SYSTEM_DB_FILE), master_key)?;
        results.push(("system".to_owned(), sys_changed));
        let dbs_dir = data_dir.join(DATABASES_DIR);
        if dbs_dir
            .try_exists()
            .map_err(|e| HpqlError::Storage(e.to_string()))?
        {
            let mut entries: Vec<(String, PathBuf)> = Vec::new();
            for entry in fs::read_dir(&dbs_dir).map_err(|e| HpqlError::Storage(e.to_string()))? {
                let entry = entry.map_err(|e| HpqlError::Storage(e.to_string()))?;
                if let Some(db) = entry
                    .file_name()
                    .to_str()
                    .and_then(|n| n.strip_suffix(".hpqldb"))
                    && !db.starts_with('.')
                    && validate_db_filename(db).is_ok()
                {
                    entries.push((db.to_owned(), entry.path()));
                }
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (db, path) in entries {
                let changed = RedbStorage::compact_encrypted(&path, master_key)?;
                results.push((db, changed));
            }
        }
        Ok(results)
    }

    /// Returns `true` when `path` is an existing multi-DB directory (`system.hpqldb` present).
    pub fn is_multi_db_dir(path: &Path) -> bool {
        path.is_dir() && path.join(SYSTEM_DB_FILE).is_file()
    }
}

struct MultiSnapshot {
    inner: Arc<MultiDbInner>,
    system_tx: Mutex<Option<Arc<Transaction>>>,
    db_txs: Mutex<HashMap<String, Arc<Transaction>>>,
}

impl MultiSnapshot {
    fn new(inner: Arc<MultiDbInner>, eager_db: Option<&str>) -> Result<Self, HpqlError> {
        let sys = Arc::new(inner.system.begin_transaction()?);
        let mut db_txs = HashMap::new();
        if let Some(db) = eager_db {
            // Only eagerly pin if the DB exists and is healthy; faulted DBs surface on first query.
            if let Ok(store) = inner.get_or_open_db(db, false) {
                db_txs.insert(db.to_owned(), Arc::new(store.begin_transaction()?));
            }
        }
        Ok(Self {
            inner,
            system_tx: Mutex::new(Some(sys)),
            db_txs: Mutex::new(db_txs),
        })
    }

    fn snapshot_for(&self, table: &str) -> Result<Arc<Transaction>, HpqlError> {
        // Clone the `Arc<Transaction>` and drop the mutex BEFORE invoking any caller callback
        // so re-entrant reads inside `visit` / `walk_rows` (e.g. FK verification) never deadlock.
        match storage_table_db(table) {
            None => self
                .system_tx
                .lock()
                .map_err(|_| HpqlError::Storage("system snapshot lock poisoned".into()))?
                .as_ref()
                .map(Arc::clone)
                .ok_or_else(|| HpqlError::Storage("system snapshot already consumed".into())),
            Some(db) => {
                let mut guard = self
                    .db_txs
                    .lock()
                    .map_err(|_| HpqlError::Storage("db snapshot lock poisoned".into()))?;
                if let Some(tx) = guard.get(db) {
                    return Ok(Arc::clone(tx));
                }
                let store = self.inner.get_or_open_db(db, true)?;
                let tx = Arc::new(store.begin_transaction()?);
                guard.insert(db.to_owned(), Arc::clone(&tx));
                Ok(tx)
            }
        }
    }

    fn with_view<T>(
        &self,
        table: &str,
        f: impl FnOnce(&dyn ReadView) -> Result<T, HpqlError>,
    ) -> Result<T, HpqlError> {
        let tx = self.snapshot_for(table)?;
        f(tx.snapshot())
    }
}

impl ReadView for MultiSnapshot {
    fn estimate_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        cap: usize,
    ) -> Result<Option<usize>, HpqlError> {
        self.with_view(table, |v| v.estimate_prefix(table, prefix, cap))
    }

    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError> {
        self.with_view(table, |v| v.get(table, key))
    }

    fn get_with(
        &self,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        self.with_view(table, |v| v.get_with(table, key, visitor))
    }

    fn prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        self.with_view(table, |v| v.prefix_exists(table, prefix))
    }

    fn count_prefix(&self, table: &str, prefix: &[u8]) -> Result<u64, HpqlError> {
        self.with_view(table, |v| v.count_prefix(table, prefix))
    }

    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.with_view(table, |v| v.walk_prefix_raw(table, prefix, reverse, visitor))
    }

    fn matches_value(
        &self,
        table: &str,
        key: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        self.with_view(table, |v| v.matches_value(table, key, expected))
    }

    fn get_many(&self, table: &str, keys: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, HpqlError> {
        self.with_view(table, |v| v.get_many(table, keys))
    }

    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError> {
        self.with_view(table, |v| v.scan_prefix(table, prefix))
    }

    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        self.with_view(scan.data, |v| v.walk_rows(scan, visitor))
    }

    fn walk_rows_pruned(
        &self,
        scan: RowScan<'_>,
        pred: &crate::ZonePredicate,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<crate::PruneStats, HpqlError> {
        self.with_view(scan.data, |v| v.walk_rows_pruned(scan, pred, visitor))
    }

    fn walk_rows_top_n_ordered(
        &self,
        scan: RowScan<'_>,
        sort_col: usize,
        desc: bool,
        pred: Option<&crate::ZonePredicate>,
        can_skip_block: &mut dyn FnMut(&crate::BlockZoneMap) -> bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<crate::PruneStats, HpqlError> {
        self.with_view(scan.data, |v| {
            v.walk_rows_top_n_ordered(scan, sort_col, desc, pred, can_skip_block, visitor)
        })
    }

    fn walk_rows_range(
        &self,
        scan: crate::RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.with_view(scan.data, |v| v.walk_rows_range(scan, visitor))
    }

    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        self.with_view(table, |v| v.row_count(table))
    }

    fn scan_index_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefix: &[u8],
        limit: Option<usize>,
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        self.with_view(data_table, |v| {
            v.scan_index_lookup(index_table, data_table, prefix, limit)
        })
    }

    fn scan_index_multi_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefixes: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        self.with_view(data_table, |v| {
            v.scan_index_multi_lookup(index_table, data_table, prefixes)
        })
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.with_view(table, |v| v.scan_all(table))
    }

    fn visit_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        visitor: &mut crate::Visitor<'_>,
    ) -> Result<(), HpqlError> {
        self.with_view(table, |v| v.visit_prefix(table, prefix, visitor))
    }

    fn visit(&self, table: &str, visitor: &mut crate::Visitor<'_>) -> Result<(), HpqlError> {
        self.with_view(table, |v| v.visit(table, visitor))
    }

    fn scan_window(&self, table: &str, offset: usize, limit: usize) -> Result<KvPairs, HpqlError> {
        self.with_view(table, |v| v.scan_window(table, offset, limit))
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

impl ReadView for MultiDbStorage {
    fn estimate_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        cap: usize,
    ) -> Result<Option<usize>, HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .estimate_prefix(table, prefix, cap)
    }

    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError> {
        self.inner.store_for_table(table, true)?.get(table, key)
    }

    fn get_with(
        &self,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .get_with(table, key, visitor)
    }

    fn prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .prefix_exists(table, prefix)
    }

    fn count_prefix(&self, table: &str, prefix: &[u8]) -> Result<u64, HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .count_prefix(table, prefix)
    }

    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .walk_prefix_raw(table, prefix, reverse, visitor)
    }

    fn matches_value(
        &self,
        table: &str,
        key: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .matches_value(table, key, expected)
    }

    fn get_many(&self, table: &str, keys: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .get_many(table, keys)
    }

    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .scan_prefix(table, prefix)
    }

    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        self.inner
            .store_for_table(scan.data, true)?
            .walk_rows(scan, visitor)
    }

    fn walk_rows_pruned(
        &self,
        scan: RowScan<'_>,
        pred: &crate::ZonePredicate,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<crate::PruneStats, HpqlError> {
        self.inner
            .store_for_table(scan.data, true)?
            .walk_rows_pruned(scan, pred, visitor)
    }

    fn walk_rows_top_n_ordered(
        &self,
        scan: RowScan<'_>,
        sort_col: usize,
        desc: bool,
        pred: Option<&crate::ZonePredicate>,
        can_skip_block: &mut dyn FnMut(&crate::BlockZoneMap) -> bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<crate::PruneStats, HpqlError> {
        self.inner
            .store_for_table(scan.data, true)?
            .walk_rows_top_n_ordered(scan, sort_col, desc, pred, can_skip_block, visitor)
    }

    fn walk_rows_range(
        &self,
        scan: crate::RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.inner
            .store_for_table(scan.data, true)?
            .walk_rows_range(scan, visitor)
    }

    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        self.inner.store_for_table(table, true)?.row_count(table)
    }

    fn scan_index_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefix: &[u8],
        limit: Option<usize>,
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        self.inner
            .store_for_table(data_table, true)?
            .scan_index_lookup(index_table, data_table, prefix, limit)
    }

    fn scan_index_multi_lookup(
        &self,
        index_table: &str,
        data_table: &str,
        prefixes: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, HpqlError> {
        self.inner
            .store_for_table(data_table, true)?
            .scan_index_multi_lookup(index_table, data_table, prefixes)
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.inner.store_for_table(table, true)?.scan_all(table)
    }

    fn visit_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        visitor: &mut crate::Visitor<'_>,
    ) -> Result<(), HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .visit_prefix(table, prefix, visitor)
    }

    fn visit(&self, table: &str, visitor: &mut crate::Visitor<'_>) -> Result<(), HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .visit(table, visitor)
    }

    fn scan_window(&self, table: &str, offset: usize, limit: usize) -> Result<KvPairs, HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .scan_window(table, offset, limit)
    }
}

fn validate_reads_against_live(
    live: &RedbStorage,
    snapshot: &dyn ReadView,
    reads: &BTreeSet<Read>,
) -> Result<(), HpqlError> {
    for read in reads {
        match read {
            Read::Key(table, key) => {
                if live.get(table, key)? != snapshot.get(table, key)? {
                    return Err(HpqlError::TransactionConflict);
                }
            }
            Read::Prefix(table, prefix) => {
                if live.scan_prefix(table, prefix)? != snapshot.scan_prefix(table, prefix)? {
                    return Err(HpqlError::TransactionConflict);
                }
            }
        }
    }
    Ok(())
}

impl StorageEngine for MultiDbStorage {
    fn writer_healthy(&self) -> bool {
        self.inner.system.writer_healthy()
    }

    fn header_features(&self) -> HeaderFeatures {
        self.inner.system.header_features()
    }

    fn ensure_header_features(&self, required: HeaderFeatures) -> Result<(), HpqlError> {
        self.inner.system.ensure_header_features(required)?;
        let open_stores: Vec<Arc<RedbStorage>> = {
            let guard = self
                .inner
                .dbs
                .read()
                .map_err(|_| HpqlError::Storage("database registry lock poisoned".into()))?;
            guard
                .values()
                .filter_map(|slot| match slot {
                    DbSlot::Open(store) if store.writer_healthy() => Some(Arc::clone(store)),
                    _ => None,
                })
                .collect()
        };
        for store in open_stores {
            store.ensure_header_features(required)?;
        }
        Ok(())
    }

    fn is_multi_db(&self) -> bool {
        true
    }

    fn degraded_databases(&self) -> Vec<(String, String)> {
        let Ok(guard) = self.inner.dbs.read() else {
            return vec![("*".to_owned(), "database registry lock poisoned".to_owned())];
        };
        let mut out = Vec::new();
        for (name, slot) in &*guard {
            match slot {
                DbSlot::Faulted(reason) => out.push((name.clone(), reason.clone())),
                DbSlot::Open(store) if store.commit_outcome_unknown() => {
                    out.push((
                        name.clone(),
                        "database state uncertain after failed commit; reopen required".to_owned(),
                    ));
                }
                DbSlot::Open(store) if !store.writer_healthy() => {
                    out.push((name.clone(), "database writer halted".to_owned()));
                }
                DbSlot::Open(_) => {}
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn create_database(&self, db: &str) -> Result<(), HpqlError> {
        let _ = self.inner.get_or_open_db(db, true)?;
        Ok(())
    }

    fn drop_database(&self, db: &str) -> Result<(), HpqlError> {
        let path = self.inner.db_path(db)?;
        let removed = {
            let mut guard = self
                .inner
                .dbs
                .write()
                .map_err(|_| HpqlError::Storage("database registry lock poisoned".into()))?;
            guard.remove(db)
        };
        // Drop the `RedbStorage` handle before unlinking so its writer thread and flock close cleanly.
        drop(removed);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(HpqlError::Storage(format!(
                "failed to remove database file `{}`: {e}",
                path.display()
            ))),
        }
    }

    fn begin_transaction(&self) -> Result<Transaction, HpqlError> {
        let snap = MultiSnapshot::new(Arc::clone(&self.inner), None)?;
        Ok(Transaction::new(Box::new(snap)))
    }

    fn begin_db_transaction(&self, db: &str) -> Result<Transaction, HpqlError> {
        let snap = MultiSnapshot::new(Arc::clone(&self.inner), Some(db))?;
        Ok(Transaction::new(Box::new(snap)))
    }

    #[allow(clippy::too_many_lines)]
    fn commit(&self, tx: Transaction) -> Result<(), HpqlError> {
        let (sys_tx_arc, mut db_snaps) = {
            let multi = tx
                .snapshot
                .as_any()
                .and_then(|a| a.downcast_ref::<MultiSnapshot>())
                .ok_or_else(|| {
                    HpqlError::Storage(
                        "transaction snapshot does not belong to MultiDbStorage".into(),
                    )
                })?;
            let sys = multi
                .system_tx
                .lock()
                .map_err(|_| HpqlError::Storage("system snapshot lock poisoned".into()))?
                .take()
                .ok_or_else(|| HpqlError::Storage("system snapshot already consumed".into()))?;
            let snaps = std::mem::take(
                &mut *multi
                    .db_txs
                    .lock()
                    .map_err(|_| HpqlError::Storage("db snapshot lock poisoned".into()))?,
            );
            (sys, snaps)
        };
        let mut sys_tx = Arc::try_unwrap(sys_tx_arc)
            .map_err(|_| HpqlError::Storage("system snapshot still borrowed".into()))?;

        let reads = tx
            .reads
            .into_inner()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        let mut sys_reads = BTreeSet::new();
        let mut db_reads: BTreeMap<String, BTreeSet<Read>> = BTreeMap::new();
        for read in reads.entries {
            let table = match &read {
                Read::Key(t, _) | Read::Prefix(t, _) => t.as_str(),
            };
            match storage_table_db(table) {
                None => {
                    sys_reads.insert(read);
                }
                Some(db) => {
                    db_reads.entry(db.to_owned()).or_default().insert(read);
                }
            }
        }

        let mut sys_changes: BTreeMap<String, StagedTable> = BTreeMap::new();
        let mut db_changes: BTreeMap<String, BTreeMap<String, StagedTable>> = BTreeMap::new();
        for (table, rows) in tx.changes {
            match storage_table_db(&table) {
                None => {
                    sys_changes.insert(table, rows);
                }
                Some(db) => {
                    db_changes
                        .entry(db.to_owned())
                        .or_default()
                        .insert(table, rows);
                }
            }
        }

        if sys_changes.is_empty() && db_changes.is_empty() {
            return Ok(());
        }
        // Pre-validate system read dependencies BEFORE mutating any user database file so
        // system-side conflicts fail cleanly without leaving partial user-DB commits behind.
        if !sys_reads.is_empty() {
            validate_reads_against_live(&self.inner.system, sys_tx.snapshot(), &sys_reads)?;
        }
        // Validate read-only user-DB dependencies (e.g. empty-table ALTER TABLE watch) before commit.
        for (db, rset) in &db_reads {
            if !db_changes.contains_key(db)
                && let Some(db_tx) = db_snaps.get(db)
            {
                let store = self.inner.get_or_open_db(db, false)?;
                validate_reads_against_live(&store, db_tx.snapshot(), rset)?;
            }
        }
        // For multi-file commits, fail fast BEFORE mutating any file if system or any target
        // user database is halted or blocked by disk reserve checks.
        let multi_file = db_changes.len() + usize::from(!sys_changes.is_empty()) > 1;
        if multi_file && !sys_changes.is_empty() {
            self.inner.system.check_writable()?;
        }
        let mut prepared_dbs = Vec::with_capacity(db_changes.len());
        for (db, changes) in db_changes {
            let store = self.inner.get_or_open_db(&db, true)?;
            if multi_file {
                store.check_writable()?;
            }
            let mut db_tx = match db_snaps.remove(&db) {
                Some(pinned) => Arc::try_unwrap(pinned)
                    .map_err(|_| HpqlError::Storage("db snapshot still borrowed".into()))?,
                None => store.begin_transaction()?,
            };
            if let Some(rset) = db_reads.remove(&db) {
                db_tx
                    .reads
                    .lock()
                    .map_err(|_| HpqlError::Storage("db read set poisoned".into()))?
                    .replace_entries(rset);
            }
            db_tx.changes = changes;
            prepared_dbs.push((store, db_tx));
        }
        // Commit each modified user database via its dedicated RedbStorage OCC writer thread.
        // Once any file has committed, a failure in any remaining file MUST surface as
        // `CommitOutcomeUnknown` (never a retryable `TransactionConflict`).
        let mut committed_any = false;
        for (store, db_tx) in prepared_dbs {
            if let Err(err) = store.commit(db_tx) {
                if committed_any {
                    return Err(HpqlError::CommitOutcomeUnknown(format!(
                        "multi-database commit failed after earlier database committed: {err}"
                    )));
                }
                return Err(err);
            }
            committed_any = true;
        }
        // Commit system metadata (catalog, users, grants, schema_generation) last for crash safety.
        if !sys_changes.is_empty() {
            sys_tx
                .reads
                .lock()
                .map_err(|_| HpqlError::Storage("system read set poisoned".into()))?
                .replace_entries(sys_reads);
            sys_tx.changes = sys_changes;
            if let Err(err) = self.inner.system.commit(sys_tx) {
                if committed_any {
                    return Err(HpqlError::CommitOutcomeUnknown(format!(
                        "system metadata commit failed after user database committed: {err}"
                    )));
                }
                return Err(err);
            }
        }
        Ok(())
    }

    fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), HpqlError> {
        self.inner
            .store_for_table(table, true)?
            .put(table, key, value)
    }

    fn delete(&self, table: &str, key: &[u8]) -> Result<bool, HpqlError> {
        self.inner.store_for_table(table, true)?.delete(table, key)
    }

    fn apply_batch(&self, ops: &[BatchOp]) -> Result<(), HpqlError> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut sys_ops = Vec::new();
        let mut db_ops: BTreeMap<String, Vec<BatchOp>> = BTreeMap::new();
        for op in ops {
            let table = match op {
                BatchOp::Put { table, .. } | BatchOp::Delete { table, .. } => table.as_str(),
            };
            match storage_table_db(table) {
                None => sys_ops.push(op.clone()),
                Some(db) => db_ops.entry(db.to_owned()).or_default().push(op.clone()),
            }
        }
        let mut committed_any = false;
        for (db, batch) in db_ops {
            let store = self.inner.get_or_open_db(&db, true)?;
            if let Err(err) = store.apply_batch(&batch) {
                if committed_any {
                    return Err(HpqlError::CommitOutcomeUnknown(format!(
                        "multi-database batch failed after earlier database committed: {err}"
                    )));
                }
                return Err(err);
            }
            committed_any = true;
        }
        if !sys_ops.is_empty()
            && let Err(err) = self.inner.system.apply_batch(&sys_ops)
        {
            if committed_any {
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "system batch failed after user database committed: {err}"
                )));
            }
            return Err(err);
        }
        Ok(())
    }

    fn bulk_put_flat_sorted(
        &self,
        tables: Vec<(String, crate::FlatKvTable)>,
    ) -> Result<(), HpqlError> {
        if tables.iter().all(|(_, flat)| flat.is_empty()) {
            return Ok(());
        }
        let mut sys_tables = Vec::new();
        let mut db_tables: BTreeMap<String, Vec<(String, crate::FlatKvTable)>> = BTreeMap::new();
        for (table, flat) in tables {
            if flat.is_empty() {
                continue;
            }
            match storage_table_db(&table) {
                None => sys_tables.push((table, flat)),
                Some(db) => db_tables
                    .entry(db.to_owned())
                    .or_default()
                    .push((table, flat)),
            }
        }
        let mut committed_any = false;
        for (db, batch) in db_tables {
            let store = self.inner.get_or_open_db(&db, true)?;
            if let Err(err) = store.bulk_put_flat_sorted(batch) {
                if committed_any {
                    return Err(HpqlError::CommitOutcomeUnknown(format!(
                        "multi-database bulk write failed after earlier database committed: {err}"
                    )));
                }
                return Err(err);
            }
            committed_any = true;
        }
        if !sys_tables.is_empty()
            && let Err(err) = self.inner.system.bulk_put_flat_sorted(sys_tables)
        {
            if committed_any {
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "system bulk write failed after user database committed: {err}"
                )));
            }
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolates_corrupt_database_while_keeping_system_and_healthy_dbs_online()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let key = MasterKey::generate();

        {
            let store = MultiDbStorage::open_encrypted(dir.path(), &key, 16 << 20)?;
            store.create_database("site_a")?;
            store.create_database("site_b")?;
            store.put("__hpql_meta", b"catalog", b"meta_ok")?;
            store.put("db:site_a:tbl:users", b"k1", b"alice")?;
            store.put("db:site_b:tbl:posts", b"k1", b"hello")?;
        }

        let sys_file = dir.path().join(SYSTEM_DB_FILE);
        let a_file = dir.path().join(DATABASES_DIR).join("site_a.hpqldb");
        let b_file = dir.path().join(DATABASES_DIR).join("site_b.hpqldb");
        assert_eq!(&fs::read(&sys_file)?[..8], b"HPQLENC2");
        assert_eq!(&fs::read(&a_file)?[..8], b"HPQLENC2");
        assert_eq!(&fs::read(&b_file)?[..8], b"HPQLENC2");
        // Distinct random 128-bit db_ids ensure cryptographic domain separation across databases.
        assert_ne!(&fs::read(&a_file)?[8..24], &fs::read(&b_file)?[8..24]);

        // Corrupt site_b.hpqldb on disk.
        let mut raw_b = fs::read(&b_file)?;
        for byte in &mut raw_b[..64] {
            *byte ^= 0xFF;
        }
        fs::write(&b_file, &raw_b)?;

        // Reopen: system and site_a MUST stay 100% online; ONLY site_b is quarantined!
        let reopened = MultiDbStorage::open_encrypted(dir.path(), &key, 16 << 20)?;
        assert!(reopened.writer_healthy());
        assert_eq!(
            reopened.get("__hpql_meta", b"catalog")?,
            Some(b"meta_ok".to_vec())
        );
        assert_eq!(
            reopened.get("db:site_a:tbl:users", b"k1")?,
            Some(b"alice".to_vec())
        );
        reopened.put("db:site_a:tbl:users", b"k2", b"bob")?;
        assert_eq!(
            reopened.get("db:site_a:tbl:users", b"k2")?,
            Some(b"bob".to_vec())
        );

        let degraded = reopened.degraded_databases();
        assert_eq!(degraded.len(), 1);
        assert_eq!(degraded[0].0, "site_b");
        assert!(reopened.get("db:site_b:tbl:posts", b"k1").is_err());
        assert!(reopened.put("db:site_b:tbl:posts", b"k2", b"x").is_err());

        // Dropping the quarantined database unlinks the corrupt file and clears degradation.
        reopened.drop_database("site_b")?;
        assert!(!b_file.exists());
        assert!(reopened.degraded_databases().is_empty());
        Ok(())
    }

    #[test]
    fn refuses_legacy_monolithic_file_without_system_db() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let key = MasterKey::generate();
        let legacy = dir.path().join(LEGACY_DB_FILE);
        let _ = RedbStorage::open_encrypted(&legacy, &key)?;
        let err =
            MultiDbStorage::open_encrypted_guarded(dir.path(), &key, 16 << 20, 0).unwrap_err();
        assert!(
            err.to_string().contains("migrate-layout"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn system_conflict_aborts_before_mutating_user_database()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let key = MasterKey::generate();
        let store = MultiDbStorage::open_encrypted(dir.path(), &key, 16 << 20)?;
        store.create_database("app")?;
        store.put("__hpql_meta", b"schema_generation", &1u64.to_le_bytes())?;
        store.put("db:app:tbl:orders", b"k1", b"original")?;

        let mut tx = store.begin_db_transaction("app")?;
        tx.watch_key("__hpql_meta", b"schema_generation")?;
        tx.stage(vec![
            BatchOp::Put {
                table: "db:app:tbl:orders".into(),
                key: b"k2".to_vec(),
                value: b"should_not_leak".to_vec(),
            },
            BatchOp::Put {
                table: "__hpql_meta".into(),
                key: b"schema_generation".to_vec(),
                value: 2u64.to_le_bytes().to_vec(),
            },
        ])?;

        // Advance `schema_generation` concurrently before `tx` commits.
        store.put("__hpql_meta", b"schema_generation", &99u64.to_le_bytes())?;

        assert!(matches!(
            store.commit(tx),
            Err(HpqlError::TransactionConflict)
        ));
        // User database MUST NOT contain uncommitted/partial writes from the rejected tx!
        assert_eq!(store.get("db:app:tbl:orders", b"k2")?, None);
        assert_eq!(
            store.get("db:app:tbl:orders", b"k1")?,
            Some(b"original".to_vec())
        );
        Ok(())
    }
}

#![forbid(unsafe_code)]

//! Embeddable, pure-Rust local HPQL database engine.
//!
//! `hpql-embedded` lets Rust applications link HPQL directly as a library — no external
//! `hpqld` daemon, no C/`SQLite` dependencies, and `#![forbid(unsafe_code)]` end-to-end.
//!
//! # Storage Modes
//! - **Unencrypted local file** ([`Database::open_unencrypted`] / [`Encryption::None`]):
//!   single-file block-compressed `PackedStorage` (`HPQLPK1`) with per-block/manifest/WAL CRC32C
//!   checksums and crash-safe A/B superblocks — zero AEAD overhead for disposable local caches
//!   and developer tools (e.g. code indexers).
//! - **Encrypted local file** ([`Database::open_encrypted`], [`Database::open_with_passphrase`]):
//!   authenticated `XChaCha20-Poly1305` block encryption (`PackedStorage`, `HPQLPKE1`) with
//!   crash-safe A/B superblocks and per-file salted `Argon2id` passphrase derivation.
//! - **In-memory** ([`Database::in_memory`]): fast ephemeral database for tests and scratch work.

mod sqlite;
mod sqlite_import;
mod value;

use std::fs::File;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hpql_core::budget::{InterruptContext, check_interrupt_now, with_interrupt_context};
use hpql_core::{HpqlError, Value};
use hpql_crypto::MasterKey;
use hpql_engine::{
    BulkUniqueTracker, CompiledGet, Engine, FtsHit, Params, PreparedTraverseI64, QueryResult,
    RowMap, Session, StreamingBulkBatch,
};
use hpql_lang::{Statement, parse_statement, split_statements};
use hpql_storage::{Durability, PackedStorage, StorageEngine};
use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use hpql_core::{ColumnDef, ColumnType, FulltextTokenizer, HpqlError as Error, Row, TableDef};
pub use hpql_crypto::MasterKey as EncryptionKey;
pub use hpql_engine::{
    FtsHit as FulltextHit, FtsQueryMode, FtsSearchOptions, Params as QueryParams,
    PreparedTraverseI64 as TraversePlan, RowMap as RawRow,
};
pub use hpql_storage::{CompactPolicy, Durability as StorageDurability, StorageStats};
pub use sqlite::PreparedSql;
pub use sqlite_import::{SqliteImportOptions, SqliteImportStats};
pub use value::{FromValue, IntoValue, RowRef, Rows, value_to_json};

const DEFAULT_EMBEDDED_CACHE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_EMBEDDED_SEARCH_CACHE_BYTES: usize = 4 * 1024 * 1024;

/// Builds an HPQL [`Params`] map ergonomically from key-value pairs.
///
/// # Example
/// ```
/// use hpql_embedded::params;
///
/// let p = params! {
///     "id" => 1_i64,
///     "name" => "Alice",
///     "bio" => Option::<&str>::None,
/// };
/// assert_eq!(p.len(), 3);
/// ```
#[macro_export]
macro_rules! params {
    () => {
        $crate::QueryParams::new()
    };
    ($($key:expr => $val:expr),+ $(,)?) => {{
        let mut map = $crate::QueryParams::new();
        $(
            map.insert(
                ::std::string::String::from($key),
                $crate::IntoValue::into_value($val),
            );
        )+
        map
    }};
}

/// Zeroizing passphrase wrapper so credentials never linger in memory.
#[derive(Zeroize, ZeroizeOnDrop)]
struct SecretPassphrase(Vec<u8>);

impl SecretPassphrase {
    fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretPassphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretPassphrase([REDACTED])")
    }
}

/// Encryption configuration for a local embedded HPQL database file.
pub enum Encryption {
    /// Store blocks unencrypted using single-file `PackedStorage` (`HPQLPK1` with CRC32C checksums; fastest for local caches).
    None,
    /// Authenticated `XChaCha20-Poly1305` (`HPQLPKE1`) using an explicit 256-bit [`MasterKey`].
    Key(MasterKey),
    /// Authenticated `HPQLPKE1` reading a 32-byte key file from disk.
    KeyFile(PathBuf),
    /// Authenticated `HPQLPKE1` deriving a per-file 256-bit key via `Argon2id` from a passphrase.
    Passphrase(String),
}

impl std::fmt::Debug for Encryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("Encryption::None"),
            Self::Key(_) => f.write_str("Encryption::Key([REDACTED])"),
            Self::KeyFile(path) => f.debug_tuple("Encryption::KeyFile").field(path).finish(),
            Self::Passphrase(_) => f.write_str("Encryption::Passphrase([REDACTED])"),
        }
    }
}

#[derive(Debug)]
enum ResolvedBackendMode {
    InMemory,
    Unencrypted(PathBuf),
    Key {
        path: PathBuf,
        key: MasterKey,
    },
    Passphrase {
        path: PathBuf,
        passphrase: SecretPassphrase,
    },
}

impl ResolvedBackendMode {
    fn path(&self) -> Option<&Path> {
        match self {
            Self::InMemory => None,
            Self::Unencrypted(p) | Self::Key { path: p, .. } | Self::Passphrase { path: p, .. } => {
                Some(p.as_path())
            }
        }
    }
}

/// Builder for opening an embedded [`Database`].
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct OpenOptions {
    encryption: Encryption,
    cache_bytes: usize,
    search_cache_bytes: usize,
    durability: Durability,
    strict_indexes: bool,
    database: String,
    create_if_missing: bool,
    read_only: bool,
    auto_compact_segments: Option<usize>,
    zone_maps: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenOptions {
    /// Creates default embedded open options:
    /// - Unencrypted local file (`Encryption::None`)
    /// - 4 MiB `PackedStorage` block/row cache & 4 MiB search cache
    /// - [`Durability::Full`]
    /// - `strict_indexes = true`
    /// - database `"default"`
    /// - `create_if_missing = true`
    /// - `read_only = false`
    #[must_use]
    pub fn new() -> Self {
        Self {
            encryption: Encryption::None,
            cache_bytes: DEFAULT_EMBEDDED_CACHE_BYTES,
            search_cache_bytes: DEFAULT_EMBEDDED_SEARCH_CACHE_BYTES,
            durability: Durability::Full,
            strict_indexes: true,
            database: "default".to_owned(),
            create_if_missing: true,
            read_only: false,
            auto_compact_segments: None,
            zone_maps: true,
        }
    }

    /// Selects explicit encryption mode.
    #[must_use]
    pub fn encryption(mut self, encryption: Encryption) -> Self {
        self.encryption = encryption;
        self
    }

    /// Disables encryption at rest (single-file unencrypted `PackedStorage` `HPQLPK1` with CRC32C checksums).
    #[must_use]
    pub fn unencrypted(mut self) -> Self {
        self.encryption = Encryption::None;
        self
    }

    /// Enables `HPQLPKE1` authenticated encryption with an in-memory [`MasterKey`].
    #[must_use]
    pub fn encrypted_key(mut self, key: MasterKey) -> Self {
        self.encryption = Encryption::Key(key);
        self
    }

    /// Enables `HPQLPKE1` authenticated encryption reading a 32-byte key file from `path`.
    #[must_use]
    pub fn encrypted_key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.encryption = Encryption::KeyFile(path.into());
        self
    }

    /// Enables `HPQLPKE1` authenticated encryption deriving a per-file key from `passphrase`.
    #[must_use]
    pub fn encrypted_passphrase(mut self, passphrase: impl Into<String>) -> Self {
        self.encryption = Encryption::Passphrase(passphrase.into());
        self
    }

    /// Sets the `PackedStorage` block/row cache size in bytes (default: 4 MiB).
    #[must_use]
    pub const fn cache_bytes(mut self, bytes: usize) -> Self {
        self.cache_bytes = bytes;
        self
    }

    /// Sets the shared `SEARCH` scope/postings cache limit in bytes (default: 4 MiB).
    #[must_use]
    pub const fn search_cache_bytes(mut self, bytes: usize) -> Self {
        self.search_cache_bytes = bytes;
        self
    }

    /// Sets the commit durability policy (default: [`Durability::Full`]).
    #[must_use]
    pub const fn durability(mut self, durability: Durability) -> Self {
        self.durability = durability;
        self
    }

    /// Controls strict index enforcement for queries on this handle (default: `true`).
    #[must_use]
    pub const fn strict_indexes(mut self, strict: bool) -> Self {
        self.strict_indexes = strict;
        self
    }

    /// Sets the default logical database name inside the file (default: `"default"`).
    #[must_use]
    pub fn database(mut self, database: impl Into<String>) -> Self {
        self.database = database.into();
        self
    }

    /// Controls whether opening a missing file creates it (default: `true`).
    #[must_use]
    pub const fn create_if_missing(mut self, create: bool) -> Self {
        self.create_if_missing = create;
        self
    }

    /// Opens the database in concurrent read-only mode without acquiring an exclusive OS file lock.
    ///
    /// Multiple read-only processes can open the same database file concurrently, even while a
    /// single writer process holds the exclusive write lock. Call [`Database::refresh_snapshot`]
    /// on a read-only handle to pick up subsequent commits or compactions from the writer.
    #[must_use]
    pub const fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        if read_only {
            self.create_if_missing = false;
        }
        self
    }

    /// Configures an optional automatic L0 compaction threshold (`Some(n)` triggers online
    /// compaction whenever active immutable segments exceed `n` after a flush, bulk publish,
    /// or commit; `None` disables automatic compaction).
    #[must_use]
    pub const fn auto_compact_segments(mut self, max_segments: Option<usize>) -> Self {
        self.auto_compact_segments = max_segments;
        self
    }

    /// Controls whether newly written and compacted table segments build out-of-line
    /// per-block column zone maps (default: `true`).
    ///
    /// Zone maps are loaded lazily on demand (0 idle RAM and 0 open latency until the first
    /// unindexed filtered or Top-N scan). Strict-index applications that never run unindexed
    /// table scans may set `zone_maps(false)` to also skip zone-map tracking during bulk
    /// loads and compactions.
    #[must_use]
    pub const fn zone_maps(mut self, enabled: bool) -> Self {
        self.zone_maps = enabled;
        self
    }

    /// Opens (or creates, when `create_if_missing` is true) a local database file at `path`.
    pub fn open(self, path: impl AsRef<Path>) -> Result<Database, HpqlError> {
        let path = path.as_ref().to_path_buf();
        let mode = match self.encryption {
            Encryption::None => ResolvedBackendMode::Unencrypted(path),
            Encryption::Key(key) => ResolvedBackendMode::Key { path, key },
            Encryption::KeyFile(key_path) => {
                let key = File::open(&key_path)
                    .and_then(MasterKey::read_from)
                    .map_err(|e| {
                        HpqlError::Crypto(format!(
                            "failed to read 32-byte key file `{}`: {e}",
                            key_path.display()
                        ))
                    })?;
                ResolvedBackendMode::Key { path, key }
            }
            Encryption::Passphrase(mut passphrase) => {
                let secret = SecretPassphrase::new(passphrase.as_bytes().to_vec());
                passphrase.zeroize();
                ResolvedBackendMode::Passphrase {
                    path,
                    passphrase: secret,
                }
            }
        };
        Database::open_resolved(
            mode,
            self.cache_bytes,
            self.search_cache_bytes,
            self.durability,
            self.strict_indexes,
            self.database,
            self.create_if_missing,
            self.read_only,
            self.auto_compact_segments,
            self.zone_maps,
        )
    }

    /// Creates an ephemeral in-memory database with the configured options.
    pub fn open_in_memory(self) -> Result<Database, HpqlError> {
        Database::open_resolved(
            ResolvedBackendMode::InMemory,
            self.cache_bytes,
            self.search_cache_bytes,
            self.durability,
            self.strict_indexes,
            self.database,
            true,
            false,
            self.auto_compact_segments,
            self.zone_maps,
        )
    }
}

/// Pre-parsed and optionally pre-compiled HPQL statement for repeated low-latency execution.
#[derive(Debug, Clone)]
pub struct PreparedStatement {
    stmt: Statement,
    compiled: Option<CompiledGet>,
}

impl PreparedStatement {
    /// Parses `statement` once into a reusable [`PreparedStatement`].
    pub fn parse(statement: &str) -> Result<Self, HpqlError> {
        Ok(Self {
            stmt: parse_statement(statement)?,
            compiled: None,
        })
    }

    /// Returns `true` when this prepared statement compiled to a zero-allocation [`CompiledGet`]
    /// fast path (including non-covering `SELECT *` index lookups/scans, covering index scans,
    /// and index-only `COUNT(*)`).
    #[must_use]
    pub fn is_compiled(&self) -> bool {
        self.compiled.is_some()
    }

    /// Returns `true` when this prepared statement compiled to a zero-data-table covering
    /// index scan (either for an indexed predicate or a narrow covering full-table `SCAN`).
    #[must_use]
    pub fn uses_covering_index(&self) -> bool {
        self.compiled
            .as_ref()
            .is_some_and(CompiledGet::uses_covering_index)
    }

    /// Returns `true` when this prepared statement compiled to an index-only or metadata-only
    /// `COUNT(*)` fast path that avoids fetching data rows.
    #[must_use]
    pub fn uses_index_count(&self) -> bool {
        self.compiled
            .as_ref()
            .is_some_and(CompiledGet::uses_index_count)
    }
}

/// Multi-table streaming sorted bulk loader created by [`Database::bulk_loader`].
///
/// Immediately encodes incoming positional rows into contiguous flat arenas on the calling
/// thread (never retaining `Vec<Vec<Value>>` in RAM) and commits sorted compressed segments
/// via [`Self::flush_chunk`] and [`Self::finish`].
#[derive(Debug)]
pub struct BulkLoader<'a> {
    db: &'a Database,
    batch: StreamingBulkBatch,
    tracker: BulkUniqueTracker,
    committed_rows: usize,
    defer_active: bool,
    auto_compact_on_finish: bool,
    deadline: Option<Instant>,
    cancel: Option<Arc<AtomicBool>>,
}

impl Drop for BulkLoader<'_> {
    fn drop(&mut self) {
        if self.defer_active
            && let Ok(storage) = self.db.storage_ref()
        {
            storage.set_bulk_defer_manifest(false);
        }
    }
}

impl BulkLoader<'_> {
    /// Sets a cooperative wall-clock deadline checked during bulk staging, sorting, and flushing.
    #[must_use]
    pub const fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Sets a cooperative relative timeout from now for bulk staging, sorting, and flushing.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.deadline = Instant::now().checked_add(timeout);
        self
    }

    /// Sets an external cooperative cancellation flag checked during bulk staging, sorting, and flushing.
    #[must_use]
    pub fn with_cancel(mut self, cancelled: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancelled);
        self
    }

    fn interrupt_context(&self) -> Option<InterruptContext> {
        if self.deadline.is_none() && self.cancel.is_none() {
            None
        } else {
            Some(InterruptContext::new(self.deadline, self.cancel.clone()))
        }
    }

    fn check_interrupt(&self) -> Result<(), HpqlError> {
        check_interrupt_now()?;
        if let Some(ref flag) = self.cancel
            && flag.load(Ordering::Relaxed)
        {
            return Err(HpqlError::ResourceLimit("query cancelled".into()));
        }
        if let Some(deadline) = self.deadline
            && Instant::now() >= deadline
        {
            return Err(HpqlError::ResourceLimit("query deadline exceeded".into()));
        }
        Ok(())
    }

    /// Skips per-row foreign-key checks during bulk migration of an already-consistent
    /// external database (equivalent to `PRAGMA foreign_keys = OFF` during `SQLite` restore),
    /// enabling the parallel zero-allocation sorted bulk path on tables with `REFERENCES`.
    pub(crate) fn set_skip_fk_checks(&mut self, skip: bool) -> &mut Self {
        self.batch.set_skip_fk_checks(skip);
        self
    }

    /// Controls whether [`Self::finish`] runs opportunistic auto-compaction immediately upon
    /// publishing the deferred manifest (defaults to `true`).
    pub(crate) fn set_auto_compact_on_finish(&mut self, enabled: bool) -> &mut Self {
        self.auto_compact_on_finish = enabled;
        self
    }

    /// Marks `table` complete so its flat bulk arenas are released as soon as its remaining
    /// buffered rows are flushed (or immediately if already empty).
    pub fn finish_table(&mut self, table: &str) -> &mut Self {
        if self.batch.mark_table_finished(table) {
            self.tracker.release_table(&self.db.default_db, table);
        }
        self
    }

    /// Immediately encodes and stages a single positional row for `table`.
    pub fn push(&mut self, table: &str, row: Vec<Value>) -> &mut Self {
        if self.check_interrupt().is_err() {
            return self;
        }
        let ctx = self.interrupt_context();
        if let Ok(engine) = self.db.engine() {
            with_interrupt_context(ctx.as_ref(), || {
                self.batch.push_row(engine, &self.db.default_db, table, row);
            });
        }
        self
    }

    /// Immediately encodes and stages a batch of positional rows for `table`.
    pub fn extend(&mut self, table: &str, rows: Vec<Vec<Value>>) -> &mut Self {
        if rows.is_empty() || self.check_interrupt().is_err() {
            return self;
        }
        let ctx = self.interrupt_context();
        if let Ok(engine) = self.db.engine() {
            with_interrupt_context(ctx.as_ref(), || {
                self.batch
                    .push_rows(engine, &self.db.default_db, table, rows);
            });
        }
        self
    }

    /// Returns the number of currently buffered (unflushed) rows across all tables.
    #[must_use]
    pub const fn buffered_rows(&self) -> usize {
        self.batch.buffered_rows()
    }

    /// Returns the approximate resident byte size of currently buffered flat arenas.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.batch.buffered_bytes()
    }

    /// Flushes all currently buffered rows into a compressed sorted segment and releases
    /// their in-memory buffers immediately, keeping peak RSS bounded on large builds.
    ///
    /// Intermediate flushes defer manifest rewrites and `fsync` until [`Self::finish`] so
    /// multi-chunk cold builds avoid O(N^2) manifest amplification while remaining 100%
    /// atomic against the previous committed superblock on crash.
    pub fn flush_chunk(&mut self) -> Result<usize, HpqlError> {
        self.check_interrupt()?;
        if self.batch.is_empty() {
            return Ok(0);
        }
        let ctx = self.interrupt_context();
        let storage = self.db.storage_ref()?;
        let prev_dur = self.db.durability()?;
        if prev_dur != Durability::None {
            self.db.set_durability(Durability::None)?;
        }
        storage.set_bulk_defer_manifest(true);
        self.defer_active = true;
        let res = with_interrupt_context(ctx.as_ref(), || {
            self.db.engine()?.flush_streaming_bulk(
                &self.db.default_db,
                &mut self.batch,
                &mut self.tracker,
            )
        });
        if prev_dur != Durability::None {
            let _ = self.db.set_durability(prev_dur);
        }
        let n = res?;
        self.committed_rows = self.committed_rows.saturating_add(n);
        Ok(n)
    }

    /// Sorts all remaining buffered data and secondary-index entries and commits them,
    /// publishing one manifest, flipping the A/B superblock, and syncing according to
    /// the database's configured [`StorageDurability`].
    pub fn finish(mut self) -> Result<usize, HpqlError> {
        self.check_interrupt()?;
        let ctx = self.interrupt_context();
        let storage = self.db.storage_ref()?;
        if !self.batch.is_empty() {
            // Write the final segment with deferred manifest, then release ALL bulk arena
            // and Bloom tracker memory BEFORE serializing the manifest so peak RAM stays minimal!
            let prev_dur = self.db.durability()?;
            if prev_dur != Durability::None {
                self.db.set_durability(Durability::None)?;
            }
            storage.set_bulk_defer_manifest(true);
            self.defer_active = true;
            let res = with_interrupt_context(ctx.as_ref(), || {
                self.db.engine()?.flush_streaming_bulk(
                    &self.db.default_db,
                    &mut self.batch,
                    &mut self.tracker,
                )
            });
            if prev_dur != Durability::None {
                let _ = self.db.set_durability(prev_dur);
            }
            let n = res?;
            self.committed_rows = self.committed_rows.saturating_add(n);
        }
        self.check_interrupt()?;
        let deferred_seqs = self.batch.take_deferred_sequences();
        // Release all flat arenas and Bloom filters before sequence/manifest serialization!
        self.batch = StreamingBulkBatch::new();
        self.tracker = BulkUniqueTracker::new();
        if self.committed_rows > 0 {
            if !deferred_seqs.is_empty() {
                let prev_dur = self.db.durability()?;
                if prev_dur != Durability::None {
                    self.db.set_durability(Durability::None)?;
                }
                let seq_res = with_interrupt_context(ctx.as_ref(), || {
                    self.db.engine()?.flush_deferred_sequences(&deferred_seqs)
                });
                if prev_dur != Durability::None {
                    let _ = self.db.set_durability(prev_dur);
                }
                seq_res?;
            }
            self.check_interrupt()?;
            self.defer_active = false;
            with_interrupt_context(ctx.as_ref(), || {
                storage.publish_deferred_manifest_with_auto_compact(self.auto_compact_on_finish)
            })?;
        } else {
            self.defer_active = false;
            storage.set_bulk_defer_manifest(false);
        }
        Ok(self.committed_rows)
    }
}

/// Owned (`'static + Send`) multi-table streaming bulk loader created by
/// [`Database::bulk_loader_owned`].
///
/// Designed for producer-consumer pipelines where a dedicated writer thread holds one bulk
/// loader across streaming batches without borrowing `&Database` across channels or threads.
#[derive(Debug)]
pub struct OwnedBulkLoader {
    db: Arc<Database>,
    batch: StreamingBulkBatch,
    tracker: BulkUniqueTracker,
    committed_rows: usize,
    defer_active: bool,
    auto_compact_on_finish: bool,
    deadline: Option<Instant>,
    cancel: Option<Arc<AtomicBool>>,
}

impl Drop for OwnedBulkLoader {
    fn drop(&mut self) {
        if self.defer_active
            && let Ok(storage) = self.db.storage_ref()
        {
            storage.set_bulk_defer_manifest(false);
        }
    }
}

impl OwnedBulkLoader {
    /// Sets a cooperative wall-clock deadline checked during bulk staging, sorting, and flushing.
    #[must_use]
    pub const fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Sets a cooperative relative timeout from now for bulk staging, sorting, and flushing.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.deadline = Instant::now().checked_add(timeout);
        self
    }

    /// Sets an external cooperative cancellation flag checked during bulk staging, sorting, and flushing.
    #[must_use]
    pub fn with_cancel(mut self, cancelled: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancelled);
        self
    }

    fn interrupt_context(&self) -> Option<InterruptContext> {
        if self.deadline.is_none() && self.cancel.is_none() {
            None
        } else {
            Some(InterruptContext::new(self.deadline, self.cancel.clone()))
        }
    }

    fn check_interrupt(&self) -> Result<(), HpqlError> {
        check_interrupt_now()?;
        if let Some(ref flag) = self.cancel
            && flag.load(Ordering::Relaxed)
        {
            return Err(HpqlError::ResourceLimit("query cancelled".into()));
        }
        if let Some(deadline) = self.deadline
            && Instant::now() >= deadline
        {
            return Err(HpqlError::ResourceLimit("query deadline exceeded".into()));
        }
        Ok(())
    }

    /// Skips per-row foreign-key checks during bulk migration of an already-consistent
    /// external database.
    pub fn set_skip_fk_checks(&mut self, skip: bool) -> &mut Self {
        self.batch.set_skip_fk_checks(skip);
        self
    }

    /// Marks `table` complete so its flat bulk arenas are released as soon as its remaining
    /// buffered rows are flushed (or immediately if already empty).
    pub fn finish_table(&mut self, table: &str) -> &mut Self {
        if self.batch.mark_table_finished(table) {
            self.tracker.release_table(&self.db.default_db, table);
        }
        self
    }

    /// Immediately encodes and stages a single positional row for `table`.
    pub fn push(&mut self, table: &str, row: Vec<Value>) -> &mut Self {
        if self.check_interrupt().is_err() {
            return self;
        }
        let ctx = self.interrupt_context();
        if let Ok(engine) = self.db.engine() {
            with_interrupt_context(ctx.as_ref(), || {
                self.batch.push_row(engine, &self.db.default_db, table, row);
            });
        }
        self
    }

    /// Immediately encodes and stages a batch of positional rows for `table`.
    pub fn extend(&mut self, table: &str, rows: Vec<Vec<Value>>) -> &mut Self {
        if rows.is_empty() || self.check_interrupt().is_err() {
            return self;
        }
        let ctx = self.interrupt_context();
        if let Ok(engine) = self.db.engine() {
            with_interrupt_context(ctx.as_ref(), || {
                self.batch
                    .push_rows(engine, &self.db.default_db, table, rows);
            });
        }
        self
    }

    /// Returns the number of currently buffered (unflushed) rows across all tables.
    #[must_use]
    pub const fn buffered_rows(&self) -> usize {
        self.batch.buffered_rows()
    }

    /// Returns the approximate resident byte size of currently buffered flat arenas.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.batch.buffered_bytes()
    }

    /// Flushes all currently buffered rows into a compressed sorted segment and releases
    /// their in-memory buffers immediately, deferring manifest & `fsync` until [`Self::finish`].
    pub fn flush_chunk(&mut self) -> Result<usize, HpqlError> {
        self.check_interrupt()?;
        if self.batch.is_empty() {
            return Ok(0);
        }
        let ctx = self.interrupt_context();
        let storage = self.db.storage_ref()?;
        let prev_dur = self.db.durability()?;
        if prev_dur != Durability::None {
            self.db.set_durability(Durability::None)?;
        }
        storage.set_bulk_defer_manifest(true);
        self.defer_active = true;
        let res = with_interrupt_context(ctx.as_ref(), || {
            self.db.engine()?.flush_streaming_bulk(
                &self.db.default_db,
                &mut self.batch,
                &mut self.tracker,
            )
        });
        if prev_dur != Durability::None {
            let _ = self.db.set_durability(prev_dur);
        }
        let n = res?;
        self.committed_rows = self.committed_rows.saturating_add(n);
        Ok(n)
    }

    /// Finalizes the bulk load, publishing one manifest and flipping the A/B superblock.
    pub fn finish(mut self) -> Result<usize, HpqlError> {
        self.check_interrupt()?;
        let ctx = self.interrupt_context();
        let storage = self.db.storage_ref()?;
        if !self.batch.is_empty() {
            let prev_dur = self.db.durability()?;
            if prev_dur != Durability::None {
                self.db.set_durability(Durability::None)?;
            }
            storage.set_bulk_defer_manifest(true);
            self.defer_active = true;
            let res = with_interrupt_context(ctx.as_ref(), || {
                self.db.engine()?.flush_streaming_bulk(
                    &self.db.default_db,
                    &mut self.batch,
                    &mut self.tracker,
                )
            });
            if prev_dur != Durability::None {
                let _ = self.db.set_durability(prev_dur);
            }
            let n = res?;
            self.committed_rows = self.committed_rows.saturating_add(n);
        }
        self.check_interrupt()?;
        let deferred_seqs = self.batch.take_deferred_sequences();
        self.batch = StreamingBulkBatch::new();
        self.tracker = BulkUniqueTracker::new();
        if self.committed_rows > 0 {
            if !deferred_seqs.is_empty() {
                let prev_dur = self.db.durability()?;
                if prev_dur != Durability::None {
                    self.db.set_durability(Durability::None)?;
                }
                let seq_res = with_interrupt_context(ctx.as_ref(), || {
                    self.db.engine()?.flush_deferred_sequences(&deferred_seqs)
                });
                if prev_dur != Durability::None {
                    let _ = self.db.set_durability(prev_dur);
                }
                seq_res?;
            }
            self.check_interrupt()?;
            self.defer_active = false;
            with_interrupt_context(ctx.as_ref(), || {
                storage.publish_deferred_manifest_with_auto_compact(self.auto_compact_on_finish)
            })?;
        } else {
            self.defer_active = false;
            storage.set_bulk_defer_manifest(false);
        }
        Ok(self.committed_rows)
    }
}

/// Outcome returned by [`Database::execute`] or [`EmbeddedTx::execute`].
#[derive(Debug, Clone, PartialEq)]
pub enum ExecOutcome {
    /// Administrative or DDL status message.
    Message(String),
    /// Deterministic `EXPLAIN` output.
    Explain(String),
    /// Tabular result set (or `PUT`/`UPDATE`/`DELETE` summary with `affected` / `last_insert_id`).
    Rows(Rows),
}

impl ExecOutcome {
    /// Converts `ExecOutcome::Rows` into [`Rows`], failing on non-row outcomes.
    pub fn into_rows(self) -> Result<Rows, HpqlError> {
        match self {
            Self::Rows(rows) => Ok(rows),
            Self::Message(msg) => Err(HpqlError::Storage(format!(
                "expected row result, got message: {msg}"
            ))),
            Self::Explain(plan) => Err(HpqlError::Storage(format!(
                "expected row result, got explain plan: {plan}"
            ))),
        }
    }

    /// Returns the number of affected rows when applicable.
    #[must_use]
    pub const fn affected(&self) -> u64 {
        match self {
            Self::Rows(rows) => rows.affected(),
            Self::Message(_) | Self::Explain(_) => 0,
        }
    }

    /// Returns `last_insert_id` for `AUTO_INCREMENT` inserts when present.
    #[must_use]
    pub const fn last_insert_id(&self) -> Option<i64> {
        match self {
            Self::Rows(rows) => rows.last_insert_id(),
            Self::Message(_) | Self::Explain(_) => None,
        }
    }
}

fn map_query_result(result: QueryResult) -> ExecOutcome {
    match result {
        QueryResult::Message(msg) => ExecOutcome::Message(msg),
        QueryResult::Explain(plan) => ExecOutcome::Explain(plan),
        QueryResult::Rows {
            columns,
            rows,
            next_cursor,
            affected,
            last_insert_id,
        } => ExecOutcome::Rows(Rows::new(
            columns,
            rows,
            next_cursor,
            affected,
            last_insert_id,
        )),
    }
}

fn validate_table_ident(table: &str) -> Result<(), HpqlError> {
    if table.is_empty()
        || table.len() > 128
        || !table
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(HpqlError::InvalidIdentifier(table.to_owned()));
    }
    Ok(())
}

fn extract_json_result(rows: &Rows) -> Result<JsonValue, HpqlError> {
    let first = rows
        .first()
        .ok_or_else(|| HpqlError::Storage("structured command returned no rows".into()))?;
    first.get::<JsonValue>("result")
}

/// Embedded local HPQL database handle.
///
/// `Database` is `Send + Sync`: concurrent threads can share an `Arc<Database>` to run
/// parallel reads and group-committed writes safely without external synchronization.
pub struct Database {
    // Drop `storage` before `engine` so `Engine::drop` observes a unique
    // storage `Arc` and trims unused `AUTO_INCREMENT` sequence headroom cleanly.
    storage: Option<Arc<PackedStorage>>,
    engine: Option<Engine>,
    mode: ResolvedBackendMode,
    cache_bytes: usize,
    search_cache_bytes: usize,
    strict_indexes: bool,
    default_db: String,
    write_tx_mu: std::sync::Mutex<()>,
    last_changes: AtomicU64,
    total_changes: AtomicU64,
    last_insert_rowid: AtomicI64,
    sqlite_busy_timeout_ms: AtomicU64,
    sqlite_auto_vacuum: AtomicU64,
    sqlite_recursive_triggers: AtomicBool,
    sqlite_foreign_keys: AtomicBool,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("mode", &self.mode)
            .field("cache_bytes", &self.cache_bytes)
            .field("search_cache_bytes", &self.search_cache_bytes)
            .field("strict_indexes", &self.strict_indexes)
            .field("default_db", &self.default_db)
            .finish_non_exhaustive()
    }
}

impl Database {
    /// Returns a configurable [`OpenOptions`] builder.
    #[must_use]
    pub fn builder() -> OpenOptions {
        OpenOptions::new()
    }

    /// Opens or creates an **unencrypted** local `.hpqldb` database at `path`.
    pub fn open_unencrypted(path: impl AsRef<Path>) -> Result<Self, HpqlError> {
        OpenOptions::new().unencrypted().open(path)
    }

    /// Opens or creates an **encrypted** (`HPQLPKE1`) local `.hpqldb` database using `key`.
    pub fn open_encrypted(path: impl AsRef<Path>, key: &MasterKey) -> Result<Self, HpqlError> {
        OpenOptions::new().encrypted_key(key.duplicate()).open(path)
    }

    /// Opens or creates an **encrypted** (`HPQLPKE1`) database using a 32-byte key file.
    pub fn open_with_key_file(
        path: impl AsRef<Path>,
        key_file: impl Into<PathBuf>,
    ) -> Result<Self, HpqlError> {
        OpenOptions::new().encrypted_key_file(key_file).open(path)
    }

    /// Opens or creates a **passphrase-protected** (`HPQLPKE1` + `Argon2id`) local database.
    pub fn open_with_passphrase(
        path: impl AsRef<Path>,
        passphrase: impl Into<String>,
    ) -> Result<Self, HpqlError> {
        OpenOptions::new()
            .encrypted_passphrase(passphrase)
            .open(path)
    }

    /// Creates an ephemeral in-memory HPQL database.
    pub fn in_memory() -> Result<Self, HpqlError> {
        OpenOptions::new().open_in_memory()
    }

    fn open_storage(
        mode: &ResolvedBackendMode,
        cache_bytes: usize,
        durability: Durability,
        create_if_missing: bool,
        read_only: bool,
    ) -> Result<Arc<PackedStorage>, HpqlError> {
        let store = match mode {
            ResolvedBackendMode::InMemory => {
                let s = PackedStorage::in_memory_with_cache(cache_bytes)?;
                s.set_durability(durability);
                s
            }
            ResolvedBackendMode::Unencrypted(path) => {
                if read_only {
                    PackedStorage::open_unencrypted_read_only(path, cache_bytes)?
                } else {
                    PackedStorage::open_unencrypted(
                        path,
                        cache_bytes,
                        durability,
                        create_if_missing,
                    )?
                }
            }
            ResolvedBackendMode::Key { path, key } => {
                if read_only {
                    PackedStorage::open_encrypted_read_only(path, key, cache_bytes)?
                } else {
                    PackedStorage::open_encrypted(
                        path,
                        key,
                        cache_bytes,
                        durability,
                        create_if_missing,
                    )?
                }
            }
            ResolvedBackendMode::Passphrase { path, passphrase } => {
                if read_only {
                    PackedStorage::open_with_passphrase_read_only(
                        path,
                        passphrase.as_bytes(),
                        cache_bytes,
                    )?
                } else {
                    PackedStorage::open_with_passphrase(
                        path,
                        passphrase.as_bytes(),
                        cache_bytes,
                        durability,
                        create_if_missing,
                    )?
                }
            }
        };
        Ok(Arc::new(store))
    }

    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    fn open_resolved(
        mode: ResolvedBackendMode,
        cache_bytes: usize,
        search_cache_bytes: usize,
        durability: Durability,
        strict_indexes: bool,
        database: String,
        create_if_missing: bool,
        read_only: bool,
        auto_compact_segments: Option<usize>,
        zone_maps: bool,
    ) -> Result<Self, HpqlError> {
        let storage =
            Self::open_storage(&mode, cache_bytes, durability, create_if_missing, read_only)?;
        storage.set_auto_compact_segments(auto_compact_segments);
        storage.set_zone_maps_enabled(zone_maps);
        let storage_dyn: Arc<dyn StorageEngine> = storage.clone();
        let mut engine = Engine::open(storage_dyn)?;
        engine.set_search_cache_bytes(search_cache_bytes);

        if database != "default" && !read_only {
            let mut session = Session::default();
            session.strict_indexes = strict_indexes;
            engine.execute_str(
                &mut session,
                &format!("CREATE DATABASE IF NOT EXISTS `{database}`;"),
                &Params::new(),
            )?;
        }

        Ok(Self {
            engine: Some(engine),
            storage: Some(storage),
            mode,
            cache_bytes,
            search_cache_bytes,
            strict_indexes,
            default_db: database,
            write_tx_mu: std::sync::Mutex::new(()),
            last_changes: AtomicU64::new(0),
            total_changes: AtomicU64::new(0),
            last_insert_rowid: AtomicI64::new(0),
            sqlite_busy_timeout_ms: AtomicU64::new(5000),
            sqlite_auto_vacuum: AtomicU64::new(0),
            sqlite_recursive_triggers: AtomicBool::new(true),
            sqlite_foreign_keys: AtomicBool::new(true),
        })
    }

    fn storage_ref(&self) -> Result<&Arc<PackedStorage>, HpqlError> {
        self.storage
            .as_ref()
            .ok_or_else(|| HpqlError::Storage("embedded database is closed".into()))
    }

    /// Returns a reference to the underlying [`Engine`] for advanced operations.
    pub fn engine(&self) -> Result<&Engine, HpqlError> {
        self.engine
            .as_ref()
            .ok_or_else(|| HpqlError::Storage("embedded database is closed".into()))
    }

    fn new_session(&self) -> Session {
        let mut session = Session::default();
        session.database.clone_from(&self.default_db);
        session.strict_indexes = self.strict_indexes;
        session.recursive_triggers = self
            .sqlite_recursive_triggers
            .load(std::sync::atomic::Ordering::Relaxed);
        session.foreign_keys = self
            .sqlite_foreign_keys
            .load(std::sync::atomic::Ordering::Relaxed);
        session.last_changes = self.last_changes.load(std::sync::atomic::Ordering::Relaxed);
        session.total_changes = self
            .total_changes
            .load(std::sync::atomic::Ordering::Relaxed);
        session.last_insert_rowid = Some(
            self.last_insert_rowid
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        session
    }

    /// Returns the filesystem path of this database, or `None` for in-memory handles.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.mode.path()
    }

    /// Returns the default logical database name configured on this handle.
    #[must_use]
    pub fn database_name(&self) -> &str {
        &self.default_db
    }

    /// Returns whether strict index enforcement is enabled on this handle.
    #[must_use]
    pub const fn strict_indexes(&self) -> bool {
        self.strict_indexes
    }

    /// Returns the number of rows modified by the most recent DML statement on this handle.
    #[must_use]
    pub fn last_changes(&self) -> u64 {
        self.last_changes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns the cumulative number of rows inserted, updated, or deleted on this handle.
    #[must_use]
    pub fn total_changes(&self) -> u64 {
        self.total_changes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns the most recent auto-generated rowid / `AUTO_INCREMENT` ID on this handle.
    #[must_use]
    pub fn last_insert_rowid(&self) -> i64 {
        self.last_insert_rowid
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns the active commit durability mode.
    pub fn durability(&self) -> Result<Durability, HpqlError> {
        Ok(self.storage_ref()?.durability())
    }

    /// Updates the commit durability policy for subsequent writes on this handle.
    ///
    /// Useful for running disposable cold builds at [`Durability::None`] or [`Durability::Normal`]
    /// and switching to [`Durability::Full`] before finalizing.
    pub fn set_durability(&self, durability: Durability) -> Result<(), HpqlError> {
        self.storage_ref()?.set_durability(durability);
        Ok(())
    }

    /// Parses and pre-compiles `statement` into a reusable [`PreparedStatement`].
    pub fn prepare(&self, statement: &str) -> Result<PreparedStatement, HpqlError> {
        let engine = self.engine()?;
        let stmt = parse_statement(statement)?;
        let compiled = engine.compile_fast_get(&self.default_db, &stmt)?;
        Ok(PreparedStatement { stmt, compiled })
    }

    /// Executes a pre-parsed [`PreparedStatement`] with bound `$params`.
    pub fn execute_prepared(
        &self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<ExecOutcome, HpqlError> {
        let engine = self.engine()?;
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.default_db
            && let Some((columns, rows, next_cursor)) = engine
                .execute_compiled_get_fast_with_strict(self.strict_indexes, compiled, params)?
        {
            return Ok(ExecOutcome::Rows(Rows::new_shared(
                columns,
                rows,
                next_cursor,
                0,
                None,
            )));
        }
        let mut session = self.new_session();
        let res = engine.execute(&mut session, &prepared.stmt, params)?;
        if session.dml_recorded {
            self.sync_sqlite_session(&session);
        }
        Ok(map_query_result(res))
    }

    /// Executes a pre-compiled [`PreparedStatement`] using a borrowed `(name, value)` slice,
    /// avoiding `HashMap` allocation on hot embedded lookups.
    pub fn query_prepared_args(
        &self,
        prepared: &PreparedStatement,
        args: &[(&str, Value)],
    ) -> Result<Rows, HpqlError> {
        let engine = self.engine()?;
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.default_db
            && let Some((columns, rows, next_cursor)) =
                engine.execute_compiled_get_fast_with_strict(self.strict_indexes, compiled, args)?
        {
            return Ok(Rows::new_shared(columns, rows, next_cursor, 0, None));
        }
        let mut map = Params::with_capacity(args.len());
        for (k, v) in args {
            map.insert((*k).to_owned(), v.clone());
        }
        self.query_prepared(prepared, &map)
    }

    /// Executes a pre-compiled [`PreparedStatement`] using a single borrowed parameter with
    /// zero `HashMap` or `String` key allocation.
    pub fn query_prepared_1(
        &self,
        prepared: &PreparedStatement,
        name: &str,
        value: &Value,
    ) -> Result<Rows, HpqlError> {
        let engine = self.engine()?;
        let slice: [(&str, &Value); 1] = [(name, value)];
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.default_db
            && let Some((columns, rows, next_cursor)) = engine
                .execute_compiled_get_fast_with_strict(
                    self.strict_indexes,
                    compiled,
                    slice.as_slice(),
                )?
        {
            return Ok(Rows::new_shared(columns, rows, next_cursor, 0, None));
        }
        let mut map = Params::with_capacity(1);
        map.insert(name.to_owned(), value.clone());
        self.query_prepared(prepared, &map)
    }

    /// Streams rows of a pre-compiled [`PreparedStatement`] directly to `f` with O(1) memory
    /// (zero intermediate `Vec<Row>`, reusable row buffer, and early termination via
    /// [`ControlFlow::Break`]).
    pub fn query_each<F>(
        &self,
        prepared: &PreparedStatement,
        params: &Params,
        mut f: F,
    ) -> Result<(), HpqlError>
    where
        F: FnMut(RowRef<'_>) -> Result<ControlFlow<()>, HpqlError>,
    {
        let engine = self.engine()?;
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.default_db
            && engine.execute_compiled_get_each(
                self.strict_indexes,
                compiled,
                params,
                &mut |sr| f(RowRef::from_stream(sr)),
            )?
        {
            return Ok(());
        }
        let rows = self.query_prepared(prepared, params)?;
        for row in rows.iter() {
            if matches!(f(row)?, ControlFlow::Break(())) {
                break;
            }
        }
        Ok(())
    }

    /// Streams rows of a pre-compiled [`PreparedStatement`] using borrowed `(name, value)` pairs.
    pub fn query_each_args<F>(
        &self,
        prepared: &PreparedStatement,
        args: &[(&str, Value)],
        mut f: F,
    ) -> Result<(), HpqlError>
    where
        F: FnMut(RowRef<'_>) -> Result<ControlFlow<()>, HpqlError>,
    {
        let engine = self.engine()?;
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.default_db
            && engine.execute_compiled_get_each(self.strict_indexes, compiled, args, &mut |sr| {
                f(RowRef::from_stream(sr))
            })?
        {
            return Ok(());
        }
        let rows = self.query_prepared_args(prepared, args)?;
        for row in rows.iter() {
            if matches!(f(row)?, ControlFlow::Break(())) {
                break;
            }
        }
        Ok(())
    }

    /// Streams rows of a pre-compiled [`PreparedStatement`] using a single borrowed parameter.
    pub fn query_each_1<F>(
        &self,
        prepared: &PreparedStatement,
        name: &str,
        value: &Value,
        mut f: F,
    ) -> Result<(), HpqlError>
    where
        F: FnMut(RowRef<'_>) -> Result<ControlFlow<()>, HpqlError>,
    {
        let engine = self.engine()?;
        let slice: [(&str, &Value); 1] = [(name, value)];
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.default_db
            && engine.execute_compiled_get_each(
                self.strict_indexes,
                compiled,
                slice.as_slice(),
                &mut |sr| f(RowRef::from_stream(sr)),
            )?
        {
            return Ok(());
        }
        let rows = self.query_prepared_1(prepared, name, value)?;
        for row in rows.iter() {
            if matches!(f(row)?, ControlFlow::Break(())) {
                break;
            }
        }
        Ok(())
    }

    /// Pre-compiles a zero-JSON integer-endpoint BFS traversal plan for repeated low-latency graph queries.
    pub fn prepare_traverse_i64(
        &self,
        table: &str,
        source_col: &str,
        target_col: &str,
        kind_col: Option<&str>,
    ) -> Result<PreparedTraverseI64, HpqlError> {
        self.engine()?.prepare_traverse_i64(
            &self.default_db,
            table,
            source_col,
            target_col,
            kind_col,
        )
    }

    /// Executes a pre-compiled integer-endpoint BFS traversal plan.
    pub fn execute_traverse_i64(
        &self,
        plan: &PreparedTraverseI64,
        start: i64,
        allowed_kind: Option<&str>,
        max_hops: usize,
        fan_out: usize,
        max_visited: usize,
    ) -> Result<Vec<(i64, usize)>, HpqlError> {
        if plan.database() != self.default_db {
            return Err(HpqlError::PermissionDenied(format!(
                "prepared traverse plan targets database `{}` but handle is bound to `{}`",
                plan.database(),
                self.default_db
            )));
        }
        self.engine()?.execute_traverse_i64(
            plan,
            start,
            allowed_kind,
            max_hops,
            fan_out,
            max_visited,
        )
    }

    /// Executes a fast persistent BM25F full-text search against a `FULLTEXT INDEX`.
    pub fn fts_search(
        &self,
        table: &str,
        index_name: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        self.engine()?
            .fts_search(&self.default_db, table, index_name, query, limit)
    }

    /// Executes a configurable BM25F full-text search with [`FtsSearchOptions`]
    /// (`AND` / `OR { min_should_match }`, uncapped or bounded postings scan, real corpus stats).
    pub fn fts_search_with_options(
        &self,
        table: &str,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        self.engine()?
            .fts_search_with_options(&self.default_db, table, index_name, query, options)
    }

    /// Executes BM25F full-text search with single-pass filter pushdown and selective column
    /// projection, returning paired `(Vec<FtsHit>, Rows)` in descending score order.
    #[allow(clippy::too_many_arguments)]
    pub fn fts_search_rows(
        &self,
        table: &str,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
        filter_sql: Option<&str>,
        params: &Params,
        select_cols: &[&str],
    ) -> Result<(Vec<FtsHit>, Rows), HpqlError> {
        let (cols, pairs) = self.engine()?.fts_search_rows(
            &self.default_db,
            table,
            index_name,
            query,
            options,
            filter_sql,
            params,
            select_cols,
        )?;
        let mut hits = Vec::with_capacity(pairs.len());
        let mut rows = Vec::with_capacity(pairs.len());
        for (h, r) in pairs {
            hits.push(h);
            rows.push(r);
        }
        Ok((hits, Rows::new(cols, rows, None, 0, None)))
    }

    /// Zero-JSON native multi-hop BFS over an integer-endpoint edge table.
    #[allow(clippy::too_many_arguments)]
    pub fn traverse_i64(
        &self,
        table: &str,
        start: i64,
        source_col: &str,
        target_col: &str,
        kind_col: Option<&str>,
        allowed_kind: Option<&str>,
        max_hops: usize,
        fan_out: usize,
        max_visited: usize,
    ) -> Result<Vec<(i64, usize)>, HpqlError> {
        self.engine()?.traverse_i64(
            &self.default_db,
            table,
            start,
            source_col,
            target_col,
            kind_col,
            allowed_kind,
            max_hops,
            fan_out,
            max_visited,
        )
    }

    /// Returns whether this handle was opened in concurrent read-only mode.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.storage.as_ref().is_some_and(|s| s.is_read_only())
    }

    /// Re-checks the on-disk file for commits or compactions performed by another writer process
    /// and updates this read-only handle's visible snapshot and catalog metadata.
    ///
    /// Returns `Ok(true)` if new state was loaded, or `Ok(false)` if already current.
    pub fn refresh_snapshot(&self) -> Result<bool, HpqlError> {
        let changed = self.storage_ref()?.refresh_snapshot()?;
        if changed {
            self.engine()?.reload_catalog()?;
        }
        Ok(changed)
    }

    /// Flushes any pending in-memory WAL entries into a compressed sorted segment on disk.
    pub fn flush(&self) -> Result<(), HpqlError> {
        self.storage_ref()?.flush()
    }

    /// Flushes pending WAL entries to a compressed segment and durably syncs the file to disk.
    pub fn checkpoint(&self) -> Result<(), HpqlError> {
        let storage = self.storage_ref()?;
        storage.flush()?;
        storage.sync_durable()
    }

    /// Returns the number of immutable LSM segments currently active in this database.
    ///
    /// Callers running multi-batch cold builds can inspect this count and invoke
    /// [`Self::compact`] or [`Self::compact_minor`] when desired.
    pub fn segment_count(&self) -> Result<usize, HpqlError> {
        Ok(self.storage_ref()?.segment_count())
    }

    /// Returns the sealed byte length of the active top-level pointer manifest on disk.
    pub fn manifest_len(&self) -> Result<u32, HpqlError> {
        Ok(self.storage_ref()?.manifest_len())
    }

    /// Returns read-only `O(segments)` storage telemetry (`file_bytes`, `live_bytes`,
    /// `dead_bytes`, `wal_bytes`, `mem_bytes`, `segment_count`, `tombstone_tables`,
    /// `zonemap_bytes`, and `needs_format_upgrade`).
    ///
    /// Performs at most a single `fstat` for `file_bytes` on file-backed databases (`0` for
    /// in-memory databases) with zero disk reads. Works on both read-write and read-only handles.
    pub fn storage_stats(&self) -> Result<StorageStats, HpqlError> {
        self.storage_ref()?.storage_stats()
    }

    /// Runs one size-tiered L0→L1 minor compaction pass, merging similarly sized segments
    /// without rewriting a much larger base segment.
    pub fn compact_minor(&self) -> Result<bool, HpqlError> {
        self.storage_ref()?.compact_minor()
    }

    /// Configures an optional automatic L0 compaction threshold (`Some(n)` triggers online
    /// compaction whenever active immutable segments exceed `n` after a flush, bulk publish,
    /// or commit; `None` disables automatic compaction).
    pub fn set_auto_compact_segments(&self, max_segments: Option<usize>) -> Result<(), HpqlError> {
        self.storage_ref()?.set_auto_compact_segments(max_segments);
        Ok(())
    }

    /// Returns the currently configured automatic compaction segment threshold, if enabled.
    pub fn auto_compact_segments(&self) -> Result<Option<usize>, HpqlError> {
        Ok(self.storage_ref()?.auto_compact_segments())
    }

    /// Executes a pre-parsed query [`PreparedStatement`] and returns its [`Rows`].
    pub fn query_prepared(
        &self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<Rows, HpqlError> {
        self.execute_prepared(prepared, params)?.into_rows()
    }

    /// Executes a pre-parsed query and deserializes every row into `T`.
    pub fn query_prepared_as<T: DeserializeOwned>(
        &self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<Vec<T>, HpqlError> {
        self.query_prepared(prepared, params)?.into_typed()
    }

    /// Executes a pre-parsed query and deserializes the first row into `T`.
    pub fn query_prepared_one<T: DeserializeOwned>(
        &self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<Option<T>, HpqlError> {
        self.query_prepared(prepared, params)?.first_typed()
    }

    /// Executes a pre-parsed query and extracts column 0 of the first row as `T`.
    pub fn query_prepared_scalar<T: FromValue>(
        &self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<Option<T>, HpqlError> {
        let rows = self.query_prepared(prepared, params)?;
        rows.first().map(|r| r.get_at::<T>(0)).transpose()
    }

    /// Creates a [`BulkLoader`] for high-speed sorted multi-table cold builds.
    #[must_use]
    pub fn bulk_loader(&self) -> BulkLoader<'_> {
        let mut batch = StreamingBulkBatch::new();
        batch.set_defer_sequence_advances(true);
        BulkLoader {
            db: self,
            batch,
            tracker: BulkUniqueTracker::new(),
            committed_rows: 0,
            defer_active: false,
            auto_compact_on_finish: true,
            deadline: None,
            cancel: None,
        }
    }

    /// Creates an owned (`'static + Send`) [`OwnedBulkLoader`] backed by `Arc<Database>` so
    /// multi-batch streaming ingestion pipelines can keep one bulk loader alive across threads.
    #[must_use]
    pub fn bulk_loader_owned(self: &Arc<Self>) -> OwnedBulkLoader {
        let mut batch = StreamingBulkBatch::new();
        batch.set_defer_sequence_advances(true);
        OwnedBulkLoader {
            db: Arc::clone(self),
            batch,
            tracker: BulkUniqueTracker::new(),
            committed_rows: 0,
            defer_active: false,
            auto_compact_on_finish: true,
            deadline: None,
            cancel: None,
        }
    }

    /// High-speed sorted bulk load across one or more tables in a single atomic transaction.
    pub fn bulk_load_sorted(
        &self,
        batches: Vec<(String, Vec<Vec<Value>>)>,
    ) -> Result<usize, HpqlError> {
        self.engine()?.bulk_load_sorted(&self.default_db, batches)
    }

    /// Executes a single HPQL statement with bound `$params`.
    pub fn execute(&self, statement: &str, params: &Params) -> Result<ExecOutcome, HpqlError> {
        let mut session = self.new_session();
        let res = self
            .engine()?
            .execute_str(&mut session, statement, params)?;
        if session.dml_recorded {
            self.sync_sqlite_session(&session);
        }
        Ok(map_query_result(res))
    }

    /// Executes a multi-statement HPQL script (e.g. schema migrations) in order.
    ///
    /// Returns the number of statements executed.
    pub fn execute_batch(&self, script: &str) -> Result<usize, HpqlError> {
        let statements = split_statements(script)?;
        let mut session = self.new_session();
        let empty = Params::new();
        let engine = self.engine()?;
        for stmt in &statements {
            engine.execute_str(&mut session, stmt, &empty)?;
            if session.dml_recorded {
                self.sync_sqlite_session(&session);
                session.dml_recorded = false;
            }
        }
        Ok(statements.len())
    }

    /// Executes a query statement and returns its [`Rows`].
    pub fn query(&self, statement: &str, params: &Params) -> Result<Rows, HpqlError> {
        self.execute(statement, params)?.into_rows()
    }

    /// Executes a query and deserializes every row into `T`.
    pub fn query_as<T: DeserializeOwned>(
        &self,
        statement: &str,
        params: &Params,
    ) -> Result<Vec<T>, HpqlError> {
        self.query(statement, params)?.into_typed()
    }

    /// Executes a query and deserializes the first row into `T`, or returns `Ok(None)`.
    pub fn query_one<T: DeserializeOwned>(
        &self,
        statement: &str,
        params: &Params,
    ) -> Result<Option<T>, HpqlError> {
        self.query(statement, params)?.first_typed()
    }

    /// Executes a query and extracts column 0 of the first row as `T`.
    pub fn query_scalar<T: FromValue>(
        &self,
        statement: &str,
        params: &Params,
    ) -> Result<Option<T>, HpqlError> {
        let rows = self.query(statement, params)?;
        rows.first().map(|r| r.get_at::<T>(0)).transpose()
    }

    /// Returns the deterministic query execution plan (`EXPLAIN`).
    pub fn explain(&self, statement: &str, params: &Params) -> Result<String, HpqlError> {
        let stmt = if statement
            .trim_start()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("EXPLAIN"))
        {
            statement.to_owned()
        } else {
            format!("EXPLAIN {statement}")
        };
        match self.execute(&stmt, params)? {
            ExecOutcome::Explain(plan) => Ok(plan),
            ExecOutcome::Message(msg) => Ok(msg),
            ExecOutcome::Rows(_) => Err(HpqlError::Storage(
                "expected EXPLAIN output, got rows".into(),
            )),
        }
    }

    /// Bulk-inserts `RowMap` records into `table` in a single atomic transaction.
    pub fn bulk_insert(&self, table: &str, rows: Vec<RowMap>) -> Result<usize, HpqlError> {
        self.engine()?
            .bulk_insert_rows(&self.default_db, table, rows)
    }

    /// High-speed positional bulk insert in table schema column order.
    ///
    /// Pass [`Value::Null`] in the primary-key position to auto-generate `AUTO_INCREMENT`
    /// or `uuid7` keys.
    pub fn bulk_insert_positional(
        &self,
        table: &str,
        rows: Vec<Vec<Value>>,
    ) -> Result<usize, HpqlError> {
        self.engine()?
            .bulk_insert_positional(&self.default_db, table, rows)
    }

    /// Runs a structured `SEARCH` (exact/hybrid vector + BM25 + token budget) query on `table`.
    pub fn search(&self, table: &str, request: &JsonValue) -> Result<JsonValue, HpqlError> {
        validate_table_ident(table)?;
        let rows = self.query(
            &format!("SEARCH `{table}` $request;"),
            &params! { "request" => request.clone() },
        )?;
        extract_json_result(&rows)
    }

    /// Estimates scope size and work budget for a `SEARCH` request without scoring.
    pub fn estimate_search(
        &self,
        table: &str,
        request: &JsonValue,
    ) -> Result<JsonValue, HpqlError> {
        let mut req = request.clone();
        if let Some(obj) = req.as_object_mut() {
            if let Some(inputs) = obj.get("inputs").and_then(JsonValue::as_array)
                && let Some(first) = inputs.first().cloned()
            {
                obj.insert("inputs".to_owned(), JsonValue::Array(vec![first]));
            }
            obj.insert("estimate_only".to_owned(), JsonValue::Bool(true));
        }
        self.search(table, &req)
    }

    /// Configures opt-in change tracking (`TRACK`) on `table`.
    pub fn track(&self, table: &str, request: &JsonValue) -> Result<JsonValue, HpqlError> {
        validate_table_ident(table)?;
        let rows = self.query(
            &format!("TRACK `{table}` $request;"),
            &params! { "request" => request.clone() },
        )?;
        extract_json_result(&rows)
    }

    /// Reads committed table change events (`CHANGES`) since a cursor.
    pub fn changes(&self, table: &str, request: &JsonValue) -> Result<JsonValue, HpqlError> {
        validate_table_ident(table)?;
        let rows = self.query(
            &format!("CHANGES `{table}` $request;"),
            &params! { "request" => request.clone() },
        )?;
        extract_json_result(&rows)
    }

    /// Reads retained historical row versions (`HISTORY`) as of a commit cursor.
    pub fn history(&self, table: &str, request: &JsonValue) -> Result<JsonValue, HpqlError> {
        validate_table_ident(table)?;
        let rows = self.query(
            &format!("HISTORY `{table}` $request;"),
            &params! { "request" => request.clone() },
        )?;
        extract_json_result(&rows)
    }

    /// Executes a single-snapshot multi-hop graph traversal (`TRAVERSE`) over edge `table`.
    pub fn traverse(&self, table: &str, request: &JsonValue) -> Result<JsonValue, HpqlError> {
        validate_table_ident(table)?;
        let rows = self.query(
            &format!("TRAVERSE `{table}` $request;"),
            &params! { "request" => request.clone() },
        )?;
        extract_json_result(&rows)
    }

    /// Runs `f` inside an ACID transaction.
    ///
    /// Commits automatically when `f` returns `Ok`; rolls back automatically on `Err` or drop.
    pub fn transaction<T, F>(&self, f: F) -> Result<T, HpqlError>
    where
        F: FnOnce(&mut EmbeddedTx<'_>) -> Result<T, HpqlError>,
    {
        let engine = self.engine()?;
        let mut session = self.new_session();
        engine.begin_tx_session(&mut session)?;
        let mut tx = EmbeddedTx {
            db: self,
            engine,
            session,
            finished: false,
        };
        match f(&mut tx) {
            Ok(val) => {
                tx.commit()?;
                if tx.session.dml_recorded {
                    self.sync_sqlite_session(&tx.session);
                }
                Ok(val)
            }
            Err(err) => {
                let _ = tx.rollback();
                Err(err)
            }
        }
    }

    /// Runs `f` inside an exclusive/single-writer ACID transaction with per-read OCC
    /// dependency tracking disabled.
    ///
    /// Ideal for large multi-pass embedded indexing or resolution pipelines reading hundreds of
    /// thousands of rows before committing: eliminates `BTreeSet` read-set allocations and mutex
    /// contention while still serializing concurrent `write_transaction` callers and failing
    /// closed with [`HpqlError::TransactionConflict`] if any external commit intervened.
    pub fn write_transaction<T, F>(&self, f: F) -> Result<T, HpqlError>
    where
        F: FnOnce(&mut EmbeddedTx<'_>) -> Result<T, HpqlError>,
    {
        let _guard = self
            .write_tx_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write transaction lock poisoned".into()))?;
        let engine = self.engine()?;
        let mut session = self.new_session();
        engine.begin_write_tx_session(&mut session)?;
        let mut tx = EmbeddedTx {
            db: self,
            engine,
            session,
            finished: false,
        };
        match f(&mut tx) {
            Ok(val) => {
                tx.commit()?;
                if tx.session.dml_recorded {
                    self.sync_sqlite_session(&tx.session);
                }
                Ok(val)
            }
            Err(err) => {
                let _ = tx.rollback();
                Err(err)
            }
        }
    }

    /// Runs `f` inside an exclusive/single-writer ACID transaction, retrying up to `max_retries`
    /// times on [`HpqlError::TransactionConflict`].
    pub fn write_transaction_with_retry<T, F>(
        &self,
        max_retries: usize,
        mut f: F,
    ) -> Result<T, HpqlError>
    where
        F: FnMut(&mut EmbeddedTx<'_>) -> Result<T, HpqlError>,
    {
        let mut attempt = 0;
        loop {
            match self.write_transaction(&mut f) {
                Ok(val) => return Ok(val),
                Err(HpqlError::TransactionConflict) if attempt < max_retries => {
                    attempt += 1;
                    if attempt <= 4 {
                        std::thread::yield_now();
                    } else {
                        let shift = (attempt - 4).min(6);
                        let micros = 100_u64 << shift;
                        std::thread::sleep(std::time::Duration::from_micros(micros));
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Runs `f` inside an ACID transaction, retrying up to `max_retries` times on
    /// [`HpqlError::TransactionConflict`] with light contention backoff.
    pub fn transaction_with_retry<T, F>(&self, max_retries: usize, mut f: F) -> Result<T, HpqlError>
    where
        F: FnMut(&mut EmbeddedTx<'_>) -> Result<T, HpqlError>,
    {
        let mut attempt = 0;
        loop {
            match self.transaction(&mut f) {
                Ok(val) => return Ok(val),
                Err(HpqlError::TransactionConflict) if attempt < max_retries => {
                    attempt += 1;
                    if attempt <= 4 {
                        std::thread::yield_now();
                    } else {
                        let shift = (attempt - 4).min(6);
                        let micros = 100_u64 << shift;
                        std::thread::sleep(std::time::Duration::from_micros(micros));
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Compacts the on-disk database file in place to reclaim copy-on-write slack and tombstones.
    ///
    /// Takes `&self` so callers holding `Arc<Database>` can compact online without dropping
    /// prepared statements or reopening the engine. Serializes writes internally while keeping
    /// the exclusive OS file lock across the atomic rename.
    ///
    /// Short-circuits in `O(1)` (returning `Ok(false)` with zero disk writes, no cache eviction,
    /// and unchanged inode) when the database is already a single clean segment with zero dead
    /// space, or truncates trailing WAL preallocation slack in `O(1)` (`Ok(true)`). For
    /// threshold-gated maintenance, see [`Self::compact_if_needed`] and [`Self::storage_stats`].
    pub fn compact(&self) -> Result<bool, HpqlError> {
        self.storage_ref()?.compact_in_place()
    }

    /// Policy-gated online in-place compaction.
    ///
    /// Evaluates [`Self::storage_stats`] against `policy` and skips compaction with zero disk
    /// writes when below all configured thresholds (unless `policy.force` is `true`). Returns
    /// `Ok(true)` if compaction ran (full rewrite or `O(1)` trailing-slack truncation), or
    /// `Ok(false)` if skipped or called on an in-memory database.
    pub fn compact_if_needed(&self, policy: CompactPolicy) -> Result<bool, HpqlError> {
        self.storage_ref()?.compact_if_needed(policy)
    }

    /// Starts an owned (`'static + Send`) ACID transaction backed by `Arc<Database>`.
    ///
    /// Ideal for async worker pools and FFI/N-API bindings that cannot hold a borrowed
    /// `&Database` across callback boundaries. Automatically rolls back on drop unless
    /// [`OwnedEmbeddedTx::commit`] is called.
    pub fn begin_transaction_owned(self: &Arc<Self>) -> Result<OwnedEmbeddedTx, HpqlError> {
        let mut session = self.new_session();
        self.engine()?.begin_tx_session(&mut session)?;
        Ok(OwnedEmbeddedTx {
            db: Arc::clone(self),
            session,
            finished: false,
        })
    }

    /// Starts an owned (`'static + Send`) write transaction (with per-read OCC tracking
    /// disabled) backed by `Arc<Database>`.
    pub fn begin_write_transaction_owned(self: &Arc<Self>) -> Result<OwnedEmbeddedTx, HpqlError> {
        let mut session = self.new_session();
        self.engine()?.begin_write_tx_session(&mut session)?;
        Ok(OwnedEmbeddedTx {
            db: Arc::clone(self),
            session,
            finished: false,
        })
    }
}

/// Owned (`'static + Send`) ACID transaction handle created by
/// [`Database::begin_transaction_owned`] or [`Database::begin_write_transaction_owned`].
///
/// Automatically rolls back on drop if not explicitly committed.
pub struct OwnedEmbeddedTx {
    db: Arc<Database>,
    session: Session,
    finished: bool,
}

impl std::fmt::Debug for OwnedEmbeddedTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedEmbeddedTx")
            .field("database", &self.session.database)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl Drop for OwnedEmbeddedTx {
    fn drop(&mut self) {
        if !self.finished
            && self.session.in_transaction()
            && let Ok(engine) = self.db.engine()
        {
            let _ = engine.rollback_tx_session(&mut self.session);
            self.db.sync_sqlite_session(&self.session);
            self.finished = true;
        }
    }
}

impl OwnedEmbeddedTx {
    /// Executes a single HPQL statement inside this transaction.
    pub fn execute(&mut self, statement: &str, params: &Params) -> Result<ExecOutcome, HpqlError> {
        let engine = self.db.engine()?;
        let res = engine.execute_str(&mut self.session, statement, params)?;
        Ok(map_query_result(res))
    }

    /// Executes a pre-parsed [`PreparedStatement`] inside this transaction.
    pub fn execute_prepared(
        &mut self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<ExecOutcome, HpqlError> {
        let engine = self.db.engine()?;
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.session.database
            && let Some((columns, rows, next_cursor)) =
                engine.execute_compiled_get_in_session(&self.session, compiled, params)?
        {
            return Ok(ExecOutcome::Rows(Rows::new_shared(
                columns,
                rows,
                next_cursor,
                0,
                None,
            )));
        }
        let res = engine.execute(&mut self.session, &prepared.stmt, params)?;
        Ok(map_query_result(res))
    }

    /// Executes a query statement inside this transaction and returns its [`Rows`].
    pub fn query(&mut self, statement: &str, params: &Params) -> Result<Rows, HpqlError> {
        self.execute(statement, params)?.into_rows()
    }

    /// Executes a pre-parsed query [`PreparedStatement`] inside this transaction.
    pub fn query_prepared(
        &mut self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<Rows, HpqlError> {
        self.execute_prepared(prepared, params)?.into_rows()
    }

    /// Stages a positional bulk insert into this active transaction.
    pub fn bulk_insert_positional(
        &mut self,
        table: &str,
        rows: Vec<Vec<Value>>,
    ) -> Result<usize, HpqlError> {
        self.db
            .engine()?
            .bulk_insert_positional_in_session(&mut self.session, table, rows)
    }

    /// Batch-updates specific columns on multiple rows by primary key inside this transaction.
    pub fn bulk_update_by_pk(
        &mut self,
        table: &str,
        set_cols: &[&str],
        updates: Vec<(Value, Vec<Value>)>,
    ) -> Result<usize, HpqlError> {
        self.db
            .engine()?
            .bulk_update_by_pk_in_session(&mut self.session, table, set_cols, updates)
    }

    /// Establishes a named savepoint inside this transaction.
    pub fn savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        if self.finished {
            return Err(HpqlError::TransactionState("transaction already finished"));
        }
        self.db
            .engine()?
            .savepoint_tx_session(&mut self.session, name)
    }

    /// Releases a named savepoint (and any inner savepoints), keeping their staged writes
    /// in the enclosing transaction.
    pub fn release_savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        if self.finished {
            return Err(HpqlError::TransactionState("transaction already finished"));
        }
        self.db
            .engine()?
            .release_savepoint_tx_session(&mut self.session, name)
    }

    /// Rolls back staged mutations made after the named savepoint, keeping the savepoint
    /// active and retaining held row locks until outer commit/rollback.
    pub fn rollback_to_savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        if self.finished {
            return Err(HpqlError::TransactionState("transaction already finished"));
        }
        self.db
            .engine()?
            .rollback_to_savepoint_tx_session(&mut self.session, name)
    }

    /// Commits this transaction atomically.
    pub fn commit(&mut self) -> Result<(), HpqlError> {
        if self.finished {
            return Err(HpqlError::TransactionState("transaction already finished"));
        }
        self.finished = true;
        let res = self.db.engine()?.commit_tx_session(&mut self.session);
        if res.is_ok() {
            self.db.sync_sqlite_session(&self.session);
        }
        res
    }

    /// Rolls back this transaction and discards staged writes.
    pub fn rollback(&mut self) -> Result<(), HpqlError> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        if self.session.in_transaction() {
            self.db.engine()?.rollback_tx_session(&mut self.session)?;
        }
        self.db.sync_sqlite_session(&self.session);
        Ok(())
    }
}

/// Active ACID transaction handle created by [`Database::transaction`].
///
/// Automatically rolls back on drop if not explicitly committed.
pub struct EmbeddedTx<'a> {
    db: &'a Database,
    engine: &'a Engine,
    session: Session,
    finished: bool,
}

impl std::fmt::Debug for EmbeddedTx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedTx")
            .field("database", &self.session.database)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl Drop for EmbeddedTx<'_> {
    fn drop(&mut self) {
        if !self.finished && self.session.in_transaction() {
            let _ = self.engine.rollback_tx_session(&mut self.session);
            self.finished = true;
        }
    }
}

impl EmbeddedTx<'_> {
    /// Executes a single HPQL statement inside this transaction.
    pub fn execute(&mut self, statement: &str, params: &Params) -> Result<ExecOutcome, HpqlError> {
        let res = self
            .engine
            .execute_str(&mut self.session, statement, params)?;
        Ok(map_query_result(res))
    }

    /// Executes a pre-parsed [`PreparedStatement`] inside this transaction (using the compiled
    /// fast path when eligible, while reading this transaction's uncommitted writes).
    pub fn execute_prepared(
        &mut self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<ExecOutcome, HpqlError> {
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.session.database
            && let Some((columns, rows, next_cursor)) = self
                .engine
                .execute_compiled_get_in_session(&self.session, compiled, params)?
        {
            return Ok(ExecOutcome::Rows(Rows::new_shared(
                columns,
                rows,
                next_cursor,
                0,
                None,
            )));
        }
        let res = self
            .engine
            .execute(&mut self.session, &prepared.stmt, params)?;
        Ok(map_query_result(res))
    }

    /// Executes a pre-parsed [`PreparedStatement`] with a single parameter inside this transaction.
    pub fn execute_prepared_1(
        &mut self,
        prepared: &PreparedStatement,
        name: &str,
        value: Value,
    ) -> Result<ExecOutcome, HpqlError> {
        let slice: [(&str, &Value); 1] = [(name, &value)];
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.session.database
            && let Some((columns, rows, next_cursor)) = self
                .engine
                .execute_compiled_get_in_session(&self.session, compiled, slice.as_slice())?
        {
            return Ok(ExecOutcome::Rows(Rows::new_shared(
                columns,
                rows,
                next_cursor,
                0,
                None,
            )));
        }
        let mut params = Params::with_capacity(1);
        params.insert(name.to_owned(), value);
        let res = self
            .engine
            .execute(&mut self.session, &prepared.stmt, &params)?;
        Ok(map_query_result(res))
    }

    /// Executes a pre-parsed query [`PreparedStatement`] inside this transaction.
    pub fn query_prepared(
        &mut self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<Rows, HpqlError> {
        self.execute_prepared(prepared, params)?.into_rows()
    }

    /// Executes a pre-compiled [`PreparedStatement`] using borrowed `(name, value)` pairs inside
    /// this transaction, avoiding `HashMap` allocation on hot lookups.
    pub fn query_prepared_args(
        &mut self,
        prepared: &PreparedStatement,
        args: &[(&str, Value)],
    ) -> Result<Rows, HpqlError> {
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.session.database
            && let Some((columns, rows, next_cursor)) = self
                .engine
                .execute_compiled_get_in_session(&self.session, compiled, args)?
        {
            return Ok(Rows::new_shared(columns, rows, next_cursor, 0, None));
        }
        let mut map = Params::with_capacity(args.len());
        for (k, v) in args {
            map.insert((*k).to_owned(), v.clone());
        }
        self.query_prepared(prepared, &map)
    }

    /// Executes a pre-compiled [`PreparedStatement`] using a single borrowed parameter inside
    /// this transaction with zero `HashMap` or `String` key allocation.
    pub fn query_prepared_1(
        &mut self,
        prepared: &PreparedStatement,
        name: &str,
        value: &Value,
    ) -> Result<Rows, HpqlError> {
        let slice: [(&str, &Value); 1] = [(name, value)];
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.session.database
            && let Some((columns, rows, next_cursor)) = self
                .engine
                .execute_compiled_get_in_session(&self.session, compiled, slice.as_slice())?
        {
            return Ok(Rows::new_shared(columns, rows, next_cursor, 0, None));
        }
        let mut map = Params::with_capacity(1);
        map.insert(name.to_owned(), value.clone());
        self.query_prepared(prepared, &map)
    }

    /// Streams rows of a pre-compiled [`PreparedStatement`] inside this transaction with O(1) memory.
    pub fn query_each<F>(
        &mut self,
        prepared: &PreparedStatement,
        params: &Params,
        mut f: F,
    ) -> Result<(), HpqlError>
    where
        F: FnMut(RowRef<'_>) -> Result<ControlFlow<()>, HpqlError>,
    {
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.session.database
            && self.engine.execute_compiled_get_each_in_session(
                &self.session,
                compiled,
                params,
                &mut |sr| f(RowRef::from_stream(sr)),
            )?
        {
            return Ok(());
        }
        let rows = self.query_prepared(prepared, params)?;
        for row in rows.iter() {
            if matches!(f(row)?, ControlFlow::Break(())) {
                break;
            }
        }
        Ok(())
    }

    /// Streams rows of a pre-compiled [`PreparedStatement`] inside this transaction using borrowed pairs.
    pub fn query_each_args<F>(
        &mut self,
        prepared: &PreparedStatement,
        args: &[(&str, Value)],
        mut f: F,
    ) -> Result<(), HpqlError>
    where
        F: FnMut(RowRef<'_>) -> Result<ControlFlow<()>, HpqlError>,
    {
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.session.database
            && self.engine.execute_compiled_get_each_in_session(
                &self.session,
                compiled,
                args,
                &mut |sr| f(RowRef::from_stream(sr)),
            )?
        {
            return Ok(());
        }
        let rows = self.query_prepared_args(prepared, args)?;
        for row in rows.iter() {
            if matches!(f(row)?, ControlFlow::Break(())) {
                break;
            }
        }
        Ok(())
    }

    /// Streams rows of a pre-compiled [`PreparedStatement`] inside this transaction using one borrowed parameter.
    pub fn query_each_1<F>(
        &mut self,
        prepared: &PreparedStatement,
        name: &str,
        value: &Value,
        mut f: F,
    ) -> Result<(), HpqlError>
    where
        F: FnMut(RowRef<'_>) -> Result<ControlFlow<()>, HpqlError>,
    {
        let slice: [(&str, &Value); 1] = [(name, value)];
        if let Some(compiled) = &prepared.compiled
            && compiled.database() == self.session.database
            && self.engine.execute_compiled_get_each_in_session(
                &self.session,
                compiled,
                slice.as_slice(),
                &mut |sr| f(RowRef::from_stream(sr)),
            )?
        {
            return Ok(());
        }
        let rows = self.query_prepared_1(prepared, name, value)?;
        for row in rows.iter() {
            if matches!(f(row)?, ControlFlow::Break(())) {
                break;
            }
        }
        Ok(())
    }

    /// Executes a query statement inside this transaction and returns its [`Rows`].
    pub fn query(&mut self, statement: &str, params: &Params) -> Result<Rows, HpqlError> {
        self.execute(statement, params)?.into_rows()
    }

    /// Executes a query inside this transaction and deserializes every row into `T`.
    pub fn query_as<T: DeserializeOwned>(
        &mut self,
        statement: &str,
        params: &Params,
    ) -> Result<Vec<T>, HpqlError> {
        self.query(statement, params)?.into_typed()
    }

    /// Executes a query inside this transaction and deserializes the first row into `T`.
    pub fn query_one<T: DeserializeOwned>(
        &mut self,
        statement: &str,
        params: &Params,
    ) -> Result<Option<T>, HpqlError> {
        self.query(statement, params)?.first_typed()
    }

    /// Executes a query inside this transaction and extracts column 0 of row 0 as `T`.
    pub fn query_scalar<T: FromValue>(
        &mut self,
        statement: &str,
        params: &Params,
    ) -> Result<Option<T>, HpqlError> {
        let rows = self.query(statement, params)?;
        rows.first().map(|r| r.get_at::<T>(0)).transpose()
    }

    /// Stages a positional bulk insert into this active transaction.
    pub fn bulk_insert_positional(
        &mut self,
        table: &str,
        rows: Vec<Vec<Value>>,
    ) -> Result<usize, HpqlError> {
        self.engine
            .bulk_insert_positional_in_session(&mut self.session, table, rows)
    }

    /// Batch-updates specific columns on multiple rows by primary key inside this transaction.
    ///
    /// Resolves affected indexes once, decodes/encodes rows positionally with zero `RowMap`s,
    /// touches ONLY secondary/covering/partial/FTS indexes overlapping `set_cols`, and stages
    /// one batch per table. Returns the number of existing rows matched and updated.
    pub fn bulk_update_by_pk(
        &mut self,
        table: &str,
        set_cols: &[&str],
        updates: Vec<(Value, Vec<Value>)>,
    ) -> Result<usize, HpqlError> {
        self.engine
            .bulk_update_by_pk_in_session(&mut self.session, table, set_cols, updates)
    }

    /// Runs a structured `SEARCH` inside this transaction's pinned snapshot.
    pub fn search(&mut self, table: &str, request: &JsonValue) -> Result<JsonValue, HpqlError> {
        validate_table_ident(table)?;
        let rows = self.query(
            &format!("SEARCH `{table}` $request;"),
            &params! { "request" => request.clone() },
        )?;
        extract_json_result(&rows)
    }

    /// Reads `CHANGES` inside this transaction's pinned snapshot.
    pub fn changes(&mut self, table: &str, request: &JsonValue) -> Result<JsonValue, HpqlError> {
        validate_table_ident(table)?;
        let rows = self.query(
            &format!("CHANGES `{table}` $request;"),
            &params! { "request" => request.clone() },
        )?;
        extract_json_result(&rows)
    }

    /// Reads `HISTORY` inside this transaction's pinned snapshot.
    pub fn history(&mut self, table: &str, request: &JsonValue) -> Result<JsonValue, HpqlError> {
        validate_table_ident(table)?;
        let rows = self.query(
            &format!("HISTORY `{table}` $request;"),
            &params! { "request" => request.clone() },
        )?;
        extract_json_result(&rows)
    }

    /// Executes `TRAVERSE` inside this transaction's pinned snapshot.
    pub fn traverse(&mut self, table: &str, request: &JsonValue) -> Result<JsonValue, HpqlError> {
        validate_table_ident(table)?;
        let rows = self.query(
            &format!("TRAVERSE `{table}` $request;"),
            &params! { "request" => request.clone() },
        )?;
        extract_json_result(&rows)
    }

    /// Establishes a named savepoint inside this transaction.
    ///
    /// Reusing a savepoint name shadows the previous savepoint of the same name per SQL standard.
    pub fn savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        self.engine.savepoint_tx_session(&mut self.session, name)
    }

    /// Releases a named savepoint and any inner savepoints, keeping their staged writes in
    /// the enclosing transaction and freeing undo-log memory once no savepoints remain.
    pub fn release_savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        self.engine
            .release_savepoint_tx_session(&mut self.session, name)
    }

    /// Rolls back staged writes made after the named savepoint while keeping the savepoint
    /// itself active and keeping acquired row locks until the outer transaction ends.
    pub fn rollback_to_savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        self.engine
            .rollback_to_savepoint_tx_session(&mut self.session, name)
    }

    /// Runs `f` inside a nested savepoint.
    ///
    /// Releases the savepoint when `f` returns `Ok`; rolls back to and releases the savepoint
    /// when `f` returns `Err`.
    pub fn with_savepoint<T, F>(&mut self, name: &str, f: F) -> Result<T, HpqlError>
    where
        F: FnOnce(&mut Self) -> Result<T, HpqlError>,
    {
        self.savepoint(name)?;
        match f(self) {
            Ok(val) => {
                self.release_savepoint(name)?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.rollback_to_savepoint(name);
                let _ = self.release_savepoint(name);
                Err(err)
            }
        }
    }

    fn commit(&mut self) -> Result<(), HpqlError> {
        self.finished = true;
        let res = self.engine.commit_tx_session(&mut self.session);
        if res.is_ok() {
            self.db.sync_sqlite_session(&self.session);
        }
        res
    }

    fn rollback(&mut self) -> Result<(), HpqlError> {
        self.finished = true;
        if self.session.in_transaction() {
            self.engine.rollback_tx_session(&mut self.session)?;
        }
        Ok(())
    }
}

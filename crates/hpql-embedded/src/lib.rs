#![forbid(unsafe_code)]

//! Embeddable, pure-Rust local HPQL database engine.
//!
//! `hpql-embedded` lets Rust applications link HPQL directly as a library — no external
//! `hpqld` daemon, no C/`SQLite` dependencies, and `#![forbid(unsafe_code)]` end-to-end.
//!
//! # Storage Modes
//! - **Unencrypted local file** ([`Database::open_unencrypted`] / [`Encryption::None`]):
//!   zero AEAD overhead for disposable local caches and developer tools (e.g. code indexers).
//! - **Encrypted local file** ([`Database::open_encrypted`], [`Database::open_with_passphrase`]):
//!   authenticated `XChaCha20-Poly1305` page encryption (`HPQLENC2`) with crash-safe A/B
//!   superblocks and per-file salted `Argon2id` passphrase derivation.
//! - **In-memory** ([`Database::in_memory`]): fast ephemeral database for tests and scratch work.

mod value;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

pub use hpql_core::{ColumnDef, ColumnType, HpqlError as Error, Row, TableDef};
pub use hpql_crypto::MasterKey as EncryptionKey;
pub use hpql_engine::{
    FtsHit as FulltextHit, Params as QueryParams, PreparedTraverseI64 as TraversePlan,
    RowMap as RawRow,
};
pub use hpql_storage::Durability as StorageDurability;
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

    fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }
}

impl std::fmt::Debug for SecretPassphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretPassphrase([REDACTED])")
    }
}

/// Encryption configuration for a local embedded HPQL database file.
pub enum Encryption {
    /// Store pages unencrypted using native `redb` file storage (fastest for local caches).
    None,
    /// Authenticated `XChaCha20-Poly1305` (`HPQLENC2`) using an explicit 256-bit [`MasterKey`].
    Key(MasterKey),
    /// Authenticated `HPQLENC2` reading a 32-byte key file from disk.
    KeyFile(PathBuf),
    /// Authenticated `HPQLENC2` deriving a per-file 256-bit key via `Argon2id` from a passphrase.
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

    fn duplicate_for_reopen(&self) -> Self {
        match self {
            Self::InMemory => Self::InMemory,
            Self::Unencrypted(p) => Self::Unencrypted(p.clone()),
            Self::Key { path, key } => Self::Key {
                path: path.clone(),
                key: key.duplicate(),
            },
            Self::Passphrase { path, passphrase } => Self::Passphrase {
                path: path.clone(),
                passphrase: passphrase.duplicate(),
            },
        }
    }
}

/// Builder for opening an embedded [`Database`].
#[derive(Debug)]
pub struct OpenOptions {
    encryption: Encryption,
    cache_bytes: usize,
    search_cache_bytes: usize,
    durability: Durability,
    strict_indexes: bool,
    database: String,
    create_if_missing: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenOptions {
    /// Creates default embedded open options:
    /// - Unencrypted local file (`Encryption::None`)
    /// - 16 MiB storage page cache & 16 MiB search cache
    /// - [`Durability::Full`]
    /// - `strict_indexes = true`
    /// - database `"default"`
    /// - `create_if_missing = true`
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
        }
    }

    /// Selects explicit encryption mode.
    #[must_use]
    pub fn encryption(mut self, encryption: Encryption) -> Self {
        self.encryption = encryption;
        self
    }

    /// Disables encryption at rest (native unencrypted `redb` file storage).
    #[must_use]
    pub fn unencrypted(mut self) -> Self {
        self.encryption = Encryption::None;
        self
    }

    /// Enables `HPQLENC2` authenticated encryption with an in-memory [`MasterKey`].
    #[must_use]
    pub fn encrypted_key(mut self, key: MasterKey) -> Self {
        self.encryption = Encryption::Key(key);
        self
    }

    /// Enables `HPQLENC2` authenticated encryption reading a 32-byte key file from `path`.
    #[must_use]
    pub fn encrypted_key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.encryption = Encryption::KeyFile(path.into());
        self
    }

    /// Enables `HPQLENC2` authenticated encryption deriving a per-file key from `passphrase`.
    #[must_use]
    pub fn encrypted_passphrase(mut self, passphrase: impl Into<String>) -> Self {
        self.encryption = Encryption::Passphrase(passphrase.into());
        self
    }

    /// Sets the `redb` page cache size in bytes (default: 16 MiB).
    #[must_use]
    pub const fn cache_bytes(mut self, bytes: usize) -> Self {
        self.cache_bytes = bytes;
        self
    }

    /// Sets the shared `SEARCH` scope/postings cache limit in bytes (default: 16 MiB).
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
    /// Immediately encodes and stages a single positional row for `table`.
    pub fn push(&mut self, table: &str, row: Vec<Value>) -> &mut Self {
        if let Ok(engine) = self.db.engine() {
            self.batch.push_row(engine, &self.db.default_db, table, row);
        }
        self
    }

    /// Immediately encodes and stages a batch of positional rows for `table`.
    pub fn extend(&mut self, table: &str, rows: Vec<Vec<Value>>) -> &mut Self {
        if rows.is_empty() {
            return self;
        }
        if let Ok(engine) = self.db.engine() {
            self.batch
                .push_rows(engine, &self.db.default_db, table, rows);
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
        if self.batch.is_empty() {
            return Ok(0);
        }
        let storage = self.db.storage_ref()?;
        let prev_dur = self.db.durability()?;
        if prev_dur != Durability::None {
            self.db.set_durability(Durability::None)?;
        }
        storage.set_bulk_defer_manifest(true);
        self.defer_active = true;
        let res = self.db.engine()?.flush_streaming_bulk(
            &self.db.default_db,
            &mut self.batch,
            &mut self.tracker,
        );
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
            let res = self.db.engine()?.flush_streaming_bulk(
                &self.db.default_db,
                &mut self.batch,
                &mut self.tracker,
            );
            if prev_dur != Durability::None {
                let _ = self.db.set_durability(prev_dur);
            }
            let n = res?;
            self.committed_rows = self.committed_rows.saturating_add(n);
        }
        // Release all flat arenas and Bloom filters before manifest serialization!
        self.batch = StreamingBulkBatch::new();
        self.tracker = BulkUniqueTracker::new();
        self.defer_active = false;
        if self.committed_rows > 0 {
            storage.publish_deferred_manifest()?;
        } else {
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
    engine: Option<Engine>,
    storage: Option<Arc<PackedStorage>>,
    mode: ResolvedBackendMode,
    cache_bytes: usize,
    search_cache_bytes: usize,
    strict_indexes: bool,
    default_db: String,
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

    /// Opens or creates an **encrypted** (`HPQLENC2`) local `.hpqldb` database using `key`.
    pub fn open_encrypted(path: impl AsRef<Path>, key: &MasterKey) -> Result<Self, HpqlError> {
        OpenOptions::new().encrypted_key(key.duplicate()).open(path)
    }

    /// Opens or creates an **encrypted** (`HPQLENC2`) database using a 32-byte key file.
    pub fn open_with_key_file(
        path: impl AsRef<Path>,
        key_file: impl Into<PathBuf>,
    ) -> Result<Self, HpqlError> {
        OpenOptions::new().encrypted_key_file(key_file).open(path)
    }

    /// Opens or creates a **passphrase-protected** (`HPQLENC2` + `Argon2id`) local database.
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
    ) -> Result<Arc<PackedStorage>, HpqlError> {
        let store = match mode {
            ResolvedBackendMode::InMemory => {
                let s = PackedStorage::in_memory_with_cache(cache_bytes)?;
                s.set_durability(durability);
                s
            }
            ResolvedBackendMode::Unencrypted(path) => {
                PackedStorage::open_unencrypted(path, cache_bytes, durability, create_if_missing)?
            }
            ResolvedBackendMode::Key { path, key } => PackedStorage::open_encrypted(
                path,
                key,
                cache_bytes,
                durability,
                create_if_missing,
            )?,
            ResolvedBackendMode::Passphrase { path, passphrase } => {
                PackedStorage::open_with_passphrase(
                    path,
                    passphrase.as_bytes(),
                    cache_bytes,
                    durability,
                    create_if_missing,
                )?
            }
        };
        Ok(Arc::new(store))
    }

    fn open_resolved(
        mode: ResolvedBackendMode,
        cache_bytes: usize,
        search_cache_bytes: usize,
        durability: Durability,
        strict_indexes: bool,
        database: String,
        create_if_missing: bool,
    ) -> Result<Self, HpqlError> {
        let storage = Self::open_storage(&mode, cache_bytes, durability, create_if_missing)?;
        let storage_dyn: Arc<dyn StorageEngine> = storage.clone();
        let mut engine = Engine::open(storage_dyn)?;
        engine.set_search_cache_bytes(search_cache_bytes);

        if database != "default" {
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
            && let Some((columns, rows, next_cursor)) =
                engine.execute_compiled_get_fast(compiled, params)?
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
                engine.execute_compiled_get_fast(compiled, args)?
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
            && let Some((columns, rows, next_cursor)) =
                engine.execute_compiled_get_fast(compiled, slice.as_slice())?
        {
            return Ok(Rows::new_shared(columns, rows, next_cursor, 0, None));
        }
        let mut map = Params::with_capacity(1);
        map.insert(name.to_owned(), value.clone());
        self.query_prepared(prepared, &map)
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

    /// Flushes any pending in-memory WAL entries into a compressed sorted segment on disk.
    pub fn flush(&self) -> Result<(), HpqlError> {
        self.storage_ref()?.flush()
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
        BulkLoader {
            db: self,
            batch: StreamingBulkBatch::new(),
            tracker: BulkUniqueTracker::new(),
            committed_rows: 0,
            defer_active: false,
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
            engine,
            session,
            finished: false,
        };
        match f(&mut tx) {
            Ok(val) => {
                tx.commit()?;
                Ok(val)
            }
            Err(err) => {
                let _ = tx.rollback();
                Err(err)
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

    /// Compacts the on-disk database file in place to reclaim copy-on-write slack pages.
    ///
    /// Requires `&mut self` so no concurrent readers or transactions can be active; cleanly
    /// flushes and closes the underlying storage handle, compacts the file, and reopens it
    /// with the exact same configuration. Returns `Ok(false)` for in-memory databases.
    pub fn compact(&mut self) -> Result<bool, HpqlError> {
        if matches!(self.mode, ResolvedBackendMode::InMemory) {
            return Ok(false);
        }
        let durability = self.durability()?;
        // Drop Engine first so its Arc<dyn StorageEngine> ref releases, then drop our Arc<RedbStorage>
        // so RedbStorage::drop joins the writer thread and releases the OS exclusive lock.
        self.engine = None;
        self.storage = None;

        let compact_res = match &self.mode {
            ResolvedBackendMode::InMemory => Ok(false),
            ResolvedBackendMode::Unencrypted(path) => PackedStorage::compact_unencrypted(path),
            ResolvedBackendMode::Key { path, key } => PackedStorage::compact_encrypted(path, key),
            ResolvedBackendMode::Passphrase { path, passphrase } => {
                PackedStorage::compact_with_passphrase(path, passphrase.as_bytes())
            }
        };

        // Always attempt to reopen so the handle stays usable even if compaction reports an error.
        let reopen_mode = self.mode.duplicate_for_reopen();
        let reopened = Self::open_storage(&reopen_mode, self.cache_bytes, durability, false);
        match reopened {
            Ok(storage) => {
                let storage_dyn: Arc<dyn StorageEngine> = storage.clone();
                let mut engine = Engine::open(storage_dyn)?;
                engine.set_search_cache_bytes(self.search_cache_bytes);
                self.storage = Some(storage);
                self.engine = Some(engine);
                compact_res
            }
            Err(reopen_err) => Err(compact_res.err().unwrap_or(reopen_err)),
        }
    }
}

/// Active ACID transaction handle created by [`Database::transaction`].
///
/// Automatically rolls back on drop if not explicitly committed.
pub struct EmbeddedTx<'a> {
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

    /// Executes a pre-parsed [`PreparedStatement`] inside this transaction.
    pub fn execute_prepared(
        &mut self,
        prepared: &PreparedStatement,
        params: &Params,
    ) -> Result<ExecOutcome, HpqlError> {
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

    fn commit(&mut self) -> Result<(), HpqlError> {
        self.finished = true;
        self.engine.commit_tx_session(&mut self.session)
    }

    fn rollback(&mut self) -> Result<(), HpqlError> {
        self.finished = true;
        if self.session.in_transaction() {
            self.engine.rollback_tx_session(&mut self.session)?;
        }
        Ok(())
    }
}

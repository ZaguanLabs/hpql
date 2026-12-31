#![forbid(unsafe_code)]

//! Persistent multi-database catalog, table schemas, and MariaDB-style users/privileges.

use std::collections::BTreeMap;

use hpql_core::{GeneratedStorage, HpqlError, TableDef};
use hpql_storage::{BatchOp, HeaderFeatures, StorageEngine};
use serde::{Deserialize, Serialize};

pub(crate) const META_TABLE: &str = "__hpql_meta";
pub(crate) const CATALOG_KEY: &[u8] = b"catalog_v1";
pub(crate) const SCHEMA_GEN_KEY: &[u8] = b"schema_gen_v1";
pub(crate) const CURRENT_INDEX_ENCODING_VERSION: u8 = 1;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Scoped privileges modeled after `MariaDB`'s `GRANT` / `REVOKE` system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Privilege {
    All,
    Read,
    Write,
    Ddl,
    Admin,
    Metrics,
}

impl Privilege {
    /// Parses a privilege keyword string (case-insensitive, accepting both HPQL and `MariaDB` names).
    pub fn parse(s: &str) -> Result<Self, HpqlError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "ALL" | "ALL PRIVILEGES" => Ok(Self::All),
            "READ" | "SELECT" => Ok(Self::Read),
            "WRITE" | "INSERT" | "UPDATE" | "DELETE" => Ok(Self::Write),
            "DDL" | "CREATE" | "ALTER" | "DROP" | "INDEX" | "REFERENCES" => Ok(Self::Ddl),
            "ADMIN" => Ok(Self::Admin),
            "METRICS" | "MONITOR" => Ok(Self::Metrics),
            _ => Err(HpqlError::PermissionDenied(format!(
                "unknown privilege `{s}`"
            ))),
        }
    }
}

/// A granted privilege scope (`database.table`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub privilege: Privilege,
    pub database: String,
    pub table: String,
}

/// Persisted database user record with `Argon2id` password hash and optional
/// `mysql_native_password` double-SHA1 verifier (`SHA1(SHA1(password))`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub username: String,
    pub host: String,
    pub password_hash: String,
    #[serde(default)]
    pub mysql_native_hash: Option<[u8; 20]>,
    pub grants: Vec<GrantRecord>,
}

impl std::fmt::Debug for UserRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserRecord")
            .field("username", &self.username)
            .field("host", &self.host)
            .field("grants", &self.grants)
            .finish_non_exhaustive()
    }
}

/// Metadata for a single logical database.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseMeta {
    pub name: String,
    pub tables: BTreeMap<String, TableDef>,
    #[serde(default)]
    pub sequences: BTreeMap<String, i64>,
    #[serde(default)]
    pub user_version: i64,
    #[serde(default)]
    pub application_id: i64,
}

/// Persisted server catalog containing all databases and users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    pub databases: BTreeMap<String, DatabaseMeta>,
    pub users: BTreeMap<String, UserRecord>,
    /// Index key encoding version (`0` = legacy `0x00`-delimited, `1` = byte-stuffed + binary sortable).
    #[serde(default)]
    pub index_encoding_version: u8,
    /// Forward-compatible catalog feature flags safe for older readers and writers to ignore.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub compat_features: u32,
    /// Read-only-compatible catalog feature flags (older readers may open read-only; older writers must refuse).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub ro_compat_features: u32,
    /// Incompatible catalog feature flags (older readers and writers must both refuse).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub incompat_features: u32,
}

impl Default for Catalog {
    fn default() -> Self {
        let mut databases = BTreeMap::new();
        databases.insert(
            "default".to_owned(),
            DatabaseMeta {
                name: "default".to_owned(),
                tables: BTreeMap::new(),
                sequences: BTreeMap::new(),
                user_version: 0,
                application_id: 0,
            },
        );
        Self {
            databases,
            users: BTreeMap::new(),
            index_encoding_version: CURRENT_INDEX_ENCODING_VERSION,
            compat_features: 0,
            ro_compat_features: 0,
            incompat_features: 0,
        }
    }
}

impl Catalog {
    /// `RO_COMPAT` bit 0: catalog contains write-enforced schema/DB metadata (`CHECK` constraints,
    /// `STORED` generated columns, or non-zero `PRAGMA user_version` / `application_id`).
    pub const RO_COMPAT_SCHEMA_META: u32 = 1 << 0;

    /// `INCOMPAT` bit 0: at least one column uses `COLLATE NOCASE` (lowercased index keys on disk).
    pub const INCOMPAT_COLLATE_NOCASE: u32 = 1 << 0;
    /// `INCOMPAT` bit 1: at least one table uses `WITHOUT ROWID` primary key layout/semantics.
    pub const INCOMPAT_WITHOUT_ROWID: u32 = 1 << 1;
    /// `INCOMPAT` bit 2: at least one column is `GENERATED ALWAYS AS (...) VIRTUAL` (stored as `NULL`).
    pub const INCOMPAT_GENERATED_VIRTUAL: u32 = 1 << 2;

    /// Bitmask of all catalog `ro_compat_features` bits understood by this version.
    pub const KNOWN_RO_COMPAT_FEATURES: u32 = Self::RO_COMPAT_SCHEMA_META;
    /// Bitmask of all catalog `incompat_features` bits understood by this version.
    pub const KNOWN_INCOMPAT_FEATURES: u32 = Self::INCOMPAT_COLLATE_NOCASE
        | Self::INCOMPAT_WITHOUT_ROWID
        | Self::INCOMPAT_GENERATED_VIRTUAL;

    /// Validates that this HPQL build understands the catalog's `index_encoding_version` and
    /// `ro_compat_features` / `incompat_features` bitmasks for the requested access mode.
    pub fn validate_open(&self, read_only: bool) -> Result<(), HpqlError> {
        if self.index_encoding_version > CURRENT_INDEX_ENCODING_VERSION {
            return Err(HpqlError::Storage(format!(
                "database uses unsupported catalog index encoding version {} (max supported: {}); upgrade HPQL before opening",
                self.index_encoding_version, CURRENT_INDEX_ENCODING_VERSION
            )));
        }
        let unknown_incompat = self.incompat_features & !Self::KNOWN_INCOMPAT_FEATURES;
        if unknown_incompat != 0 {
            return Err(HpqlError::Storage(format!(
                "database catalog requires unsupported incompatible features (0x{unknown_incompat:08x}); upgrade HPQL before opening"
            )));
        }
        if !read_only {
            let unknown_ro_compat = self.ro_compat_features & !Self::KNOWN_RO_COMPAT_FEATURES;
            if unknown_ro_compat != 0 {
                return Err(HpqlError::Storage(format!(
                    "database catalog uses unsupported read-only-compatible features (0x{unknown_ro_compat:08x}); open read-only or upgrade HPQL before writing"
                )));
            }
        }
        Ok(())
    }

    /// Computes the `(ro_compat_features, incompat_features)` bitmasks required by the active
    /// schema definitions and persistent database metadata in this catalog.
    #[must_use]
    pub fn compute_required_features(&self) -> (u32, u32) {
        let mut ro_compat = 0u32;
        let mut incompat = 0u32;
        for db in self.databases.values() {
            if db.user_version != 0 || db.application_id != 0 {
                ro_compat |= Self::RO_COMPAT_SCHEMA_META;
            }
            for table in db.tables.values() {
                if !table.check_constraints.is_empty() {
                    ro_compat |= Self::RO_COMPAT_SCHEMA_META;
                }
                if table.without_rowid {
                    incompat |= Self::INCOMPAT_WITHOUT_ROWID;
                }
                for col in &table.columns {
                    if col.collate_nocase {
                        incompat |= Self::INCOMPAT_COLLATE_NOCASE;
                    }
                    if let Some(gen_col) = &col.generated {
                        match gen_col.storage {
                            GeneratedStorage::Stored => {
                                ro_compat |= Self::RO_COMPAT_SCHEMA_META;
                            }
                            GeneratedStorage::Virtual | _ => {
                                incompat |= Self::INCOMPAT_GENERATED_VIRTUAL;
                            }
                        }
                    }
                }
            }
        }
        (ro_compat, incompat)
    }

    /// Synchronizes known `ro_compat_features` and `incompat_features` bits with the current
    /// schema while preserving any unknown higher-version bits.
    pub fn sync_required_features(&mut self) {
        let (req_ro, req_incompat) = self.compute_required_features();
        self.ro_compat_features =
            (self.ro_compat_features & !Self::KNOWN_RO_COMPAT_FEATURES) | req_ro;
        self.incompat_features =
            (self.incompat_features & !Self::KNOWN_INCOMPAT_FEATURES) | req_incompat;
    }

    /// Returns the storage-level `HPQLFT01` [`HeaderFeatures`] required to protect this catalog
    /// from silent misinterpretation by older binaries.
    #[must_use]
    pub fn required_storage_features(&self) -> HeaderFeatures {
        let (req_ro, req_incompat) = self.compute_required_features();
        let all_ro = req_ro | self.ro_compat_features;
        let all_incompat = req_incompat | self.incompat_features;
        let mut features = HeaderFeatures::ZERO;
        if all_ro != 0 {
            features.ro_compat |= HeaderFeatures::RO_COMPAT_SCHEMA_META;
        }
        if all_incompat != 0 || self.index_encoding_version > CURRENT_INDEX_ENCODING_VERSION {
            features.incompat |=
                HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS | HeaderFeatures::INCOMPAT_AUTH_HEADER;
        }
        features
    }

    fn serialize_synced(&self) -> Result<Vec<u8>, HpqlError> {
        let (req_ro, req_incompat) = self.compute_required_features();
        let synced_ro = (self.ro_compat_features & !Self::KNOWN_RO_COMPAT_FEATURES) | req_ro;
        let synced_incompat =
            (self.incompat_features & !Self::KNOWN_INCOMPAT_FEATURES) | req_incompat;
        if synced_ro == self.ro_compat_features && synced_incompat == self.incompat_features {
            serde_json::to_vec(self)
                .map_err(|e| HpqlError::Storage(format!("catalog serialization failed: {e}")))
        } else {
            let mut copy = self.clone();
            copy.ro_compat_features = synced_ro;
            copy.incompat_features = synced_incompat;
            serde_json::to_vec(&copy)
                .map_err(|e| HpqlError::Storage(format!("catalog serialization failed: {e}")))
        }
    }

    /// Loads the catalog from `storage`, or initializes a fresh default catalog.
    pub fn load(storage: &dyn hpql_storage::ReadView) -> Result<Self, HpqlError> {
        match storage.get(META_TABLE, CATALOG_KEY)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| HpqlError::Storage(format!("corrupt catalog metadata: {e}"))),
            None => Ok(Self::default()),
        }
    }

    /// Loads the persisted schema generation counter, defaulting to `0` for legacy databases.
    pub(crate) fn load_schema_generation(
        storage: &dyn hpql_storage::ReadView,
    ) -> Result<u64, HpqlError> {
        match storage.get(META_TABLE, SCHEMA_GEN_KEY)? {
            Some(bytes) => {
                let raw: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
                    HpqlError::Storage("corrupt schema generation metadata".to_owned())
                })?;
                Ok(u64::from_le_bytes(raw))
            }
            None => Ok(0),
        }
    }

    /// Persists the catalog atomically into `storage`.
    pub fn save(&self, storage: &dyn StorageEngine) -> Result<(), HpqlError> {
        let req = self.required_storage_features();
        if req != HeaderFeatures::ZERO {
            storage.ensure_header_features(req)?;
        }
        let bytes = self.serialize_synced()?;
        storage.put(META_TABLE, CATALOG_KEY, &bytes)
    }

    /// Persists the catalog and schema generation counter atomically in one batch.
    pub(crate) fn save_with_generation(
        &self,
        storage: &dyn StorageEngine,
        generation: u64,
    ) -> Result<(), HpqlError> {
        let req = self.required_storage_features();
        if req != HeaderFeatures::ZERO {
            storage.ensure_header_features(req)?;
        }
        let value = self.serialize_synced()?;
        storage.apply_batch(&[
            BatchOp::Put {
                table: META_TABLE.into(),
                key: CATALOG_KEY.into(),
                value,
            },
            BatchOp::Put {
                table: META_TABLE.into(),
                key: SCHEMA_GEN_KEY.into(),
                value: generation.to_le_bytes().to_vec(),
            },
        ])
    }

    /// Stages the catalog (and optional schema generation update) into an OCC transaction.
    ///
    /// Callers hold `Engine::catalog` write lock and construct `self` from the live catalog
    /// (preserving any concurrent `AUTO_INCREMENT` sequence leases), so `CATALOG_KEY` is staged
    /// unwatched while `SCHEMA_GEN_KEY` remains watched to serialize DDL/admin schema changes.
    pub(crate) fn stage_in_tx(
        &self,
        tx: &mut hpql_storage::Transaction,
        generation: Option<u64>,
    ) -> Result<(), HpqlError> {
        let value = self.serialize_synced()?;
        tx.stage_unwatched(vec![BatchOp::Put {
            table: META_TABLE.into(),
            key: CATALOG_KEY.into(),
            value,
        }])?;
        if let Some(generation) = generation {
            tx.stage(vec![BatchOp::Put {
                table: META_TABLE.into(),
                key: SCHEMA_GEN_KEY.into(),
                value: generation.to_le_bytes().to_vec(),
            }])?;
        }
        Ok(())
    }

    /// Returns a canonical user key (`user@host`).
    #[must_use]
    pub fn user_key(username: &str, host: &str) -> String {
        format!("{username}@{host}")
    }
}

/// Resolve relation aliases identically for authorization and execution.
pub(crate) struct Relation<'a> {
    pub target: &'a str,
    pub source_column: &'a str,
    pub target_column: &'a str,
}

impl Catalog {
    pub(crate) fn relation(&self, db: &str, parent: &str, name: &str) -> Option<Relation<'_>> {
        let tables = &self.databases.get(db)?.tables;
        if let Some(child) = tables.get(name) {
            for col in &child.columns {
                if let Some(fk) = &col.foreign_key
                    && fk.target_table == parent
                {
                    return Some(Relation {
                        target: &child.name,
                        source_column: &fk.target_column,
                        target_column: &col.name,
                    });
                }
            }
        }
        for col in &tables.get(parent)?.columns {
            if let Some(fk) = &col.foreign_key
                && (fk.target_table == name
                    || col.name.strip_suffix("_id") == Some(name)
                    || fk.target_table.strip_suffix('s') == Some(name))
            {
                return Some(Relation {
                    target: &fk.target_table,
                    source_column: &col.name,
                    target_column: &fk.target_column,
                });
            }
        }
        None
    }
}

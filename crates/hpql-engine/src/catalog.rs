#![forbid(unsafe_code)]

//! Persistent multi-database catalog, table schemas, and MariaDB-style users/privileges.

use std::collections::BTreeMap;

use hpql_core::{HpqlError, TableDef};
use hpql_storage::{BatchOp, StorageEngine};
use serde::{Deserialize, Serialize};

pub(crate) const META_TABLE: &str = "__hpql_meta";
const CATALOG_KEY: &[u8] = b"catalog_v1";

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
}

/// Persisted server catalog containing all databases and users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    pub databases: BTreeMap<String, DatabaseMeta>,
    pub users: BTreeMap<String, UserRecord>,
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
            },
        );
        Self {
            databases,
            users: BTreeMap::new(),
        }
    }
}

impl Catalog {
    /// Loads the catalog from `storage`, or initializes a fresh default catalog.
    pub fn load(storage: &dyn hpql_storage::ReadView) -> Result<Self, HpqlError> {
        match storage.get(META_TABLE, CATALOG_KEY)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| HpqlError::Storage(format!("corrupt catalog metadata: {e}"))),
            None => Ok(Self::default()),
        }
    }

    /// Persists the catalog atomically into `storage`.
    pub fn save(&self, storage: &dyn StorageEngine) -> Result<(), HpqlError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| HpqlError::Storage(format!("catalog serialization failed: {e}")))?;
        storage.put(META_TABLE, CATALOG_KEY, &bytes)
    }

    /// Publish metadata and the associated data/index changes together.
    pub(crate) fn save_with(
        &self,
        storage: &dyn StorageEngine,
        mut ops: Vec<BatchOp>,
    ) -> Result<(), HpqlError> {
        let value = serde_json::to_vec(self)
            .map_err(|e| HpqlError::Storage(format!("catalog serialization failed: {e}")))?;
        ops.push(BatchOp::Put {
            table: META_TABLE.into(),
            key: CATALOG_KEY.into(),
            value,
        });
        storage.apply_batch(&ops)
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

#![forbid(unsafe_code)]

//! Persistent multi-database catalog, table schemas, and MariaDB-style users/privileges.

use std::collections::BTreeMap;

use hpql_core::{HpqlError, TableDef};
use hpql_storage::StorageEngine;
use serde::{Deserialize, Serialize};

const META_TABLE: &str = "__hpql_meta";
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
}

impl Privilege {
    /// Parses a privilege keyword string (case-insensitive).
    pub fn parse(s: &str) -> Result<Self, HpqlError> {
        match s.to_ascii_uppercase().as_str() {
            "ALL" => Ok(Self::All),
            "READ" => Ok(Self::Read),
            "WRITE" => Ok(Self::Write),
            "DDL" => Ok(Self::Ddl),
            "ADMIN" => Ok(Self::Admin),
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

/// Persisted database user record with `Argon2id` password hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub username: String,
    pub host: String,
    pub password_hash: String,
    pub grants: Vec<GrantRecord>,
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
    pub fn load(storage: &dyn StorageEngine) -> Result<Self, HpqlError> {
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

    /// Returns a canonical user key (`user@host`).
    #[must_use]
    pub fn user_key(username: &str, host: &str) -> String {
        format!("{username}@{host}")
    }
}

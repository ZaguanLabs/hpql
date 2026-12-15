#![forbid(unsafe_code)]

//! Query planner, executor, multi-database catalog, and MariaDB-style RBAC for `hpql`.

use std::sync::Arc;

use hpql_core::{HpqlError, TableDef};
use hpql_storage::StorageEngine;
use serde::{Deserialize, Serialize};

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

/// Core execution engine orchestrating storage, schema catalog, and RBAC.
pub struct Engine {
    storage: Arc<dyn StorageEngine>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

impl Engine {
    /// Creates a new [`Engine`] backed by the provided [`StorageEngine`].
    #[must_use]
    pub fn new(storage: Arc<dyn StorageEngine>) -> Self {
        Self { storage }
    }

    /// Validates that a table definition is well-formed (at least one primary key column).
    pub fn validate_table(table: &TableDef) -> Result<(), HpqlError> {
        if table.name.is_empty() {
            return Err(HpqlError::InvalidIdentifier(
                "table name cannot be empty".to_owned(),
            ));
        }
        if !table.columns.iter().any(|c| c.primary_key) {
            return Err(HpqlError::Storage(format!(
                "table `{}` must define a PRIMARY KEY column",
                table.name
            )));
        }
        Ok(())
    }

    /// Returns a reference to the underlying [`StorageEngine`].
    #[must_use]
    pub fn storage(&self) -> &Arc<dyn StorageEngine> {
        &self.storage
    }
}

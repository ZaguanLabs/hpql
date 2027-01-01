//! Positional postcard schema shared by HPQLBAK1 v1 and HPQLBAK2. A new
//! column field cannot be read with serde(default) in a positional record.
//! Keep this decoder separate from the current named catalog format.
use std::collections::BTreeMap;

use hpql_core::{ColumnDef, ColumnType, ForeignKeyDef, IndexDef, TableDef, VectorIndexDef};
use hpql_engine::{Catalog, UserRecord, catalog::DatabaseMeta};
use serde::Deserialize;

#[derive(Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Fixed legacy wire layout.
struct Column {
    name: String,
    col_type: ColumnType,
    nullable: bool,
    primary_key: bool,
    auto_increment: bool,
    unique: bool,
    foreign_key: Option<ForeignKeyDef>,
}

#[derive(Deserialize)]
struct Table {
    name: String,
    columns: Vec<Column>,
    indexes: Vec<IndexDef>,
    vector_indexes: Vec<VectorIndexDef>,
    ttl_column: Option<String>,
}

#[derive(Deserialize)]
struct Database {
    name: String,
    tables: BTreeMap<String, Table>,
    sequences: BTreeMap<String, i64>,
}

#[derive(Deserialize)]
pub(super) struct OldCatalog {
    databases: BTreeMap<String, Database>,
    users: BTreeMap<String, UserRecord>,
}

impl From<OldCatalog> for Catalog {
    fn from(old: OldCatalog) -> Self {
        let mut databases = BTreeMap::new();
        for (name, db) in old.databases {
            let mut tables = BTreeMap::new();
            for (key, table) in db.tables {
                let columns = table
                    .columns
                    .into_iter()
                    .map(|c| ColumnDef {
                        name: c.name,
                        col_type: c.col_type,
                        nullable: c.nullable,
                        primary_key: c.primary_key,
                        auto_increment: c.auto_increment,
                        unique: c.unique,
                        hidden: false,
                        foreign_key: c.foreign_key,
                        default_value: None,
                        generated: None,
                        collate_nocase: false,
                    })
                    .collect();
                tables.insert(
                    key,
                    TableDef {
                        name: table.name,
                        columns,
                        primary_key_columns: Vec::new(),
                        indexes: table.indexes,
                        vector_indexes: table.vector_indexes,
                        fulltext_indexes: Vec::new(),
                        ttl_column: table.ttl_column,
                        triggers: Vec::new(),
                        check_constraints: Vec::new(),
                        without_rowid: false,
                        temporary: false,
                    },
                );
            }
            databases.insert(
                name,
                DatabaseMeta {
                    name: db.name,
                    tables,
                    sequences: db.sequences,
                    user_version: 0,
                    application_id: 0,
                },
            );
        }
        Self {
            databases,
            users: old.users,
            index_encoding_version: 0,
            compat_features: 0,
            ro_compat_features: 0,
            incompat_features: 0,
        }
    }
}

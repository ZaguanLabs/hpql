//! Offline logical snapshots. Pin the catalog, row data and expiry cutoff together.

use std::collections::{BTreeMap, BTreeSet};

use hpql_core::HpqlError;
use hpql_storage::Transaction;

use super::{Catalog, Engine, RowMap, decode_row_for_table, encode_key_value, now_micros};

#[derive(Debug)]
pub struct Snapshot {
    catalog: Catalog,
    tx: Transaction,
    cutoff: i64,
}

fn invalid(reason: &str) -> HpqlError {
    HpqlError::Storage(format!("invalid snapshot: {reason}"))
}

fn validate_catalog(catalog: &Catalog) -> Result<(), HpqlError> {
    for (name, db) in &catalog.databases {
        Engine::validate_storage_name(name)?;
        if *name != db.name {
            return Err(invalid("database name mismatch"));
        }
        for (table_name, table) in &db.tables {
            Engine::validate_table(table)?;
            if *table_name != table.name {
                return Err(invalid("table name mismatch"));
            }
            let columns: BTreeSet<_> = table.columns.iter().map(|c| &c.name).collect();
            let mut indexes = BTreeSet::new();
            if columns.len() != table.columns.len()
                || table.indexes.iter().any(|i| {
                    !indexes.insert(&i.name)
                        || i.columns.is_empty()
                        || i.columns.iter().any(|(c, _)| !columns.contains(c))
                })
                || table
                    .ttl_column
                    .as_ref()
                    .is_some_and(|c| !columns.contains(c))
            {
                return Err(invalid("inconsistent table schema"));
            }
            for column in &table.columns {
                if let Some(fk) = &column.foreign_key
                    && !db
                        .tables
                        .get(&fk.target_table)
                        .is_some_and(|t| t.columns.iter().any(|c| c.name == fk.target_column))
                {
                    return Err(invalid("unknown foreign key target"));
                }
            }
        }
    }
    for (key, user) in &catalog.users {
        if *key != Catalog::user_key(&user.username, &user.host)
            || user.username.is_empty()
            || user.host.is_empty()
            || user.host.contains('@')
        {
            return Err(invalid("invalid account identity"));
        }
    }
    Ok(())
}

impl Snapshot {
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn visit_rows(
        &self,
        db: &str,
        table: &str,
        mut visitor: impl FnMut(RowMap) -> Result<(), HpqlError>,
    ) -> Result<(), HpqlError> {
        let schema = self
            .catalog
            .databases
            .get(db)
            .and_then(|d| d.tables.get(table))
            .ok_or_else(|| invalid("unknown table"))?;
        let pk = Engine::pk_col(schema)?;
        self.tx
            .snapshot()
            .visit(&Engine::data_table_name(db, table), &mut |key, value| {
                let row = decode_row_for_table(schema, value)?;
                if row.get(&pk.name).is_none_or(|v| encode_key_value(v) != key) {
                    return Err(invalid("row primary key mismatch"));
                }
                if !Engine::is_expired(schema, &row, self.cutoff) {
                    visitor(row)?;
                }
                Ok(())
            })
    }
}

impl Engine {
    pub fn snapshot(&self) -> Result<Snapshot, HpqlError> {
        let _schema = self
            .schema_generation
            .read()
            .map_err(|_| invalid("schema lock poisoned"))?;
        let (tx, catalog) = self.sequences.snapshot(self.storage.as_ref())?;
        let cutoff = now_micros();
        validate_catalog(&catalog)?;
        Ok(Snapshot {
            catalog,
            tx,
            cutoff,
        })
    }

    /// Restore a complete legacy snapshot into a fresh staging engine.
    pub fn restore_snapshot(
        &self,
        catalog: Catalog,
        data: Vec<(String, String, Vec<RowMap>)>,
    ) -> Result<(usize, usize), HpqlError> {
        let mut batches = BTreeMap::new();
        for (db, table, rows) in data {
            if !catalog
                .databases
                .get(&db)
                .is_some_and(|d| d.tables.contains_key(&table))
                || batches.insert((db, table), rows).is_some()
            {
                return Err(invalid("unknown or repeated table"));
            }
        }
        if batches.len()
            != catalog
                .databases
                .values()
                .map(|d| d.tables.len())
                .sum::<usize>()
        {
            return Err(invalid("missing table"));
        }
        self.restore_batches(catalog, |db, table| {
            Ok(batches.remove(&(db.to_owned(), table.to_owned())))
        })
    }

    /// Loads a private staging file. Discard the staging file on any error.
    /// The callback returns consecutive batches in catalog order, then None per table.
    pub fn restore_batches<E: From<HpqlError>>(
        &self,
        catalog: Catalog,
        mut read: impl FnMut(&str, &str) -> Result<Option<Vec<RowMap>>, E>,
    ) -> Result<(usize, usize), E> {
        validate_catalog(&catalog)?;
        let mut generation = self
            .schema_generation
            .write()
            .map_err(|_| invalid("schema lock poisoned"))?;
        let catalog = {
            let mut current = self
                .catalog
                .write()
                .map_err(|_| invalid("catalog lock poisoned"))?;
            if *current != Catalog::default() {
                return Err(invalid("restore requires a fresh staging database").into());
            }
            catalog.save(self.storage.as_ref())?;
            *current = catalog;
            current.clone()
        };
        *generation += 1;
        let mut counts = (0, 0);
        for (db, meta) in &catalog.databases {
            for (name, table) in &meta.tables {
                counts.0 += 1;
                while let Some(rows) = read(db, name)? {
                    if rows.iter().any(|r| {
                        r.len() != table.columns.len()
                            || table.columns.iter().any(|c| !r.contains_key(&c.name))
                    }) {
                        return Err(invalid("row does not match schema").into());
                    }
                    // A table can precede its parents, including in cyclic schemas.
                    counts.1 += self.insert_chunk(db, name, rows, *generation, false)?;
                }
            }
        }
        let tx = self.storage.begin_transaction()?;
        let view = tx.snapshot();
        for (db, meta) in &catalog.databases {
            for (name, table) in &meta.tables {
                if table.columns.iter().any(|c| c.foreign_key.is_some()) {
                    view.visit(&Self::data_table_name(db, name), &mut |_, raw| {
                        let row = decode_row_for_table(table, raw)?;
                        self.verify_foreign_keys(view, db, table, &row)
                    })?;
                }
            }
        }
        self.rebuild_vector_indexes()?;
        Ok(counts)
    }
}

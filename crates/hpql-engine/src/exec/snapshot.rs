//! Offline logical snapshots. Pin the catalog, row data and expiry cutoff together.

use std::collections::BTreeMap;

use hpql_core::HpqlError;
use hpql_storage::Transaction;

use super::{Catalog, Engine, RowMap, decode_row_for_table, now_micros};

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
            Engine::validate_table_fks(db, table)?;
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
        self.visit_rows_with_keys(db, table, |_, row| visitor(row))
    }

    /// Visits live (non-expired) rows in canonical ascending primary-key byte order,
    /// passing both the verified encoded primary key bytes and decoded [`RowMap`].
    pub fn visit_rows_with_keys(
        &self,
        db: &str,
        table: &str,
        mut visitor: impl FnMut(&[u8], RowMap) -> Result<(), HpqlError>,
    ) -> Result<(), HpqlError> {
        let schema = self
            .catalog
            .databases
            .get(db)
            .and_then(|d| d.tables.get(table))
            .ok_or_else(|| invalid("unknown table"))?;
        let pk = Engine::pk_col(schema)?;
        let ttl_idx = Engine::ttl_col_idx(schema);
        let no_vgen = !schema.has_virtual_generated_columns();
        let mut pk_buf = Vec::with_capacity(32);
        self.tx
            .snapshot()
            .visit(&Engine::data_table_name(db, table), &mut |key, value| {
                if no_vgen
                    && ttl_idx.is_some()
                    && let Some(iv) = super::row_codec::IndexedRowView::parse(value)
                    && Engine::is_expired_indexed(&iv, ttl_idx, self.cutoff)
                {
                    return Ok(());
                }
                let row = decode_row_for_table(schema, value)?;
                pk_buf.clear();
                let Some(pk_val) = row.get(&pk.name) else {
                    return Err(invalid("row primary key mismatch"));
                };
                crate::eval::encode_key_value_into(pk_val, &mut pk_buf);
                if pk_buf.as_slice() != key {
                    return Err(invalid("row primary key mismatch"));
                }
                if ttl_idx.is_none() || !Engine::is_expired(schema, &row, self.cutoff) {
                    visitor(key, row)?;
                }
                Ok(())
            })
    }
}

impl Engine {
    pub fn snapshot(&self) -> Result<Snapshot, HpqlError> {
        let _ddl = self
            .ddl_mu
            .lock()
            .map_err(|_| invalid("ddl lock poisoned"))?;
        let (tx, mut catalog) = self.sequences.snapshot(self.storage.as_ref())?;
        for db in catalog.databases.values_mut() {
            let temp_names: Vec<String> = db
                .tables
                .iter()
                .filter(|&(_, t)| t.temporary)
                .map(|(k, _)| k.clone())
                .collect();
            for name in temp_names {
                db.tables.remove(&name);
                db.sequences.remove(&name);
            }
        }
        let cutoff = now_micros();
        validate_catalog(&catalog)?;
        catalog.sync_required_features();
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
        mut catalog: Catalog,
        mut read: impl FnMut(&str, &str) -> Result<Option<Vec<RowMap>>, E>,
    ) -> Result<(usize, usize), E> {
        validate_catalog(&catalog)?;
        catalog.validate_open(false)?;
        catalog.index_encoding_version = crate::catalog::CURRENT_INDEX_ENCODING_VERSION;
        let _ddl = self
            .ddl_mu
            .lock()
            .map_err(|_| invalid("ddl lock poisoned"))?;
        let (catalog, generation) = {
            let mut current = self
                .catalog
                .write()
                .map_err(|_| invalid("catalog lock poisoned"))?;
            if *current != Catalog::default() {
                return Err(invalid("restore requires a fresh staging database").into());
            }
            let generation = self.commit_catalog_locked(&mut current, catalog)?;
            (current.clone(), generation)
        };
        self.invalidate_all_table_cache();
        for db in catalog.databases.keys() {
            self.storage.create_database(db)?;
        }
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
                    counts.1 += self.insert_chunk(db, name, rows, generation, false)?;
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

    /// Streams a verified logical [`Snapshot`] into a fresh staging engine in bounded chunks.
    pub fn migrate_from_snapshot(&self, snapshot: &Snapshot) -> Result<(usize, usize), HpqlError> {
        const CHUNK_ROWS: usize = 1024;
        let mut catalog = snapshot.catalog().clone();
        validate_catalog(&catalog)?;
        catalog.validate_open(false)?;
        catalog.index_encoding_version = crate::catalog::CURRENT_INDEX_ENCODING_VERSION;
        let _ddl = self
            .ddl_mu
            .lock()
            .map_err(|_| invalid("ddl lock poisoned"))?;
        let (catalog, generation) = {
            let mut current = self
                .catalog
                .write()
                .map_err(|_| invalid("catalog lock poisoned"))?;
            if *current != Catalog::default() {
                return Err(invalid("migration requires a fresh staging database"));
            }
            let generation = self.commit_catalog_locked(&mut current, catalog)?;
            (current.clone(), generation)
        };
        self.invalidate_all_table_cache();
        for db in catalog.databases.keys() {
            self.storage.create_database(db)?;
        }
        let mut counts = (0usize, 0usize);
        for (db, meta) in &catalog.databases {
            for name in meta.tables.keys() {
                counts.0 += 1;
                let mut batch = Vec::with_capacity(CHUNK_ROWS);
                snapshot.visit_rows(db, name, |row| {
                    batch.push(row);
                    if batch.len() >= CHUNK_ROWS {
                        let chunk = std::mem::replace(&mut batch, Vec::with_capacity(CHUNK_ROWS));
                        counts.1 += self.insert_chunk(db, name, chunk, generation, false)?;
                    }
                    Ok(())
                })?;
                if !batch.is_empty() {
                    counts.1 += self.insert_chunk(db, name, batch, generation, false)?;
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

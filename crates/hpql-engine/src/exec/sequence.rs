//! Durable `AUTO_INCREMENT` reservations. The catalog always contains the upper
//! bound, so a snapshot or a restart cannot reissue an acknowledged ID.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use hpql_core::{ColumnType, HpqlError, TableDef};
use hpql_storage::{StorageEngine, Transaction};

use super::{Catalog, Engine};

const RESERVATION: i64 = 64;

struct Range {
    issued: i64,
    ceiling: i64,
}

#[derive(Default)]
struct Ranges(HashMap<(String, String), Range>);

impl Ranges {
    // A logical backup and a clean close only need IDs actually issued,
    // including reservations consumed by rolled-back transactions.
    fn trim(&self, catalog: &mut Catalog) -> bool {
        let mut changed = false;
        for ((db, table), range) in &self.0 {
            if range.issued < range.ceiling
                && let Some(max) = catalog
                    .databases
                    .get_mut(db)
                    .and_then(|d| d.sequences.get_mut(table))
                && *max == range.ceiling
            {
                *max = range.issued;
                changed = true;
            }
        }
        changed
    }
}

#[derive(Default)]
pub(super) struct Sequences(Mutex<Ranges>);

impl Sequences {
    pub(super) fn snapshot(
        &self,
        storage: &dyn StorageEngine,
    ) -> Result<(Transaction, Catalog), HpqlError> {
        // Pin before releasing the allocator. Every row visible in this
        // snapshot has already taken its ID from one of these ranges.
        let ranges = self
            .0
            .lock()
            .map_err(|_| HpqlError::Storage("sequence lock poisoned".into()))?;
        let tx = storage.begin_transaction()?;
        let mut catalog = Catalog::load(tx.snapshot())?;
        ranges.trim(&mut catalog);
        Ok((tx, catalog))
    }

    // Schema changes hold the exclusive generation guard. In particular a
    // recreated database must never inherit an old in-memory range.
    pub(super) fn invalidate(&self, db: &str, table: Option<&str>) {
        if let Ok(mut cache) = self.0.lock() {
            cache
                .0
                .retain(|(database, name), _| database != db || table.is_some_and(|t| t != name));
        }
    }
}

impl Engine {
    pub(super) fn next_sequence_val(
        &self,
        db: &str,
        table: &TableDef,
        advance_to: Option<i64>,
    ) -> Result<i64, HpqlError> {
        let max = match Self::pk_col(table)?.col_type {
            ColumnType::I16 => i64::from(i16::MAX),
            ColumnType::U32 => i64::from(u32::MAX),
            ColumnType::I32 => i64::from(i32::MAX),
            ColumnType::I64 => i64::MAX,
            _ => {
                return Err(HpqlError::Storage(
                    "AUTO_INCREMENT requires an integer".into(),
                ));
            }
        };
        let key = (db.to_owned(), table.name.clone());
        let mut ranges = self
            .sequences
            .0
            .lock()
            .map_err(|_| HpqlError::Storage("sequence lock poisoned".into()))?;
        if let Some(range) = ranges.0.get_mut(&key) {
            if let Some(id) = advance_to {
                if id <= range.ceiling {
                    range.issued = range.issued.max(id);
                    return Ok(id);
                }
            } else if range.issued < range.ceiling {
                range.issued += 1;
                return Ok(range.issued);
            }
        }

        let mut catalog = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        let database = catalog
            .databases
            .get(db)
            .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
        let previous = database.sequences.get(&table.name).copied().unwrap_or(0);
        let (issued, ceiling) = if let Some(id) = advance_to {
            if id <= previous {
                return Ok(id);
            }
            (id, id)
        } else {
            if previous >= max {
                return Err(HpqlError::Storage(format!(
                    "AUTO_INCREMENT exhausted on `{db}.{}`",
                    table.name
                )));
            }
            // Near exhaustion, avoid losing the last IDs on restart.
            let issued = previous + 1;
            let ceiling = if previous <= max - RESERVATION {
                previous + RESERVATION
            } else {
                issued
            };
            (issued, ceiling)
        };

        // Publish neither the range nor the in-memory catalog on save failure.
        let mut next = catalog.clone();
        next.databases
            .get_mut(db)
            .expect("database checked above")
            .sequences
            .insert(table.name.clone(), ceiling);
        next.save(self.storage.as_ref())?;
        *catalog = next;
        ranges.0.insert(key, Range { issued, ceiling });
        Ok(issued)
    }

    pub(super) fn advance_sequences_after_bulk(
        &self,
        advances: &BTreeMap<(String, String), i64>,
    ) -> Result<(), HpqlError> {
        if advances.is_empty() {
            return Ok(());
        }
        let mut ranges = self
            .sequences
            .0
            .lock()
            .map_err(|_| HpqlError::Storage("sequence lock poisoned".into()))?;
        let mut pending_catalog: Vec<(&str, &str, i64)> = Vec::new();
        for ((db, table), &id) in advances {
            let key = (db.clone(), table.clone());
            if let Some(range) = ranges.0.get_mut(&key)
                && id <= range.ceiling
            {
                range.issued = range.issued.max(id);
                continue;
            }
            pending_catalog.push((db.as_str(), table.as_str(), id));
        }
        if pending_catalog.is_empty() {
            return Ok(());
        }
        let mut catalog = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        let mut next = catalog.clone();
        let mut changed = false;
        for &(db, table, id) in &pending_catalog {
            let Some(database) = next.databases.get_mut(db) else {
                continue;
            };
            if !database.tables.contains_key(table) {
                continue;
            }
            let prev = database.sequences.get(table).copied().unwrap_or(0);
            if id > prev {
                database.sequences.insert(table.to_owned(), id);
                changed = true;
            }
        }
        if changed {
            next.save(self.storage.as_ref())?;
            *catalog = next;
        }
        for (db, table, id) in pending_catalog {
            let ceiling = catalog
                .databases
                .get(db)
                .and_then(|d| d.sequences.get(table))
                .copied()
                .unwrap_or(id);
            let entry = ranges
                .0
                .entry((db.to_owned(), table.to_owned()))
                .or_insert(Range {
                    issued: ceiling,
                    ceiling,
                });
            entry.issued = entry.issued.max(id);
            entry.ceiling = entry.ceiling.max(ceiling);
        }
        Ok(())
    }

    pub(super) fn commit_and_advance_sequences(
        &self,
        data: Transaction,
        advances: &BTreeMap<(String, String), i64>,
        vector_ops: crate::transaction::VectorChanges,
    ) -> Result<(), HpqlError> {
        if advances.is_empty() {
            return self.publish(data, vector_ops);
        }
        let mut ranges = self
            .sequences
            .0
            .lock()
            .map_err(|_| HpqlError::Storage("sequence lock poisoned".into()))?;
        self.publish(data, vector_ops)?;
        let mut pending_catalog: Vec<(&str, &str, i64)> = Vec::new();
        for ((db, table), &id) in advances {
            let key = (db.clone(), table.clone());
            if let Some(range) = ranges.0.get_mut(&key)
                && id <= range.ceiling
            {
                range.issued = range.issued.max(id);
                continue;
            }
            pending_catalog.push((db.as_str(), table.as_str(), id));
        }
        if pending_catalog.is_empty() {
            return Ok(());
        }
        let mut catalog = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        let mut next = catalog.clone();
        let mut changed = false;
        for &(db, table, id) in &pending_catalog {
            let Some(database) = next.databases.get_mut(db) else {
                continue;
            };
            if !database.tables.contains_key(table) {
                continue;
            }
            let prev = database.sequences.get(table).copied().unwrap_or(0);
            if id > prev {
                database.sequences.insert(table.to_owned(), id);
                changed = true;
            }
        }
        if changed {
            next.save(self.storage.as_ref())?;
            *catalog = next;
        }
        for (db, table, id) in pending_catalog {
            let ceiling = catalog
                .databases
                .get(db)
                .and_then(|d| d.sequences.get(table))
                .copied()
                .unwrap_or(id);
            let entry = ranges
                .0
                .entry((db.to_owned(), table.to_owned()))
                // An explicit ID below a pre-existing high-water mark cannot
                // prove that any of those IDs are unused. This also applies
                // when restoring rows after deleting the highest ID.
                .or_insert(Range {
                    issued: ceiling,
                    ceiling,
                });
            entry.issued = entry.issued.max(id);
            entry.ceiling = entry.ceiling.max(ceiling);
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // Only the last storage owner can safely return unused IDs. A crash
        // or failed checkpoint leaves the durable upper bound in place.
        if !std::thread::panicking()
            && let Some(storage) = std::sync::Arc::get_mut(&mut self.storage)
            && let Ok(ranges) = self.sequences.0.get_mut()
            && !ranges.0.is_empty()
            && let Ok(mut catalog) = Catalog::load(storage)
            && ranges.trim(&mut catalog)
        {
            let _ = catalog.save(storage);
        }
    }
}

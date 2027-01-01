//! Durable `AUTO_INCREMENT` reservations. The catalog always contains the upper
//! bound, so a snapshot or a restart cannot reissue an acknowledged ID.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use hpql_core::{ColumnType, HpqlError, TableDef};
use hpql_storage::{StorageEngine, Transaction};

use super::{Catalog, Engine};

const RESERVATION: i64 = 64;

fn pk_max_for_table(table: &TableDef) -> Result<i64, HpqlError> {
    if let Some(auto_col) = table.columns.iter().find(|c| c.auto_increment) {
        return match auto_col.col_type {
            ColumnType::I16 => Ok(i64::from(i16::MAX)),
            ColumnType::U32 => Ok(i64::from(u32::MAX)),
            ColumnType::I32 => Ok(i64::from(i32::MAX)),
            ColumnType::I64 => Ok(i64::MAX),
            _ => Err(HpqlError::Storage(
                "AUTO_INCREMENT requires an integer".into(),
            )),
        };
    }
    if table.hidden_rowid_col().is_some() {
        return Ok(i64::MAX);
    }
    match Engine::pk_col(table)?.col_type {
        ColumnType::I16 => Ok(i64::from(i16::MAX)),
        ColumnType::U32 => Ok(i64::from(u32::MAX)),
        ColumnType::I32 => Ok(i64::from(i32::MAX)),
        ColumnType::I64 => Ok(i64::MAX),
        _ => Err(HpqlError::Storage(
            "AUTO_INCREMENT requires an integer".into(),
        )),
    }
}

fn ceiling_with_headroom(id: i64, max: i64) -> i64 {
    if id <= max - RESERVATION {
        id + RESERVATION
    } else {
        id
    }
}

struct Range {
    issued: i64,
    ceiling: i64,
}

#[derive(Default)]
pub(super) struct Ranges(HashMap<String, HashMap<String, Range>>);

impl Ranges {
    // A logical backup and a clean close only need IDs actually issued,
    // including reservations consumed by rolled-back transactions.
    pub(super) fn trim(&self, catalog: &mut Catalog) -> bool {
        let mut changed = false;
        for (db, tables) in &self.0 {
            let Some(db_meta) = catalog.databases.get_mut(db) else {
                continue;
            };
            for (table, range) in tables {
                if range.issued < range.ceiling
                    && let Some(max) = db_meta.sequences.get_mut(table)
                    && *max == range.ceiling
                {
                    *max = range.issued;
                    changed = true;
                }
            }
        }
        changed
    }

    #[inline]
    pub(super) fn issued_for(&self, db: &str, table: &str) -> Option<i64> {
        self.0
            .get(db)
            .and_then(|tables| tables.get(table))
            .map(|r| r.issued)
    }

    #[inline]
    fn get_mut(&mut self, db: &str, table: &str) -> Option<&mut Range> {
        self.0.get_mut(db).and_then(|tables| tables.get_mut(table))
    }

    #[inline]
    fn insert(&mut self, db: &str, table: &str, range: Range) {
        if let Some(tables) = self.0.get_mut(db) {
            tables.insert(table.to_owned(), range);
        } else {
            let mut tables = HashMap::new();
            tables.insert(table.to_owned(), range);
            self.0.insert(db.to_owned(), tables);
        }
    }

    #[inline]
    fn entry_or_insert(&mut self, db: &str, table: &str, default: Range) -> &mut Range {
        if !self.0.contains_key(db) {
            self.0.insert(db.to_owned(), HashMap::new());
        }
        self.0
            .get_mut(db)
            .expect("inserted above")
            .entry(table.to_owned())
            .or_insert(default)
    }

    pub(super) fn invalidate(&mut self, db: &str, table: Option<&str>) {
        if let Some(t) = table {
            if let Some(tables) = self.0.get_mut(db) {
                tables.remove(t);
            }
        } else {
            self.0.remove(db);
        }
    }
}

#[derive(Default)]
pub(super) struct Sequences(Mutex<Ranges>);

impl Sequences {
    pub(super) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Ranges>, HpqlError> {
        self.0
            .lock()
            .map_err(|_| HpqlError::Storage("sequence lock poisoned".into()))
    }

    pub(super) fn snapshot(
        &self,
        storage: &dyn StorageEngine,
    ) -> Result<(Transaction, Catalog), HpqlError> {
        // Pin before releasing the allocator. Every row visible in this
        // snapshot has already taken its ID from one of these ranges.
        let ranges = self.lock()?;
        let tx = storage.begin_transaction()?;
        let mut catalog = Catalog::load(tx.snapshot())?;
        ranges.trim(&mut catalog);
        Ok((tx, catalog))
    }

    // Schema changes hold the exclusive generation guard. In particular a
    // recreated database must never inherit an old in-memory range.
    pub(super) fn invalidate(&self, db: &str, table: Option<&str>) {
        if let Ok(mut cache) = self.0.lock() {
            cache.invalidate(db, table);
        }
    }
}

impl Engine {
    #[allow(clippy::too_many_lines)]
    pub(super) fn next_sequence_val(
        &self,
        db: &str,
        table: &TableDef,
        advance_to: Option<i64>,
        mut tx: Option<&mut crate::transaction::ActiveTx>,
        sqlite_mode: bool,
    ) -> Result<i64, HpqlError> {
        let max = pk_max_for_table(table)?;
        // Tables created inside an uncommitted transaction keep their sequence state inside
        // `tx.pending_catalog` so commits atomically publish the watermark and rollbacks /
        // savepoints leave `self.catalog` and `self.sequences` untouched.
        if let Some(active_tx) = tx.as_deref_mut()
            && !active_tx.pending_created_tables.is_empty()
            && active_tx
                .pending_created_tables
                .iter()
                .any(|(d, t)| d == db && t == &table.name)
            && let Some(pcat) = active_tx.pending_catalog.as_mut()
            && let Some(database) = pcat.databases.get_mut(db)
        {
            let previous = database.sequences.get(&table.name).copied().unwrap_or(0);
            let issued = if let Some(id) = advance_to {
                id
            } else {
                if previous >= max {
                    return Err(HpqlError::Storage(format!(
                        "AUTO_INCREMENT exhausted on `{db}.{}`",
                        table.name
                    )));
                }
                previous + 1
            };
            if issued > previous {
                database.sequences.insert(table.name.clone(), issued);
            }
            return Ok(issued);
        }
        // In SQLite compatibility mode (`sqlite_sequence` semantics), sequences allocate inside
        // the transaction's local `tx_sequences` map and are only published on commit, so
        // `ROLLBACK` and `ROLLBACK TO SAVEPOINT` restore the sequence counter cleanly.
        if sqlite_mode && let Some(active_tx) = tx.as_deref_mut() {
            let key = (db.to_owned(), table.name.clone());
            let previous = if let Some(&v) = active_tx.tx_sequences.get(&key) {
                v
            } else {
                let cached = {
                    let ranges = self
                        .sequences
                        .0
                        .lock()
                        .map_err(|_| HpqlError::Storage("sequence lock poisoned".into()))?;
                    ranges.issued_for(db, &table.name)
                };
                if let Some(issued) = cached {
                    issued
                } else {
                    let catalog = self
                        .catalog
                        .read()
                        .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
                    catalog
                        .databases
                        .get(db)
                        .and_then(|d| d.sequences.get(&table.name).copied())
                        .unwrap_or(0)
                }
            };
            let issued = if let Some(id) = advance_to {
                id
            } else {
                if previous >= max {
                    return Err(HpqlError::Storage(format!(
                        "AUTO_INCREMENT exhausted on `{db}.{}`",
                        table.name
                    )));
                }
                previous + 1
            };
            let next_val = previous.max(issued);
            active_tx.tx_sequences.insert(key, next_val);
            return Ok(issued);
        }
        let tx_data = tx.map(|t| &mut t.data);
        let mut ranges = self
            .sequences
            .0
            .lock()
            .map_err(|_| HpqlError::Storage("sequence lock poisoned".into()))?;
        if let Some(range) = ranges.get_mut(db, &table.name) {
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
                ranges.entry_or_insert(
                    db,
                    &table.name,
                    Range {
                        issued: previous,
                        ceiling: previous,
                    },
                );
                return Ok(id);
            }
            (id, ceiling_with_headroom(id, max))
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
        let rev_before = tx_data
            .as_deref()
            .and_then(hpql_storage::Transaction::live_revision);
        next.save(self.storage.as_ref())?;
        if let (Some(tx), Some(before)) = (tx_data, rev_before)
            && let Some(after) = tx.live_revision()
            && after == before.saturating_add(1)
        {
            tx.advance_pinned_revision(before, after);
        }
        *catalog = next;
        ranges.insert(db, &table.name, Range { issued, ceiling });
        Ok(issued)
    }

    /// Atomically reserves `count` contiguous `AUTO_INCREMENT` IDs (`first..=first + count - 1`)
    /// with at most one catalog reservation write instead of one per 64 rows.
    pub(super) fn reserve_sequence_batch(
        &self,
        db: &str,
        table: &TableDef,
        count: usize,
    ) -> Result<i64, HpqlError> {
        let count_i64 = i64::try_from(count).map_err(|_| {
            HpqlError::Storage(format!(
                "AUTO_INCREMENT batch overflow on `{db}.{}`",
                table.name
            ))
        })?;
        if count_i64 == 0 {
            return Ok(1);
        }
        let max = pk_max_for_table(table)?;
        let mut ranges = self
            .sequences
            .0
            .lock()
            .map_err(|_| HpqlError::Storage("sequence lock poisoned".into()))?;
        if let Some(range) = ranges.get_mut(db, &table.name)
            && range.ceiling - range.issued >= count_i64
        {
            let first = range.issued + 1;
            range.issued += count_i64;
            return Ok(first);
        }
        let mut catalog = self
            .catalog
            .write()
            .map_err(|_| HpqlError::Storage("catalog lock poisoned".into()))?;
        let database = catalog
            .databases
            .get(db)
            .ok_or_else(|| HpqlError::Storage(format!("database `{db}` does not exist")))?;
        let previous = ranges
            .issued_for(db, &table.name)
            .unwrap_or_else(|| database.sequences.get(&table.name).copied().unwrap_or(0));
        if max - previous < count_i64 {
            return Err(HpqlError::Storage(format!(
                "AUTO_INCREMENT exhausted on `{db}.{}`",
                table.name
            )));
        }
        let first = previous + 1;
        let last = previous + count_i64;
        let ceiling = ceiling_with_headroom(last, max);
        let mut next = catalog.clone();
        next.databases
            .get_mut(db)
            .expect("database checked above")
            .sequences
            .insert(table.name.clone(), ceiling);
        next.save(self.storage.as_ref())?;
        *catalog = next;
        ranges.insert(
            db,
            &table.name,
            Range {
                issued: last,
                ceiling,
            },
        );
        Ok(first)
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
            if let Some(range) = ranges.get_mut(db, table)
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
        let needs_catalog_write = pending_catalog.iter().any(|&(db, table, id)| {
            catalog
                .databases
                .get(db)
                .filter(|d| d.tables.contains_key(table))
                .is_some_and(|d| id > d.sequences.get(table).copied().unwrap_or(0))
        });
        let mut advanced_tables: HashMap<(&str, &str), (i64, i64)> = HashMap::new();
        if needs_catalog_write {
            let mut next = catalog.clone();
            let mut changed = false;
            for &(db, table, id) in &pending_catalog {
                let Some(database) = next.databases.get_mut(db) else {
                    continue;
                };
                let Some(tbl) = database.tables.get(table) else {
                    continue;
                };
                let max = pk_max_for_table(tbl).unwrap_or(i64::MAX);
                let prev = database.sequences.get(table).copied().unwrap_or(0);
                if id > prev {
                    let next_ceiling = ceiling_with_headroom(id, max);
                    database.sequences.insert(table.to_owned(), next_ceiling);
                    advanced_tables.insert((db, table), (id, next_ceiling));
                    changed = true;
                }
            }
            if changed {
                if let Err(err) = next.save(self.storage.as_ref()) {
                    // Row data is already durable; record in-memory issued IDs to avoid immediate
                    // PK collisions and report `CommitOutcomeUnknown` so callers do not retry.
                    for (db, table, id) in pending_catalog {
                        let entry = ranges.entry_or_insert(
                            db,
                            table,
                            Range {
                                issued: id,
                                ceiling: id,
                            },
                        );
                        entry.issued = entry.issued.max(id);
                    }
                    return Err(HpqlError::CommitOutcomeUnknown(format!(
                        "transaction committed, but sequence ceiling persistence failed: {err}"
                    )));
                }
                *catalog = next;
            }
        }
        for (db, table, id) in pending_catalog {
            if let Some(&(issued, ceiling)) = advanced_tables.get(&(db, table)) {
                let entry = ranges.entry_or_insert(db, table, Range { issued, ceiling });
                entry.issued = entry.issued.max(issued);
                entry.ceiling = entry.ceiling.max(ceiling);
            } else {
                let prev = catalog
                    .databases
                    .get(db)
                    .and_then(|d| d.sequences.get(table))
                    .copied()
                    .unwrap_or(id);
                let entry = ranges.entry_or_insert(
                    db,
                    table,
                    Range {
                        issued: prev,
                        ceiling: prev,
                    },
                );
                entry.issued = entry.issued.max(id);
                entry.ceiling = entry.ceiling.max(prev);
            }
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
            if let Some(range) = ranges.get_mut(db, table)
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
        let needs_catalog_write = pending_catalog.iter().any(|&(db, table, id)| {
            catalog
                .databases
                .get(db)
                .filter(|d| d.tables.contains_key(table))
                .is_some_and(|d| id > d.sequences.get(table).copied().unwrap_or(0))
        });
        let mut advanced_tables: HashMap<(&str, &str), (i64, i64)> = HashMap::new();
        if needs_catalog_write {
            let mut next = catalog.clone();
            let mut changed = false;
            for &(db, table, id) in &pending_catalog {
                let Some(database) = next.databases.get_mut(db) else {
                    continue;
                };
                let Some(tbl) = database.tables.get(table) else {
                    continue;
                };
                let max = pk_max_for_table(tbl).unwrap_or(i64::MAX);
                let prev = database.sequences.get(table).copied().unwrap_or(0);
                if id > prev {
                    let next_ceiling = ceiling_with_headroom(id, max);
                    database.sequences.insert(table.to_owned(), next_ceiling);
                    advanced_tables.insert((db, table), (id, next_ceiling));
                    changed = true;
                }
            }
            if changed {
                if let Err(err) = next.save(self.storage.as_ref()) {
                    // Row data is already durable; record in-memory issued IDs to avoid immediate
                    // PK collisions and report `CommitOutcomeUnknown` so callers do not retry.
                    for (db, table, id) in pending_catalog {
                        let entry = ranges.entry_or_insert(
                            db,
                            table,
                            Range {
                                issued: id,
                                ceiling: id,
                            },
                        );
                        entry.issued = entry.issued.max(id);
                    }
                    return Err(HpqlError::CommitOutcomeUnknown(format!(
                        "transaction committed, but sequence ceiling persistence failed: {err}"
                    )));
                }
                *catalog = next;
            }
        }
        for (db, table, id) in pending_catalog {
            if let Some(&(issued, ceiling)) = advanced_tables.get(&(db, table)) {
                let entry = ranges.entry_or_insert(db, table, Range { issued, ceiling });
                entry.issued = entry.issued.max(issued);
                entry.ceiling = entry.ceiling.max(ceiling);
            } else {
                let prev = catalog
                    .databases
                    .get(db)
                    .and_then(|d| d.sequences.get(table))
                    .copied()
                    .unwrap_or(id);
                // An explicit ID below a pre-existing high-water mark cannot
                // prove that any of those IDs are unused. This also applies
                // when restoring rows after deleting the highest ID.
                let entry = ranges.entry_or_insert(
                    db,
                    table,
                    Range {
                        issued: prev,
                        ceiling: prev,
                    },
                );
                entry.issued = entry.issued.max(id);
                entry.ceiling = entry.ceiling.max(prev);
            }
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // Only the last storage owner can safely clean up temporary tables and return unused IDs.
        // A crash or failed checkpoint leaves durable bounds in place (startup purges temp tables).
        if !std::thread::panicking()
            && let Some(storage) = std::sync::Arc::get_mut(&mut self.storage)
        {
            let _ = Self::drop_temporary_tables_on_storage(storage);
            if let Ok(ranges) = self.sequences.0.get_mut()
                && !ranges.0.is_empty()
                && let Ok(mut catalog) = Catalog::load(storage)
                && ranges.trim(&mut catalog)
            {
                let _ = catalog.save(storage);
            }
        }
    }
}

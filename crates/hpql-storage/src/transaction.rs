//! A transaction pins a read snapshot and stages only changed keys. Reads record
//! dependencies so the writer can detect changed values and phantoms, including
//! changes made by earlier requests in the same group commit.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use hpql_core::HpqlError;
use hpql_core::budget::{charge, retain};

use crate::{BatchOp, KvPairs, ReadView, RowScan, RowVisitor};

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Read {
    Key(String, Vec<u8>),
    Prefix(String, Vec<u8>),
}

pub(crate) struct Change {
    pub(crate) value: Option<Vec<u8>>,
    // The retained budget covers the largest replacement for this key.
    reserved: usize,
}

type Changes = BTreeMap<String, BTreeMap<Vec<u8>, Change>>;

pub struct Transaction {
    pub(crate) snapshot: Box<dyn ReadView>,
    pub(crate) reads: Mutex<BTreeSet<Read>>,
    pub(crate) changes: Changes,
    pub(crate) revision: Option<(Arc<AtomicU64>, u64)>,
    pub(crate) track_write_reads: bool,
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("modified_tables", &self.changes.len())
            .finish_non_exhaustive()
    }
}

impl Transaction {
    /// Access the original committed state without building a validation set.
    pub fn snapshot(&self) -> &dyn ReadView {
        self.snapshot.as_ref()
    }

    pub fn new(snapshot: Box<dyn ReadView>) -> Self {
        Self {
            snapshot,
            reads: Mutex::default(),
            changes: Changes::default(),
            revision: None,
            track_write_reads: true,
        }
    }

    pub fn is_current(
        &self,
        live: &dyn ReadView,
        table: &str,
        key: &[u8],
    ) -> Result<bool, HpqlError> {
        Ok(self.snapshot.get(table, key)? == live.get(table, key)?)
    }

    pub fn modifies(&self, table: &str) -> bool {
        self.changes.contains_key(table)
    }

    /// Final staged keys, including deletions, without copying keys or values.
    pub fn modified_keys(&self, table: &str) -> impl Iterator<Item = &[u8]> {
        self.changes
            .get(table)
            .into_iter()
            .flat_map(|rows| rows.keys().map(Vec::as_slice))
    }

    pub fn has_writes(&self) -> bool {
        !self.changes.is_empty()
    }

    /// Record an OCC dependency on a single key without reading or budgeting it.
    pub fn watch_key(&self, table: &str, key: &[u8]) -> Result<(), HpqlError> {
        let mut reads = self
            .reads
            .lock()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        reads.insert(Read::Key(table.to_owned(), key.to_vec()));
        Ok(())
    }

    /// Record an OCC dependency on a prefix range without materializing rows.
    pub fn watch_prefix(&self, table: &str, prefix: &[u8]) -> Result<(), HpqlError> {
        let mut reads = self
            .reads
            .lock()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        reads.insert(Read::Prefix(table.to_owned(), prefix.to_vec()));
        Ok(())
    }

    /// Fast table-grouped staging avoiding per-op `String` table name clones and repeated
    /// outer `BTreeMap` lookups on hot incremental transactions.
    pub fn stage_table(
        &mut self,
        table: String,
        ops: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    ) -> Result<(), HpqlError> {
        if ops.is_empty() {
            return Ok(());
        }
        if !self.track_write_reads && !hpql_core::budget::is_active() {
            let tbl_map = self.changes.entry(table).or_default();
            for (key, value) in ops {
                let bytes = value.as_ref().map_or(0, Vec::capacity);
                if let Some(slot) = tbl_map.get_mut(&key) {
                    slot.reserved = slot.reserved.max(bytes);
                    slot.value = value;
                } else {
                    tbl_map.insert(
                        key,
                        Change {
                            value,
                            reserved: bytes,
                        },
                    );
                }
            }
            return Ok(());
        }
        let batch: Vec<BatchOp> = ops
            .into_iter()
            .map(|(key, value)| match value {
                Some(v) => BatchOp::Put {
                    table: table.clone(),
                    key,
                    value: v,
                },
                None => BatchOp::Delete {
                    table: table.clone(),
                    key,
                },
            })
            .collect();
        self.stage(batch)
    }

    pub fn stage(&mut self, ops: Vec<BatchOp>) -> Result<(), HpqlError> {
        // Fast single-pass path when no memory budget is active and the storage backend
        // validates `tx.changes` directly on conflict (e.g., `PackedStorage`).
        if !self.track_write_reads && !hpql_core::budget::is_active() {
            for op in ops {
                let (table, key, value) = match op {
                    BatchOp::Put { table, key, value } => (table, key, Some(value)),
                    BatchOp::Delete { table, key } => (table, key, None),
                };
                let bytes = value.as_ref().map_or(0, Vec::capacity);
                let tbl_map = self.changes.entry(table).or_default();
                if let Some(slot) = tbl_map.get_mut(&key) {
                    slot.reserved = slot.reserved.max(bytes);
                    slot.value = value;
                } else {
                    tbl_map.insert(
                        key,
                        Change {
                            value,
                            reserved: bytes,
                        },
                    );
                }
            }
            return Ok(());
        }

        // Compute all budget reservations up front so any limit failure leaves
        // `self.changes` and `self.reads` completely untouched.
        let mut reads = self
            .reads
            .lock()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        let mut pending_reserved: BTreeMap<(&str, &[u8]), usize> = BTreeMap::new();
        let mut new_reads: BTreeSet<(&str, &[u8])> = BTreeSet::new();
        let mut total_retain = 0usize;

        for op in &ops {
            let (table, key, bytes) = match op {
                BatchOp::Put { table, key, value } => {
                    (table.as_str(), key.as_slice(), value.capacity())
                }
                BatchOp::Delete { table, key } => (table.as_str(), key.as_slice(), 0),
            };
            if let Some(prev) = pending_reserved.get_mut(&(table, key)) {
                total_retain = total_retain.saturating_add(bytes.saturating_sub(*prev));
                *prev = (*prev).max(bytes);
                continue;
            }
            if let Some(slot) = self.changes.get(table).and_then(|rows| rows.get(key)) {
                total_retain = total_retain.saturating_add(bytes.saturating_sub(slot.reserved));
                pending_reserved.insert((table, key), slot.reserved.max(bytes));
            } else {
                total_retain = total_retain
                    .saturating_add(128)
                    .saturating_add(table.len())
                    .saturating_add(key.len())
                    .saturating_add(bytes);
                pending_reserved.insert((table, key), bytes);
                let read_key = Read::Key(table.to_owned(), key.to_vec());
                if !reads.contains(&read_key) && new_reads.insert((table, key)) {
                    total_retain = total_retain
                        .saturating_add(96)
                        .saturating_add(table.len())
                        .saturating_add(key.len());
                }
            }
        }
        retain(total_retain)?;

        for op in ops {
            let (table, key, value) = match op {
                BatchOp::Put { table, key, value } => (table, key, Some(value)),
                BatchOp::Delete { table, key } => (table, key, None),
            };
            let bytes = value.as_ref().map_or(0, Vec::capacity);
            if let Some(slot) = self
                .changes
                .get_mut(&table)
                .and_then(|rows| rows.get_mut(&key))
            {
                slot.reserved = slot.reserved.max(bytes);
                slot.value = value;
                continue;
            }
            reads.insert(Read::Key(table.clone(), key.clone()));
            self.changes.entry(table).or_default().insert(
                key,
                Change {
                    value,
                    reserved: bytes,
                },
            );
        }
        Ok(())
    }

    fn track(&self, read: Read) -> Result<(), HpqlError> {
        let (Read::Key(table, key) | Read::Prefix(table, key)) = &read;
        let mut reads = self
            .reads
            .lock()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        if !reads.contains(&read) {
            retain(96 + table.len() + key.len())?;
            reads.insert(read);
        }
        Ok(())
    }

    /// Checks whether any live key exists under `prefix` in a **UNIQUE** index table.
    ///
    /// Because a committed snapshot can contain at most one live entry matching a non-null
    /// unique index prefix, if this transaction already staged a delete tombstone for a key
    /// under `prefix` (and no live put under `prefix`), no live key can exist in the snapshot —
    /// avoiding unnecessary cold index block reads during delete-then-reinsert updates.
    pub fn unique_prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        if !self.changes.contains_key(table) {
            self.track(Read::Prefix(table.into(), prefix.to_vec()))?;
            return self.snapshot.prefix_exists(table, prefix);
        }
        let mut deleted_in_tx = false;
        if let Some(changes) = self.changes.get(table) {
            for (key, Change { value, .. }) in changes.range::<[u8], _>((
                std::ops::Bound::Included(prefix),
                std::ops::Bound::Unbounded,
            )) {
                if !key.starts_with(prefix) {
                    break;
                }
                if value.is_some() {
                    return Ok(true);
                }
                deleted_in_tx = true;
            }
        }
        self.track(Read::Prefix(table.into(), prefix.to_vec()))?;
        if deleted_in_tx {
            return Ok(false);
        }
        self.snapshot.prefix_exists(table, prefix)
    }
}

impl ReadView for Transaction {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError> {
        if let Some(Change { value, .. }) = self.changes.get(table).and_then(|rows| rows.get(key)) {
            charge(value.as_ref().map_or(0, Vec::len), 1)?;
            return Ok(value.clone());
        }
        self.track(Read::Key(table.to_owned(), key.to_vec()))?;
        self.snapshot.get(table, key)
    }

    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError> {
        self.track(Read::Prefix(table.to_owned(), prefix.to_vec()))?;
        let rows = self.snapshot.scan_prefix(table, prefix)?;
        let Some(changes) = self.changes.get(table) else {
            return Ok(rows);
        };
        let mut merged: BTreeMap<_, _> = rows.into_iter().collect();
        for (key, Change { value, .. }) in changes.range::<[u8], _>((
            std::ops::Bound::Included(prefix),
            std::ops::Bound::Unbounded,
        )) {
            if !key.starts_with(prefix) {
                break;
            }
            if let Some(value) = value {
                charge(96 + key.len() + value.len(), 1)?;
                merged.insert(key.clone(), value.clone());
            } else {
                merged.remove(key);
            }
        }
        Ok(merged.into_iter().collect())
    }

    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        self.track(Read::Prefix(table.into(), Vec::new()))?;
        let mut count = self.snapshot.row_count(table)?;
        if let Some(changes) = self.changes.get(table) {
            for (key, Change { value, .. }) in changes {
                match (self.snapshot.get(table, key)?.is_some(), value.is_some()) {
                    (true, false) => count -= 1,
                    (false, true) => count += 1,
                    _ => {}
                }
            }
        }
        Ok(count)
    }

    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        let (source, prefix) = scan.index.unwrap_or((scan.data, &[]));
        if self.changes.contains_key(source) || self.changes.contains_key(scan.data) {
            return scan.materialized(self, visitor);
        }
        self.track(Read::Prefix(source.into(), prefix.to_vec()))?;
        self.snapshot.walk_rows(scan, &mut |key, raw| {
            if scan.index.is_some() {
                // A concurrent update can leave the secondary key unchanged.
                self.track(Read::Key(scan.data.into(), key.to_vec()))?;
            }
            visitor(key, raw)
        })
    }

    fn walk_rows_range(
        &self,
        scan: crate::RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let source = scan.index.unwrap_or(scan.data);
        if self.changes.contains_key(source) || self.changes.contains_key(scan.data) {
            return scan.materialized(self, visitor);
        }
        self.track(Read::Prefix(source.into(), Vec::new()))?;
        self.snapshot.walk_rows_range(scan, &mut |key, raw| {
            if scan.index.is_some() {
                self.track(Read::Key(scan.data.into(), key.to_vec()))?;
            }
            visitor(key, raw)
        })
    }

    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        if !self.changes.contains_key(table) {
            self.track(Read::Prefix(table.into(), prefix.to_vec()))?;
            return self
                .snapshot
                .walk_prefix_raw(table, prefix, reverse, visitor);
        }
        let pairs = self.scan_prefix(table, prefix)?;
        if reverse {
            for (k, v) in pairs.into_iter().rev() {
                if !visitor(&k, &v)? {
                    break;
                }
            }
        } else {
            for (k, v) in pairs {
                if !visitor(&k, &v)? {
                    break;
                }
            }
        }
        Ok(())
    }

    fn prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        if !self.changes.contains_key(table) {
            self.track(Read::Prefix(table.into(), prefix.to_vec()))?;
            return self.snapshot.prefix_exists(table, prefix);
        }
        if let Some(changes) = self.changes.get(table) {
            for (key, Change { value, .. }) in changes.range::<[u8], _>((
                std::ops::Bound::Included(prefix),
                std::ops::Bound::Unbounded,
            )) {
                if !key.starts_with(prefix) {
                    break;
                }
                if value.is_some() {
                    return Ok(true);
                }
            }
        }
        self.track(Read::Prefix(table.into(), prefix.to_vec()))?;
        let changes = self.changes.get(table);
        let mut found = false;
        self.snapshot
            .walk_prefix_raw(table, prefix, false, &mut |k, _| {
                if let Some(c) = changes
                    && let Some(Change { value: None, .. }) = c.get(k)
                {
                    return Ok(true);
                }
                found = true;
                Ok(false)
            })?;
        Ok(found)
    }

    fn scan_window(&self, table: &str, offset: usize, limit: usize) -> Result<KvPairs, HpqlError> {
        if !self.changes.contains_key(table) {
            self.track(Read::Prefix(table.to_owned(), Vec::new()))?;
            return self.snapshot.scan_window(table, offset, limit);
        }
        Ok(self
            .scan_all(table)?
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect())
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.scan_prefix(table, &[])
    }
}

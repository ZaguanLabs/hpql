//! A transaction pins a read snapshot and stages only changed keys. Reads record
//! dependencies so the writer can detect changed values and phantoms, including
//! changes made by earlier requests in the same group commit.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use hpql_core::HpqlError;
use hpql_core::budget::{charge, retain};

use crate::{
    BatchOp, KvPairs, PointCursor, PointLookupCursor, ReadView, RowScan, RowVisitor,
    open_point_cursor,
};

/// Maximum per-table individual `Read::Key` dependencies tracked before automatically
/// coarsening that table's OCC dependency to `Read::Prefix(table, [])`.
const COARSE_KEY_THRESHOLD: usize = 4_096;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Read {
    Key(String, Vec<u8>),
    Prefix(String, Vec<u8>),
}

#[derive(Default)]
pub(crate) struct ReadSet {
    pub(crate) entries: BTreeSet<Read>,
    table_key_counts: HashMap<String, usize>,
    coarse_tables: HashSet<String>,
}

impl ReadSet {
    pub(crate) fn replace_entries(&mut self, entries: BTreeSet<Read>) {
        self.entries = entries;
        self.table_key_counts.clear();
        self.coarse_tables.clear();
    }

    fn coarsen_table(&mut self, table: &str) {
        if self.coarse_tables.insert(table.to_owned()) {
            self.entries
                .retain(|r| !matches!(r, Read::Key(t, _) if t == table));
            self.table_key_counts.remove(table);
            self.entries
                .insert(Read::Prefix(table.to_owned(), Vec::new()));
        }
    }

    fn contains_key(&self, table: &str, key: &[u8]) -> bool {
        self.coarse_tables.contains(table)
            || self
                .entries
                .contains(&Read::Key(table.to_owned(), key.to_vec()))
    }

    fn insert_key_unbudgeted(&mut self, table: String, key: Vec<u8>) {
        if self.coarse_tables.contains(&table) {
            return;
        }
        let read = Read::Key(table.clone(), key);
        if self.entries.contains(&read) {
            return;
        }
        let count = self.table_key_counts.get(&table).copied().unwrap_or(0);
        if count >= COARSE_KEY_THRESHOLD {
            self.coarsen_table(&table);
            return;
        }
        *self.table_key_counts.entry(table).or_insert(0) += 1;
        self.entries.insert(read);
    }

    fn insert_prefix_unbudgeted(&mut self, table: String, prefix: Vec<u8>) {
        if self.coarse_tables.contains(&table) {
            return;
        }
        if prefix.is_empty() {
            self.coarsen_table(&table);
            return;
        }
        self.entries.insert(Read::Prefix(table, prefix));
    }

    fn track(&mut self, read: Read) -> Result<(), HpqlError> {
        match read {
            Read::Key(table, key) => {
                if self.coarse_tables.contains(&table) {
                    return Ok(());
                }
                let entry = Read::Key(table.clone(), key);
                if self.entries.contains(&entry) {
                    return Ok(());
                }
                let count = self.table_key_counts.get(&table).copied().unwrap_or(0);
                if count >= COARSE_KEY_THRESHOLD {
                    retain(96 + table.len())?;
                    self.coarsen_table(&table);
                    return Ok(());
                }
                let key_len = match &entry {
                    Read::Key(_, k) | Read::Prefix(_, k) => k.len(),
                };
                retain(96 + table.len() + key_len)?;
                *self.table_key_counts.entry(table).or_insert(0) += 1;
                self.entries.insert(entry);
                Ok(())
            }
            Read::Prefix(table, prefix) => {
                if self.coarse_tables.contains(&table) {
                    return Ok(());
                }
                if prefix.is_empty() {
                    retain(96 + table.len())?;
                    self.coarsen_table(&table);
                    return Ok(());
                }
                let entry = Read::Prefix(table.clone(), prefix);
                if !self.entries.contains(&entry) {
                    let prefix_len = match &entry {
                        Read::Key(_, k) | Read::Prefix(_, k) => k.len(),
                    };
                    retain(96 + table.len() + prefix_len)?;
                    self.entries.insert(entry);
                }
                Ok(())
            }
        }
    }
}

pub(crate) struct Change {
    pub(crate) value: Option<Vec<u8>>,
    // The retained budget covers the largest replacement for this key.
    reserved: usize,
}

type Changes = BTreeMap<String, BTreeMap<Vec<u8>, Change>>;

pub struct Transaction {
    pub(crate) snapshot: Box<dyn ReadView>,
    pub(crate) reads: Mutex<ReadSet>,
    pub(crate) changes: Changes,
    pub(crate) revision: Option<(Arc<AtomicU64>, u64)>,
    pub(crate) track_write_reads: bool,
    pub(crate) track_reads: bool,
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
            track_reads: true,
        }
    }

    /// Disables per-read OCC dependency tracking for exclusive/single-writer transactions.
    ///
    /// Commits still verify the snapshot revision and fail closed with
    /// [`HpqlError::TransactionConflict`] if any concurrent commit advanced the storage revision.
    pub const fn disable_read_tracking(&mut self) {
        self.track_reads = false;
    }

    /// Returns `true` when per-read OCC dependency tracking is active on this transaction.
    #[must_use]
    pub const fn tracks_reads(&self) -> bool {
        self.track_reads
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
        if !self.track_reads {
            return Ok(());
        }
        let mut reads = self
            .reads
            .lock()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        reads.insert_key_unbudgeted(table.to_owned(), key.to_vec());
        Ok(())
    }

    /// Record an OCC dependency on a prefix range without materializing rows.
    pub fn watch_prefix(&self, table: &str, prefix: &[u8]) -> Result<(), HpqlError> {
        if !self.track_reads {
            return Ok(());
        }
        let mut reads = self
            .reads
            .lock()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        reads.insert_prefix_unbudgeted(table.to_owned(), prefix.to_vec());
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
                if self.track_reads
                    && !reads.contains_key(table, key)
                    && new_reads.insert((table, key))
                {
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
            if self.track_reads {
                reads.insert_key_unbudgeted(table.clone(), key.clone());
            }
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
        if !self.track_reads {
            return Ok(());
        }
        let mut reads = self
            .reads
            .lock()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        reads.track(read)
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

    fn emit_merged_index_row(
        &self,
        data_table: &str,
        data_changes: Option<&BTreeMap<Vec<u8>, Change>>,
        data_cursor: &mut PointCursor<'_>,
        idx_val: &[u8],
        visitor: &mut RowVisitor<'_>,
    ) -> Result<bool, HpqlError> {
        let pk = crate::index_value_pk(idx_val);
        if let Some(changes) = data_changes
            && let Some(Change { value, .. }) = changes.get(pk)
        {
            return match value {
                Some(raw) => {
                    charge(raw.len(), 1)?;
                    visitor(pk, raw)
                }
                None => Ok(true),
            };
        }
        self.track(Read::Key(data_table.into(), pk.to_vec()))?;
        let mut keep = true;
        let _ = data_cursor.get_with(pk, &mut |raw| {
            keep = visitor(pk, raw)?;
            Ok(())
        })?;
        Ok(keep)
    }

    /// Streams merged live `(key, value)` pairs for `table` in `[start_key, end_key)` using
    /// an O(1)-memory two-cursor merge between `self.snapshot` and `self.changes`.
    #[allow(clippy::too_many_lines)]
    fn merge_stream_range(
        &self,
        table: &str,
        start_key: &[u8],
        end_key: Option<&[u8]>,
        reverse: bool,
        prefix_snap: Option<&[u8]>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let Some(changes) = self.changes.get(table) else {
            return match prefix_snap {
                Some(prefix) => self
                    .snapshot
                    .walk_prefix_raw(table, prefix, reverse, visitor),
                None => self
                    .snapshot
                    .walk_range_raw(table, start_key, end_key, reverse, visitor),
            };
        };

        let end_bound = end_key.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
        let bounds = (std::ops::Bound::Included(start_key), end_bound);

        if reverse {
            let mut iter = changes.range::<[u8], _>(bounds).rev().peekable();
            let mut stopped = false;
            let mut on_snap = |snap_k: &[u8], snap_v: &[u8]| -> Result<bool, HpqlError> {
                while let Some(&(ck, _)) = iter.peek() {
                    if ck.as_slice() > snap_k {
                        if let Some((ck, ch)) = iter.next()
                            && let Some(cv) = &ch.value
                        {
                            charge(cv.len(), 1)?;
                            if !visitor(ck, cv)? {
                                stopped = true;
                                return Ok(false);
                            }
                        }
                    } else {
                        break;
                    }
                }
                if let Some(&(ck, _)) = iter.peek()
                    && ck.as_slice() == snap_k
                {
                    if let Some((ck, ch)) = iter.next()
                        && let Some(cv) = &ch.value
                    {
                        charge(cv.len(), 1)?;
                        if !visitor(ck, cv)? {
                            stopped = true;
                            return Ok(false);
                        }
                    }
                    return Ok(true);
                }
                if !visitor(snap_k, snap_v)? {
                    stopped = true;
                    return Ok(false);
                }
                Ok(true)
            };
            match prefix_snap {
                Some(prefix) => self
                    .snapshot
                    .walk_prefix_raw(table, prefix, true, &mut on_snap)?,
                None => {
                    self.snapshot
                        .walk_range_raw(table, start_key, end_key, true, &mut on_snap)?;
                }
            }
            if !stopped {
                for (ck, ch) in iter {
                    if let Some(cv) = &ch.value {
                        charge(cv.len(), 1)?;
                        if !visitor(ck, cv)? {
                            break;
                        }
                    }
                }
            }
        } else {
            let mut iter = changes.range::<[u8], _>(bounds).peekable();
            let mut stopped = false;
            let mut on_snap = |snap_k: &[u8], snap_v: &[u8]| -> Result<bool, HpqlError> {
                while let Some(&(ck, _)) = iter.peek() {
                    if ck.as_slice() < snap_k {
                        if let Some((ck, ch)) = iter.next()
                            && let Some(cv) = &ch.value
                        {
                            charge(cv.len(), 1)?;
                            if !visitor(ck, cv)? {
                                stopped = true;
                                return Ok(false);
                            }
                        }
                    } else {
                        break;
                    }
                }
                if let Some(&(ck, _)) = iter.peek()
                    && ck.as_slice() == snap_k
                {
                    if let Some((ck, ch)) = iter.next()
                        && let Some(cv) = &ch.value
                    {
                        charge(cv.len(), 1)?;
                        if !visitor(ck, cv)? {
                            stopped = true;
                            return Ok(false);
                        }
                    }
                    return Ok(true);
                }
                if !visitor(snap_k, snap_v)? {
                    stopped = true;
                    return Ok(false);
                }
                Ok(true)
            };
            match prefix_snap {
                Some(prefix) => {
                    self.snapshot
                        .walk_prefix_raw(table, prefix, false, &mut on_snap)?;
                }
                None => {
                    self.snapshot
                        .walk_range_raw(table, start_key, end_key, false, &mut on_snap)?;
                }
            }
            if !stopped {
                for (ck, ch) in iter {
                    if let Some(cv) = &ch.value {
                        charge(cv.len(), 1)?;
                        if !visitor(ck, cv)? {
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Computes the exclusive lexicographic upper bound for all keys starting with `prefix`.
/// Returns `None` when `prefix` is empty or consists solely of `0xFF` bytes.
fn next_prefix_bytes(prefix: &[u8]) -> Option<Vec<u8>> {
    let pos = prefix.iter().rposition(|&b| b < 0xFF)?;
    let mut end = prefix[..=pos].to_vec();
    end[pos] += 1;
    Some(end)
}

struct TxPointCursor<'a> {
    tx: &'a Transaction,
    table: &'a str,
    changes: Option<&'a BTreeMap<Vec<u8>, Change>>,
    snap_cursor: PointCursor<'a>,
}

impl PointLookupCursor for TxPointCursor<'_> {
    fn get_with(
        &mut self,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        if let Some(changes) = self.changes
            && let Some(Change { value, .. }) = changes.get(key)
        {
            return match value {
                Some(raw) => {
                    charge(raw.len(), 1)?;
                    visitor(raw)?;
                    Ok(true)
                }
                None => Ok(false),
            };
        }
        self.tx
            .track(Read::Key(self.table.to_owned(), key.to_vec()))?;
        self.snap_cursor.get_with(key, visitor)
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

    fn get_with(
        &self,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        if let Some(Change { value, .. }) = self.changes.get(table).and_then(|rows| rows.get(key)) {
            return match value {
                Some(raw) => {
                    charge(raw.len(), 1)?;
                    visitor(raw)?;
                    Ok(true)
                }
                None => Ok(false),
            };
        }
        self.track(Read::Key(table.to_owned(), key.to_vec()))?;
        self.snapshot.get_with(table, key, visitor)
    }

    fn point_cursor_opt<'a>(
        &'a self,
        table: &'a str,
    ) -> Result<Option<Box<dyn PointLookupCursor + 'a>>, HpqlError> {
        let snap_cursor = open_point_cursor(self.snapshot.as_ref(), table)?;
        Ok(Some(Box::new(TxPointCursor {
            tx: self,
            table,
            changes: self.changes.get(table),
            snap_cursor,
        })))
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
        if !self.changes.contains_key(source) && !self.changes.contains_key(scan.data) {
            self.track(Read::Prefix(source.into(), prefix.to_vec()))?;
            return self.snapshot.walk_rows(scan, &mut |key, raw| {
                if scan.index.is_some() {
                    // A concurrent update can leave the secondary key unchanged.
                    self.track(Read::Key(scan.data.into(), key.to_vec()))?;
                }
                visitor(key, raw)
            });
        }
        let Some((idx_table, idx_prefix)) = scan.index else {
            return self.walk_prefix_raw(scan.data, &[], scan.reverse, visitor);
        };
        let data_changes = self.changes.get(scan.data);
        let mut data_cursor = open_point_cursor(self.snapshot.as_ref(), scan.data)?;
        self.walk_prefix_raw(idx_table, idx_prefix, scan.reverse, &mut |_, idx_val| {
            self.emit_merged_index_row(scan.data, data_changes, &mut data_cursor, idx_val, visitor)
        })
    }

    fn walk_rows_range(
        &self,
        scan: crate::RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        if let Some(end) = scan.end_key
            && scan.start_key >= end
        {
            return Ok(());
        }
        let source = scan.index.unwrap_or(scan.data);
        if !self.changes.contains_key(source) && !self.changes.contains_key(scan.data) {
            self.track(Read::Prefix(source.into(), Vec::new()))?;
            return self.snapshot.walk_rows_range(scan, &mut |key, raw| {
                if scan.index.is_some() {
                    self.track(Read::Key(scan.data.into(), key.to_vec()))?;
                }
                visitor(key, raw)
            });
        }
        let Some(idx_table) = scan.index else {
            return self.walk_range_raw(
                scan.data,
                scan.start_key,
                scan.end_key,
                scan.reverse,
                visitor,
            );
        };
        let data_changes = self.changes.get(scan.data);
        let mut data_cursor = open_point_cursor(self.snapshot.as_ref(), scan.data)?;
        self.walk_range_raw(
            idx_table,
            scan.start_key,
            scan.end_key,
            scan.reverse,
            &mut |_, idx_val| {
                self.emit_merged_index_row(
                    scan.data,
                    data_changes,
                    &mut data_cursor,
                    idx_val,
                    visitor,
                )
            },
        )
    }

    fn walk_range_raw(
        &self,
        table: &str,
        start_key: &[u8],
        end_key: Option<&[u8]>,
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        if let Some(end) = end_key
            && start_key >= end
        {
            return Ok(());
        }
        self.track(Read::Prefix(table.into(), Vec::new()))?;
        self.merge_stream_range(table, start_key, end_key, reverse, None, visitor)
    }

    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.track(Read::Prefix(table.into(), prefix.to_vec()))?;
        if !self.changes.contains_key(table) {
            return self
                .snapshot
                .walk_prefix_raw(table, prefix, reverse, visitor);
        }
        let end_owned = next_prefix_bytes(prefix);
        self.merge_stream_range(
            table,
            prefix,
            end_owned.as_deref(),
            reverse,
            Some(prefix),
            visitor,
        )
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

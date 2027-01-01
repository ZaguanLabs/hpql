//! A transaction pins a read snapshot and stages only changed keys. Reads record
//! dependencies so the writer can detect changed values and phantoms, including
//! changes made by earlier requests in the same group commit.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use hpql_core::HpqlError;
use hpql_core::budget::{charge, retain};

use crate::{
    BatchOp, FlatChangeBatch, KvPairs, PointCursor, PointLookupCursor, ReadView, RowScan,
    RowVisitor, open_point_cursor,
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

    fn track_key(&mut self, table: &str, key: &[u8]) -> Result<(), HpqlError> {
        if self.coarse_tables.contains(table) {
            return Ok(());
        }
        let count = self.table_key_counts.get(table).copied().unwrap_or(0);
        if count >= COARSE_KEY_THRESHOLD {
            retain(96 + table.len())?;
            self.coarsen_table(table);
            return Ok(());
        }
        let entry = Read::Key(table.to_owned(), key.to_vec());
        if self.entries.contains(&entry) {
            return Ok(());
        }
        retain(96 + table.len() + key.len())?;
        if let Some(c) = self.table_key_counts.get_mut(table) {
            *c += 1;
        } else {
            self.table_key_counts.insert(table.to_owned(), 1);
        }
        self.entries.insert(entry);
        Ok(())
    }

    fn track_prefix(&mut self, table: &str, prefix: &[u8]) -> Result<(), HpqlError> {
        if self.coarse_tables.contains(table) {
            return Ok(());
        }
        if prefix.is_empty() {
            retain(96 + table.len())?;
            self.coarsen_table(table);
            return Ok(());
        }
        let entry = Read::Prefix(table.to_owned(), prefix.to_vec());
        if !self.entries.contains(&entry) {
            retain(96 + table.len() + prefix.len())?;
            self.entries.insert(entry);
        }
        Ok(())
    }
}

pub(crate) struct Change {
    pub(crate) value: Option<Vec<u8>>,
    // The retained budget covers the largest replacement for this key.
    reserved: usize,
}

/// Compact per-table transaction staging container.
///
/// Large bulk updates/inserts are stored in `flat` (`FlatChangeBatch`: 16 B/entry + contiguous
/// raw byte arena, zero per-entry `Vec<u8>` allocations), while small point mutations use
/// `delta` (`BTreeMap`), with `delta` logically overriding `flat`.
#[derive(Default)]
pub(crate) struct StagedTable {
    pub(crate) flat: FlatChangeBatch,
    pub(crate) delta: BTreeMap<Vec<u8>, Change>,
}

const FLAT_MIN_BATCH: usize = 64;
const DELTA_FOLD_THRESHOLD: usize = 8_192;

impl StagedTable {
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.flat.is_empty() && self.delta.is_empty()
    }

    #[inline]
    pub(crate) fn merged_len(&self) -> usize {
        if self.flat.is_empty() {
            self.delta.len()
        } else if self.delta.is_empty() {
            self.flat.len()
        } else {
            self.iter_range(&[], None, false).count()
        }
    }

    #[inline]
    pub(crate) fn approx_bytes(&self) -> usize {
        let delta_bytes: usize = self
            .delta
            .iter()
            .map(|(k, c)| k.len() + c.value.as_ref().map_or(0, Vec::len) + 64)
            .sum();
        self.flat.approx_bytes().saturating_add(delta_bytes)
    }

    /// Estimated RAM footprint if these staged writes were inserted into `PackedStorage`'s
    /// `BTreeMap`-backed `MemTable` (`key + value + ~64B` per entry across both `flat` and `delta`).
    pub(crate) fn approx_mem_bytes(&self) -> usize {
        self.approx_bytes()
            .saturating_add(self.flat.len().saturating_mul(48))
    }

    #[inline]
    #[allow(clippy::option_option)]
    pub(crate) fn get(&self, key: &[u8]) -> Option<Option<&[u8]>> {
        if let Some(ch) = self.delta.get(key) {
            return Some(ch.value.as_deref());
        }
        self.flat.get(key)
    }

    pub(crate) fn has_puts(&self) -> bool {
        self.delta.values().any(|c| c.value.is_some()) || self.flat.has_puts()
    }

    fn insert_delta(&mut self, key: Vec<u8>, value: Option<Vec<u8>>) {
        let bytes = value.as_ref().map_or(0, Vec::capacity);
        if let Some(slot) = self.delta.get_mut(&key) {
            slot.reserved = slot.reserved.max(bytes);
            slot.value = value;
        } else {
            self.delta.insert(
                key,
                Change {
                    value,
                    reserved: bytes,
                },
            );
        }
    }

    fn fold_delta_into_flat(&mut self) -> Result<(), HpqlError> {
        if self.delta.is_empty() {
            return Ok(());
        }
        let delta = std::mem::take(&mut self.delta);
        let delta_bytes: usize = delta
            .iter()
            .map(|(k, ch)| k.len() + ch.value.as_ref().map_or(0, Vec::len))
            .sum();
        if self.flat.is_empty() {
            let mut flat = FlatChangeBatch::with_capacity(delta.len(), delta_bytes);
            for (k, ch) in delta {
                match ch.value {
                    Some(v) => flat.push_put(&k, &v)?,
                    None => flat.push_delete(&k)?,
                }
            }
            self.flat = flat;
            return Ok(());
        }
        self.flat = FlatChangeBatch::merge_sorted_iter(
            &self.flat,
            delta.len(),
            delta_bytes,
            delta
                .iter()
                .map(|(k, ch)| (k.as_slice(), ch.value.as_deref())),
        )?;
        Ok(())
    }

    fn fold_delta_into_flat_with_undo(
        &mut self,
        table: &str,
        log: &mut SavepointLog,
    ) -> Result<(), HpqlError> {
        if self.delta.is_empty() {
            return Ok(());
        }
        let delta = std::mem::take(&mut self.delta);
        let delta_bytes: usize = delta
            .iter()
            .map(|(k, ch)| k.len() + ch.value.as_ref().map_or(0, Vec::len))
            .sum();
        let mut delta_flat = FlatChangeBatch::with_capacity(delta.len(), delta_bytes);
        let mut prev_delta = Vec::with_capacity(delta.len());
        for (k, ch) in delta {
            match &ch.value {
                Some(v) => delta_flat.push_put(&k, v)?,
                None => delta_flat.push_delete(&k)?,
            }
            prev_delta.push((k, ch.value));
        }
        if self.flat.is_empty() {
            let mut undo_flat = FlatUndoBatch::with_capacity(delta_flat.len(), delta_bytes);
            for i in 0..delta_flat.len() {
                undo_flat.push_remove(delta_flat.key(i))?;
            }
            self.flat = delta_flat;
            log.undo.push(UndoAction::FlatMerge {
                table: table.to_owned(),
                undo_flat,
                prev_delta,
            });
            return Ok(());
        }
        let (merged, undo_flat) = merge_flat_with_undo(&self.flat, &delta_flat)?;
        self.flat = merged;
        log.undo.push(UndoAction::FlatMerge {
            table: table.to_owned(),
            undo_flat,
            prev_delta,
        });
        Ok(())
    }

    pub(crate) fn stage_flat_batch(&mut self, mut batch: FlatChangeBatch) -> Result<(), HpqlError> {
        if batch.is_empty() {
            return Ok(());
        }
        if self.flat.is_empty() && self.delta.is_empty() {
            batch.sort_and_dedup();
            self.flat = batch;
            return Ok(());
        }
        // Small batches arriving after a large flat batch go straight into `delta` in O(M log D)
        // instead of rewriting the entire flat arena on every small follow-up mutation.
        if !self.flat.is_empty()
            && (batch.len() < FLAT_MIN_BATCH
                || (batch.len().saturating_mul(8) < self.flat.len()
                    && self.delta.len().saturating_add(batch.len()) < DELTA_FOLD_THRESHOLD))
        {
            for i in 0..batch.len() {
                let (k, v) = batch.pair(i);
                self.insert_delta(k.to_vec(), v.map(<[u8]>::to_vec));
            }
            if self.delta.len() >= DELTA_FOLD_THRESHOLD {
                self.fold_delta_into_flat()?;
            }
            return Ok(());
        }
        batch.sort_and_dedup();
        self.fold_delta_into_flat()?;
        if self.flat.is_empty() {
            self.flat = batch;
        } else {
            self.flat = FlatChangeBatch::merge_sorted(&self.flat, &batch)?;
        }
        Ok(())
    }

    pub(crate) fn into_flat(mut self) -> Result<FlatChangeBatch, HpqlError> {
        self.fold_delta_into_flat()?;
        Ok(self.flat)
    }

    #[allow(dead_code)]
    pub(crate) fn into_vec_ops(self) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        if self.flat.is_empty() {
            return self
                .delta
                .into_iter()
                .map(|(k, ch)| (k, ch.value))
                .collect();
        }
        if self.delta.is_empty() {
            let mut out = Vec::with_capacity(self.flat.len());
            for i in 0..self.flat.len() {
                let (k, v) = self.flat.pair(i);
                out.push((k.to_vec(), v.map(<[u8]>::to_vec)));
            }
            return out;
        }
        let mut out = Vec::with_capacity(self.flat.len() + self.delta.len());
        for (k, v) in self.iter_range(&[], None, false) {
            out.push((k.to_vec(), v.map(<[u8]>::to_vec)));
        }
        out
    }

    pub(crate) fn iter_range<'a>(
        &'a self,
        start_key: &[u8],
        end_key: Option<&[u8]>,
        reverse: bool,
    ) -> StagedRangeIter<'a> {
        let (f_lo, f_hi) = if self.flat.is_empty() {
            (0, 0)
        } else {
            self.flat.range_bounds(start_key, end_key)
        };
        let end_bound = end_key.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
        let d_iter = if self.delta.is_empty() {
            None
        } else {
            let range = self
                .delta
                .range::<[u8], _>((std::ops::Bound::Included(start_key), end_bound));
            if reverse {
                Some(DeltaIter::Rev(range.rev().peekable()))
            } else {
                Some(DeltaIter::Fwd(range.peekable()))
            }
        };
        StagedRangeIter {
            flat: &self.flat,
            f_lo,
            f_hi,
            reverse,
            delta: d_iter,
        }
    }
}

enum DeltaIter<'a> {
    Fwd(std::iter::Peekable<std::collections::btree_map::Range<'a, Vec<u8>, Change>>),
    Rev(
        std::iter::Peekable<
            std::iter::Rev<std::collections::btree_map::Range<'a, Vec<u8>, Change>>,
        >,
    ),
}

impl<'a> DeltaIter<'a> {
    #[inline]
    fn peek(&mut self) -> Option<(&'a [u8], Option<&'a [u8]>)> {
        match self {
            Self::Fwd(it) => it.peek().map(|(k, c)| (k.as_slice(), c.value.as_deref())),
            Self::Rev(it) => it.peek().map(|(k, c)| (k.as_slice(), c.value.as_deref())),
        }
    }

    #[inline]
    fn next_item(&mut self) -> Option<(&'a [u8], Option<&'a [u8]>)> {
        match self {
            Self::Fwd(it) => it.next().map(|(k, c)| (k.as_slice(), c.value.as_deref())),
            Self::Rev(it) => it.next().map(|(k, c)| (k.as_slice(), c.value.as_deref())),
        }
    }
}

pub(crate) struct StagedRangeIter<'a> {
    flat: &'a FlatChangeBatch,
    f_lo: usize,
    f_hi: usize,
    reverse: bool,
    delta: Option<DeltaIter<'a>>,
}

impl<'a> Iterator for StagedRangeIter<'a> {
    type Item = (&'a [u8], Option<&'a [u8]>);

    fn next(&mut self) -> Option<Self::Item> {
        let flat_peek = if self.f_lo < self.f_hi {
            let idx = if self.reverse {
                self.f_hi - 1
            } else {
                self.f_lo
            };
            Some(self.flat.pair(idx))
        } else {
            None
        };
        let delta_peek = self.delta.as_mut().and_then(DeltaIter::peek);
        match (flat_peek, delta_peek) {
            (None, None) => None,
            (Some(fp), None) => {
                if self.reverse {
                    self.f_hi -= 1;
                } else {
                    self.f_lo += 1;
                }
                Some(fp)
            }
            (None, Some(_)) => self.delta.as_mut().and_then(DeltaIter::next_item),
            (Some(fp), Some(dp)) => {
                if fp.0 == dp.0 {
                    // `delta` overrides `flat`.
                    if self.reverse {
                        self.f_hi -= 1;
                    } else {
                        self.f_lo += 1;
                    }
                    self.delta.as_mut().and_then(DeltaIter::next_item)
                } else {
                    let take_flat = if self.reverse {
                        fp.0 > dp.0
                    } else {
                        fp.0 < dp.0
                    };
                    if take_flat {
                        if self.reverse {
                            self.f_hi -= 1;
                        } else {
                            self.f_lo += 1;
                        }
                        Some(fp)
                    } else {
                        self.delta.as_mut().and_then(DeltaIter::next_item)
                    }
                }
            }
        }
    }
}

type Changes = BTreeMap<String, StagedTable>;

#[derive(Clone, Copy)]
struct FlatUndoEntry {
    offset: u64,
    key_len: u32,
    /// `0` = remove key from `flat` on rollback;
    /// `1` = restore delete tombstone (`None`) in `flat` on rollback;
    /// `len + 2` = restore put value of `len` bytes at `offset + key_len`.
    val_tag: u32,
}

enum FlatUndoVal<'a> {
    Remove,
    Restore(Option<&'a [u8]>),
}

struct FlatUndoBatch {
    data: Vec<u8>,
    entries: Vec<FlatUndoEntry>,
}

impl FlatUndoBatch {
    fn with_capacity(entries: usize, bytes: usize) -> Self {
        Self {
            data: Vec::with_capacity(bytes),
            entries: Vec::with_capacity(entries),
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn push_remove(&mut self, key: &[u8]) -> Result<(), HpqlError> {
        let offset = self.data.len() as u64;
        let key_len = u32::try_from(key.len())
            .map_err(|_| HpqlError::Storage("staged undo key too large".into()))?;
        self.data.extend_from_slice(key);
        self.entries.push(FlatUndoEntry {
            offset,
            key_len,
            val_tag: 0,
        });
        Ok(())
    }

    fn push_restore(&mut self, key: &[u8], val: Option<&[u8]>) -> Result<(), HpqlError> {
        let offset = self.data.len() as u64;
        let key_len = u32::try_from(key.len())
            .map_err(|_| HpqlError::Storage("staged undo key too large".into()))?;
        let val_tag = match val {
            None => 1,
            Some(v) => u32::try_from(v.len())
                .ok()
                .and_then(|n| n.checked_add(2))
                .ok_or_else(|| HpqlError::Storage("staged undo value too large".into()))?,
        };
        self.data.extend_from_slice(key);
        if let Some(v) = val {
            self.data.extend_from_slice(v);
        }
        self.entries.push(FlatUndoEntry {
            offset,
            key_len,
            val_tag,
        });
        Ok(())
    }

    #[inline]
    fn pair(&self, idx: usize) -> (&[u8], FlatUndoVal<'_>) {
        let e = self.entries[idx];
        let k_start = usize::try_from(e.offset).unwrap_or(usize::MAX);
        let k_end = k_start + e.key_len as usize;
        let key = &self.data[k_start..k_end];
        let val = match e.val_tag {
            0 => FlatUndoVal::Remove,
            1 => FlatUndoVal::Restore(None),
            tag => FlatUndoVal::Restore(Some(&self.data[k_end..k_end + (tag - 2) as usize])),
        };
        (key, val)
    }
}

/// Linear O(N + M) merge of two strictly sorted [`FlatChangeBatch`]es (`newer` overrides
/// `base`), simultaneously building a compact sorted [`FlatUndoBatch`] sized only to `newer`.
fn merge_flat_with_undo(
    base: &FlatChangeBatch,
    newer: &FlatChangeBatch,
) -> Result<(FlatChangeBatch, FlatUndoBatch), HpqlError> {
    let mut merged = FlatChangeBatch::with_capacity(
        base.len() + newer.len(),
        base.approx_bytes() + newer.approx_bytes(),
    );
    let mut undo = FlatUndoBatch::with_capacity(newer.len(), newer.approx_bytes());
    let mut i = 0usize;
    let mut j = 0usize;
    while i < base.len() && j < newer.len() {
        let (base_k, base_v) = base.pair(i);
        let (new_k, new_v) = newer.pair(j);
        match base_k.cmp(new_k) {
            std::cmp::Ordering::Less => {
                match base_v {
                    Some(v) => merged.push_put(base_k, v)?,
                    None => merged.push_delete(base_k)?,
                }
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                match new_v {
                    Some(v) => merged.push_put(new_k, v)?,
                    None => merged.push_delete(new_k)?,
                }
                undo.push_remove(new_k)?;
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                match new_v {
                    Some(v) => merged.push_put(new_k, v)?,
                    None => merged.push_delete(new_k)?,
                }
                undo.push_restore(base_k, base_v)?;
                i += 1;
                j += 1;
            }
        }
    }
    while i < base.len() {
        let (base_k, base_v) = base.pair(i);
        match base_v {
            Some(v) => merged.push_put(base_k, v)?,
            None => merged.push_delete(base_k)?,
        }
        i += 1;
    }
    while j < newer.len() {
        let (new_k, new_v) = newer.pair(j);
        match new_v {
            Some(v) => merged.push_put(new_k, v)?,
            None => merged.push_delete(new_k)?,
        }
        undo.push_remove(new_k)?;
        j += 1;
    }
    Ok((merged, undo))
}

/// Linear O(N + M) reverse merge restoring a [`FlatChangeBatch`] to its exact pre-merge state.
fn unmerge_flat_with_undo(
    cur: &FlatChangeBatch,
    undo: &FlatUndoBatch,
) -> Result<FlatChangeBatch, HpqlError> {
    let mut restored = FlatChangeBatch::with_capacity(cur.len(), cur.approx_bytes());
    let mut i = 0usize;
    let mut j = 0usize;
    while i < cur.len() && j < undo.len() {
        let (cur_k, cur_v) = cur.pair(i);
        let (undo_k, undo_v) = undo.pair(j);
        match cur_k.cmp(undo_k) {
            std::cmp::Ordering::Less => {
                match cur_v {
                    Some(v) => restored.push_put(cur_k, v)?,
                    None => restored.push_delete(cur_k)?,
                }
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                if let FlatUndoVal::Restore(val) = undo_v {
                    match val {
                        Some(v) => restored.push_put(undo_k, v)?,
                        None => restored.push_delete(undo_k)?,
                    }
                }
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                if let FlatUndoVal::Restore(val) = undo_v {
                    match val {
                        Some(v) => restored.push_put(undo_k, v)?,
                        None => restored.push_delete(undo_k)?,
                    }
                }
                i += 1;
                j += 1;
            }
        }
    }
    while i < cur.len() {
        let (cur_k, cur_v) = cur.pair(i);
        match cur_v {
            Some(v) => restored.push_put(cur_k, v)?,
            None => restored.push_delete(cur_k)?,
        }
        i += 1;
    }
    while j < undo.len() {
        let (undo_k, undo_v) = undo.pair(j);
        if let FlatUndoVal::Restore(val) = undo_v {
            match val {
                Some(v) => restored.push_put(undo_k, v)?,
                None => restored.push_delete(undo_k)?,
            }
        }
        j += 1;
    }
    Ok(restored)
}

enum UndoAction {
    DeltaKey {
        table: String,
        key: Vec<u8>,
        /// Prior `delta` value for `(table, key)`:
        /// - `None` if the key was absent from `delta` (rollback removes it, exposing `flat`/`snapshot`).
        /// - `Some(v)` if the key was present in `delta` with staged value `v`.
        #[allow(clippy::option_option)]
        prev_delta: Option<Option<Vec<u8>>>,
    },
    /// First flat batch staged into a previously empty `StagedTable`: rollback clears `flat`.
    ClearFlat { table: String },
    /// Compact sorted undo diff for a flat-batch merge or delta-to-flat fold.
    FlatMerge {
        table: String,
        undo_flat: FlatUndoBatch,
        prev_delta: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    },
}

#[derive(Default)]
struct SavepointLog {
    /// `(name, undo_len, is_internal)`
    stack: Vec<(String, usize, bool)>,
    undo: Vec<UndoAction>,
    user_depth: usize,
}

pub struct Transaction {
    pub(crate) snapshot: Box<dyn ReadView>,
    pub(crate) reads: Mutex<ReadSet>,
    pub(crate) changes: Changes,
    pub(crate) revision: Option<(Arc<AtomicU64>, u64)>,
    pub(crate) track_write_reads: bool,
    pub(crate) track_reads: bool,
    savepoints: Option<Box<SavepointLog>>,
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("modified_tables", &self.changes.len())
            .field("savepoints", &self.savepoint_depth())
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
            savepoints: None,
        }
    }

    /// Establishes a named savepoint at the current point in the transaction.
    ///
    /// Reusing an existing savepoint name shadows the previous one per SQL standard.
    pub fn savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        if name.is_empty() {
            return Err(HpqlError::TransactionState(
                "savepoint name cannot be empty",
            ));
        }
        retain(64 + name.len())?;
        let log = self
            .savepoints
            .get_or_insert_with(|| Box::new(SavepointLog::default()));
        let undo_len = log.undo.len();
        log.stack.push((name.to_owned(), undo_len, false));
        log.user_depth += 1;
        Ok(())
    }

    /// Establishes an ephemeral internal savepoint (for per-statement or per-row atomicity)
    /// without permanently charging the transaction's retained memory budget.
    pub fn savepoint_internal(&mut self, name: &str) -> Result<(), HpqlError> {
        if name.is_empty() {
            return Err(HpqlError::TransactionState(
                "savepoint name cannot be empty",
            ));
        }
        let log = self
            .savepoints
            .get_or_insert_with(|| Box::new(SavepointLog::default()));
        let undo_len = log.undo.len();
        log.stack.push((name.to_owned(), undo_len, true));
        Ok(())
    }

    /// Reverts all staged mutations made after the most recent savepoint matching `name`.
    ///
    /// The target savepoint remains active (and may be rolled back to again), while any
    /// inner savepoints created after it are discarded.
    pub fn rollback_to_savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        let Some(log) = self.savepoints.as_mut() else {
            return Err(HpqlError::TransactionState("unknown savepoint"));
        };
        let Some(pos) = log
            .stack
            .iter()
            .rposition(|(n, _, _)| n.eq_ignore_ascii_case(name))
        else {
            return Err(HpqlError::TransactionState("unknown savepoint"));
        };
        let target_undo_len = log.stack[pos].1;
        while log.undo.len() > target_undo_len {
            let Some(action) = log.undo.pop() else {
                break;
            };
            match action {
                UndoAction::DeltaKey {
                    table,
                    key,
                    prev_delta,
                } => {
                    if let Some(staged) = self.changes.get_mut(&table) {
                        match prev_delta {
                            None => {
                                staged.delta.remove(&key);
                            }
                            Some(prev_val) => {
                                if let Some(slot) = staged.delta.get_mut(&key) {
                                    slot.value = prev_val;
                                } else {
                                    let bytes = prev_val.as_ref().map_or(0, Vec::capacity);
                                    staged.delta.insert(
                                        key,
                                        Change {
                                            value: prev_val,
                                            reserved: bytes,
                                        },
                                    );
                                }
                            }
                        }
                        if staged.delta.is_empty() && staged.flat.is_empty() {
                            self.changes.remove(&table);
                        }
                    }
                }
                UndoAction::ClearFlat { table } => {
                    if let Some(staged) = self.changes.get_mut(&table) {
                        staged.flat = FlatChangeBatch::new();
                        if staged.delta.is_empty() {
                            self.changes.remove(&table);
                        }
                    }
                }
                UndoAction::FlatMerge {
                    table,
                    undo_flat,
                    prev_delta,
                } => {
                    if let Some(staged) = self.changes.get_mut(&table) {
                        staged.flat = unmerge_flat_with_undo(&staged.flat, &undo_flat)?;
                        for (key, prev_val) in prev_delta {
                            let bytes = prev_val.as_ref().map_or(0, Vec::capacity);
                            staged.delta.insert(
                                key,
                                Change {
                                    value: prev_val,
                                    reserved: bytes,
                                },
                            );
                        }
                        if staged.delta.is_empty() && staged.flat.is_empty() {
                            self.changes.remove(&table);
                        }
                    }
                }
            }
        }
        for (_, _, is_internal) in log.stack.drain(pos + 1..) {
            if !is_internal {
                log.user_depth = log.user_depth.saturating_sub(1);
            }
        }
        Ok(())
    }

    /// Releases the most recent savepoint matching `name` and any inner savepoints, keeping
    /// their staged mutations in the enclosing transaction and freeing undo-log memory once
    /// no active savepoints remain.
    pub fn release_savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        let Some(log) = self.savepoints.as_mut() else {
            return Err(HpqlError::TransactionState("unknown savepoint"));
        };
        let Some(pos) = log
            .stack
            .iter()
            .rposition(|(n, _, _)| n.eq_ignore_ascii_case(name))
        else {
            return Err(HpqlError::TransactionState("unknown savepoint"));
        };
        for (_, _, is_internal) in log.stack.drain(pos..) {
            if !is_internal {
                log.user_depth = log.user_depth.saturating_sub(1);
            }
        }
        if log.stack.is_empty() {
            self.savepoints = None;
        }
        Ok(())
    }

    /// Returns the number of currently active savepoints on this transaction.
    #[must_use]
    pub fn savepoint_depth(&self) -> usize {
        self.savepoints.as_ref().map_or(0, |log| log.stack.len())
    }

    /// Returns the number of currently active user-created savepoints on this transaction.
    #[must_use]
    pub fn user_savepoint_depth(&self) -> usize {
        self.savepoints.as_ref().map_or(0, |log| log.user_depth)
    }

    /// Returns the number of retained undo-log entries for active savepoints.
    #[must_use]
    pub fn undo_log_len(&self) -> usize {
        self.savepoints.as_ref().map_or(0, |log| log.undo.len())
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

    /// Returns the current live storage revision counter if tracked by this transaction's backend.
    #[must_use]
    pub fn live_revision(&self) -> Option<u64> {
        self.revision
            .as_ref()
            .map(|(src, _)| src.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Advances the pinned storage revision from `expected_prev` to `new_seq` when an internal
    /// engine metadata write (such as an `AUTO_INCREMENT` sequence lease) was performed on behalf
    /// of this transaction with no intervening external commits.
    pub fn advance_pinned_revision(&mut self, expected_prev: u64, new_seq: u64) {
        if let Some((_, pinned)) = &mut self.revision
            && *pinned == expected_prev
        {
            *pinned = new_seq;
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
            .flat_map(|rows| rows.iter_range(&[], None, false).map(|(k, _)| k))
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

    /// Stages a compact [`FlatChangeBatch`] directly into this transaction with zero per-entry
    /// `Vec<u8>` allocations when running in embedded/unbudgeted mode.
    pub fn stage_table_flat(
        &mut self,
        table: String,
        mut batch: FlatChangeBatch,
    ) -> Result<(), HpqlError> {
        if batch.is_empty() {
            return Ok(());
        }
        if !self.track_write_reads && !hpql_core::budget::is_active() {
            if let Some(log) = self.savepoints.as_mut() {
                let staged = self.changes.entry(table.clone()).or_default();
                if staged.flat.is_empty() && staged.delta.is_empty() {
                    batch.sort_and_dedup();
                    staged.flat = batch;
                    log.undo.push(UndoAction::ClearFlat { table });
                    return Ok(());
                }
                if !staged.flat.is_empty()
                    && (batch.len() < FLAT_MIN_BATCH
                        || (batch.len().saturating_mul(8) < staged.flat.len()
                            && staged.delta.len().saturating_add(batch.len())
                                < DELTA_FOLD_THRESHOLD))
                {
                    for i in 0..batch.len() {
                        let (k, v) = batch.pair(i);
                        let key = k.to_vec();
                        let prev_delta = staged.delta.get(&key).map(|c| c.value.clone());
                        log.undo.push(UndoAction::DeltaKey {
                            table: table.clone(),
                            key: key.clone(),
                            prev_delta,
                        });
                        staged.insert_delta(key, v.map(<[u8]>::to_vec));
                    }
                    if staged.delta.len() >= DELTA_FOLD_THRESHOLD {
                        staged.fold_delta_into_flat_with_undo(&table, log)?;
                    }
                    return Ok(());
                }
                batch.sort_and_dedup();
                if !staged.delta.is_empty() {
                    staged.fold_delta_into_flat_with_undo(&table, log)?;
                }
                if staged.flat.is_empty() {
                    staged.flat = batch;
                    log.undo.push(UndoAction::ClearFlat { table });
                } else {
                    let (merged, undo_flat) = merge_flat_with_undo(&staged.flat, &batch)?;
                    staged.flat = merged;
                    log.undo.push(UndoAction::FlatMerge {
                        table,
                        undo_flat,
                        prev_delta: Vec::new(),
                    });
                }
                return Ok(());
            }
            return self
                .changes
                .entry(table)
                .or_default()
                .stage_flat_batch(batch);
        }
        let mut ops = Vec::with_capacity(batch.len());
        for i in 0..batch.len() {
            let (k, v) = batch.pair(i);
            ops.push((k.to_vec(), v.map(<[u8]>::to_vec)));
        }
        self.stage_table(table, ops)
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
            if self.savepoints.is_some() {
                if ops.len() >= FLAT_MIN_BATCH {
                    let est_bytes: usize = ops
                        .iter()
                        .map(|(k, v)| k.len() + v.as_ref().map_or(0, Vec::len))
                        .sum();
                    let mut flat = FlatChangeBatch::with_capacity(ops.len(), est_bytes);
                    for (key, value) in ops {
                        match value {
                            Some(v) => flat.push_put(&key, &v)?,
                            None => flat.push_delete(&key)?,
                        }
                    }
                    return self.stage_table_flat(table, flat);
                }
                if let Some(log) = self.savepoints.as_mut() {
                    let staged = self.changes.entry(table.clone()).or_default();
                    for (key, value) in ops {
                        let prev_delta = staged.delta.get(&key).map(|c| c.value.clone());
                        log.undo.push(UndoAction::DeltaKey {
                            table: table.clone(),
                            key: key.clone(),
                            prev_delta,
                        });
                        staged.insert_delta(key, value);
                    }
                    if staged.delta.len() >= DELTA_FOLD_THRESHOLD {
                        staged.fold_delta_into_flat_with_undo(&table, log)?;
                    }
                }
                return Ok(());
            }
            let staged = self.changes.entry(table).or_default();
            if ops.len() >= FLAT_MIN_BATCH {
                let est_bytes: usize = ops
                    .iter()
                    .map(|(k, v)| k.len() + v.as_ref().map_or(0, Vec::len))
                    .sum();
                let mut flat = FlatChangeBatch::with_capacity(ops.len(), est_bytes);
                for (key, value) in ops {
                    match value {
                        Some(v) => flat.push_put(&key, &v)?,
                        None => flat.push_delete(&key)?,
                    }
                }
                return staged.stage_flat_batch(flat);
            }
            for (key, value) in ops {
                staged.insert_delta(key, value);
            }
            if staged.delta.len() >= DELTA_FOLD_THRESHOLD {
                staged.fold_delta_into_flat()?;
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

    /// Stages mutation operations into this transaction while recording OCC read dependencies
    /// on modified keys when `track_write_reads` and `track_reads` are enabled.
    pub fn stage(&mut self, ops: Vec<BatchOp>) -> Result<(), HpqlError> {
        self.stage_inner(ops, true)
    }

    /// Stages mutation operations without inserting those keys into this transaction's OCC
    /// read set. Callers must hold an external mutual-exclusion lock (such as `Engine::catalog`
    /// write lock) and validate their own generation/version key separately.
    pub fn stage_unwatched(&mut self, ops: Vec<BatchOp>) -> Result<(), HpqlError> {
        self.stage_inner(ops, false)
    }

    #[allow(clippy::too_many_lines)]
    fn stage_inner(
        &mut self,
        ops: Vec<BatchOp>,
        record_write_reads: bool,
    ) -> Result<(), HpqlError> {
        let charge_undo = self
            .savepoints
            .as_ref()
            .is_some_and(|log| log.user_depth > 0);
        // Fast single-pass path when no memory budget is active and no write-read dependencies
        // need to be recorded.
        if (!self.track_write_reads || !record_write_reads) && !hpql_core::budget::is_active() {
            for op in ops {
                let (table, key, value) = match op {
                    BatchOp::Put { table, key, value } => (table, key, Some(value)),
                    BatchOp::Delete { table, key } => (table, key, None),
                };
                let bytes = value.as_ref().map_or(0, Vec::capacity);
                let tbl_map = &mut self.changes.entry(table.clone()).or_default().delta;
                if let Some(slot) = tbl_map.get_mut(&key) {
                    if let Some(log) = self.savepoints.as_mut() {
                        log.undo.push(UndoAction::DeltaKey {
                            table,
                            key,
                            prev_delta: Some(slot.value.clone()),
                        });
                    }
                    slot.reserved = slot.reserved.max(bytes);
                    slot.value = value;
                } else {
                    if let Some(log) = self.savepoints.as_mut() {
                        log.undo.push(UndoAction::DeltaKey {
                            table,
                            key: key.clone(),
                            prev_delta: None,
                        });
                    }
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
            if charge_undo {
                let prev_bytes =
                    pending_reserved
                        .get(&(table, key))
                        .copied()
                        .unwrap_or_else(|| {
                            self.changes
                                .get(table)
                                .and_then(|rows| rows.delta.get(key))
                                .and_then(|slot| slot.value.as_ref().map(Vec::len))
                                .unwrap_or(0)
                        });
                total_retain = total_retain
                    .saturating_add(96)
                    .saturating_add(table.len())
                    .saturating_add(key.len())
                    .saturating_add(prev_bytes);
            }
            if let Some(prev) = pending_reserved.get_mut(&(table, key)) {
                total_retain = total_retain.saturating_add(bytes.saturating_sub(*prev));
                *prev = (*prev).max(bytes);
                continue;
            }
            if let Some(slot) = self.changes.get(table).and_then(|rows| rows.delta.get(key)) {
                total_retain = total_retain.saturating_add(bytes.saturating_sub(slot.reserved));
                pending_reserved.insert((table, key), slot.reserved.max(bytes));
            } else {
                total_retain = total_retain
                    .saturating_add(128)
                    .saturating_add(table.len())
                    .saturating_add(key.len())
                    .saturating_add(bytes);
                pending_reserved.insert((table, key), bytes);
                if record_write_reads
                    && self.track_reads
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
                .and_then(|rows| rows.delta.get_mut(&key))
            {
                if let Some(log) = self.savepoints.as_mut() {
                    log.undo.push(UndoAction::DeltaKey {
                        table,
                        key,
                        prev_delta: Some(slot.value.clone()),
                    });
                }
                slot.reserved = slot.reserved.max(bytes);
                slot.value = value;
                continue;
            }
            if record_write_reads && self.track_reads {
                reads.insert_key_unbudgeted(table.clone(), key.clone());
            }
            if let Some(log) = self.savepoints.as_mut() {
                log.undo.push(UndoAction::DeltaKey {
                    table: table.clone(),
                    key: key.clone(),
                    prev_delta: None,
                });
            }
            self.changes.entry(table).or_default().delta.insert(
                key,
                Change {
                    value,
                    reserved: bytes,
                },
            );
        }
        Ok(())
    }

    #[inline]
    fn track_key(&self, table: &str, key: &[u8]) -> Result<(), HpqlError> {
        if !self.track_reads {
            return Ok(());
        }
        let mut reads = self
            .reads
            .lock()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        reads.track_key(table, key)
    }

    #[inline]
    fn track_prefix(&self, table: &str, prefix: &[u8]) -> Result<(), HpqlError> {
        if !self.track_reads {
            return Ok(());
        }
        let mut reads = self
            .reads
            .lock()
            .map_err(|_| HpqlError::Storage("transaction read set poisoned".into()))?;
        reads.track_prefix(table, prefix)
    }

    /// Checks whether any live key exists under `prefix` in a **UNIQUE** index table.
    ///
    /// Because a committed snapshot can contain at most one live entry matching a non-null
    /// unique index prefix, if this transaction already staged a delete tombstone for a key
    /// under `prefix` (and no live put under `prefix`), no live key can exist in the snapshot —
    /// avoiding unnecessary cold index block reads during delete-then-reinsert updates.
    pub fn unique_prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        if !self.changes.contains_key(table) {
            self.track_prefix(table, prefix)?;
            return self.snapshot.prefix_exists(table, prefix);
        }
        let mut deleted_in_tx = false;
        if let Some(changes) = self.changes.get(table) {
            let end_owned = next_prefix_bytes(prefix);
            for (_, value) in changes.iter_range(prefix, end_owned.as_deref(), false) {
                if value.is_some() {
                    return Ok(true);
                }
                deleted_in_tx = true;
            }
        }
        self.track_prefix(table, prefix)?;
        if deleted_in_tx {
            return Ok(false);
        }
        self.snapshot.prefix_exists(table, prefix)
    }

    fn emit_merged_index_row(
        &self,
        data_table: &str,
        data_changes: Option<&StagedTable>,
        data_cursor: &mut PointCursor<'_>,
        idx_val: &[u8],
        visitor: &mut RowVisitor<'_>,
    ) -> Result<bool, HpqlError> {
        let pk = crate::index_value_pk(idx_val);
        if let Some(changes) = data_changes
            && let Some(value) = changes.get(pk)
        {
            return match value {
                Some(raw) => {
                    charge(raw.len(), 1)?;
                    visitor(pk, raw)
                }
                None => Ok(true),
            };
        }
        self.track_key(data_table, pk)?;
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

        let mut iter = changes.iter_range(start_key, end_key, reverse).peekable();
        let mut stopped = false;
        let mut on_snap = |snap_k: &[u8], snap_v: &[u8]| -> Result<bool, HpqlError> {
            while let Some(&(ck, _)) = iter.peek() {
                let before_snap = if reverse { ck > snap_k } else { ck < snap_k };
                if before_snap {
                    if let Some((ck, Some(cv))) = iter.next() {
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
                && ck == snap_k
            {
                if let Some((ck, Some(cv))) = iter.next() {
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
                    .walk_prefix_raw(table, prefix, reverse, &mut on_snap)?;
            }
            None => {
                self.snapshot
                    .walk_range_raw(table, start_key, end_key, reverse, &mut on_snap)?;
            }
        }
        if !stopped {
            for (ck, cv_opt) in iter {
                if let Some(cv) = cv_opt {
                    charge(cv.len(), 1)?;
                    if !visitor(ck, cv)? {
                        break;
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
    changes: Option<&'a StagedTable>,
    snap_cursor: PointCursor<'a>,
}

impl PointLookupCursor for TxPointCursor<'_> {
    fn get_with(
        &mut self,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        if let Some(changes) = self.changes
            && let Some(value) = changes.get(key)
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
        self.tx.track_key(self.table, key)?;
        self.snap_cursor.get_with(key, visitor)
    }
}

impl ReadView for Transaction {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError> {
        if let Some(value) = self.changes.get(table).and_then(|rows| rows.get(key)) {
            charge(value.map_or(0, <[u8]>::len), 1)?;
            return Ok(value.map(<[u8]>::to_vec));
        }
        self.track_key(table, key)?;
        self.snapshot.get(table, key)
    }

    fn get_with(
        &self,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        if let Some(value) = self.changes.get(table).and_then(|rows| rows.get(key)) {
            return match value {
                Some(raw) => {
                    charge(raw.len(), 1)?;
                    visitor(raw)?;
                    Ok(true)
                }
                None => Ok(false),
            };
        }
        self.track_key(table, key)?;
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
        self.track_prefix(table, prefix)?;
        let rows = self.snapshot.scan_prefix(table, prefix)?;
        let Some(changes) = self.changes.get(table) else {
            return Ok(rows);
        };
        let mut merged: BTreeMap<_, _> = rows.into_iter().collect();
        let end_owned = next_prefix_bytes(prefix);
        for (key, value) in changes.iter_range(prefix, end_owned.as_deref(), false) {
            if let Some(value) = value {
                charge(96 + key.len() + value.len(), 1)?;
                merged.insert(key.to_vec(), value.to_vec());
            } else {
                merged.remove(key);
            }
        }
        Ok(merged.into_iter().collect())
    }

    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        self.track_prefix(table, &[])?;
        let mut count = self.snapshot.row_count(table)?;
        if let Some(changes) = self.changes.get(table) {
            let mut snap_cursor = open_point_cursor(self.snapshot.as_ref(), table)?;
            for (key, value) in changes.iter_range(&[], None, false) {
                let existed = snap_cursor.get_with(key, &mut |_| Ok(()))?;
                match (existed, value.is_some()) {
                    (true, false) => count -= 1,
                    (false, true) => count += 1,
                    _ => {}
                }
            }
        }
        Ok(count)
    }

    fn count_prefix(&self, table: &str, prefix: &[u8]) -> Result<u64, HpqlError> {
        if !self.changes.contains_key(table) {
            self.track_prefix(table, prefix)?;
            return self.snapshot.count_prefix(table, prefix);
        }
        let mut count = 0_u64;
        self.walk_prefix_raw(table, prefix, false, &mut |_, _| {
            count += 1;
            Ok(true)
        })?;
        Ok(count)
    }

    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        let (source, prefix) = scan.index.unwrap_or((scan.data, &[]));
        if !self.changes.contains_key(source) && !self.changes.contains_key(scan.data) {
            self.track_prefix(source, prefix)?;
            return self.snapshot.walk_rows(scan, &mut |key, raw| {
                if scan.index.is_some() {
                    // A concurrent update can leave the secondary key unchanged.
                    self.track_key(scan.data, key)?;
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

    fn walk_rows_pruned(
        &self,
        scan: RowScan<'_>,
        pred: &crate::ZonePredicate,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<crate::PruneStats, HpqlError> {
        let (source, prefix) = scan.index.unwrap_or((scan.data, &[]));
        if !self.changes.contains_key(source) && !self.changes.contains_key(scan.data) {
            self.track_prefix(source, prefix)?;
            return self.snapshot.walk_rows_pruned(scan, pred, &mut |key, raw| {
                if scan.index.is_some() {
                    self.track_key(scan.data, key)?;
                }
                visitor(key, raw)
            });
        }
        self.walk_rows(scan, visitor)?;
        Ok(crate::PruneStats::default())
    }

    fn walk_rows_top_n_ordered(
        &self,
        scan: RowScan<'_>,
        sort_col: usize,
        desc: bool,
        pred: Option<&crate::ZonePredicate>,
        can_skip_block: &mut dyn FnMut(&crate::BlockZoneMap) -> bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<crate::PruneStats, HpqlError> {
        let (source, prefix) = scan.index.unwrap_or((scan.data, &[]));
        if !self.changes.contains_key(source) && !self.changes.contains_key(scan.data) {
            self.track_prefix(source, prefix)?;
            return self.snapshot.walk_rows_top_n_ordered(
                scan,
                sort_col,
                desc,
                pred,
                can_skip_block,
                &mut |key, raw| {
                    if scan.index.is_some() {
                        self.track_key(scan.data, key)?;
                    }
                    visitor(key, raw)
                },
            );
        }
        self.walk_rows(scan, visitor)?;
        Ok(crate::PruneStats::default())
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
            self.track_prefix(source, &[])?;
            return self.snapshot.walk_rows_range(scan, &mut |key, raw| {
                if scan.index.is_some() {
                    self.track_key(scan.data, key)?;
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
        self.track_prefix(table, &[])?;
        self.merge_stream_range(table, start_key, end_key, reverse, None, visitor)
    }

    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.track_prefix(table, prefix)?;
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
            self.track_prefix(table, prefix)?;
            return self.snapshot.prefix_exists(table, prefix);
        }
        if let Some(changes) = self.changes.get(table) {
            let end_owned = next_prefix_bytes(prefix);
            for (_, value) in changes.iter_range(prefix, end_owned.as_deref(), false) {
                if value.is_some() {
                    return Ok(true);
                }
            }
        }
        self.track_prefix(table, prefix)?;
        let changes = self.changes.get(table);
        let mut found = false;
        self.snapshot
            .walk_prefix_raw(table, prefix, false, &mut |k, _| {
                if let Some(c) = changes
                    && let Some(None) = c.get(k)
                {
                    return Ok(true);
                }
                found = true;
                Ok(false)
            })?;
        Ok(found)
    }

    fn scan_window(&self, table: &str, offset: usize, limit: usize) -> Result<KvPairs, HpqlError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        if !self.changes.contains_key(table) {
            self.track_prefix(table, &[])?;
            return self.snapshot.scan_window(table, offset, limit);
        }
        let mut out = Vec::with_capacity(limit.min(4096));
        let mut skipped = 0usize;
        self.walk_prefix_raw(table, &[], false, &mut |k, v| {
            if skipped < offset {
                skipped += 1;
                return Ok(true);
            }
            out.push((k.to_vec(), v.to_vec()));
            Ok(out.len() < limit)
        })?;
        Ok(out)
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.scan_prefix(table, &[])
    }
}

#[cfg(test)]
mod savepoint_tests {
    use super::*;
    use crate::{PackedStorage, StorageEngine};

    #[test]
    fn savepoint_rollback_shadowing_flat_override_and_release_frees_undo() {
        let store = PackedStorage::in_memory().unwrap();
        let mut tx = store.begin_transaction().unwrap();
        tx.track_write_reads = false;

        // Stage a flat batch before any savepoint (64+ entries -> enters `flat`).
        let mut init_ops = Vec::new();
        for i in 0u32..70 {
            init_ops.push((format!("k{i:03}").into_bytes(), Some(b"v0".to_vec())));
        }
        tx.stage_table("t".to_owned(), init_ops).unwrap();
        assert_eq!(tx.savepoint_depth(), 0);
        assert_eq!(tx.undo_log_len(), 0);

        tx.savepoint("sp1").unwrap();
        // Overwrite a key in `flat`, delete another, insert a brand new key.
        tx.stage_table(
            "t".to_owned(),
            vec![
                (b"k001".to_vec(), Some(b"v1".to_vec())),
                (b"k002".to_vec(), None),
                (b"k999".to_vec(), Some(b"new".to_vec())),
            ],
        )
        .unwrap();
        assert_eq!(tx.get("t", b"k001").unwrap(), Some(b"v1".to_vec()));
        assert_eq!(tx.get("t", b"k002").unwrap(), None);
        assert_eq!(tx.get("t", b"k999").unwrap(), Some(b"new".to_vec()));
        assert_eq!(tx.undo_log_len(), 3);

        // Nested savepoint shadowing the same name `sp1`.
        tx.savepoint("sp1").unwrap();
        tx.stage_table(
            "t".to_owned(),
            vec![(b"k001".to_vec(), Some(b"v2".to_vec()))],
        )
        .unwrap();
        assert_eq!(tx.get("t", b"k001").unwrap(), Some(b"v2".to_vec()));

        // Rollback to inner `sp1` restores v1, keeping outer `sp1` changes intact.
        tx.rollback_to_savepoint("sp1").unwrap();
        assert_eq!(tx.get("t", b"k001").unwrap(), Some(b"v1".to_vec()));
        assert_eq!(tx.get("t", b"k999").unwrap(), Some(b"new".to_vec()));

        // Release inner `sp1` pops it, exposing outer `sp1`!
        tx.release_savepoint("sp1").unwrap();
        assert_eq!(tx.savepoint_depth(), 1);

        // Rollback to outer `sp1` restores pre-savepoint `flat` values and drops `k999`!
        tx.rollback_to_savepoint("sp1").unwrap();
        assert_eq!(tx.get("t", b"k001").unwrap(), Some(b"v0".to_vec()));
        assert_eq!(tx.get("t", b"k002").unwrap(), Some(b"v0".to_vec()));
        assert_eq!(tx.get("t", b"k999").unwrap(), None);
        assert_eq!(tx.undo_log_len(), 0);

        // Reuse `sp1` (it stays active after rollback), then release -> frees undo log.
        tx.stage_table(
            "t".to_owned(),
            vec![(b"k001".to_vec(), Some(b"final".to_vec()))],
        )
        .unwrap();
        assert_eq!(tx.undo_log_len(), 1);
        tx.release_savepoint("sp1").unwrap();
        assert_eq!(tx.savepoint_depth(), 0);
        assert_eq!(tx.undo_log_len(), 0);
        assert_eq!(tx.get("t", b"k001").unwrap(), Some(b"final".to_vec()));
        assert!(tx.release_savepoint("sp1").is_err());
    }

    #[test]
    fn flat_batch_savepoint_undo_keeps_flat_compact_and_restores_exact_state() {
        let store = PackedStorage::in_memory().unwrap();
        let mut tx = store.begin_transaction().unwrap();
        tx.track_write_reads = false;

        // 1. First flat batch staged while an internal savepoint is active takes ClearFlat
        //    (keeps `delta` empty and `undo_log_len() == 1` instead of per-key explosion).
        assert_eq!(tx.user_savepoint_depth(), 0);
        tx.savepoint_internal("sp_empty").unwrap();
        assert_eq!(tx.savepoint_depth(), 1);
        assert_eq!(tx.user_savepoint_depth(), 0);
        let mut batch1 = FlatChangeBatch::new();
        for i in 0u32..120 {
            batch1
                .push_put(format!("k{i:04}").as_bytes(), b"v1")
                .unwrap();
        }
        tx.stage_table_flat("t".to_owned(), batch1).unwrap();
        assert_eq!(tx.undo_log_len(), 1);
        assert!(tx.changes.get("t").unwrap().delta.is_empty());
        assert_eq!(tx.changes.get("t").unwrap().flat.len(), 120);

        tx.rollback_to_savepoint("sp_empty").unwrap();
        assert!(!tx.changes.contains_key("t"));
        assert_eq!(tx.get("t", b"k0000").unwrap(), None);
        tx.release_savepoint("sp_empty").unwrap();

        // 2. Stage an initial flat batch containing both puts and a delete tombstone.
        let mut init = FlatChangeBatch::new();
        for i in 0u32..100 {
            if i == 50 {
                init.push_delete(format!("k{i:04}").as_bytes()).unwrap();
            } else {
                init.push_put(format!("k{i:04}").as_bytes(), b"base")
                    .unwrap();
            }
        }
        tx.stage_table_flat("t".to_owned(), init).unwrap();

        // User savepoint + small delta override + large flat merge overlapping puts, tombstone, and new keys.
        tx.savepoint("u1").unwrap();
        assert_eq!(tx.user_savepoint_depth(), 1);
        tx.stage_table(
            "t".to_owned(),
            vec![(b"k0010".to_vec(), Some(b"delta1".to_vec()))],
        )
        .unwrap();

        tx.savepoint("u2").unwrap();
        assert_eq!(tx.user_savepoint_depth(), 2);
        let mut batch2 = FlatChangeBatch::new();
        for i in 40u32..140 {
            if i == 45 {
                batch2.push_delete(format!("k{i:04}").as_bytes()).unwrap();
            } else {
                batch2
                    .push_put(format!("k{i:04}").as_bytes(), b"merged")
                    .unwrap();
            }
        }
        tx.stage_table_flat("t".to_owned(), batch2).unwrap();
        assert!(tx.changes.get("t").unwrap().delta.is_empty());
        assert_eq!(tx.get("t", b"k0010").unwrap(), Some(b"delta1".to_vec()));
        assert_eq!(tx.get("t", b"k0045").unwrap(), None);
        assert_eq!(tx.get("t", b"k0050").unwrap(), Some(b"merged".to_vec()));
        assert_eq!(tx.get("t", b"k0130").unwrap(), Some(b"merged".to_vec()));

        // Rollback to inner u2 restores u1's delta and pre-u2 flat (including delete tombstone at k0050).
        tx.rollback_to_savepoint("u2").unwrap();
        assert_eq!(tx.get("t", b"k0010").unwrap(), Some(b"delta1".to_vec()));
        assert_eq!(tx.get("t", b"k0045").unwrap(), Some(b"base".to_vec()));
        assert_eq!(tx.changes.get("t").unwrap().get(b"k0050"), Some(None));
        assert_eq!(tx.get("t", b"k0130").unwrap(), None);

        // Rollback to outer u1 restores original base flat with empty delta.
        tx.rollback_to_savepoint("u1").unwrap();
        assert_eq!(tx.user_savepoint_depth(), 1);
        assert_eq!(tx.get("t", b"k0010").unwrap(), Some(b"base".to_vec()));
        assert_eq!(tx.changes.get("t").unwrap().get(b"k0050"), Some(None));
        assert!(tx.changes.get("t").unwrap().delta.is_empty());

        tx.release_savepoint("u1").unwrap();
        assert_eq!(tx.user_savepoint_depth(), 0);
        assert_eq!(tx.savepoint_depth(), 0);
    }
}

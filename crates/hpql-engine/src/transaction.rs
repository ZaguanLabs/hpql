//! Session-owned transactions. A dropped transaction discards its private
//! writes and releases its locks even on cancellation or connection loss.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use hpql_core::HpqlError;
use hpql_storage::Transaction;
use hpql_storage::vector::FlatVectorIndex;

use crate::catalog::Catalog;
use crate::locks::RowLockManager;

#[derive(Debug)]
pub(crate) struct Locks {
    pub manager: Arc<RowLockManager>,
    owner: u64,
    acquired: AtomicBool,
}

impl Locks {
    pub(crate) fn new(manager: Arc<RowLockManager>) -> Arc<Self> {
        static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);
        Arc::new(Self {
            manager,
            owner: NEXT_OWNER.fetch_add(1, Ordering::Relaxed),
            acquired: AtomicBool::new(false),
        })
    }

    pub(crate) fn lock(&self, db: &str, table: &str, pk: &[u8]) -> Result<(), HpqlError> {
        self.manager.lock_row(self.owner, db, table, pk)?;
        self.acquired.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn lock_batch(
        &self,
        db: &str,
        table: &str,
        pks: &[Vec<u8>],
    ) -> Result<(), HpqlError> {
        if pks.is_empty() {
            return Ok(());
        }
        self.manager.lock_rows_batch(self.owner, db, table, pks)?;
        self.acquired.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn lock_flat(
        &self,
        db: &str,
        table: &str,
        batch: &hpql_storage::FlatChangeBatch,
    ) -> Result<(), HpqlError> {
        if batch.is_empty() {
            return Ok(());
        }
        self.manager.lock_rows_flat(self.owner, db, table, batch)?;
        self.acquired.store(true, Ordering::Relaxed);
        Ok(())
    }
}

impl Drop for Locks {
    fn drop(&mut self) {
        if self.acquired.load(Ordering::Relaxed) {
            self.manager.release_all(self.owner);
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ProjectedVector {
    pub coordinates: Vec<f32>,
    pub projection: hpql_storage::vector::Projection,
}
pub(crate) type VectorChanges =
    BTreeMap<(String, String, String, Vec<u8>), Option<ProjectedVector>>;

/// Hard cap on per-transaction staged live events before collapsing additional changes
/// into per-table [`crate::exec::live::LiveMessage::ResnapshotRequired`] overflow counts.
pub(crate) const MAX_PENDING_LIVE_EVENTS: usize = 4_096;
/// Hard cap on estimated staged live-event heap bytes per transaction (4 MiB).
const MAX_PENDING_LIVE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct EngineSavepoint {
    pub name: String,
    pub vectors: VectorChanges,
    pub untracked: std::collections::BTreeSet<String>,
    pub ordinals: BTreeMap<String, u64>,
    pub sequence_advances: BTreeMap<(String, String), i64>,
    pub tx_sequences: BTreeMap<(String, String), i64>,
    pub pending_catalog: Option<Catalog>,
    pub pending_created_tables: std::collections::BTreeSet<(String, String)>,
    pub pending_vector_defs: BTreeMap<(String, String, String), Option<Arc<FlatVectorIndex>>>,
    pub live_events_len: usize,
    pub live_events_bytes: usize,
    pub live_overflow: BTreeMap<(String, String), u64>,
}

#[derive(Debug)]
pub(crate) struct ActiveTx {
    pub data: Transaction,
    pub locks: Arc<Locks>,
    pub generation: u64,
    pub vectors: VectorChanges,
    pub untracked: std::collections::BTreeSet<String>,
    pub ordinals: BTreeMap<String, u64>,
    pub pinned: crate::exec::vector::Pinned,
    /// Deferred explicit-PK `AUTO_INCREMENT` high-water marks, applied only after commit succeeds.
    pub sequence_advances: BTreeMap<(String, String), i64>,
    /// Transaction-scoped `SQLite` `AUTOINCREMENT` sequence watermarks rolled back cleanly on
    /// `ROLLBACK` / `ROLLBACK TO SAVEPOINT` and folded into the durable sequence on commit.
    pub tx_sequences: BTreeMap<(String, String), i64>,
    /// Transaction-local staged catalog when DDL runs inside an explicit transaction.
    pub pending_catalog: Option<Catalog>,
    /// Tables created (or dropped and recreated) inside this transaction whose sequences live in
    /// `pending_catalog` until commit.
    pub pending_created_tables: std::collections::BTreeSet<(String, String)>,
    /// Deferred vector index additions (`Some`) or removals (`None`) from transactional DDL.
    pub pending_vector_defs: BTreeMap<(String, String, String), Option<Arc<FlatVectorIndex>>>,
    pub live_hub: crate::exec::live::LiveHub,
    pub any_change_tracked: Arc<AtomicBool>,
    pub live_events: Vec<crate::exec::live::PendingLiveEvent>,
    pub live_events_bytes: usize,
    pub live_overflow: BTreeMap<(String, String), u64>,
    pub savepoints: Vec<EngineSavepoint>,
    pub budget: Option<hpql_core::budget::Budget>,
    pub failed: bool,
    pub first_statement: bool,
}

impl ActiveTx {
    pub(crate) fn new(
        data: Transaction,
        locks: Arc<Locks>,
        generation: u64,
        pinned: crate::exec::vector::Pinned,
        live_hub: crate::exec::live::LiveHub,
        any_change_tracked: Arc<AtomicBool>,
    ) -> Self {
        Self {
            data,
            pinned,
            locks,
            generation,
            vectors: VectorChanges::new(),
            untracked: std::collections::BTreeSet::new(),
            ordinals: BTreeMap::new(),
            sequence_advances: BTreeMap::new(),
            tx_sequences: BTreeMap::new(),
            pending_catalog: None,
            pending_created_tables: std::collections::BTreeSet::new(),
            pending_vector_defs: BTreeMap::new(),
            live_hub,
            any_change_tracked,
            live_events: Vec::new(),
            live_events_bytes: 0,
            live_overflow: BTreeMap::new(),
            savepoints: Vec::new(),
            budget: None,
            failed: false,
            first_statement: true,
        }
    }

    /// Stages a live change-stream diff event when at least one subscriber watches `(db, tbl)`.
    /// Pays only a single acquire atomic check (~0.5 ns) when no subscribers are active, and
    /// bounds in-transaction memory by collapsing overflow changes into per-table resnapshot counts.
    pub(crate) fn record_live_change(
        &mut self,
        db: &str,
        tbl: &hpql_core::TableDef,
        old_row: Option<&crate::eval::RowMap>,
        new_row: Option<&crate::eval::RowMap>,
    ) {
        if !self.live_hub.has_subscribers_for(db, &tbl.name) {
            return;
        }
        let op = match (old_row, new_row) {
            (None, Some(_)) => crate::exec::live::LiveOp::Insert,
            (Some(_), Some(_)) => crate::exec::live::LiveOp::Update,
            (Some(_), None) => crate::exec::live::LiveOp::Delete,
            (None, None) => return,
        };
        let already_overflowed = self
            .live_overflow
            .keys()
            .any(|(d, t)| d == db && t == &tbl.name);
        if already_overflowed
            || self.live_events.len() >= MAX_PENDING_LIVE_EVENTS
            || self.live_events_bytes >= MAX_PENDING_LIVE_BYTES
        {
            let entry = self
                .live_overflow
                .entry((db.to_owned(), tbl.name.clone()))
                .or_insert(0);
            *entry = entry.saturating_add(1);
            return;
        }
        let diff = crate::exec::live::compute_row_diff(old_row, new_row);
        if op == crate::exec::live::LiveOp::Update && diff.is_empty() {
            return;
        }
        let source = new_row.or(old_row);
        let pk_cols: Vec<&str> = tbl
            .columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.as_str())
            .collect();
        let pk = if pk_cols.len() == 1 {
            source
                .and_then(|r| r.get(pk_cols[0]))
                .cloned()
                .unwrap_or(hpql_core::Value::Null)
        } else {
            let parts: Vec<String> = pk_cols
                .iter()
                .map(|c| {
                    source
                        .and_then(|r| r.get(*c))
                        .map_or_else(|| "NULL".to_owned(), |v| format!("{v:?}"))
                })
                .collect();
            hpql_core::Value::Str(parts.join("|"))
        };
        let est_bytes = estimate_live_event_bytes(db, &tbl.name, &pk, &diff);
        if self.live_events_bytes.saturating_add(est_bytes) > MAX_PENDING_LIVE_BYTES
            && !self.live_events.is_empty()
        {
            let entry = self
                .live_overflow
                .entry((db.to_owned(), tbl.name.clone()))
                .or_insert(0);
            *entry = entry.saturating_add(1);
            return;
        }
        self.live_events_bytes = self.live_events_bytes.saturating_add(est_bytes);
        self.live_events.push(crate::exec::live::PendingLiveEvent {
            database: db.to_owned(),
            table: tbl.name.clone(),
            op,
            pk,
            diff,
        });
    }

    pub(crate) fn lock(&self, db: &str, table: &str, pk: &[u8]) -> Result<(), HpqlError> {
        self.locks.lock(db, table, pk)
    }

    pub(crate) fn lock_batch(
        &self,
        db: &str,
        table: &str,
        pks: &[Vec<u8>],
    ) -> Result<(), HpqlError> {
        self.locks.lock_batch(db, table, pks)
    }

    pub(crate) fn lock_flat(
        &self,
        db: &str,
        table: &str,
        batch: &hpql_storage::FlatChangeBatch,
    ) -> Result<(), HpqlError> {
        self.locks.lock_flat(db, table, batch)
    }
}

fn estimate_value_bytes(val: &hpql_core::Value) -> usize {
    match val {
        hpql_core::Value::Str(s) | hpql_core::Value::Json(s) => 24 + s.len(),
        hpql_core::Value::Bytes(b) => 24 + b.len(),
        hpql_core::Value::VecF32(v) => 24 + v.len().saturating_mul(4),
        _ => 24,
    }
}

fn estimate_live_event_bytes(
    db: &str,
    table: &str,
    pk: &hpql_core::Value,
    diff: &[crate::exec::live::FieldDiff],
) -> usize {
    let mut total = 96usize
        .saturating_add(db.len())
        .saturating_add(table.len())
        .saturating_add(estimate_value_bytes(pk));
    for f in diff {
        total = total.saturating_add(48).saturating_add(f.column.len());
        if let Some(old) = &f.old {
            total = total.saturating_add(estimate_value_bytes(old));
        }
        if let Some(new) = &f.new {
            total = total.saturating_add(estimate_value_bytes(new));
        }
    }
    total
}

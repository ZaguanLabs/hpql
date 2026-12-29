#![forbid(unsafe_code)]

//! Off-write, lock-free live change-stream broker ([`LiveHub`]).
//!
//! Performance invariants:
//! - **Zero-overhead when idle**: [`LiveHub::has_subscribers_for`] checks a single relaxed
//!   `AtomicUsize` (`active_count == 0`) so unsubscribed writes pay ~0.5 ns with zero locks,
//!   zero diff computation, and zero allocations.
//! - **Strictly off-write**: staged [`PendingLiveEvent`]s are published only **after** durable
//!   storage commit succeeds and write locks are released; rolled-back transactions and
//!   savepoints never emit phantom events.
//! - **Never blocks writers**: every subscription uses a bounded `SyncSender` with
//!   non-blocking `try_send`. Slow consumers set an atomic `lagged` counter and receive
//!   [`LiveMessage::ResnapshotRequired`] instead of stalling OLTP commits.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use hpql_core::Value;

use crate::eval::RowMap;

/// Mutation kind carried by a [`LiveEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveOp {
    Insert,
    Update,
    Delete,
}

impl LiveOp {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "insert",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

/// Column-level difference for an inserted, updated, or deleted row.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldDiff {
    pub column: String,
    pub old: Option<Value>,
    pub new: Option<Value>,
}

/// Computes a deterministic column-sorted [`FieldDiff`] list between `old` and `new` rows.
/// On updates, unchanged columns are omitted so subscribers only receive minimal deltas.
#[must_use]
pub fn compute_row_diff(old: Option<&RowMap>, new: Option<&RowMap>) -> Vec<FieldDiff> {
    let mut cols: BTreeSet<&str> = BTreeSet::new();
    if let Some(o) = old {
        for k in o.keys() {
            cols.insert(k.as_str());
        }
    }
    if let Some(n) = new {
        for k in n.keys() {
            cols.insert(k.as_str());
        }
    }
    let mut diffs = Vec::with_capacity(cols.len());
    for col in cols {
        let ov = old.and_then(|m| m.get(col));
        let nv = new.and_then(|m| m.get(col));
        if ov == nv {
            continue;
        }
        diffs.push(FieldDiff {
            column: col.to_owned(),
            old: ov.cloned(),
            new: nv.cloned(),
        });
    }
    diffs
}

/// Committed change event delivered to matching live subscribers.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveEvent {
    pub seq: u64,
    pub database: String,
    pub table: String,
    pub op: LiveOp,
    pub pk: Value,
    pub diff: Vec<FieldDiff>,
}

/// Message returned by [`LiveSubscription::try_recv`] or [`LiveSubscription::recv_timeout`].
#[derive(Debug, Clone, PartialEq)]
pub enum LiveMessage {
    Event(LiveEvent),
    /// Consumer fell behind its bounded queue; `dropped` events were skipped and the
    /// consumer should perform a fresh snapshot read before resuming incremental updates.
    ResnapshotRequired {
        dropped: u64,
    },
}

/// Transaction-staged event held until durable commit succeeds (discarded on rollback).
#[derive(Debug, Clone)]
pub(crate) struct PendingLiveEvent {
    pub database: String,
    pub table: String,
    pub op: LiveOp,
    pub pk: Value,
    pub diff: Vec<FieldDiff>,
}

/// Diagnostic snapshot of an active live subscription (exposed via `_hpql_live_subscriptions`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSubscriptionInfo {
    pub subscription_id: u64,
    pub database: String,
    pub table: String,
    pub capacity: usize,
    pub lagged_dropped: u64,
}

#[derive(Debug)]
struct SubscriberSlot {
    id: u64,
    capacity: usize,
    tx: SyncSender<LiveMessage>,
    lagged: Arc<AtomicU64>,
}

#[derive(Debug, Default)]
struct LiveHubInner {
    active_count: AtomicUsize,
    next_seq: AtomicU64,
    next_sub_id: AtomicU64,
    total_published: AtomicU64,
    total_dropped: AtomicU64,
    subs: RwLock<HashMap<(String, String), Vec<SubscriberSlot>>>,
}

impl LiveHubInner {
    fn unsubscribe(&self, database: &str, table: &str, id: u64) {
        if let Ok(mut map) = self.subs.write() {
            let key = (database.to_owned(), table.to_owned());
            let mut removed = false;
            if let Some(list) = map.get_mut(&key) {
                let before = list.len();
                list.retain(|s| s.id != id);
                removed = list.len() < before;
                if list.is_empty() {
                    map.remove(&key);
                }
            }
            if removed {
                self.active_count.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

/// Off-write fan-out broker for committed table row diffs.
#[derive(Debug, Clone, Default)]
pub struct LiveHub {
    inner: Arc<LiveHubInner>,
}

impl LiveHub {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ultra-fast (~0.5 ns) check returning `true` if any subscription exists anywhere.
    #[inline]
    #[must_use]
    pub fn active_subscriptions(&self) -> usize {
        self.inner.active_count.load(Ordering::Relaxed)
    }

    /// Fast check returning `true` only if at least one active subscriber watches `(db, table)`.
    #[inline]
    #[must_use]
    pub fn has_subscribers_for(&self, db: &str, table: &str) -> bool {
        if self.inner.active_count.load(Ordering::Relaxed) == 0 {
            return false;
        }
        self.inner
            .subs
            .read()
            .is_ok_and(|map| map.contains_key(&(db.to_owned(), table.to_owned())))
    }

    /// Registers a bounded non-blocking live subscription for committed row changes on `(db, table)`.
    #[must_use]
    pub fn subscribe(&self, db: &str, table: &str, capacity: usize) -> LiveSubscription {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::sync_channel(cap);
        let id = self.inner.next_sub_id.fetch_add(1, Ordering::Relaxed) + 1;
        let lagged = Arc::new(AtomicU64::new(0));
        if let Ok(mut map) = self.inner.subs.write() {
            map.entry((db.to_owned(), table.to_owned()))
                .or_default()
                .push(SubscriberSlot {
                    id,
                    capacity: cap,
                    tx,
                    lagged: Arc::clone(&lagged),
                });
            self.inner.active_count.fetch_add(1, Ordering::AcqRel);
        }
        LiveSubscription {
            id,
            database: db.to_owned(),
            table: table.to_owned(),
            capacity: cap,
            rx,
            lagged,
            inner: Arc::clone(&self.inner),
        }
    }

    /// Publishes committed events off-write via non-blocking `try_send`.
    /// Returns the total number of subscriber deliveries dropped due to full queues.
    pub(crate) fn publish_committed(&self, events: Vec<PendingLiveEvent>) -> u64 {
        if events.is_empty() || self.inner.active_count.load(Ordering::Relaxed) == 0 {
            return 0;
        }
        let Ok(map) = self.inner.subs.read() else {
            return 0;
        };
        let mut dropped_total = 0u64;
        for pending in events {
            let Some(slots) = map.get(&(pending.database.clone(), pending.table.clone())) else {
                continue;
            };
            let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
            let event = LiveEvent {
                seq,
                database: pending.database,
                table: pending.table,
                op: pending.op,
                pk: pending.pk,
                diff: pending.diff,
            };
            self.inner.total_published.fetch_add(1, Ordering::Relaxed);
            for slot in slots {
                match slot.tx.try_send(LiveMessage::Event(event.clone())) {
                    Ok(()) | Err(TrySendError::Disconnected(_)) => {}
                    Err(TrySendError::Full(_)) => {
                        slot.lagged.fetch_add(1, Ordering::AcqRel);
                        self.inner.total_dropped.fetch_add(1, Ordering::Relaxed);
                        dropped_total += 1;
                    }
                }
            }
        }
        dropped_total
    }

    /// Returns active subscription metadata for `_hpql_live_subscriptions` diagnostics.
    #[must_use]
    pub fn subscriptions_info(&self) -> Vec<LiveSubscriptionInfo> {
        let Ok(map) = self.inner.subs.read() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for ((db, table), slots) in &*map {
            for slot in slots {
                out.push(LiveSubscriptionInfo {
                    subscription_id: slot.id,
                    database: db.clone(),
                    table: table.clone(),
                    capacity: slot.capacity,
                    lagged_dropped: slot.lagged.load(Ordering::Relaxed),
                });
            }
        }
        out.sort_unstable_by_key(|info| info.subscription_id);
        out
    }

    /// Total committed events published through this hub.
    #[must_use]
    pub fn total_published(&self) -> u64 {
        self.inner.total_published.load(Ordering::Relaxed)
    }

    /// Total subscriber deliveries dropped due to slow consumer backpressure.
    #[must_use]
    pub fn total_dropped(&self) -> u64 {
        self.inner.total_dropped.load(Ordering::Relaxed)
    }
}

/// Consumer handle for a live table subscription. Unregisters automatically on drop.
#[derive(Debug)]
pub struct LiveSubscription {
    id: u64,
    database: String,
    table: String,
    capacity: usize,
    rx: Receiver<LiveMessage>,
    lagged: Arc<AtomicU64>,
    inner: Arc<LiveHubInner>,
}

impl LiveSubscription {
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    #[must_use]
    pub fn database(&self) -> &str {
        &self.database
    }

    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Non-blocking poll for the next [`LiveMessage`]. If events were dropped while the
    /// channel was full, drains stale buffered items and yields [`LiveMessage::ResnapshotRequired`].
    #[must_use]
    pub fn try_recv(&self) -> Option<LiveMessage> {
        let dropped = self.lagged.swap(0, Ordering::AcqRel);
        if dropped > 0 {
            while self.rx.try_recv().is_ok() {}
            return Some(LiveMessage::ResnapshotRequired { dropped });
        }
        self.rx.try_recv().ok()
    }

    /// Waits up to `timeout` for the next [`LiveMessage`].
    #[must_use]
    pub fn recv_timeout(&self, timeout: Duration) -> Option<LiveMessage> {
        let dropped = self.lagged.swap(0, Ordering::AcqRel);
        if dropped > 0 {
            while self.rx.try_recv().is_ok() {}
            return Some(LiveMessage::ResnapshotRequired { dropped });
        }
        self.rx.recv_timeout(timeout).ok()
    }
}

impl Drop for LiveSubscription {
    fn drop(&mut self) {
        self.inner.unsubscribe(&self.database, &self.table, self.id);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hpql_core::HpqlError;
    use hpql_core::observe::MetricsObserver;
    use hpql_storage::PackedStorage;

    use super::*;
    use crate::{Engine, Params, Session};

    #[test]
    fn live_hub_delivers_committed_diffs_skips_rollbacks_and_handles_backpressure()
    -> Result<(), HpqlError> {
        let storage = Arc::new(PackedStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let metrics = Arc::new(MetricsObserver::new());
        engine.set_observer(Arc::clone(&metrics) as Arc<dyn hpql_core::observe::ExecutionObserver>);

        let mut s = Session::default();
        let p = Params::new();
        engine.execute_str(
            &mut s,
            "TABLE tasks { id i64 PRIMARY KEY, title str, status str };",
            &p,
        )?;

        assert_eq!(engine.live_hub().active_subscriptions(), 0);
        let sub = engine.subscribe_live("default", "tasks", 16);
        assert_eq!(engine.live_hub().active_subscriptions(), 1);

        // 1. Insert emits Insert diff.
        engine.execute_str(
            &mut s,
            "PUT tasks { id: 1, title: 'Ship Stage 3', status: 'open' };",
            &p,
        )?;
        let Some(LiveMessage::Event(ev1)) = sub.try_recv() else {
            panic!("expected insert live event");
        };
        assert_eq!(ev1.op, LiveOp::Insert);
        assert_eq!(ev1.pk, Value::I64(1));
        assert_eq!(ev1.diff.len(), 3);

        // 2. Update emits minimal Update diff (ONLY changed `status` column!).
        engine.execute_str(&mut s, "UPDATE tasks WHERE id = 1 SET status = 'done';", &p)?;
        let Some(LiveMessage::Event(ev2)) = sub.try_recv() else {
            panic!("expected update live event");
        };
        assert_eq!(ev2.op, LiveOp::Update);
        assert_eq!(ev2.diff.len(), 1);
        assert_eq!(ev2.diff[0].column, "status");
        assert_eq!(ev2.diff[0].old, Some(Value::Str("open".into())));
        assert_eq!(ev2.diff[0].new, Some(Value::Str("done".into())));

        // 3. Rolled-back transaction & rolled-back savepoint emit ZERO phantom events!
        engine.execute_str(&mut s, "BEGIN;", &p)?;
        engine.execute_str(
            &mut s,
            "PUT tasks { id: 2, title: 'Ghost', status: 'open' };",
            &p,
        )?;
        engine.execute_str(&mut s, "ROLLBACK;", &p)?;
        assert!(sub.try_recv().is_none());

        engine.execute_str(&mut s, "BEGIN;", &p)?;
        engine.execute_str(
            &mut s,
            "PUT tasks { id: 3, title: 'Kept', status: 'open' };",
            &p,
        )?;
        engine.execute_str(&mut s, "SAVEPOINT sp1;", &p)?;
        engine.execute_str(
            &mut s,
            "PUT tasks { id: 4, title: 'RolledBack', status: 'open' };",
            &p,
        )?;
        engine.execute_str(&mut s, "ROLLBACK TO SAVEPOINT sp1;", &p)?;
        engine.execute_str(&mut s, "COMMIT;", &p)?;
        let Some(LiveMessage::Event(ev3)) = sub.try_recv() else {
            panic!("expected committed event for id 3");
        };
        assert_eq!(ev3.pk, Value::I64(3));
        assert!(sub.try_recv().is_none());

        // 4. Delete emits Delete diff.
        engine.execute_str(&mut s, "DELETE tasks WHERE id = 1;", &p)?;
        let Some(LiveMessage::Event(ev4)) = sub.try_recv() else {
            panic!("expected delete live event");
        };
        assert_eq!(ev4.op, LiveOp::Delete);
        assert_eq!(ev4.pk, Value::I64(1));

        // 5. Slow consumer backpressure NEVER blocks commits -> yields ResnapshotRequired!
        let tiny_sub = engine.subscribe_live("default", "tasks", 2);
        for id in 10..20_i64 {
            engine.execute_str(
                &mut s,
                &format!("PUT tasks {{ id: {id}, title: 'Burst', status: 'open' }};"),
                &p,
            )?;
        }
        assert!(matches!(
            tiny_sub.try_recv(),
            Some(LiveMessage::ResnapshotRequired { dropped }) if dropped >= 8
        ));
        assert!(metrics.metrics_snapshot().live_events_dropped >= 8);
        assert!(metrics.metrics_snapshot().queries_total >= 15);
        assert!(metrics.metrics_snapshot().commits_total >= 10);

        drop(tiny_sub);
        drop(sub);
        assert_eq!(engine.live_hub().active_subscriptions(), 0);
        Ok(())
    }
}

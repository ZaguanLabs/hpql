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

use std::cmp::Ordering as CmpOrdering;
use std::collections::HashMap;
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
    match (old, new) {
        (None, None) => Vec::new(),
        (Some(o), None) => o
            .iter()
            .map(|(k, v)| FieldDiff {
                column: k.clone(),
                old: Some(v.clone()),
                new: None,
            })
            .collect(),
        (None, Some(n)) => n
            .iter()
            .map(|(k, v)| FieldDiff {
                column: k.clone(),
                old: None,
                new: Some(v.clone()),
            })
            .collect(),
        (Some(o), Some(n)) => {
            let mut diffs = Vec::with_capacity(o.len().max(n.len()));
            let mut oi = o.iter().peekable();
            let mut ni = n.iter().peekable();
            loop {
                match (oi.peek(), ni.peek()) {
                    (Some(&(ok, ov)), Some(&(nk, nv))) => match ok.cmp(nk) {
                        CmpOrdering::Less => {
                            diffs.push(FieldDiff {
                                column: ok.clone(),
                                old: Some(ov.clone()),
                                new: None,
                            });
                            oi.next();
                        }
                        CmpOrdering::Greater => {
                            diffs.push(FieldDiff {
                                column: nk.clone(),
                                old: None,
                                new: Some(nv.clone()),
                            });
                            ni.next();
                        }
                        CmpOrdering::Equal => {
                            if ov != nv {
                                diffs.push(FieldDiff {
                                    column: ok.clone(),
                                    old: Some(ov.clone()),
                                    new: Some(nv.clone()),
                                });
                            }
                            oi.next();
                            ni.next();
                        }
                    },
                    (Some(&(ok, ov)), None) => {
                        diffs.push(FieldDiff {
                            column: ok.clone(),
                            old: Some(ov.clone()),
                            new: None,
                        });
                        oi.next();
                    }
                    (None, Some(&(nk, nv))) => {
                        diffs.push(FieldDiff {
                            column: nk.clone(),
                            old: None,
                            new: Some(nv.clone()),
                        });
                        ni.next();
                    }
                    (None, None) => break,
                }
            }
            diffs
        }
    }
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

const MAX_SUBSCRIBER_CAPACITY: usize = 65_536;

#[derive(Debug)]
struct SubscriberSlot {
    id: u64,
    capacity: usize,
    tx: SyncSender<LiveMessage>,
    lagged: Arc<AtomicU64>,
}

type TableSubscribers = HashMap<String, Vec<SubscriberSlot>>;

#[derive(Debug, Default)]
struct LiveHubInner {
    active_count: AtomicUsize,
    next_seq: AtomicU64,
    next_sub_id: AtomicU64,
    total_published: AtomicU64,
    total_dropped: AtomicU64,
    subs: RwLock<HashMap<String, TableSubscribers>>,
}

impl LiveHubInner {
    fn unsubscribe(&self, database: &str, table: &str, id: u64) {
        if let Ok(mut map) = self.subs.write() {
            let mut removed = false;
            if let Some(tables) = map.get_mut(database) {
                if let Some(list) = tables.get_mut(table) {
                    let before = list.len();
                    list.retain(|s| s.id != id);
                    removed = list.len() < before;
                    if list.is_empty() {
                        tables.remove(table);
                    }
                }
                if tables.is_empty() {
                    map.remove(database);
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
        self.inner.active_count.load(Ordering::Acquire)
    }

    /// Fast check returning `true` only if at least one active subscriber watches `(db, table)`.
    #[inline]
    #[must_use]
    pub fn has_subscribers_for(&self, db: &str, table: &str) -> bool {
        if self.inner.active_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.inner
            .subs
            .read()
            .is_ok_and(|map| map.get(db).is_some_and(|tables| tables.contains_key(table)))
    }

    /// Registers a bounded non-blocking live subscription for committed row changes on `(db, table)`.
    #[must_use]
    pub fn subscribe(&self, db: &str, table: &str, capacity: usize) -> LiveSubscription {
        let cap = capacity.clamp(1, MAX_SUBSCRIBER_CAPACITY);
        let (tx, rx) = mpsc::sync_channel(cap);
        let id = self.inner.next_sub_id.fetch_add(1, Ordering::Relaxed) + 1;
        let lagged = Arc::new(AtomicU64::new(0));
        if let Ok(mut map) = self.inner.subs.write() {
            map.entry(db.to_owned())
                .or_default()
                .entry(table.to_owned())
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
        if events.is_empty() || self.inner.active_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let Ok(map) = self.inner.subs.read() else {
            return 0;
        };
        let mut dropped_total = 0u64;
        for pending in events {
            let Some(slots) = map
                .get(&pending.database)
                .and_then(|tables| tables.get(&pending.table))
            else {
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
                // Once lagged, skip cloning and channel writes until the consumer drains and
                // resets `lagged`; this eliminates wasted clones and prevents consumer drain
                // livelocks under sustained bursty writes.
                if slot.lagged.load(Ordering::Acquire) > 0 {
                    slot.lagged.fetch_add(1, Ordering::AcqRel);
                    self.inner.total_dropped.fetch_add(1, Ordering::Relaxed);
                    dropped_total += 1;
                    continue;
                }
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

    /// Marks all active subscribers watching `(db, table)` as needing a fresh resnapshot
    /// after `skipped` committed row changes bypassed per-row staging (e.g. transaction
    /// staging cap or sorted bulk loads).
    pub(crate) fn signal_resnapshot(&self, db: &str, table: &str, skipped: u64) -> u64 {
        if skipped == 0 || self.inner.active_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let Ok(map) = self.inner.subs.read() else {
            return 0;
        };
        let Some(slots) = map.get(db).and_then(|tables| tables.get(table)) else {
            return 0;
        };
        let mut dropped_total = 0u64;
        for slot in slots {
            slot.lagged.fetch_add(skipped, Ordering::AcqRel);
            self.inner
                .total_dropped
                .fetch_add(skipped, Ordering::Relaxed);
            dropped_total = dropped_total.saturating_add(skipped);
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
        for (db, tables) in &*map {
            for (table, slots) in tables {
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

    fn drain_if_lagged(&self) -> Option<LiveMessage> {
        if self.lagged.load(Ordering::Acquire) == 0 {
            return None;
        }
        // Drain at most `self.capacity` stale buffered items while `lagged > 0` suppresses
        // producer refills, guaranteeing bounded O(capacity) completion even under continuous bursts.
        for _ in 0..self.capacity {
            if self.rx.try_recv().is_err() {
                break;
            }
        }
        let dropped = self.lagged.swap(0, Ordering::AcqRel);
        (dropped > 0).then_some(LiveMessage::ResnapshotRequired { dropped })
    }

    /// Non-blocking poll for the next [`LiveMessage`]. If events were dropped while the
    /// channel was full, drains stale buffered items and yields [`LiveMessage::ResnapshotRequired`].
    #[must_use]
    pub fn try_recv(&self) -> Option<LiveMessage> {
        if let Some(msg) = self.drain_if_lagged() {
            return Some(msg);
        }
        self.rx.try_recv().ok()
    }

    /// Waits up to `timeout` for the next [`LiveMessage`].
    #[must_use]
    pub fn recv_timeout(&self, timeout: Duration) -> Option<LiveMessage> {
        if let Some(msg) = self.drain_if_lagged() {
            return Some(msg);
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

    #[test]
    fn live_hub_try_recv_and_recv_timeout_never_livelock_under_continuous_bursts() {
        use std::sync::atomic::AtomicBool;
        use std::time::Instant;

        let hub = LiveHub::new();
        let sub = hub.subscribe("default", "burst", 2);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_p = Arc::clone(&stop);
        let hub_p = hub.clone();

        let producer = std::thread::spawn(move || {
            let mut n = 0i64;
            while !stop_p.load(Ordering::Relaxed) {
                n += 1;
                let _ = hub_p.publish_committed(vec![PendingLiveEvent {
                    database: "default".to_owned(),
                    table: "burst".to_owned(),
                    op: LiveOp::Insert,
                    pk: Value::I64(n),
                    diff: vec![FieldDiff {
                        column: "id".to_owned(),
                        old: None,
                        new: Some(Value::I64(n)),
                    }],
                }]);
            }
        });

        // Wait until the tiny queue overflows at least once.
        let wait_start = Instant::now();
        while hub.total_dropped() == 0 {
            assert!(
                wait_start.elapsed() < Duration::from_secs(2),
                "producer failed to saturate tiny subscription"
            );
            std::thread::yield_now();
        }

        // Under continuous producer bursts, both `try_recv` and `recv_timeout` MUST return
        // `ResnapshotRequired` in bounded O(capacity) time instead of spin-draining forever.
        let t0 = Instant::now();
        let mut saw_resnapshot = false;
        for _ in 0..8 {
            if matches!(sub.try_recv(), Some(LiveMessage::ResnapshotRequired { .. })) {
                saw_resnapshot = true;
                break;
            }
            if matches!(
                sub.recv_timeout(Duration::from_millis(20)),
                Some(LiveMessage::ResnapshotRequired { .. })
            ) {
                saw_resnapshot = true;
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        producer.join().expect("producer thread panicked");
        assert!(saw_resnapshot, "expected ResnapshotRequired under burst");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "try_recv/recv_timeout stalled for {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn live_hub_bounds_tx_staging_and_signals_resnapshot_on_overflow_and_bulk_load()
    -> Result<(), HpqlError> {
        let storage = Arc::new(PackedStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        let p = Params::new();
        engine.execute_str(
            &mut s,
            "TABLE items { id i64 PRIMARY KEY, body str };",
            &p,
        )?;
        let sub = engine.subscribe_live("default", "items", 16);

        // 1. Huge single transaction exceeding MAX_PENDING_LIVE_EVENTS stays memory-bounded
        //    and collapses overflow into ResnapshotRequired on commit.
        engine.execute_str(&mut s, "BEGIN;", &p)?;
        let total = crate::transaction::MAX_PENDING_LIVE_EVENTS + 64;
        for id in 0..total {
            engine.execute_str(
                &mut s,
                &format!("PUT items {{ id: {id}, body: 'x' }};"),
                &p,
            )?;
        }
        let staged_len = s.tx.as_ref().expect("active tx").live_events.len();
        assert!(
            staged_len <= crate::transaction::MAX_PENDING_LIVE_EVENTS,
            "live_events exceeded hard cap: {staged_len}"
        );
        engine.execute_str(&mut s, "COMMIT;", &p)?;
        assert!(matches!(
            sub.try_recv(),
            Some(LiveMessage::ResnapshotRequired { dropped }) if dropped >= 64
        ));

        // 2. Sorted bulk load also notifies live subscribers via ResnapshotRequired.
        let bulk_rows: Vec<Vec<Value>> = (100_000..100_020_i64)
            .map(|id| vec![Value::I64(id), Value::Str("bulk".into())])
            .collect();
        engine.bulk_load_sorted("default", vec![("items".to_owned(), bulk_rows)])?;
        assert!(matches!(
            sub.try_recv(),
            Some(LiveMessage::ResnapshotRequired { dropped }) if dropped >= 20
        ));
        Ok(())
    }

    #[test]
    fn custom_observer_can_reenter_engine_and_swap_observer_without_deadlock()
    -> Result<(), HpqlError> {
        use std::sync::Weak;
        use hpql_core::observe::{ExecutionObserver, NoopObserver, ObserverEvent};

        #[derive(Debug)]
        struct ReentrantObserver {
            engine: Weak<Engine>,
            commits_seen: AtomicU64,
        }

        impl ExecutionObserver for ReentrantObserver {
            fn record(&self, event: ObserverEvent) {
                if matches!(event, ObserverEvent::CommitCompleted { .. }) {
                    self.commits_seen.fetch_add(1, Ordering::Relaxed);
                    if let Some(eng) = self.engine.upgrade() {
                        // Previously deadlocked on `catalog.write()` (transactional DDL) and
                        // `observer.read()` -> `observer.write()` (`set_observer`).
                        let _ = eng.catalog_snapshot();
                        eng.set_observer(Arc::new(NoopObserver));
                    }
                }
            }
        }

        let storage = Arc::new(PackedStorage::in_memory()?);
        let engine = Arc::new(Engine::open(storage)?);
        let obs = Arc::new(ReentrantObserver {
            engine: Arc::downgrade(&engine),
            commits_seen: AtomicU64::new(0),
        });
        engine.set_observer(Arc::clone(&obs) as Arc<dyn ExecutionObserver>);

        let mut s = Session::default();
        let p = Params::new();
        // Vector-indexed table + transactional DDL exercises both `publish()` and
        // transactional DDL `commit()` observer boundaries.
        engine.execute_str(&mut s, "BEGIN;", &p)?;
        engine.execute_str(
            &mut s,
            "TABLE docs { id i64 PRIMARY KEY, vec vec<f32, 2>, VECTOR INDEX idx_v (vec) USING HNSW METRIC cosine };",
            &p,
        )?;
        engine.execute_str(&mut s, "PUT docs { id: 1, vec: [1.0, 0.0] };", &p)?;
        engine.execute_str(&mut s, "COMMIT;", &p)?;
        assert!(obs.commits_seen.load(Ordering::Relaxed) >= 1);
        assert!(engine.observer().is_noop());
        Ok(())
    }

    #[test]
    fn concurrent_vector_sequence_writes_and_bulk_load_never_deadlock() -> Result<(), HpqlError> {
        let storage = Arc::new(PackedStorage::in_memory()?);
        let engine = Arc::new(Engine::open(storage)?);
        let mut s = Session::default();
        let p = Params::new();
        engine.execute_str(
            &mut s,
            "TABLE vdocs { id i64 PRIMARY KEY AUTO_INCREMENT, vec vec<f32, 2>, VECTOR INDEX iv (vec) USING HNSW METRIC cosine };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "TABLE bdocs { id i64 PRIMARY KEY AUTO_INCREMENT, label str };",
            &p,
        )?;

        let e1 = Arc::clone(&engine);
        let e2 = Arc::clone(&engine);
        let t1 = std::thread::spawn(move || -> Result<(), HpqlError> {
            let mut s = Session::default();
            let p = Params::new();
            for i in 1..=150_i64 {
                // Explicit PK > current sequence ceiling exercises `commit_and_advance_sequences`
                // with non-empty `vector_ops` (`sequences` -> `publication.write()`).
                let id = i * 100;
                e1.execute_str(
                    &mut s,
                    &format!("PUT vdocs {{ id: {id}, vec: [1.0, 0.5] }};"),
                    &p,
                )?;
            }
            Ok(())
        });
        let t2 = std::thread::spawn(move || -> Result<(), HpqlError> {
            for batch in 1..=80_i64 {
                let base = batch * 1000;
                let rows = vec![
                    vec![Value::I64(base), Value::Str("a".into())],
                    vec![Value::I64(base + 1), Value::Str("b".into())],
                ];
                e2.bulk_load_sorted("default", vec![("bdocs".to_owned(), rows)])?;
            }
            Ok(())
        });

        t1.join().expect("vector writer thread panicked")?;
        t2.join().expect("bulk loader thread panicked")?;
        Ok(())
    }
}

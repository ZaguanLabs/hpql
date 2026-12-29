#![forbid(unsafe_code)]

//! Zero-overhead, low-cardinality execution observability primitives.
//!
//! All metric dimensions use compile-time enums ([`QueryPhase`], [`PlanKind`], [`SlowKind`])
//! — never tenant names, table names, SQL text, or row keys — eliminating cardinality
//! explosions and heap allocations on the hot path.
//!
//! When [`NoopObserver`] is installed (the default), [`ExecutionObserver::is_noop`] lets
//! callers short-circuit before taking timestamps (`Instant::now()`), paying zero syscalls.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Coarse lifecycle phase of an observed operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueryPhase {
    Parse,
    Plan,
    Execute,
    Commit,
    Spill,
    VectorSearch,
    Traverse,
}

/// Low-cardinality statement/plan family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanKind {
    Read,
    Write,
    Ddl,
    VectorSearch,
    FulltextSearch,
    Traverse,
    VirtualSystem,
    TransactionControl,
}

/// Slow/pressure condition category tracked by [`LatchingThreshold`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlowKind {
    Query,
    Commit,
    Spill,
    HnswBuild,
}

/// Low-cardinality structured event emitted by the engine to an [`ExecutionObserver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserverEvent {
    QueryCompleted {
        phase: QueryPhase,
        plan: PlanKind,
        elapsed_us: u64,
        rows: u64,
        ok: bool,
    },
    CommitCompleted {
        elapsed_us: u64,
        ok: bool,
    },
    SpillTriggered {
        runs: u64,
        bytes: u64,
    },
    LiveDropped {
        count: u64,
    },
    ThresholdTripped {
        kind: SlowKind,
        value: u64,
    },
}

/// Point-in-time snapshot of [`MetricsObserver`] counters (also queryable via `_hpql_metrics`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub queries_total: u64,
    pub queries_ok: u64,
    pub queries_err: u64,
    pub reads_total: u64,
    pub writes_total: u64,
    pub ddl_total: u64,
    pub virtual_reads_total: u64,
    pub query_elapsed_us_total: u64,
    pub rows_total: u64,
    pub commits_total: u64,
    pub commits_err: u64,
    pub commit_elapsed_us_total: u64,
    pub spills_total: u64,
    pub spill_bytes_total: u64,
    pub live_events_dropped: u64,
    pub slow_query_trips: u64,
    pub slow_query_latched: bool,
}

/// Pluggable execution observer receiving low-cardinality runtime events.
pub trait ExecutionObserver: Send + Sync + std::fmt::Debug {
    /// Returns `true` when this observer ignores all events, enabling zero-overhead
    /// short-circuiting before `Instant::now()` is even sampled.
    #[inline]
    fn is_noop(&self) -> bool {
        false
    }

    /// Records a single low-cardinality runtime event.
    fn record(&self, event: ObserverEvent);

    /// Returns a point-in-time metrics snapshot when supported by the observer.
    fn snapshot(&self) -> Option<MetricsSnapshot> {
        None
    }
}

/// Default zero-overhead observer that discards all events without sampling clocks.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopObserver;

impl ExecutionObserver for NoopObserver {
    #[inline]
    fn is_noop(&self) -> bool {
        true
    }

    #[inline]
    fn record(&self, _event: ObserverEvent) {}
}

/// State transition returned by [`LatchingThreshold::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThresholdEdge {
    /// No state transition occurred.
    None,
    /// Value crossed `>= high_watermark` while unlatched (alert once).
    Tripped,
    /// Value fell `<= low_watermark` while latched (recovered).
    Cleared,
}

/// Hysteresis threshold preventing alert/log storms when a metric oscillates near a limit.
#[derive(Debug)]
pub struct LatchingThreshold {
    high_watermark: u64,
    low_watermark: u64,
    tripped: AtomicBool,
}

impl LatchingThreshold {
    /// Creates a hysteresis threshold (`low_watermark` is clamped to `<= high_watermark`).
    #[must_use]
    pub fn new(high_watermark: u64, low_watermark: u64) -> Self {
        Self {
            high_watermark,
            low_watermark: low_watermark.min(high_watermark),
            tripped: AtomicBool::new(false),
        }
    }

    /// Observes a new sample and returns any latching edge transition.
    pub fn observe(&self, value: u64) -> ThresholdEdge {
        if !self.tripped.load(Ordering::Relaxed) {
            if value >= self.high_watermark
                && self
                    .tripped
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                return ThresholdEdge::Tripped;
            }
        } else if value <= self.low_watermark
            && self
                .tripped
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            return ThresholdEdge::Cleared;
        }
        ThresholdEdge::None
    }

    /// Returns `true` if the threshold is currently latched in the tripped state.
    #[inline]
    #[must_use]
    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::Acquire)
    }
}

/// Lock-free atomic counter observer suitable for production servers and `_hpql_metrics`.
#[derive(Debug)]
pub struct MetricsObserver {
    queries_total: AtomicU64,
    queries_ok: AtomicU64,
    queries_err: AtomicU64,
    reads_total: AtomicU64,
    writes_total: AtomicU64,
    ddl_total: AtomicU64,
    virtual_reads_total: AtomicU64,
    query_elapsed_us_total: AtomicU64,
    rows_total: AtomicU64,
    commits_total: AtomicU64,
    commits_err: AtomicU64,
    commit_elapsed_us_total: AtomicU64,
    spills_total: AtomicU64,
    spill_bytes_total: AtomicU64,
    live_events_dropped: AtomicU64,
    slow_query_trips: AtomicU64,
    slow_query_latch: LatchingThreshold,
}

impl Default for MetricsObserver {
    fn default() -> Self {
        // Default hysteresis: trip slow-query latch at >= 100ms, clear at <= 25ms.
        Self::with_slow_query_thresholds(100_000, 25_000)
    }
}

impl MetricsObserver {
    /// Creates a [`MetricsObserver`] with default counters and slow-query hysteresis (100ms / 25ms).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`MetricsObserver`] with custom slow-query hysteresis thresholds (in microseconds).
    #[must_use]
    pub fn with_slow_query_thresholds(high_us: u64, low_us: u64) -> Self {
        Self {
            queries_total: AtomicU64::new(0),
            queries_ok: AtomicU64::new(0),
            queries_err: AtomicU64::new(0),
            reads_total: AtomicU64::new(0),
            writes_total: AtomicU64::new(0),
            ddl_total: AtomicU64::new(0),
            virtual_reads_total: AtomicU64::new(0),
            query_elapsed_us_total: AtomicU64::new(0),
            rows_total: AtomicU64::new(0),
            commits_total: AtomicU64::new(0),
            commits_err: AtomicU64::new(0),
            commit_elapsed_us_total: AtomicU64::new(0),
            spills_total: AtomicU64::new(0),
            spill_bytes_total: AtomicU64::new(0),
            live_events_dropped: AtomicU64::new(0),
            slow_query_trips: AtomicU64::new(0),
            slow_query_latch: LatchingThreshold::new(high_us, low_us),
        }
    }

    /// Captures a point-in-time snapshot of all atomic counters.
    #[must_use]
    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            queries_total: self.queries_total.load(Ordering::Relaxed),
            queries_ok: self.queries_ok.load(Ordering::Relaxed),
            queries_err: self.queries_err.load(Ordering::Relaxed),
            reads_total: self.reads_total.load(Ordering::Relaxed),
            writes_total: self.writes_total.load(Ordering::Relaxed),
            ddl_total: self.ddl_total.load(Ordering::Relaxed),
            virtual_reads_total: self.virtual_reads_total.load(Ordering::Relaxed),
            query_elapsed_us_total: self.query_elapsed_us_total.load(Ordering::Relaxed),
            rows_total: self.rows_total.load(Ordering::Relaxed),
            commits_total: self.commits_total.load(Ordering::Relaxed),
            commits_err: self.commits_err.load(Ordering::Relaxed),
            commit_elapsed_us_total: self.commit_elapsed_us_total.load(Ordering::Relaxed),
            spills_total: self.spills_total.load(Ordering::Relaxed),
            spill_bytes_total: self.spill_bytes_total.load(Ordering::Relaxed),
            live_events_dropped: self.live_events_dropped.load(Ordering::Relaxed),
            slow_query_trips: self.slow_query_trips.load(Ordering::Relaxed),
            slow_query_latched: self.slow_query_latch.is_tripped(),
        }
    }

    /// Resets all atomic counters to zero (useful in benchmarks and test suites).
    pub fn reset(&self) {
        self.queries_total.store(0, Ordering::Relaxed);
        self.queries_ok.store(0, Ordering::Relaxed);
        self.queries_err.store(0, Ordering::Relaxed);
        self.reads_total.store(0, Ordering::Relaxed);
        self.writes_total.store(0, Ordering::Relaxed);
        self.ddl_total.store(0, Ordering::Relaxed);
        self.virtual_reads_total.store(0, Ordering::Relaxed);
        self.query_elapsed_us_total.store(0, Ordering::Relaxed);
        self.rows_total.store(0, Ordering::Relaxed);
        self.commits_total.store(0, Ordering::Relaxed);
        self.commits_err.store(0, Ordering::Relaxed);
        self.commit_elapsed_us_total.store(0, Ordering::Relaxed);
        self.spills_total.store(0, Ordering::Relaxed);
        self.spill_bytes_total.store(0, Ordering::Relaxed);
        self.live_events_dropped.store(0, Ordering::Relaxed);
        self.slow_query_trips.store(0, Ordering::Relaxed);
    }
}

impl ExecutionObserver for MetricsObserver {
    fn record(&self, event: ObserverEvent) {
        match event {
            ObserverEvent::QueryCompleted {
                plan,
                elapsed_us,
                rows,
                ok,
                ..
            } => {
                self.queries_total.fetch_add(1, Ordering::Relaxed);
                if ok {
                    self.queries_ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.queries_err.fetch_add(1, Ordering::Relaxed);
                }
                match plan {
                    PlanKind::Read
                    | PlanKind::VectorSearch
                    | PlanKind::FulltextSearch
                    | PlanKind::Traverse => {
                        self.reads_total.fetch_add(1, Ordering::Relaxed);
                    }
                    PlanKind::Write => {
                        self.writes_total.fetch_add(1, Ordering::Relaxed);
                    }
                    PlanKind::Ddl => {
                        self.ddl_total.fetch_add(1, Ordering::Relaxed);
                    }
                    PlanKind::VirtualSystem => {
                        self.virtual_reads_total.fetch_add(1, Ordering::Relaxed);
                    }
                    PlanKind::TransactionControl => {}
                }
                self.query_elapsed_us_total
                    .fetch_add(elapsed_us, Ordering::Relaxed);
                self.rows_total.fetch_add(rows, Ordering::Relaxed);
                if self.slow_query_latch.observe(elapsed_us) == ThresholdEdge::Tripped {
                    self.slow_query_trips.fetch_add(1, Ordering::Relaxed);
                }
            }
            ObserverEvent::CommitCompleted { elapsed_us, ok } => {
                self.commits_total.fetch_add(1, Ordering::Relaxed);
                if !ok {
                    self.commits_err.fetch_add(1, Ordering::Relaxed);
                }
                self.commit_elapsed_us_total
                    .fetch_add(elapsed_us, Ordering::Relaxed);
            }
            ObserverEvent::SpillTriggered { runs, bytes } => {
                self.spills_total.fetch_add(runs, Ordering::Relaxed);
                self.spill_bytes_total.fetch_add(bytes, Ordering::Relaxed);
            }
            ObserverEvent::LiveDropped { count } => {
                self.live_events_dropped.fetch_add(count, Ordering::Relaxed);
            }
            ObserverEvent::ThresholdTripped { .. } => {
                self.slow_query_trips.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> Option<MetricsSnapshot> {
        Some(self.metrics_snapshot())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latching_threshold_hysteresis_suppresses_oscillation_storms() {
        let latch = LatchingThreshold::new(100, 40);
        assert!(!latch.is_tripped());
        assert_eq!(latch.observe(50), ThresholdEdge::None);
        assert_eq!(latch.observe(99), ThresholdEdge::None);
        // Crossing high watermark trips ONCE.
        assert_eq!(latch.observe(100), ThresholdEdge::Tripped);
        assert!(latch.is_tripped());
        // Oscillating above low watermark does NOT re-trip or clear.
        assert_eq!(latch.observe(150), ThresholdEdge::None);
        assert_eq!(latch.observe(80), ThresholdEdge::None);
        assert_eq!(latch.observe(41), ThresholdEdge::None);
        assert!(latch.is_tripped());
        // Dropping to <= low watermark clears the latch.
        assert_eq!(latch.observe(40), ThresholdEdge::Cleared);
        assert!(!latch.is_tripped());
        // Now a subsequent spike trips once again.
        assert_eq!(latch.observe(120), ThresholdEdge::Tripped);
        assert!(latch.is_tripped());
    }

    #[test]
    fn noop_and_metrics_observers_track_events_cleanly() {
        let noop = NoopObserver;
        assert!(noop.is_noop());
        assert!(noop.snapshot().is_none());

        let metrics = MetricsObserver::with_slow_query_thresholds(1_000, 200);
        assert!(!metrics.is_noop());
        metrics.record(ObserverEvent::QueryCompleted {
            phase: QueryPhase::Execute,
            plan: PlanKind::Read,
            elapsed_us: 1_500,
            rows: 10,
            ok: true,
        });
        // Second slow query while latched does not double-trip!
        metrics.record(ObserverEvent::QueryCompleted {
            phase: QueryPhase::Execute,
            plan: PlanKind::Write,
            elapsed_us: 2_000,
            rows: 1,
            ok: false,
        });
        metrics.record(ObserverEvent::CommitCompleted {
            elapsed_us: 300,
            ok: true,
        });
        metrics.record(ObserverEvent::LiveDropped { count: 4 });

        let snap = metrics.metrics_snapshot();
        assert_eq!(snap.queries_total, 2);
        assert_eq!(snap.queries_ok, 1);
        assert_eq!(snap.queries_err, 1);
        assert_eq!(snap.reads_total, 1);
        assert_eq!(snap.writes_total, 1);
        assert_eq!(snap.rows_total, 11);
        assert_eq!(snap.commits_total, 1);
        assert_eq!(snap.live_events_dropped, 4);
        assert_eq!(snap.slow_query_trips, 1);
        assert!(snap.slow_query_latched);
    }
}

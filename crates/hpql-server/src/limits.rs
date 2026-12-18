//! One admission policy shared by all transports of a server.

use hpql_storage::DiskReserve;
use std::collections::HashMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::time::Instant as Clock;

use crate::metrics::Counters;
use hpql_wire::{ServerMetrics, listener::Connections};

use hpql_core::HpqlError;
use hpql_core::budget::QueryLimits;
use tokio::sync::{Semaphore, SemaphorePermit};

#[derive(Debug)]
pub struct ServerLimits {
    pub(crate) connections: Connections,
    network_connections: Option<Arc<Semaphore>>,
    per_ip: Arc<Mutex<HashMap<String, usize>>>,
    max_per_ip: usize,
    pub(crate) counters: Counters,
    pub(crate) slow_threshold: Duration,
    started: Instant,
    max_requests: usize,
    requests: Semaphore,
    transaction: Semaphore,
    pub(crate) idle: Duration,
    pub(crate) transaction_idle: Duration,
    max_transaction: Duration,
    transactions: Mutex<HashMap<u64, Clock>>,
    disk: Option<Arc<DiskReserve>>,
    pub(crate) queries: QueryLimits,
}

#[derive(Debug)]
pub(crate) struct NetworkConnectionPermit {
    _global: tokio::sync::OwnedSemaphorePermit,
    _network: Option<tokio::sync::OwnedSemaphorePermit>,
    per_ip: Arc<Mutex<HashMap<String, usize>>>,
    peer_ip: String,
}

impl Drop for NetworkConnectionPermit {
    fn drop(&mut self) {
        let mut counts = self
            .per_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = counts.get_mut(&self.peer_ip) {
            if *n <= 1 {
                counts.remove(&self.peer_ip);
            } else {
                *n -= 1;
            }
        }
    }
}

pub(crate) struct TransactionWatch<'a> {
    limits: &'a ServerLimits,
    id: u64,
    pub deadline: Clock,
}

impl Drop for TransactionWatch<'_> {
    fn drop(&mut self) {
        self.limits
            .transactions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl ServerLimits {
    pub fn new(connections: u16, requests: u16, idle: Duration, queries: QueryLimits) -> Self {
        let total = usize::from(connections);
        // When configured with >= 8 connections, reserve a dedicated slice for
        // local Unix-socket administration so remote TCP floods cannot lock out root.
        let network_connections = (total >= 8).then(|| {
            let unix_reserve = (total / 8).clamp(2, 16);
            Arc::new(Semaphore::new(total.saturating_sub(unix_reserve).max(1)))
        });
        let max_per_ip = (total / 4).max(16);
        Self {
            connections: Connections::new(connections),
            network_connections,
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip,
            counters: Counters::default(),
            started: Instant::now(),
            max_requests: requests.into(),
            slow_threshold: Duration::from_millis(250),
            requests: Semaphore::new(requests.into()),
            transaction: Semaphore::new(1),
            idle,
            transaction_idle: idle.min(Duration::from_secs(300)),
            max_transaction: Duration::from_secs(900),
            transactions: Mutex::default(),
            disk: None,
            queries,
        }
    }

    #[must_use]
    pub fn with_slow_query_ms(mut self, millis: u32) -> Self {
        self.slow_threshold = Duration::from_millis(millis.into());
        self
    }

    #[must_use]
    pub fn with_transaction_limits(mut self, idle_secs: u32, max_secs: u32) -> Self {
        self.transaction_idle = self.idle.min(Duration::from_secs(idle_secs.into()));
        self.max_transaction = Duration::from_secs(max_secs.into());
        self
    }

    #[must_use]
    pub fn with_disk_reserve(mut self, disk: Option<Arc<DiskReserve>>) -> Self {
        self.disk = disk;
        self
    }

    pub(crate) fn track_transaction(&self, id: u64) -> TransactionWatch<'_> {
        let start = Clock::now();
        self.transactions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, start);
        TransactionWatch {
            limits: self,
            id,
            deadline: start + self.max_transaction,
        }
    }

    pub(crate) fn connection(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.connections
            .admit()
            .map_err(|n| {
                if n.is_power_of_two() {
                    tracing::warn!(
                        rejected_connections = n,
                        max_connections = self.connections.capacity(),
                        "connection capacity reached"
                    );
                }
            })
            .ok()
    }

    /// Admits a remote TCP/TLS connection while preserving reserved Unix-socket
    /// capacity and enforcing a per-IP connection ceiling.
    pub(crate) fn network_connection(&self, peer_ip: &str) -> Option<NetworkConnectionPermit> {
        let network = if let Some(ref sem) = self.network_connections {
            match Arc::clone(sem).try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => return None,
            }
        } else {
            None
        };
        {
            let mut counts = self
                .per_ip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current = counts.get(peer_ip).copied().unwrap_or(0);
            if current >= self.max_per_ip {
                return None;
            }
            counts.insert(peer_ip.to_owned(), current + 1);
        }
        let Some(global) = self.connection() else {
            let mut counts = self
                .per_ip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(n) = counts.get_mut(peer_ip) {
                if *n <= 1 {
                    counts.remove(peer_ip);
                } else {
                    *n -= 1;
                }
            }
            return None;
        };
        Some(NetworkConnectionPermit {
            _global: global,
            _network: network,
            per_ip: Arc::clone(&self.per_ip),
            peer_ip: peer_ip.to_owned(),
        })
    }

    pub async fn drain(&self) {
        self.connections.drain().await;
    }

    pub fn metrics(&self) -> ServerMetrics {
        let c = &self.counters;
        let (active_transactions, oldest_transaction_secs) = {
            let txs = self
                .transactions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                txs.len(),
                txs.values().min().map_or(0, |t| t.elapsed().as_secs()),
            )
        };
        let disk = self.disk.as_deref();
        ServerMetrics {
            uptime_secs: self.started.elapsed().as_secs(),
            max_connections: self.connections.capacity(),
            active_connections: self.connections.active(),
            accepted_connections: self.connections.accepted(),
            rejected_connections: self.connections.rejected(),
            auth_failures: c.auth_failures.load(Relaxed),
            session_timeouts: c.session_timeouts.load(Relaxed),
            active_transactions,
            oldest_transaction_secs,
            transaction_timeouts: c.transaction_timeouts.load(Relaxed),
            max_transaction_secs: self.max_transaction.as_secs(),
            transaction_idle_secs: self.transaction_idle.as_secs(),
            min_free_disk_bytes: disk.map_or(0, DiskReserve::minimum),
            available_disk_bytes: disk.and_then(DiskReserve::available),
            disk_rejected_writes: disk.map_or(0, DiskReserve::rejected),
            max_concurrent_queries: self.max_requests,
            busy_slots: self.max_requests + 1
                - self.requests.available_permits()
                - self.transaction.available_permits(),
            admission_timeouts: c.admission_timeouts.load(Relaxed),
            statements: c.statements.load(Relaxed),
            statement_errors: c.statement_errors.load(Relaxed),
            resource_limit_errors: c.resource_limit_errors.load(Relaxed),
            transaction_conflicts: c.transaction_conflicts.load(Relaxed),
            slow_query_ms: u64::try_from(self.slow_threshold.as_millis()).unwrap_or(u64::MAX),
            slow_statements: c.slow_statements.load(Relaxed),
            suppressed_slow_logs: c.suppressed_slow_logs.load(Relaxed),
            response_write_errors: c.response_write_errors.load(Relaxed),
        }
    }

    pub(crate) fn shared() -> Arc<Self> {
        static DEFAULT: OnceLock<Arc<ServerLimits>> = OnceLock::new();
        Arc::clone(DEFAULT.get_or_init(|| {
            Arc::new(Self::new(
                256,
                16,
                Duration::from_secs(900),
                QueryLimits::new(256 << 20, 64 << 20, 10_000_000),
            ))
        }))
    }

    pub(crate) async fn admit(&self, small_transaction: bool) -> Option<SemaphorePermit<'_>> {
        if let Ok(permit) = self.requests.try_acquire() {
            return Some(permit);
        }
        // Leave a path for a lock owner when all workers are waiting for it.
        if small_transaction && let Ok(permit) = self.transaction.try_acquire() {
            return Some(permit);
        }
        tokio::time::timeout(Duration::from_secs(5), self.requests.acquire())
            .await
            .ok()?
            .ok()
    }
}

// Bound container expansion before serde allocates maps or vectors. The byte
// limit alone permits millions of tiny elements. Strings may contain arbitrary
// delimiters and escaped quotes, including in SQL and bulk data.
pub(crate) fn check_json(payload: &[u8]) -> Result<(), HpqlError> {
    const MAX_ITEMS: usize = 524_288;
    if payload.len() <= MAX_ITEMS {
        return Ok(());
    }
    let mut quoted = false;
    let mut escaped = false;
    let mut count = 0;
    for &byte in payload {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted && matches!(byte, b',' | b'{' | b'[') {
            count += 1;
            if count > MAX_ITEMS {
                return Err(HpqlError::ResourceLimit(
                    "request contains too many JSON items".into(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn capacity_and_reserved_transaction_slot_are_released() {
        let policy = ServerLimits::new(
            1,
            1,
            Duration::from_secs(30),
            QueryLimits::new(100, 100, 10),
        );
        let worker = policy.admit(false).await.unwrap();
        assert!(policy.admit(false).await.is_none());
        let control = policy.admit(true).await.unwrap();
        assert!(policy.admit(true).await.is_none());
        drop((worker, control));
        assert!(policy.admit(false).await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn watches_report_age_and_release_on_drop() {
        let limits = ServerLimits::new(
            4,
            2,
            Duration::from_secs(30),
            QueryLimits::new(100, 100, 10),
        )
        .with_transaction_limits(45, 70);
        let first = limits.track_transaction(1);
        tokio::time::advance(Duration::from_secs(10)).await;
        let second = limits.track_transaction(2);
        let metrics = limits.metrics();
        assert_eq!(metrics.transaction_idle_secs, 30);
        assert_eq!(metrics.max_transaction_secs, 70);
        assert_eq!(metrics.active_transactions, 2);
        assert_eq!(metrics.oldest_transaction_secs, 10);
        drop(first);
        assert_eq!(limits.metrics().oldest_transaction_secs, 0);
        drop(second);
        assert_eq!(limits.metrics().active_transactions, 0);
    }

    #[test]
    fn json_delimiters_inside_strings_do_not_count() {
        let commas = ",".repeat(524_289);
        assert!(check_json(commas.as_bytes()).is_err());
        let quoted = format!(r#"{{"statement":"\"{commas}"}}"#);
        check_json(quoted.as_bytes()).unwrap();
    }
}

//! Cooperative accounting for synchronous engine work. Statements share a pool.
//! A transaction carries its retained state forward between statements. No
//! thread-local scope crosses an await.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::HpqlError;

#[derive(Debug, Clone)]
pub struct QueryLimits {
    available: Arc<AtomicUsize>,
    bytes: usize,
    work: usize,
}

impl QueryLimits {
    pub fn new(pool_bytes: usize, bytes: usize, work: usize) -> Self {
        Self {
            available: Arc::new(AtomicUsize::new(pool_bytes)),
            bytes,
            work,
        }
    }

    pub fn start(&self) -> Budget {
        Budget {
            limits: self.clone(),
            reserved: 0,
            used: 0,
            retained: 0,
            work: 0,
            failure: None,
        }
    }
}

#[derive(Debug)]
pub struct Budget {
    limits: QueryLimits,
    reserved: usize,
    used: usize,
    retained: usize,
    work: usize,
    failure: Option<&'static str>,
}

impl Drop for Budget {
    fn drop(&mut self) {
        if self.reserved != 0 {
            self.limits
                .available
                .fetch_add(self.reserved, Ordering::Relaxed);
        }
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Budget>> = const { RefCell::new(None) };
}

/// Returns whether a query budget is currently active on this thread.
#[inline]
#[must_use]
pub fn is_active() -> bool {
    CURRENT.with(|c| c.borrow().is_some())
}

struct Scope(Option<Budget>);
impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.set(self.0.take());
    }
}

impl Budget {
    /// Returns ownership so a transaction keeps its reservations between calls.
    pub fn run<T>(
        self,
        execute: impl FnOnce() -> Result<T, HpqlError>,
    ) -> (Self, Result<T, HpqlError>) {
        let _scope = Scope(CURRENT.replace(Some(self)));
        let result = execute();
        // Some optimizer probes intentionally disregard ordinary evaluation errors.
        // Never allow them to suppress an exhausted budget.
        let result = charge(0, 0).and(result);
        (CURRENT.take().expect("active query budget"), result)
    }

    /// Release temporary allocations between statements. A read-only cursor
    /// can page through a database larger than the per-statement limit.
    pub fn finish_statement(&mut self) {
        let released = self.reserved - self.retained;
        if released > 0 {
            self.limits.available.fetch_add(released, Ordering::Relaxed);
        }
        self.used = self.retained;
        self.reserved = self.retained;
        self.work = 0;
        self.failure = None;
    }

    fn debit(&mut self, bytes: usize, work: usize) -> Result<(), &'static str> {
        if let Some(reason) = self.failure {
            return Err(reason);
        }
        if work > self.limits.work - self.work {
            return Err("query work limit exceeded");
        }
        if bytes > self.limits.bytes - self.used {
            return Err("query memory limit exceeded");
        }
        let needed = self.used + bytes;
        if needed > self.reserved {
            // Reserve in chunks so scanning a row rarely needs a shared atomic.
            let extra = needed - self.reserved;
            let chunk = extra.max(16 * 1024).min(self.limits.bytes - self.reserved);
            let previous = self
                .limits
                .available
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
                    (free >= extra).then(|| free.saturating_sub(chunk))
                })
                .map_err(|_| "shared query memory limit exceeded")?;
            self.reserved += previous.min(chunk);
        }
        self.used = needed;
        self.work += work;
        Ok(())
    }
}

/// Stable HPQL/1 limit categories for clients. Keep legacy messages intact.
pub fn limit_kind(reason: &str) -> &'static str {
    match reason {
        "query work limit exceeded" => "work",
        "query memory limit exceeded" | "shared query memory limit exceeded" => "memory",
        "search deadline exceeded" => "deadline",
        _ if reason.contains("frame limit") => "frame",
        _ => "other",
    }
}

/// Actual work charged so far, absent outside a bounded request.
pub fn work_used() -> Option<usize> {
    CURRENT.with_borrow(|scope| scope.as_ref().map(|b| b.work))
}

/// Per-statement ceilings and remaining memory including any retained
/// transaction state. The shared pool can still be exhausted by other work.
pub fn allowances() -> Option<(usize, usize, usize)> {
    CURRENT.with_borrow(|scope| {
        scope
            .as_ref()
            .map(|b| (b.limits.work, b.limits.bytes, b.limits.bytes - b.used))
    })
}

pub fn active() -> bool {
    CURRENT.with_borrow(Option::is_some)
}

/// Account a short-lived decode buffer at peak usage, without accumulating
/// its size for the entire scan. Work and transaction dependencies persist.
/// The caller must separately charge any output it keeps after this scope.
pub fn temporary<T>(f: impl FnOnce() -> Result<T, HpqlError>) -> Result<T, HpqlError> {
    let baseline = CURRENT.with_borrow(|scope| scope.as_ref().map(|b| b.used - b.retained));
    let result = f();
    if let Some(base) = baseline {
        CURRENT.with_borrow_mut(|scope| {
            if let Some(b) = scope {
                b.used = base + b.retained;
            }
        });
    }
    result
}

/// A no-op outside a bounded request, including offline backup and restore.
#[inline]
pub fn charge(bytes: usize, work: usize) -> Result<(), HpqlError> {
    account(bytes, work, false)
}

/// Reserve optional cache construction work. A refusal leaves the active
/// budget unchanged. The caller must skip the optimization on refusal.
pub fn try_charge_cache(bytes: usize, work: usize) -> bool {
    CURRENT.with_borrow_mut(|current| {
        current
            .as_mut()
            .is_none_or(|b| work <= (b.limits.work - b.work) / 2 && b.debit(bytes, work).is_ok())
    })
}

/// Account for state kept until a transaction is dropped.
#[inline]
pub fn retain(bytes: usize) -> Result<(), HpqlError> {
    account(bytes, 1, true)
}

#[inline]
fn account(bytes: usize, work: usize, retained: bool) -> Result<(), HpqlError> {
    CURRENT.with_borrow_mut(|current| {
        if let Some(budget) = current {
            if let Err(reason) = budget.debit(bytes, work) {
                budget.failure = Some(reason);
                return Err(HpqlError::ResourceLimit(reason.into()));
            }
            if retained {
                budget.retained += bytes;
            }
        }
        Ok(())
    })
}

/// Maximum HPQL/1 payload, shared by the wire codec and mutation preflight.
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Reject an oversized write before growing the destination buffer.
#[derive(Debug)]
pub struct PayloadWriter<W> {
    inner: W,
    remaining: usize,
    pub oversized: bool,
}

impl<W> PayloadWriter<W> {
    pub fn bytes_written(&self) -> usize {
        MAX_PAYLOAD_LEN - self.remaining
    }
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            remaining: MAX_PAYLOAD_LEN,
            oversized: false,
        }
    }
}

impl<W: std::io::Write> std::io::Write for PayloadWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.remaining {
            self.oversized = true;
            return Err(std::io::Error::other("payload exceeds frame limit"));
        }
        let written = self.inner.write(buf)?;
        self.remaining -= written;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_cache_cannot_poison_or_overdraw_the_query_budget() {
        let pool = QueryLimits::new(12, 10, 4);
        let (other, result) = pool.start().run(|| charge(9, 0));
        result.unwrap();
        let (_, result) = pool.start().run(|| {
            assert!(!try_charge_cache(4, 1));
            assert!(!try_charge_cache(1, 4));
            assert_eq!(work_used(), Some(0));
            drop(other);
            assert!(try_charge_cache(4, 1));
            charge(6, 3)
        });
        result.unwrap();
    }

    #[test]
    fn reservations_survive_statements_and_release_after_failure() {
        let pool = QueryLimits::new(12, 10, 4);
        let (first, result) = pool.start().run(|| charge(9, 3));
        result.unwrap();
        assert!(pool.start().run(|| charge(4, 1)).1.is_err());
        let (first, result) = first.run(|| {
            let _ = charge(1, 2);
            Ok(())
        });
        assert!(result.is_err());
        drop(first);
        pool.start().run(|| charge(10, 4)).1.unwrap();
        charge(usize::MAX, usize::MAX).unwrap();
    }
}

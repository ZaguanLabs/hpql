//! Cooperative accounting for synchronous engine work. Statements share a pool.
//! A transaction carries its retained state forward between statements. No
//! thread-local scope crosses an await.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::HpqlError;

#[derive(Debug, Clone)]
pub struct QueryLimits {
    available: Arc<AtomicUsize>,
    pool_bytes: usize,
    bytes: usize,
    work: usize,
}

impl QueryLimits {
    pub fn new(pool_bytes: usize, bytes: usize, work: usize) -> Self {
        Self {
            available: Arc::new(AtomicUsize::new(pool_bytes)),
            pool_bytes,
            bytes,
            work,
        }
    }

    /// Creates an unbounded memory/work budget suitable for enforcing only a
    /// cooperative deadline or cancellation token on embedded queries.
    #[must_use]
    pub fn unlimited() -> Self {
        Self::new(usize::MAX / 2, usize::MAX / 4, usize::MAX / 4)
    }

    pub fn start(&self) -> Budget {
        Budget {
            limits: self.clone(),
            reserved: 0,
            used: 0,
            retained: 0,
            work: 0,
            failure: None,
            deadline: None,
            cancelled: None,
            interrupt_tick: 0,
            suppress_interrupts: 0,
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
    deadline: Option<Instant>,
    cancelled: Option<Arc<AtomicBool>>,
    interrupt_tick: u8,
    suppress_interrupts: u16,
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

/// RAII guard that defers cooperative deadline and cancellation interrupts
/// across irreversible commit/WAL-sync phases on the active thread-local budget.
#[derive(Debug)]
pub struct SuppressInterrupts {
    active: bool,
}

impl Drop for SuppressInterrupts {
    fn drop(&mut self) {
        if self.active {
            CURRENT.with_borrow_mut(|current| {
                if let Some(budget) = current {
                    budget.suppress_interrupts = budget.suppress_interrupts.saturating_sub(1);
                }
            });
        }
    }
}

/// Temporarily suppresses cooperative deadline/cancellation checks on the current
/// thread until the returned guard is dropped.
///
/// Memory and work limits remain enforced; only deadline/cancellation interrupts
/// are deferred so irreversible commit writes are never abandoned mid-flight.
#[inline]
#[must_use]
pub fn suppress_interrupts() -> SuppressInterrupts {
    let active = CURRENT.with_borrow_mut(|current| {
        if let Some(budget) = current {
            budget.suppress_interrupts = budget.suppress_interrupts.saturating_add(1);
            true
        } else {
            false
        }
    });
    SuppressInterrupts { active }
}

/// Lightweight snapshot of cooperative deadline and cancellation state that can be
/// propagated from a calling thread onto persistent worker-pool threads.
#[derive(Debug, Clone)]
pub struct InterruptContext {
    deadline: Option<Instant>,
    cancelled: Option<Arc<AtomicBool>>,
    suppressed: bool,
}

impl InterruptContext {
    /// Creates an interrupt context directly from an optional deadline and/or cancel flag.
    #[must_use]
    pub const fn new(deadline: Option<Instant>, cancelled: Option<Arc<AtomicBool>>) -> Self {
        Self {
            deadline,
            cancelled,
            suppressed: false,
        }
    }

    /// Returns `true` if cancellation or deadline has already fired (and is not suppressed).
    #[inline]
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        if self.suppressed {
            return false;
        }
        if let Some(ref flag) = self.cancelled
            && flag.load(Ordering::Relaxed)
        {
            return true;
        }
        if let Some(deadline) = self.deadline
            && Instant::now() >= deadline
        {
            return true;
        }
        false
    }
}

/// Captures the active thread's cooperative deadline and cancellation token (if any) so
/// parallel worker threads can honor the same interrupts.
#[must_use]
pub fn capture_interrupt_context() -> Option<InterruptContext> {
    CURRENT.with_borrow(|current| {
        let budget = current.as_ref()?;
        if budget.deadline.is_none() && budget.cancelled.is_none() {
            return None;
        }
        Some(InterruptContext {
            deadline: budget.deadline,
            cancelled: budget.cancelled.clone(),
            suppressed: budget.suppress_interrupts != 0,
        })
    })
}

/// Runs `f` with `ctx` installed as an interrupt-only budget on the current thread when no
/// thread-local budget is already active (e.g., on persistent worker-pool threads).
pub fn with_interrupt_context<R>(ctx: Option<&InterruptContext>, f: impl FnOnce() -> R) -> R {
    let Some(ctx) = ctx else {
        return f();
    };
    if is_active() {
        return f();
    }
    let mut budget = QueryLimits::unlimited().start();
    budget.deadline = ctx.deadline;
    budget.cancelled.clone_from(&ctx.cancelled);
    budget.suppress_interrupts = u16::from(ctx.suppressed);
    let _scope = Scope(CURRENT.replace(Some(budget)));
    f()
}

/// Throttled cooperative interrupt check (no-op outside an active budget).
#[inline]
pub fn check_interrupt() -> Result<(), HpqlError> {
    CURRENT.with_borrow_mut(|current| {
        if let Some(budget) = current {
            if let Some(reason) = budget.failure {
                return Err(HpqlError::ResourceLimit(reason.into()));
            }
            if let Err(reason) = budget.poll_interrupt_throttled() {
                budget.failure = Some(reason);
                return Err(HpqlError::ResourceLimit(reason.into()));
            }
        }
        Ok(())
    })
}

/// Unthrottled cooperative interrupt check for coarse outer boundaries such as
/// chunk flushes, compaction steps, and parallel job entry points.
#[inline]
pub fn check_interrupt_now() -> Result<(), HpqlError> {
    CURRENT.with_borrow_mut(|current| {
        if let Some(budget) = current {
            if let Some(reason) = budget.failure {
                return Err(HpqlError::ResourceLimit(reason.into()));
            }
            if let Err(reason) = budget.check_interrupt_now() {
                budget.failure = Some(reason);
                return Err(HpqlError::ResourceLimit(reason.into()));
            }
        }
        Ok(())
    })
}

impl Budget {
    /// Attaches a monotonic wall-clock deadline checked cooperatively every 256 charges.
    #[must_use]
    pub const fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Attaches a relative timeout from now checked cooperatively every 256 charges.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.deadline = Instant::now().checked_add(timeout);
        self
    }

    /// Attaches an external cancellation flag checked cooperatively every 256 charges.
    #[must_use]
    pub fn with_cancel(mut self, cancelled: Arc<AtomicBool>) -> Self {
        self.cancelled = Some(cancelled);
        self
    }

    /// Updates or clears the deadline on an existing transaction budget.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
        self.interrupt_tick = 0;
    }

    /// Updates or clears the external cancellation flag on an existing budget.
    pub fn set_cancel(&mut self, cancelled: Option<Arc<AtomicBool>>) {
        self.cancelled = cancelled;
        self.interrupt_tick = 0;
    }

    /// Returns ownership so a transaction keeps its reservations between calls.
    pub fn run<T>(
        self,
        execute: impl FnOnce() -> Result<T, HpqlError>,
    ) -> (Self, Result<T, HpqlError>) {
        let _scope = Scope(CURRENT.replace(Some(self)));
        let result = execute();
        // Some optimizer probes intentionally disregard ordinary evaluation errors.
        // Never allow them to suppress an exhausted budget or pending interrupt.
        let result = CURRENT
            .with_borrow_mut(|current| {
                if let Some(budget) = current {
                    if let Some(reason) = budget.failure {
                        return Err(HpqlError::ResourceLimit(reason.into()));
                    }
                    if let Err(reason) = budget.check_interrupt_now() {
                        budget.failure = Some(reason);
                        return Err(HpqlError::ResourceLimit(reason.into()));
                    }
                }
                Ok(())
            })
            .and(result);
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
        self.interrupt_tick = 0;
    }

    #[inline]
    fn check_interrupt_now(&self) -> Result<(), &'static str> {
        if self.suppress_interrupts != 0 {
            return Ok(());
        }
        if let Some(ref flag) = self.cancelled
            && flag.load(Ordering::Relaxed)
        {
            return Err("query cancelled");
        }
        if let Some(deadline) = self.deadline
            && Instant::now() >= deadline
        {
            return Err("query deadline exceeded");
        }
        Ok(())
    }

    #[inline]
    fn poll_interrupt_throttled(&mut self) -> Result<(), &'static str> {
        // Fast path: 255 out of 256 charges only execute one wrapping u8 add + branch,
        // avoiding vDSO `Instant::now()` and atomic reads inside tight scan loops.
        let tick = self.interrupt_tick;
        self.interrupt_tick = tick.wrapping_add(1);
        if tick == 0 {
            return self.check_interrupt_now();
        }
        Ok(())
    }

    fn debit(&mut self, bytes: usize, work: usize) -> Result<(), &'static str> {
        if let Some(reason) = self.failure {
            return Err(reason);
        }
        self.poll_interrupt_throttled()?;
        self.debit_resources(bytes, work)
    }

    fn debit_resources(&mut self, bytes: usize, work: usize) -> Result<(), &'static str> {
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
        "search deadline exceeded" | "query deadline exceeded" => "deadline",
        "query cancelled" => "cancelled",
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

/// Configured `(pool_bytes, statement_bytes, work_units)` ceilings for the active budget.
#[must_use]
pub fn limits() -> Option<(usize, usize, usize)> {
    CURRENT.with_borrow(|scope| {
        scope
            .as_ref()
            .map(|b| (b.limits.pool_bytes, b.limits.bytes, b.limits.work))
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
        current.as_mut().is_none_or(|b| {
            if b.failure.is_some() {
                return false;
            }
            if let Err(reason) = b.poll_interrupt_throttled() {
                b.failure = Some(reason);
                return false;
            }
            work <= (b.limits.work - b.work) / 2 && b.debit_resources(bytes, work).is_ok()
        })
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

    #[test]
    fn throttled_cancellation_and_suppress_guard_work() {
        let cancel = Arc::new(AtomicBool::new(false));
        let budget = QueryLimits::unlimited()
            .start()
            .with_cancel(Arc::clone(&cancel));
        let (_, res) = budget.run(|| {
            // Initial charge passes while cancel is false.
            charge(8, 1)?;
            // Trigger cancel while inside SuppressInterrupts: must NOT abort until dropped.
            {
                let _guard = suppress_interrupts();
                cancel.store(true, Ordering::Relaxed);
                for _ in 0..300 {
                    charge(8, 1)?;
                }
            }
            // Once the guard drops, throttled checking triggers within <= 256 charges.
            for _ in 0..300 {
                charge(8, 1)?;
            }
            Ok(())
        });
        let err = res.expect_err("expected query cancellation after suppress guard dropped");
        assert_eq!(err.limit_kind(), Some("cancelled"));
    }

    #[test]
    fn expired_deadline_fails_closed_with_deadline_kind() {
        let past = Instant::now()
            .checked_sub(Duration::from_millis(5))
            .unwrap_or_else(Instant::now);
        let budget = QueryLimits::unlimited().start().with_deadline(past);
        let (_, res) = budget.run(|| charge(8, 1));
        let err = res.expect_err("expected expired deadline error");
        assert_eq!(err.limit_kind(), Some("deadline"));
    }
}

#![forbid(unsafe_code)]

//! Fixed-size, 100% safe-Rust persistent worker pool replacing ephemeral `std::thread::scope`
//! thread creation/destruction across bulk loading, segment compression, sorting, and compaction.
//!
//! Spawning and joining short-lived OS threads per batch causes two severe RSS pathologies:
//! - Under glibc `ptmalloc2`, concurrent allocating threads carve 64 MiB per-thread arenas that
//!   fragment freed chunks and strand RSS even after `malloc_trim(0)`.
//! - Under `MiMalloc`, destroying OS threads that allocated temporary buffers abandons their
//!   thread-local segments (retaining 100+ MiB after bulk import).
//!
//! Using a small fixed set of persistent worker threads (`min(available_parallelism, 4) - 1`,
//! with the calling thread participating in every batch) keeps total allocating threads bounded
//! to `<= 4`, reuses allocator heaps cleanly across batches, and prevents deadlock on nested
//! calls by executing inline whenever invoked from a pool worker thread.

use std::any::Any;
use std::cell::Cell;
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;

const MAX_POOL_THREADS: usize = 4;

thread_local! {
    static IN_WORKER: Cell<bool> = const { Cell::new(false) };
}

type Task = Box<dyn FnOnce() + Send + 'static>;

struct Pool {
    num_workers: usize,
    queue: Mutex<VecDeque<Task>>,
    cv: Condvar,
}

static POOL: OnceLock<Arc<Pool>> = OnceLock::new();

/// Maximum total concurrent threads (calling thread + persistent workers) used by the pool.
#[inline]
#[must_use]
pub fn max_parallelism() -> usize {
    thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_POOL_THREADS)
}

fn global_pool() -> &'static Arc<Pool> {
    POOL.get_or_init(|| {
        let num_workers = max_parallelism().saturating_sub(1);
        let pool = Arc::new(Pool {
            num_workers,
            queue: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
        });
        for idx in 0..num_workers {
            let p = Arc::clone(&pool);
            let _ = thread::Builder::new()
                .name(format!("hpql-pool-{idx}"))
                .spawn(move || {
                    IN_WORKER.with(|c| c.set(true));
                    loop {
                        let task = {
                            let mut q = p
                                .queue
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            while q.is_empty() {
                                q =
                                    p.cv.wait(q)
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                            }
                            q.pop_front()
                        };
                        if let Some(f) = task {
                            let _ = catch_unwind(AssertUnwindSafe(f));
                        }
                    }
                });
        }
        pool
    })
}

struct MapBatch<T, R, F> {
    pending: Mutex<VecDeque<(usize, T)>>,
    results: Mutex<Vec<Option<R>>>,
    panic: Mutex<Option<Box<dyn Any + Send>>>,
    remaining: AtomicUsize,
    done_mu: Mutex<bool>,
    done_cv: Condvar,
    interrupt_ctx: Option<hpql_core::budget::InterruptContext>,
    func: F,
}

fn drain_map_batch<T, R, F>(batch: &MapBatch<T, R, F>)
where
    F: Fn(T) -> R + Send + Sync,
{
    loop {
        let next = {
            let mut q = batch
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q.pop_front()
        };
        let Some((idx, item)) = next else {
            break;
        };
        let ctx = batch.interrupt_ctx.as_ref();
        match catch_unwind(AssertUnwindSafe(|| {
            hpql_core::budget::with_interrupt_context(ctx, || (batch.func)(item))
        })) {
            Ok(val) => {
                let mut res = batch
                    .results
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                res[idx] = Some(val);
            }
            Err(payload) => {
                let mut p = batch
                    .panic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if p.is_none() {
                    *p = Some(payload);
                }
            }
        }
        if batch.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            let mut done = batch
                .done_mu
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *done = true;
            batch.done_cv.notify_all();
        }
    }
}

/// Applies `f` across `items` using the bounded persistent worker pool (with the calling thread
/// participating) and returns results in the exact original input order.
///
/// Automatically executes inline if `items.len() <= 1`, parallelism is 1, or the caller is
/// already running on a pool worker thread (preventing nested-call deadlocks).
pub fn map_parallel<T, R, F>(items: Vec<T>, f: F) -> Vec<R>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> R + Send + Sync + 'static,
{
    let n = items.len();
    if n <= 1 || max_parallelism() <= 1 || IN_WORKER.with(Cell::get) {
        return items.into_iter().map(f).collect();
    }
    let pool = global_pool();
    if pool.num_workers == 0 {
        return items.into_iter().map(f).collect();
    }

    let mut results = Vec::with_capacity(n);
    results.resize_with(n, || None);
    let pending: VecDeque<(usize, T)> = items.into_iter().enumerate().collect();
    let interrupt_ctx = hpql_core::budget::capture_interrupt_context();
    let batch = Arc::new(MapBatch {
        pending: Mutex::new(pending),
        results: Mutex::new(results),
        panic: Mutex::new(None),
        remaining: AtomicUsize::new(n),
        done_mu: Mutex::new(false),
        done_cv: Condvar::new(),
        interrupt_ctx,
        func: f,
    });

    let wake = (n - 1).min(pool.num_workers);
    {
        let mut q = pool
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for _ in 0..wake {
            let b = Arc::clone(&batch);
            q.push_back(Box::new(move || drain_map_batch(&b)));
        }
    }
    if wake == 1 {
        pool.cv.notify_one();
    } else {
        pool.cv.notify_all();
    }

    drain_map_batch(&batch);

    if batch.remaining.load(Ordering::Acquire) > 0 {
        let mut done = batch
            .done_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while batch.remaining.load(Ordering::Acquire) > 0 {
            done = batch
                .done_cv
                .wait(done)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    if let Some(payload) = batch
        .panic
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
    {
        resume_unwind(payload);
    }

    let mut guard = batch
        .results
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .drain(..)
        .map(|slot| slot.expect("pool batch item must complete"))
        .collect()
}

/// Runs heterogeneous `'static + Send` closures in parallel on the persistent worker pool,
/// returning results in the exact original submission order.
pub fn run_jobs<R>(jobs: Vec<Box<dyn FnOnce() -> R + Send + 'static>>) -> Vec<R>
where
    R: Send + 'static,
{
    map_parallel(jobs, |job| job())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_parallel_preserves_order_and_handles_nesting() {
        let inputs: Vec<usize> = (0..64).collect();
        let out = map_parallel(inputs, |x| {
            // Nested call from inside worker must execute inline without deadlock.
            let inner = map_parallel(vec![x, x + 1], |y| y * 2);
            inner[0] + inner[1]
        });
        let expected: Vec<usize> = (0..64).map(|x| x * 2 + (x + 1) * 2).collect();
        assert_eq!(out, expected);
    }
}

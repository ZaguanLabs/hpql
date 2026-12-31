#![forbid(unsafe_code)]

//! Exclusive row locks with FIFO handoff and bounded waits.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hpql_core::HpqlError;

type LockKey = (Arc<str>, Arc<str>, Box<[u8]>);

#[derive(Debug, Default)]
struct State {
    owners: HashMap<Arc<LockKey>, u64>,
    held: HashMap<u64, Vec<Arc<LockKey>>>,
    // A session runs one statement at a time and can wait on at most one row.
    waiting: HashMap<u64, (Arc<LockKey>, Arc<Condvar>)>,
    queues: HashMap<Arc<LockKey>, VecDeque<u64>>,
}

impl State {
    fn assign(&mut self, key: Arc<LockKey>, owner: u64) {
        self.owners.insert(Arc::clone(&key), owner);
        self.held.entry(owner).or_default().push(key);
    }

    fn would_deadlock(&self, requester: u64, mut blocker: u64) -> bool {
        while let Some((key, _)) = self.waiting.get(&blocker) {
            blocker = self.owners[key];
            if blocker == requester {
                return true;
            }
        }
        false
    }

    fn release(&mut self, key: Arc<LockKey>) {
        let next = self.queues.get_mut(&key).and_then(VecDeque::pop_front);
        if let Some(next) = next {
            if self.queues[&key].is_empty() {
                self.queues.remove(&key);
            }
            // Transfer ownership while holding the mutex so a newcomer
            // cannot bypass the queued writer between release and wakeup.
            self.assign(key, next);
            if let Some((_, ready)) = self.waiting.remove(&next) {
                ready.notify_one();
            }
        } else {
            self.owners.remove(&key);
        }
    }

    fn release_key(&mut self, owner: u64, key: &Arc<LockKey>) {
        if let Some(held) = self.held.get_mut(&owner)
            && let Some(pos) = held.iter().position(|k| k == key)
        {
            let removed = held.swap_remove(pos);
            if held.is_empty() {
                self.held.remove(&owner);
            }
            self.release(removed);
        }
    }

    fn cancel(&mut self, owner: u64) {
        if let Some((key, _)) = self.waiting.remove(&owner)
            && let Some(queue) = self.queues.get_mut(&key)
        {
            queue.retain(|id| *id != owner);
            if queue.is_empty() {
                self.queues.remove(&key);
            }
        }
    }
}

/// Exclusive lock manager keyed by database, table and encoded primary key.
#[derive(Debug)]
pub struct RowLockManager {
    state: Mutex<State>,
    timeout: Duration,
}

impl Default for RowLockManager {
    fn default() -> Self {
        Self::new(Duration::from_secs(5))
    }
}

impl RowLockManager {
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self {
            state: Mutex::default(),
            timeout,
        }
    }

    /// Acquires exclusive locks on a batch of primary keys in the same `(db, table)` under
    /// a single mutex acquisition when uncontended, falling back to `lock_row` on contention.
    pub fn lock_rows_batch(
        &self,
        session_id: u64,
        db: &str,
        table: &str,
        pks: &[Vec<u8>],
    ) -> Result<(), HpqlError> {
        if pks.is_empty() {
            return Ok(());
        }
        let mut contended_start: Option<usize> = None;
        {
            let mut state = self.state.lock().map_err(|_| poisoned())?;
            let db_arc: Arc<str> = Arc::from(db);
            let tbl_arc: Arc<str> = Arc::from(table);
            let base_cost = 192 + db.len() + table.len();
            for (i, pk) in pks.iter().enumerate() {
                let key = (
                    Arc::clone(&db_arc),
                    Arc::clone(&tbl_arc),
                    pk.as_slice().into(),
                );
                match state.owners.get(&key).copied() {
                    Some(owner) if owner == session_id => {}
                    Some(_) => {
                        contended_start = Some(i);
                        break;
                    }
                    None => {
                        hpql_core::budget::retain(base_cost + pk.len())?;
                        state.assign(Arc::new(key), session_id);
                    }
                }
            }
        }
        if let Some(start) = contended_start {
            for pk in &pks[start..] {
                self.lock_row(session_id, db, table, pk)?;
            }
        }
        Ok(())
    }

    /// Acquires exclusive locks for every key in a [`hpql_storage::FlatChangeBatch`] without
    /// building an intermediate `Vec<Vec<u8>>` or cloning `(db, table)` strings per row.
    pub fn lock_rows_flat(
        &self,
        session_id: u64,
        db: &str,
        table: &str,
        batch: &hpql_storage::FlatChangeBatch,
    ) -> Result<(), HpqlError> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut contended_start: Option<usize> = None;
        {
            let mut state = self.state.lock().map_err(|_| poisoned())?;
            let db_arc: Arc<str> = Arc::from(db);
            let tbl_arc: Arc<str> = Arc::from(table);
            let base_cost = 192 + db.len() + table.len();
            for i in 0..batch.len() {
                let (pk, _) = batch.pair(i);
                let key = (Arc::clone(&db_arc), Arc::clone(&tbl_arc), pk.into());
                match state.owners.get(&key).copied() {
                    Some(owner) if owner == session_id => {}
                    Some(_) => {
                        contended_start = Some(i);
                        break;
                    }
                    None => {
                        hpql_core::budget::retain(base_cost + pk.len())?;
                        state.assign(Arc::new(key), session_id);
                    }
                }
            }
        }
        if let Some(start) = contended_start {
            for i in start..batch.len() {
                let (pk, _) = batch.pair(i);
                self.lock_row(session_id, db, table, pk)?;
            }
        }
        Ok(())
    }

    /// Re-entering a held lock does not allocate another retained lock.
    pub fn lock_row(
        &self,
        session_id: u64,
        db: &str,
        table: &str,
        pk_bytes: &[u8],
    ) -> Result<(), HpqlError> {
        let key: LockKey = (Arc::from(db), Arc::from(table), pk_bytes.into());
        let retain_cost = 192 + db.len() + table.len() + pk_bytes.len();
        let mut state = self.state.lock().map_err(|_| poisoned())?;
        let owner = state.owners.get(&key).copied();
        if owner == Some(session_id) {
            return Ok(());
        }
        let Some(blocker) = owner else {
            hpql_core::budget::retain(retain_cost)?;
            state.assign(Arc::new(key), session_id);
            return Ok(());
        };
        if state.waiting.contains_key(&session_id) || state.would_deadlock(session_id, blocker) {
            return Err(HpqlError::TransactionConflict);
        }
        // Fail fast before waiting if the statement budget is already exhausted.
        hpql_core::budget::charge(0, 0)?;

        let ready = Arc::new(Condvar::new());
        let key = Arc::new(key);
        state
            .queues
            .entry(Arc::clone(&key))
            .or_default()
            .push_back(session_id);
        state
            .waiting
            .insert(session_id, (Arc::clone(&key), Arc::clone(&ready)));
        let start = Instant::now();
        while state.waiting.contains_key(&session_id) {
            let remaining = self.timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                state.cancel(session_id);
                return Err(HpqlError::Storage(format!(
                    "lock wait timeout exceeded on `{db}.{table}`"
                )));
            }
            (state, _) = ready
                .wait_timeout(state, remaining)
                .map_err(|_| poisoned())?;
        }
        if let Err(err) = hpql_core::budget::retain(retain_cost) {
            state.release_key(session_id, &key);
            return Err(err);
        }
        Ok(())
    }

    /// Visit only this owner's locks. Wake at most one waiter per released row.
    pub fn release_all(&self, session_id: u64) {
        if let Ok(mut state) = self.state.lock()
            && let Some(held) = state.held.remove(&session_id)
        {
            for key in held {
                state.release(key);
            }
        }
    }
}

fn poisoned() -> HpqlError {
    HpqlError::Storage("row lock manager poisoned".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn queued(manager: &RowLockManager, owner: u64) {
        let start = Instant::now();
        while !manager.state.lock().unwrap().waiting.contains_key(&owner) {
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "writer never queued"
            );
            thread::yield_now();
        }
    }

    #[test]
    fn release_hands_the_row_to_waiters_in_order_and_leaves_other_rows_alone() {
        let manager = RowLockManager::default();
        for _ in 0..2 {
            manager.lock_row(1, "db", "t", b"a").unwrap();
        }
        manager.lock_row(4, "db", "t", b"b").unwrap();
        let log = Mutex::new(Vec::new());
        let acquire = |owner| {
            manager.lock_row(owner, "db", "t", b"a").unwrap();
            log.lock().unwrap().push(owner);
            manager.release_all(owner);
        };
        thread::scope(|scope| {
            let first = &acquire;
            // Put each owner in the queue before starting the next one.
            scope.spawn(move || first(2));
            queued(&manager, 2);
            scope.spawn(move || first(3));
            queued(&manager, 3);
            manager.release_all(1);
        });
        assert_eq!(*log.lock().unwrap(), [2, 3]);
        let state = manager.state.lock().unwrap();
        assert_eq!(state.owners.len(), 1);
        assert!(state.held.contains_key(&4));
        assert!(state.waiting.is_empty() && state.queues.is_empty());
    }

    #[test]
    fn detects_a_three_writer_cycle_and_allows_the_survivors_to_finish() {
        let manager = RowLockManager::default();
        for owner in 1..=3u8 {
            manager
                .lock_row(u64::from(owner), "db", "t", &[owner])
                .unwrap();
        }
        thread::scope(|scope| {
            scope.spawn(|| {
                manager.lock_row(1, "db", "t", &[2]).unwrap();
                manager.release_all(1);
            });
            queued(&manager, 1);
            scope.spawn(|| {
                manager.lock_row(2, "db", "t", &[3]).unwrap();
                manager.release_all(2);
            });
            queued(&manager, 2);
            assert!(matches!(
                manager.lock_row(3, "db", "t", &[1]),
                Err(HpqlError::TransactionConflict)
            ));
            manager.release_all(3);
        });
        let state = manager.state.lock().unwrap();
        assert!(state.owners.is_empty() && state.held.is_empty());
        assert!(state.waiting.is_empty() && state.queues.is_empty());
    }

    #[test]
    fn an_expired_waiter_cannot_inherit_the_released_lock() {
        let manager = RowLockManager::new(Duration::from_millis(5));
        manager.lock_row(1, "db", "t", b"key").unwrap();
        assert!(matches!(
            manager.lock_row(2, "db", "t", b"key"),
            Err(HpqlError::Storage(_))
        ));
        manager.release_all(1);
        manager.lock_row(3, "db", "t", b"key").unwrap();
        manager.release_all(3);
        let state = manager.state.lock().unwrap();
        assert!(state.waiting.is_empty() && state.queues.is_empty() && state.owners.is_empty());
    }

    #[test]
    fn failed_lock_wait_does_not_leak_retained_budget() {
        let manager = RowLockManager::new(Duration::from_millis(5));
        manager.lock_row(1, "db", "t", b"k").unwrap();
        let cost = 192 + 2 + 1 + 1;
        // Budget allows exactly one retained lock.
        let limits = hpql_core::budget::QueryLimits::new(cost, cost, 100);
        let (budget, res) = limits.start().run(|| manager.lock_row(2, "db", "t", b"k"));
        assert!(matches!(res, Err(HpqlError::Storage(_))));
        // Because timeout did not retain budget, acquiring an uncontended lock still succeeds.
        let (_, res) = budget.run(|| manager.lock_row(2, "db", "t", b"x"));
        res.unwrap();
        manager.release_all(1);
        manager.release_all(2);
    }
}

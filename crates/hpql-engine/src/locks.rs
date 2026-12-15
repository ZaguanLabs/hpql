#![forbid(unsafe_code)]

//! Timeout-bounded pessimistic row lock manager for `GET ... FOR UPDATE` and concurrent
//! interactive transactions.

use std::collections::HashMap;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use hpql_core::HpqlError;

type LockKey = (String, String, Vec<u8>);

/// Exclusive row-level lock manager keyed by `(database, table, pk_bytes)`.
///
/// Supports re-entrant acquisition by the same `session_id`, blocks competing sessions
/// up to `timeout` via a [`Condvar`], and releases all locks held by a session on
/// `COMMIT`, `ROLLBACK`, or disconnect.
#[derive(Debug)]
pub struct RowLockManager {
    state: Mutex<HashMap<LockKey, u64>>,
    notify: Condvar,
    timeout: Duration,
}

impl Default for RowLockManager {
    fn default() -> Self {
        Self::new(Duration::from_secs(5))
    }
}

impl RowLockManager {
    /// Creates a new [`RowLockManager`] with the given lock-wait timeout.
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self {
            state: Mutex::new(HashMap::new()),
            notify: Condvar::new(),
            timeout,
        }
    }

    /// Acquires an exclusive row lock on `(db, table, pk_bytes)` for `session_id`.
    ///
    /// Re-entrant for the same `session_id`; blocks other sessions until released or timed out.
    pub fn lock_row(
        &self,
        session_id: u64,
        db: &str,
        table: &str,
        pk_bytes: &[u8],
    ) -> Result<(), HpqlError> {
        let key = (db.to_owned(), table.to_owned(), pk_bytes.to_vec());
        let deadline = Instant::now() + self.timeout;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| HpqlError::Storage("row lock manager poisoned".to_owned()))?;

        loop {
            match guard.get(&key) {
                None => {
                    guard.insert(key, session_id);
                    return Ok(());
                }
                Some(&owner) if owner == session_id => return Ok(()),
                Some(_) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(HpqlError::Storage(format!(
                            "lock wait timeout exceeded on `{db}.{table}`"
                        )));
                    }
                    let wait = deadline.saturating_duration_since(now);
                    let (next_guard, _) = self
                        .notify
                        .wait_timeout(guard, wait)
                        .map_err(|_| HpqlError::Storage("row lock manager poisoned".to_owned()))?;
                    guard = next_guard;
                }
            }
        }
    }

    /// Releases every row lock currently held by `session_id` and wakes waiting sessions.
    pub fn release_all(&self, session_id: u64) {
        if let Ok(mut guard) = self.state.lock() {
            let before = guard.len();
            guard.retain(|_, &mut owner| owner != session_id);
            if guard.len() != before {
                self.notify.notify_all();
            }
        }
    }
}

//! Connection-owned advisory locks shared by the listeners in one bridge.
//! A dropped connection releases all guards, even on cancellation or EOF.
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use hpql_core::Value;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

struct RegistryState {
    map: HashMap<String, Weak<AsyncMutex<()>>>,
    next_sweep: usize,
}

impl Default for RegistryState {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            next_sweep: 256,
        }
    }
}

static LOCKS: LazyLock<Mutex<RegistryState>> = LazyLock::new(Mutex::default);
const MAX_HELD: usize = 64;

#[derive(Default)]
pub(crate) struct NamedLocks {
    held: HashMap<String, (OwnedMutexGuard<()>, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LockCall {
    Acquire(String),
    Release,
}

impl LockCall {
    pub(crate) fn parse(body: &str) -> Option<Self> {
        let (function, args) = body.split_once('(')?;
        let args = args.strip_suffix(')')?.trim();
        if function.trim_end().eq_ignore_ascii_case("RELEASE_LOCK") && args == "?" {
            return Some(Self::Release);
        }
        let (name, wait) = args.split_once(',')?;
        let wait = wait.trim();
        if function.trim_end().eq_ignore_ascii_case("GET_LOCK")
            && name.trim() == "?"
            && (wait == "?" || wait.parse::<u64>().is_ok())
        {
            return Some(Self::Acquire(wait.to_owned()));
        }
        None
    }
    pub(crate) const fn column(&self) -> &'static str {
        match self {
            Self::Acquire(_) => "GET_LOCK",
            Self::Release => "RELEASE_LOCK",
        }
    }
}

impl NamedLocks {
    pub(crate) async fn execute(
        &mut self,
        database: &str,
        call: &LockCall,
        params: &[Value],
    ) -> Value {
        let Some(Value::Str(name)) = params.first() else {
            return Value::Null;
        };
        if name.is_empty() || name.len() > 256 || name.chars().count() > 64 {
            return Value::Null;
        }
        // Scope advisory lock keys to the caller's active logical database so
        // tenants sharing a bridge cannot contend on or probe each other's locks.
        let key = format!("{database}\0{}", name.to_lowercase());
        match call {
            LockCall::Acquire(wait) => {
                let Some(seconds) = (if wait == "?" {
                    match params.get(1) {
                        Some(Value::Str(s)) => s.parse().ok(),
                        Some(Value::I64(n)) => u64::try_from(*n).ok(),
                        Some(Value::I32(n)) => u64::try_from(*n).ok(),
                        _ => None,
                    }
                } else {
                    wait.parse().ok()
                }) else {
                    return Value::Null;
                };
                if seconds >= 120 {
                    return Value::Null;
                }
                self.acquire(key, Duration::from_secs(seconds)).await
            }
            LockCall::Release => self.release(&key),
        }
    }

    async fn acquire(&mut self, key: String, wait: Duration) -> Value {
        if let Some((_, depth)) = self.held.get_mut(&key) {
            let Some(next) = depth.checked_add(1) else {
                return Value::Null;
            };
            *depth = next;
            return Value::I64(1);
        }
        if self.held.len() >= MAX_HELD {
            return Value::Null;
        }
        let lock = {
            let Ok(mut registry) = LOCKS.lock() else {
                return Value::Null;
            };
            if let Some(existing) = registry.map.get(&key).and_then(Weak::upgrade) {
                existing
            } else {
                if registry.map.len() >= registry.next_sweep {
                    registry.map.retain(|_, lock| lock.strong_count() != 0);
                    registry.next_sweep = registry.map.len().saturating_mul(2).max(256);
                }
                let lock = Arc::new(AsyncMutex::new(()));
                registry.map.insert(key.clone(), Arc::downgrade(&lock));
                lock
            }
        };
        let guard = if wait.is_zero() {
            lock.try_lock_owned().ok()
        } else {
            tokio::time::timeout(wait, lock.lock_owned()).await.ok()
        };
        let Some(guard) = guard else {
            return Value::I64(0);
        };
        self.held.insert(key, (guard, 1));
        Value::I64(1)
    }

    fn release(&mut self, key: &str) -> Value {
        if let Some((_, depth)) = self.held.get_mut(key) {
            *depth -= 1;
            if *depth == 0 {
                self.held.remove(key);
            }
            return Value::I64(1);
        }
        if LOCKS
            .lock()
            .ok()
            .and_then(|locks| locks.map.get(key).and_then(Weak::upgrade))
            .is_some()
        {
            Value::I64(0)
        } else {
            Value::Null
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn locks_are_recursive_timed_and_released_at_disconnect() {
        let mut a = NamedLocks::default();
        let mut b = NamedLocks::default();
        let mut tenant_b = NamedLocks::default();
        let lock = LockCall::parse("GET_LOCK(?, 0)").unwrap();
        let release = LockCall::parse("RELEASE_LOCK(?)").unwrap();
        let name = [Value::Str("Archive1".into())];
        assert_eq!(a.execute("db_a", &lock, &name).await, Value::I64(1));
        assert_eq!(a.execute("db_a", &lock, &name).await, Value::I64(1));
        // Another tenant database must NOT contend with or observe `db_a`'s lock.
        assert_eq!(tenant_b.execute("db_b", &release, &name).await, Value::Null);
        assert_eq!(tenant_b.execute("db_b", &lock, &name).await, Value::I64(1));
        assert_eq!(
            tenant_b.execute("db_b", &release, &name).await,
            Value::I64(1)
        );

        assert_eq!(b.execute("db_a", &release, &name).await, Value::I64(0));
        assert_eq!(a.execute("db_a", &release, &name).await, Value::I64(1));
        assert_eq!(b.execute("db_a", &lock, &name).await, Value::I64(0));
        assert_eq!(
            b.acquire("db_a\0archive1".into(), Duration::from_millis(1))
                .await,
            Value::I64(0)
        );
        let waiting = LockCall::parse("GET_LOCK(?,?)").unwrap();
        let args = [Value::Str("archive1".into()), Value::Str("1".into())];
        let (result, ()) = tokio::join!(b.execute("db_a", &waiting, &args), async {
            tokio::task::yield_now().await;
            drop(a);
        });
        assert_eq!(result, Value::I64(1));
        assert_eq!(b.execute("db_a", &release, &name).await, Value::I64(1));
        assert_eq!(b.execute("db_a", &release, &name).await, Value::Null);
        assert!(LockCall::parse("GET_LOCK(?,0); SELECT 1").is_none());
    }
}

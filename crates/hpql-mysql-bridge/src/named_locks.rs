//! Connection-owned advisory locks shared by the listeners in one bridge.
//! A dropped connection releases all guards, even on cancellation or EOF.
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use hpql_core::Value;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

struct LockEntry {
    mutex: Arc<AsyncMutex<()>>,
    owner: Arc<AtomicU32>,
}

struct RegistryState {
    map: HashMap<String, Weak<LockEntry>>,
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

struct HeldLock {
    _guard: OwnedMutexGuard<()>,
    entry: Arc<LockEntry>,
    depth: u32,
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        self.entry.owner.store(0, Ordering::Release);
    }
}

static LOCKS: LazyLock<Mutex<RegistryState>> = LazyLock::new(Mutex::default);
const MAX_HELD: usize = 64;

#[derive(Default)]
pub(crate) struct NamedLocks {
    held: HashMap<String, HeldLock>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LockCallKind {
    Acquire(String),
    Release,
    IsFree,
    IsUsed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LockCall {
    pub(crate) kind: LockCallKind,
    pub(crate) column: String,
}

fn is_valid_alias(alias: &str) -> bool {
    let trimmed = alias.trim();
    if trimmed.is_empty() {
        return false;
    }
    let unquoted = trimmed
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .or_else(|| trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(trimmed);
    if unquoted.is_empty() {
        return false;
    }
    if trimmed.len() == unquoted.len() {
        // Unquoted alias must be a plain identifier and not a SQL clause keyword.
        let mut chars = unquoted.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_')
            || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return false;
        }
        let upper = unquoted.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "FROM" | "WHERE" | "GROUP" | "ORDER" | "LIMIT" | "UNION" | "HAVING" | "INTO"
        ) {
            return false;
        }
    }
    true
}

fn split_call_and_alias(item: &str) -> Option<(&str, Option<String>)> {
    let trimmed = item.trim();
    let close = trimmed.find(')')?;
    let call_part = trimmed[..=close].trim();
    let rest = trimmed[close + 1..].trim();
    if rest.is_empty() {
        return Some((call_part, None));
    }
    let alias_raw = if let Some(after_as) = rest
        .get(..2)
        .filter(|kw| kw.eq_ignore_ascii_case("AS"))
        .and_then(|_| rest.get(2..))
        .filter(|tail| tail.starts_with(char::is_whitespace))
    {
        after_as.trim()
    } else {
        rest
    };
    if !is_valid_alias(alias_raw) {
        return None;
    }
    let clean = alias_raw
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .or_else(|| {
            alias_raw
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
        })
        .unwrap_or(alias_raw);
    Some((call_part, Some(clean.to_owned())))
}

fn split_lock_items(body: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in body.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(&body[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    items.push(&body[start..]);
    items
}

impl LockCall {
    pub(crate) fn parse(body: &str) -> Option<Self> {
        let (call_part, alias) = split_call_and_alias(body)?;
        let (function, args) = call_part.split_once('(')?;
        let args = args.strip_suffix(')')?.trim();
        let fn_name = function.trim();
        if fn_name.eq_ignore_ascii_case("RELEASE_LOCK") && args == "?" {
            return Some(Self {
                kind: LockCallKind::Release,
                column: alias.unwrap_or_else(|| "RELEASE_LOCK".to_owned()),
            });
        }
        if fn_name.eq_ignore_ascii_case("IS_FREE_LOCK") && args == "?" {
            return Some(Self {
                kind: LockCallKind::IsFree,
                column: alias.unwrap_or_else(|| "IS_FREE_LOCK".to_owned()),
            });
        }
        if fn_name.eq_ignore_ascii_case("IS_USED_LOCK") && args == "?" {
            return Some(Self {
                kind: LockCallKind::IsUsed,
                column: alias.unwrap_or_else(|| "IS_USED_LOCK".to_owned()),
            });
        }
        let (name, wait) = args.split_once(',')?;
        let wait = wait.trim();
        if fn_name.eq_ignore_ascii_case("GET_LOCK")
            && name.trim() == "?"
            && (wait == "?" || wait.parse::<u64>().is_ok())
        {
            return Some(Self {
                kind: LockCallKind::Acquire(wait.to_owned()),
                column: alias.unwrap_or_else(|| "GET_LOCK".to_owned()),
            });
        }
        None
    }

    pub(crate) fn parse_list(body: &str) -> Option<Vec<Self>> {
        let raw_items = split_lock_items(body);
        if raw_items.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(raw_items.len());
        for raw in raw_items {
            out.push(Self::parse(raw)?);
        }
        Some(out)
    }

    pub(crate) fn param_count(&self) -> usize {
        match &self.kind {
            LockCallKind::Acquire(wait) if wait == "?" => 2,
            LockCallKind::Acquire(_)
            | LockCallKind::Release
            | LockCallKind::IsFree
            | LockCallKind::IsUsed => 1,
        }
    }

    pub(crate) fn column(&self) -> &str {
        &self.column
    }
}

impl NamedLocks {
    pub(crate) async fn execute(
        &mut self,
        database: &str,
        conn_id: u32,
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
        match &call.kind {
            LockCallKind::Acquire(wait) => {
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
                self.acquire(key, conn_id, Duration::from_secs(seconds))
                    .await
            }
            LockCallKind::Release => self.release(&key),
            LockCallKind::IsFree => Self::is_free(&key),
            LockCallKind::IsUsed => Self::is_used(&key),
        }
    }

    pub(crate) async fn execute_all(
        &mut self,
        database: &str,
        conn_id: u32,
        calls: &[LockCall],
        params: &[Value],
    ) -> (Vec<String>, Vec<Value>) {
        let mut columns = Vec::with_capacity(calls.len());
        let mut values = Vec::with_capacity(calls.len());
        let mut offset = 0usize;
        for call in calls {
            let need = call.param_count();
            let slice = params.get(offset..offset + need).unwrap_or(&[]);
            offset = offset.saturating_add(need);
            columns.push(call.column().to_owned());
            values.push(self.execute(database, conn_id, call, slice).await);
        }
        (columns, values)
    }

    async fn acquire(&mut self, key: String, conn_id: u32, wait: Duration) -> Value {
        if let Some(held) = self.held.get_mut(&key) {
            let Some(next) = held.depth.checked_add(1) else {
                return Value::Null;
            };
            held.depth = next;
            return Value::I64(1);
        }
        if self.held.len() >= MAX_HELD {
            return Value::Null;
        }
        let entry = {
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
                let entry = Arc::new(LockEntry {
                    mutex: Arc::new(AsyncMutex::new(())),
                    owner: Arc::new(AtomicU32::new(0)),
                });
                registry.map.insert(key.clone(), Arc::downgrade(&entry));
                entry
            }
        };
        let guard = if wait.is_zero() {
            Arc::clone(&entry.mutex).try_lock_owned().ok()
        } else {
            tokio::time::timeout(wait, Arc::clone(&entry.mutex).lock_owned())
                .await
                .ok()
        };
        let Some(guard) = guard else {
            return Value::I64(0);
        };
        entry.owner.store(conn_id, Ordering::Release);
        self.held.insert(
            key,
            HeldLock {
                _guard: guard,
                entry,
                depth: 1,
            },
        );
        Value::I64(1)
    }

    fn release(&mut self, key: &str) -> Value {
        if let Some(held) = self.held.get_mut(key) {
            held.depth -= 1;
            if held.depth == 0 {
                self.held.remove(key);
            }
            return Value::I64(1);
        }
        if Self::lock_owner(key).is_some() {
            Value::I64(0)
        } else {
            Value::Null
        }
    }

    fn lock_owner(key: &str) -> Option<u32> {
        let entry = LOCKS
            .lock()
            .ok()
            .and_then(|locks| locks.map.get(key).and_then(Weak::upgrade))?;
        let owner = entry.owner.load(Ordering::Acquire);
        (owner != 0).then_some(owner)
    }

    fn is_free(key: &str) -> Value {
        Value::I64(i64::from(Self::lock_owner(key).is_none()))
    }

    fn is_used(key: &str) -> Value {
        Self::lock_owner(key).map_or(Value::Null, |id| Value::I64(i64::from(id)))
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
        let is_free = LockCall::parse("IS_FREE_LOCK(?) AS free_flag").unwrap();
        let is_used = LockCall::parse("IS_USED_LOCK(?) AS holder").unwrap();
        assert_eq!(is_free.column(), "free_flag");
        assert_eq!(is_used.column(), "holder");

        let name = [Value::Str("Archive1".into())];
        assert_eq!(a.execute("db_a", 11, &is_free, &name).await, Value::I64(1));
        assert_eq!(a.execute("db_a", 11, &is_used, &name).await, Value::Null);

        assert_eq!(a.execute("db_a", 11, &lock, &name).await, Value::I64(1));
        assert_eq!(a.execute("db_a", 11, &lock, &name).await, Value::I64(1));
        assert_eq!(a.execute("db_a", 11, &is_free, &name).await, Value::I64(0));
        assert_eq!(b.execute("db_a", 22, &is_free, &name).await, Value::I64(0));
        assert_eq!(b.execute("db_a", 22, &is_used, &name).await, Value::I64(11));

        // Another tenant database must NOT contend with or observe `db_a`'s lock.
        assert_eq!(
            tenant_b.execute("db_b", 33, &is_free, &name).await,
            Value::I64(1)
        );
        assert_eq!(
            tenant_b.execute("db_b", 33, &is_used, &name).await,
            Value::Null
        );
        assert_eq!(
            tenant_b.execute("db_b", 33, &release, &name).await,
            Value::Null
        );
        assert_eq!(
            tenant_b.execute("db_b", 33, &lock, &name).await,
            Value::I64(1)
        );
        assert_eq!(
            tenant_b.execute("db_b", 33, &release, &name).await,
            Value::I64(1)
        );

        assert_eq!(b.execute("db_a", 22, &release, &name).await, Value::I64(0));
        assert_eq!(a.execute("db_a", 11, &release, &name).await, Value::I64(1));
        assert_eq!(b.execute("db_a", 22, &lock, &name).await, Value::I64(0));
        assert_eq!(
            b.acquire("db_a\0archive1".into(), 22, Duration::from_millis(1))
                .await,
            Value::I64(0)
        );
        let waiting = LockCall::parse("GET_LOCK(?,?) AS got").unwrap();
        assert_eq!(waiting.column(), "got");
        let args = [Value::Str("archive1".into()), Value::Str("1".into())];
        let (result, ()) = tokio::join!(b.execute("db_a", 22, &waiting, &args), async {
            tokio::task::yield_now().await;
            drop(a);
        });
        assert_eq!(result, Value::I64(1));
        assert_eq!(b.execute("db_a", 22, &is_used, &name).await, Value::I64(22));
        assert_eq!(b.execute("db_a", 22, &release, &name).await, Value::I64(1));
        assert_eq!(b.execute("db_a", 22, &is_free, &name).await, Value::I64(1));
        assert_eq!(b.execute("db_a", 22, &release, &name).await, Value::Null);

        // Multi-expression SELECT with aliases executes sequentially in one row.
        let multi = LockCall::parse_list(
            "GET_LOCK(?, 1) AS got_lock, IS_FREE_LOCK(?) AS mid_free, RELEASE_LOCK(?) AS rel_lock",
        )
        .unwrap();
        let (cols, vals) = b
            .execute_all(
                "db_a",
                22,
                &multi,
                &[
                    Value::Str("combo".into()),
                    Value::Str("combo".into()),
                    Value::Str("combo".into()),
                ],
            )
            .await;
        assert_eq!(cols, vec!["got_lock", "mid_free", "rel_lock"]);
        assert_eq!(vals, vec![Value::I64(1), Value::I64(0), Value::I64(1)]);

        assert!(LockCall::parse("GET_LOCK(?,0); SELECT 1").is_none());
        assert!(LockCall::parse_list("GET_LOCK(?,0) FROM tbl").is_none());
    }
}

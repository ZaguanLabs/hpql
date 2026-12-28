//! Per-server counters. Keep SQL, object names, parameter values and error
//! messages out of telemetry, including on parse and authorization failures.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use hpql_core::HpqlError;
use hpql_lang::Statement;
use hpql_wire::listener::LogLimiter;
use hpql_wire::{Frame, Opcode};
use tracing::warn;

use super::error_code;

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub auth_failures: AtomicU64,
    pub session_timeouts: AtomicU64,
    pub transaction_timeouts: AtomicU64,
    pub admission_timeouts: AtomicU64,
    pub statements: AtomicU64,
    pub statement_errors: AtomicU64,
    pub resource_limit_errors: AtomicU64,
    pub transaction_conflicts: AtomicU64,
    pub slow_statements: AtomicU64,
    pub suppressed_slow_logs: AtomicU64,
    pub response_write_errors: AtomicU64,
    logs: LogLimiter,
}

pub(crate) fn operation(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::Get(_) => "get",
        Statement::Put(_) => "put",
        Statement::Update(_) => "update",
        Statement::Delete(_) => "delete",
        Statement::Explain(_) | Statement::Analyze(_) => "explain",
        Statement::Search { .. } => "search",
        Statement::Track { .. } => "track",
        Statement::Changes { .. } => "changes",
        Statement::History { .. } => "history",
        Statement::Traverse { .. } => "traverse",
        Statement::Begin => "begin",
        Statement::Commit => "commit",
        Statement::Rollback => "rollback",
        Statement::Savepoint { .. } => "savepoint",
        Statement::ReleaseSavepoint { .. } => "release_savepoint",
        Statement::RollbackToSavepoint { .. } => "rollback_to_savepoint",
        Statement::CreateUser { .. }
        | Statement::AlterUser { .. }
        | Statement::DropUser { .. }
        | Statement::Grant { .. }
        | Statement::Revoke { .. } => "admin",
        Statement::CreateDatabase { .. }
        | Statement::DropDatabase { .. }
        | Statement::CreateTable { .. }
        | Statement::DropTable { .. }
        | Statement::AlterTable { .. } => "ddl",
        _ => "metadata",
    }
}

pub(crate) struct Measurement {
    pub operation: &'static str,
    started: Option<Instant>,
}

impl Measurement {
    pub(crate) fn start(opcode: Opcode, threshold: Duration) -> Option<Self> {
        let operation = match opcode {
            Opcode::Query => "query",
            Opcode::TxBegin => "begin",
            Opcode::TxCommit => "commit",
            Opcode::TxRollback => "rollback",
            Opcode::BulkInsert => "bulk_insert",
            _ => return None,
        };
        Some(Self {
            operation,
            started: (!threshold.is_zero()).then(Instant::now),
        })
    }

    pub(crate) fn finish(
        self,
        counters: &Counters,
        threshold: Duration,
        result: &Result<Frame, HpqlError>,
    ) {
        counters.statements.fetch_add(1, Relaxed);
        if let Err(e) = result {
            counters.statement_errors.fetch_add(1, Relaxed);
            if matches!(e, HpqlError::ResourceLimit(_)) {
                counters.resource_limit_errors.fetch_add(1, Relaxed);
            } else if matches!(e, HpqlError::TransactionConflict) {
                counters.transaction_conflicts.fetch_add(1, Relaxed);
            }
        }
        let Some(started) = self.started else { return };
        let elapsed = started.elapsed();
        if elapsed >= threshold {
            counters.slow_statements.fetch_add(1, Relaxed);
            if counters.logs.allow() {
                warn!(
                    operation = self.operation,
                    elapsed_ms = elapsed.as_millis(),
                    error_code = result.as_ref().err().map_or(0, error_code),
                    "slow statement"
                );
            } else {
                counters.suppressed_slow_logs.fetch_add(1, Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_execution_frames_count_and_disabling_timing_keeps_error_counters() {
        let c = Counters::default();
        for opcode in [Opcode::Ping, Opcode::Health, Opcode::Close] {
            assert!(Measurement::start(opcode, Duration::ZERO).is_none());
        }
        let query = Measurement::start(Opcode::Query, Duration::ZERO).unwrap();
        assert!(query.started.is_none());
        query.finish(
            &c,
            Duration::ZERO,
            &Err(HpqlError::ResourceLimit("limit".into())),
        );
        let commit = Measurement::start(Opcode::TxCommit, Duration::ZERO).unwrap();
        commit.finish(&c, Duration::ZERO, &Err(HpqlError::TransactionConflict));
        assert_eq!(c.statements.load(Relaxed), 2);
        assert_eq!(c.statement_errors.load(Relaxed), 2);
        assert_eq!(c.resource_limit_errors.load(Relaxed), 1);
        assert_eq!(c.transaction_conflicts.load(Relaxed), 1);
        assert_eq!(c.slow_statements.load(Relaxed), 0);
    }

    #[test]
    fn suppressed_slow_logs_still_count() {
        let c = Counters::default();
        let threshold = Duration::from_secs(1);
        for _ in 0..15 {
            let measurement = Measurement {
                operation: "bulk_insert",
                started: Instant::now().checked_sub(threshold),
            };
            measurement.finish(&c, threshold, &Err(HpqlError::AuthFailed));
        }
        assert_eq!(c.slow_statements.load(Relaxed), 15);
        assert_eq!(c.suppressed_slow_logs.load(Relaxed), 5);
    }
}

//! Dual-engine workload runner comparing `SQLite` and embedded HPQL step by step.
//!
//! Checks:
//! - Row-set multiset parity (plus column count parity)
//! - Deterministic `ORDER BY` sequence parity
//! - Error parity (`Ok` vs `Err`, with structured error classification and panic catching)
//! - Prepared (`CompiledGet`) vs ad-hoc execution parity
//! - Cross-engine, mutation-induced, and lifecycle-induced plan-cliff parity
//! - Metamorphic equivalence for mutated queries

use std::any::Any;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use hpql_crypto::MasterKey;
use hpql_embedded::{Database, ExecOutcome, OpenOptions, OwnedEmbeddedTx, StorageDurability};
use tempfile::TempDir;

use crate::model::{
    CompactKind, ExecResult, Mismatch, MismatchKind, MutantQueryStep, MutationRelation, NormVal,
    SqlParam, SqlStep, StepKind, StorageConfig, Workload, WorkloadStep, to_hpql_params,
};
use crate::oracle::SqliteOracle;
use crate::plan::{
    PlanSummary, detect_cross_engine_plan_cliff, detect_lifecycle_plan_cliff,
    detect_mutation_plan_cliff, parse_hpql_plan, parse_sqlite_plan,
};

const MAX_SAMPLE_ROWS: usize = 8;
const MAX_BASELINE_PLANS: usize = 16;

/// Options controlling which checks the differential runner enforces.
#[derive(Debug, Clone, Copy)]
pub struct RunOptions {
    /// Detect cross-engine, mutation, and lifecycle plan cliffs.
    pub check_plan_cliffs: bool,
    /// Verify `Database::prepare_sql` (`CompiledGet` fast path) matches ad-hoc `execute_sql`.
    pub check_prepared_parity: bool,
    /// Re-verify previously indexed query plans after `Compact` and `Reopen` steps.
    pub check_lifecycle_plan_stability: bool,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            check_plan_cliffs: true,
            check_prepared_parity: true,
            check_lifecycle_plan_stability: true,
        }
    }
}

/// Summary of executing a single [`Workload`].
#[derive(Debug, Clone)]
pub struct RunReport {
    /// First detected mismatch, if any.
    pub mismatch: Option<Mismatch>,
    /// Number of steps completed before finishing or stopping on a mismatch.
    pub steps_executed: usize,
    /// Number of query plan comparisons performed.
    pub plans_checked: usize,
}

struct HpqlHandle {
    db: Arc<Database>,
    active_tx: Option<OwnedEmbeddedTx>,
}

impl HpqlHandle {
    fn open(
        path: &Path,
        storage: &StorageConfig,
        key: &MasterKey,
        foreign_keys: bool,
        recursive_triggers: bool,
    ) -> Result<Self> {
        let mut opts = OpenOptions::new()
            .strict_indexes(false)
            .durability(StorageDurability::Normal)
            .cache_bytes(storage.cache_bytes)
            .zone_maps(storage.zone_maps)
            .auto_compact_segments(storage.auto_compact_segments);
        opts = if storage.encrypted {
            opts.encrypted_key(key.duplicate())
        } else {
            opts.unencrypted()
        };
        let db = Arc::new(opts.open(path).context("failed to open HPQL database")?);
        let empty = hpql_embedded::QueryParams::new();
        let fk_sql = if foreign_keys {
            "PRAGMA foreign_keys = ON"
        } else {
            "PRAGMA foreign_keys = OFF"
        };
        let rt_sql = if recursive_triggers {
            "PRAGMA recursive_triggers = ON"
        } else {
            "PRAGMA recursive_triggers = OFF"
        };
        let _ = db.execute_sql(fk_sql, &empty)?;
        let _ = db.execute_sql(rt_sql, &empty)?;
        Ok(Self {
            db,
            active_tx: None,
        })
    }

    fn exec_sql(
        &mut self,
        sql: &str,
        params: &[SqlParam],
    ) -> std::result::Result<ExecResult, String> {
        let hpql_params = to_hpql_params(params);
        let upper = sql.trim_start().to_ascii_uppercase();
        let is_begin =
            upper == "BEGIN" || upper.starts_with("BEGIN ") || upper.starts_with("BEGIN;");
        let is_commit = upper == "COMMIT"
            || upper.starts_with("COMMIT ")
            || upper == "END"
            || upper.starts_with("END ");
        let is_rollback_tx = (upper == "ROLLBACK" || upper.starts_with("ROLLBACK TRANSACTION"))
            && !upper.contains(" TO ");

        let res = catch_unwind(AssertUnwindSafe(|| {
            if is_begin {
                if let Some(tx) = self.active_tx.as_mut() {
                    return tx
                        .execute_sql(sql, &hpql_params)
                        .map(outcome_to_exec_result);
                }
                match self.db.begin_transaction_owned() {
                    Ok(tx) => {
                        self.active_tx = Some(tx);
                        return Ok(ExecResult::OkNoRows);
                    }
                    Err(e) => return Err(e),
                }
            }

            if is_commit {
                if let Some(mut tx) = self.active_tx.take() {
                    return tx.commit().map(|()| ExecResult::OkNoRows);
                }
                return self
                    .db
                    .execute_sql(sql, &hpql_params)
                    .map(outcome_to_exec_result);
            }

            if is_rollback_tx {
                if let Some(mut tx) = self.active_tx.take() {
                    // Use execute_sql so an already-rolled-back transaction (e.g. from RAISE(ROLLBACK))
                    // reports the exact same error as SQLite instead of silently succeeding.
                    return tx
                        .execute_sql(sql, &hpql_params)
                        .map(outcome_to_exec_result);
                }
                return self
                    .db
                    .execute_sql(sql, &hpql_params)
                    .map(outcome_to_exec_result);
            }

            if let Some(tx) = self.active_tx.as_mut() {
                tx.execute_sql(sql, &hpql_params)
                    .map(outcome_to_exec_result)
            } else {
                self.db
                    .execute_sql(sql, &hpql_params)
                    .map(outcome_to_exec_result)
            }
        }));

        match res {
            Ok(Ok(exec_res)) => Ok(exec_res),
            Ok(Err(err)) => Ok(ExecResult::Err(err.to_string())),
            Err(panic_payload) => Err(format_panic(panic_payload.as_ref())),
        }
    }

    fn exec_prepared_sql(
        &mut self,
        sql: &str,
        params: &[SqlParam],
    ) -> std::result::Result<(ExecResult, bool, bool), String> {
        let hpql_params = to_hpql_params(params);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let prep = match self.db.prepare_sql(sql) {
                Ok(p) => p,
                Err(e) => return (ExecResult::Err(e.to_string()), false, false),
            };
            let covering = prep.uses_covering_index();
            let idx_count = prep.uses_index_count();
            let out = if let Some(tx) = self.active_tx.as_mut() {
                tx.execute_prepared_sql(&prep, &hpql_params)
            } else {
                self.db.execute_prepared_sql(&prep, &hpql_params)
            };
            let exec_res = match out {
                Ok(o) => outcome_to_exec_result(o),
                Err(e) => ExecResult::Err(e.to_string()),
            };
            (exec_res, covering, idx_count)
        }));
        match res {
            Ok(v) => Ok(v),
            Err(p) => Err(format_panic(p.as_ref())),
        }
    }

    fn explain_query_plan(
        &mut self,
        sql: &str,
        params: &[SqlParam],
    ) -> std::result::Result<std::result::Result<PlanSummary, String>, String> {
        let explain_sql = format!("EXPLAIN QUERY PLAN {sql}");
        let hpql_params = to_hpql_params(params);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let (uses_covering, uses_index_count) =
                self.db.prepare_sql(sql).map_or((false, false), |p| {
                    (p.uses_covering_index(), p.uses_index_count())
                });
            let outcome = if let Some(tx) = self.active_tx.as_mut() {
                tx.execute_sql(&explain_sql, &hpql_params)
            } else {
                self.db.execute_sql(&explain_sql, &hpql_params)
            };
            match outcome {
                Ok(ExecOutcome::Rows(rows)) => {
                    let mut details = Vec::with_capacity(rows.len());
                    for row in rows.iter() {
                        if let Some(hpql_core::Value::Str(s)) = row.values().get(3) {
                            details.push(s.clone());
                        }
                    }
                    Ok(parse_hpql_plan(&details, uses_covering, uses_index_count))
                }
                Ok(ExecOutcome::Explain(plan)) => {
                    let details: Vec<String> = plan
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(ToOwned::to_owned)
                        .collect();
                    Ok(parse_hpql_plan(&details, uses_covering, uses_index_count))
                }
                Ok(ExecOutcome::Message(msg)) => {
                    Ok(parse_hpql_plan(&[msg], uses_covering, uses_index_count))
                }
                Err(e) => Err(e.to_string()),
            }
        }));
        match res {
            Ok(v) => Ok(v),
            Err(p) => Err(format_panic(p.as_ref())),
        }
    }

    fn run_compact(&mut self, kind: &CompactKind) -> std::result::Result<ExecResult, String> {
        let res = catch_unwind(AssertUnwindSafe(|| match kind {
            CompactKind::FullCompact => self.db.compact().map(|_| ExecResult::OkNoRows),
            CompactKind::MinorCompact => self.db.compact_minor().map(|_| ExecResult::OkNoRows),
            CompactKind::Flush => self.db.flush().map(|()| ExecResult::OkNoRows),
            CompactKind::Checkpoint => self.db.checkpoint().map(|()| ExecResult::OkNoRows),
            CompactKind::Vacuum => {
                let empty = hpql_embedded::QueryParams::new();
                if let Some(tx) = self.active_tx.as_mut() {
                    tx.execute_sql("VACUUM", &empty).map(outcome_to_exec_result)
                } else {
                    self.db
                        .execute_sql("VACUUM", &empty)
                        .map(outcome_to_exec_result)
                }
            }
            CompactKind::SetAutoCompact(limit) => self
                .db
                .set_auto_compact_segments(*limit)
                .map(|()| ExecResult::OkNoRows),
        }));
        match res {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Ok(ExecResult::Err(e.to_string())),
            Err(p) => Err(format_panic(p.as_ref())),
        }
    }

    fn close(mut self) {
        drop(self.active_tx.take());
        drop(self.db);
    }
}

fn outcome_to_exec_result(outcome: ExecOutcome) -> ExecResult {
    match outcome {
        ExecOutcome::Rows(rows) => {
            let columns = rows.columns().len();
            if columns == 0 && rows.is_empty() {
                return ExecResult::OkNoRows;
            }
            let norm_rows: Vec<Vec<NormVal>> = rows
                .iter()
                .map(|r| r.values().iter().cloned().map(NormVal::from_hpql).collect())
                .collect();
            ExecResult::Rows {
                columns,
                rows: norm_rows,
            }
        }
        ExecOutcome::Message(_) | ExecOutcome::Explain(_) => ExecResult::OkNoRows,
    }
}

fn format_panic(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

fn deterministic_key(seed: u64) -> MasterKey {
    let mut bytes = [0u8; 32];
    let mut x = seed ^ 0x51A7_E0F0_C0DE_1234;
    for chunk in bytes.chunks_exact_mut(8) {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    MasterKey::from_bytes(bytes)
}

/// Runs a [`Workload`] end-to-end against both `SQLite` and HPQL using a reusable [`SqliteOracle`].
#[allow(clippy::too_many_lines)]
pub fn run_workload(
    oracle: &mut SqliteOracle,
    workload: &Workload,
    opts: RunOptions,
) -> Result<RunReport> {
    let dir = TempDir::new().context("create tempdir for differential run")?;
    let sqlite_path = dir.path().join("oracle.sqlite");
    let hpql_path = dir.path().join("target.hpqldb");
    let key = deterministic_key(workload.seed);

    oracle.open(
        &sqlite_path,
        workload.initial_foreign_keys,
        workload.initial_recursive_triggers,
    )?;
    let mut hpql = HpqlHandle::open(
        &hpql_path,
        &workload.storage,
        &key,
        workload.initial_foreign_keys,
        workload.initial_recursive_triggers,
    )?;

    // Track observed indexed plans on the current schema epoch so we can detect
    // post-compaction / post-reopen plan cliffs without false positives from DDL changes.
    let mut baseline_plans: HashMap<String, (Vec<SqlParam>, PlanSummary)> = HashMap::new();
    let mut plans_checked = 0usize;
    let mut steps_executed = 0usize;
    let mut current_storage = workload.storage.clone();

    for (idx, step) in workload.steps.iter().enumerate() {
        steps_executed = idx + 1;
        match step {
            WorkloadStep::Sql(sql_step) => {
                if sql_step.kind == StepKind::Ddl {
                    baseline_plans.clear();
                }
                if let Some(m) = execute_sql_step(
                    oracle,
                    &mut hpql,
                    idx,
                    sql_step,
                    opts,
                    &mut baseline_plans,
                    &mut plans_checked,
                )? {
                    hpql.close();
                    let _ = oracle.close();
                    return Ok(RunReport {
                        mismatch: Some(m),
                        steps_executed,
                        plans_checked,
                    });
                }
            }
            WorkloadStep::MutantQuery(mutant_step) => {
                if let Some(m) = execute_mutant_step(
                    oracle,
                    &mut hpql,
                    idx,
                    mutant_step,
                    opts,
                    &mut baseline_plans,
                    &mut plans_checked,
                )? {
                    hpql.close();
                    let _ = oracle.close();
                    return Ok(RunReport {
                        mismatch: Some(m),
                        steps_executed,
                        plans_checked,
                    });
                }
            }
            WorkloadStep::Compact(kind) => {
                let sqlite_res = match kind {
                    CompactKind::Vacuum => oracle.exec("VACUUM", &[])?,
                    CompactKind::Checkpoint => {
                        oracle.exec("PRAGMA wal_checkpoint(TRUNCATE)", &[])?
                    }
                    CompactKind::FullCompact
                    | CompactKind::MinorCompact
                    | CompactKind::Flush
                    | CompactKind::SetAutoCompact(_) => ExecResult::OkNoRows,
                };
                if let CompactKind::SetAutoCompact(lim) = kind {
                    current_storage.auto_compact_segments = *lim;
                }
                let hpql_res = match hpql.run_compact(kind) {
                    Ok(r) => r,
                    Err(panic_msg) => {
                        hpql.close();
                        let _ = oracle.close();
                        return Ok(RunReport {
                            mismatch: Some(Mismatch {
                                kind: MismatchKind::Panic,
                                step_index: idx,
                                signature: format!("panic:compact:{kind:?}"),
                                sql: format!("[COMPACT: {kind:?}]"),
                                detail: format!("HPQL panicked during {kind:?}: {panic_msg}"),
                                sqlite_plan: None,
                                hpql_plan: None,
                                sqlite_sample: None,
                                hpql_sample: None,
                            }),
                            steps_executed,
                            plans_checked,
                        });
                    }
                };
                if let Some(m) = compare_error_parity(
                    idx,
                    "Compact",
                    &format!("[COMPACT: {kind:?}]"),
                    &sqlite_res,
                    &hpql_res,
                ) {
                    hpql.close();
                    let _ = oracle.close();
                    return Ok(RunReport {
                        mismatch: Some(m),
                        steps_executed,
                        plans_checked,
                    });
                }
                if opts.check_plan_cliffs
                    && opts.check_lifecycle_plan_stability
                    && hpql.active_tx.is_none()
                    && let Some(m) = verify_baseline_plans(
                        &mut hpql,
                        idx,
                        &format!("Compact({kind:?})"),
                        &baseline_plans,
                        &mut plans_checked,
                    )
                {
                    hpql.close();
                    let _ = oracle.close();
                    return Ok(RunReport {
                        mismatch: Some(m),
                        steps_executed,
                        plans_checked,
                    });
                }
            }
            WorkloadStep::Reopen(reopen) => {
                hpql.close();
                oracle.close()?;

                current_storage.cache_bytes = reopen.cache_bytes;
                current_storage.zone_maps = reopen.zone_maps;
                current_storage.auto_compact_segments = reopen.auto_compact_segments;

                oracle.open(&sqlite_path, reopen.foreign_keys, reopen.recursive_triggers)?;
                let reopened = catch_unwind(AssertUnwindSafe(|| {
                    HpqlHandle::open(
                        &hpql_path,
                        &current_storage,
                        &key,
                        reopen.foreign_keys,
                        reopen.recursive_triggers,
                    )
                }));
                match reopened {
                    Ok(Ok(handle)) => hpql = handle,
                    Ok(Err(e)) => {
                        let _ = oracle.close();
                        return Ok(RunReport {
                            mismatch: Some(Mismatch {
                                kind: MismatchKind::Error,
                                step_index: idx,
                                signature: "error:sqlite_ok_hpql_err:Reopen:storage".to_owned(),
                                sql: "[REOPEN]".to_owned(),
                                detail: format!("HPQL failed to reopen persisted DB: {e}"),
                                sqlite_plan: None,
                                hpql_plan: None,
                                sqlite_sample: None,
                                hpql_sample: None,
                            }),
                            steps_executed,
                            plans_checked,
                        });
                    }
                    Err(p) => {
                        let _ = oracle.close();
                        return Ok(RunReport {
                            mismatch: Some(Mismatch {
                                kind: MismatchKind::Panic,
                                step_index: idx,
                                signature: "panic:reopen".to_owned(),
                                sql: "[REOPEN]".to_owned(),
                                detail: format!(
                                    "HPQL panicked during reopen: {}",
                                    format_panic(p.as_ref())
                                ),
                                sqlite_plan: None,
                                hpql_plan: None,
                                sqlite_sample: None,
                                hpql_sample: None,
                            }),
                            steps_executed,
                            plans_checked,
                        });
                    }
                }

                if opts.check_plan_cliffs
                    && opts.check_lifecycle_plan_stability
                    && let Some(m) = verify_baseline_plans(
                        &mut hpql,
                        idx,
                        "Reopen",
                        &baseline_plans,
                        &mut plans_checked,
                    )
                {
                    hpql.close();
                    let _ = oracle.close();
                    return Ok(RunReport {
                        mismatch: Some(m),
                        steps_executed,
                        plans_checked,
                    });
                }
            }
        }
    }

    hpql.close();
    let _ = oracle.close();
    Ok(RunReport {
        mismatch: None,
        steps_executed,
        plans_checked,
    })
}

fn verify_baseline_plans(
    hpql: &mut HpqlHandle,
    step_index: usize,
    trigger_label: &str,
    baseline_plans: &HashMap<String, (Vec<SqlParam>, PlanSummary)>,
    plans_checked: &mut usize,
) -> Option<Mismatch> {
    for (sql, (params, before)) in baseline_plans {
        *plans_checked += 1;
        match hpql.explain_query_plan(sql, params) {
            Ok(Ok(after)) => {
                if let Some(detail) = detect_lifecycle_plan_cliff(trigger_label, before, &after) {
                    return Some(Mismatch {
                        kind: MismatchKind::PlanCliff,
                        step_index,
                        signature: format!("plan_cliff:lifecycle:{trigger_label}"),
                        sql: sql.clone(),
                        detail,
                        sqlite_plan: None,
                        hpql_plan: Some(after),
                        sqlite_sample: None,
                        hpql_sample: None,
                    });
                }
            }
            Ok(Err(_)) => {}
            Err(panic_msg) => {
                return Some(Mismatch {
                    kind: MismatchKind::Panic,
                    step_index,
                    signature: format!("panic:explain:{trigger_label}"),
                    sql: sql.clone(),
                    detail: format!(
                        "HPQL panicked in EXPLAIN QUERY PLAN after {trigger_label}: {panic_msg}"
                    ),
                    sqlite_plan: None,
                    hpql_plan: None,
                    sqlite_sample: None,
                    hpql_sample: None,
                });
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn execute_sql_step(
    oracle: &mut SqliteOracle,
    hpql: &mut HpqlHandle,
    step_index: usize,
    step: &SqlStep,
    opts: RunOptions,
    baseline_plans: &mut HashMap<String, (Vec<SqlParam>, PlanSummary)>,
    plans_checked: &mut usize,
) -> Result<Option<Mismatch>> {
    let step_tag = format!("{:?}", step.kind);
    let sqlite_res = oracle.exec(&step.sql, &step.params)?;
    let hpql_res = match hpql.exec_sql(&step.sql, &step.params) {
        Ok(r) => r,
        Err(panic_msg) => {
            return Ok(Some(Mismatch {
                kind: MismatchKind::Panic,
                step_index,
                signature: format!("panic:{step_tag}"),
                sql: step.sql.clone(),
                detail: format!("HPQL panicked executing SQL: {panic_msg}"),
                sqlite_plan: None,
                hpql_plan: None,
                sqlite_sample: None,
                hpql_sample: None,
            }));
        }
    };

    if let Some(m) = compare_error_parity(step_index, &step_tag, &step.sql, &sqlite_res, &hpql_res)
    {
        return Ok(Some(m));
    }

    // Both errored cleanly — done with this step.
    if matches!(sqlite_res, ExecResult::Err(_)) {
        return Ok(None);
    }

    // Side-effect PRAGMAs (e.g. wal_checkpoint, incremental_vacuum) only verify no-error parity.
    if step.kind == StepKind::PragmaSideEffect {
        return Ok(None);
    }

    if let Some(m) = compare_rows_parity(
        step_index,
        &step.sql,
        "sql",
        &sqlite_res,
        &hpql_res,
        step.order_sensitive,
    ) {
        return Ok(Some(m));
    }

    // Verify `prepare_sql` / `CompiledGet` fast path matches ad-hoc execution on read queries.
    if opts.check_prepared_parity && step.check_prepared && step.kind == StepKind::Query {
        match hpql.exec_prepared_sql(&step.sql, &step.params) {
            Ok((prep_res, _, _)) => {
                if let Some(m) = compare_error_parity(
                    step_index,
                    "PreparedQuery",
                    &step.sql,
                    &sqlite_res,
                    &prep_res,
                ) {
                    return Ok(Some(Mismatch {
                        detail: format!("PreparedSql diverged from SQLite: {}", m.detail),
                        ..m
                    }));
                }
                if let Some(m) = compare_rows_parity(
                    step_index,
                    &step.sql,
                    "prepared_vs_sqlite",
                    &sqlite_res,
                    &prep_res,
                    step.order_sensitive,
                ) {
                    return Ok(Some(m));
                }
            }
            Err(panic_msg) => {
                return Ok(Some(Mismatch {
                    kind: MismatchKind::Panic,
                    step_index,
                    signature: "panic:prepared".to_owned(),
                    sql: step.sql.clone(),
                    detail: format!("HPQL panicked executing PreparedSql: {panic_msg}"),
                    sqlite_plan: None,
                    hpql_plan: None,
                    sqlite_sample: None,
                    hpql_sample: None,
                }));
            }
        }
    }

    // Plan-cliff check on SELECT queries.
    if opts.check_plan_cliffs && step.check_plan && step.kind == StepKind::Query {
        *plans_checked += 1;
        let sq_plan_res = oracle.explain_query_plan(&step.sql, &step.params)?;
        let hp_plan_res = match hpql.explain_query_plan(&step.sql, &step.params) {
            Ok(r) => r,
            Err(panic_msg) => {
                return Ok(Some(Mismatch {
                    kind: MismatchKind::Panic,
                    step_index,
                    signature: "panic:explain".to_owned(),
                    sql: step.sql.clone(),
                    detail: format!("HPQL panicked in EXPLAIN QUERY PLAN: {panic_msg}"),
                    sqlite_plan: None,
                    hpql_plan: None,
                    sqlite_sample: None,
                    hpql_sample: None,
                }));
            }
        };
        if let (Ok(sq_lines), Ok(hp_plan)) = (sq_plan_res, hp_plan_res) {
            let sq_plan = parse_sqlite_plan(&sq_lines);
            if let Some(detail) = detect_cross_engine_plan_cliff(&step.sql, &sq_plan, &hp_plan) {
                return Ok(Some(Mismatch {
                    kind: MismatchKind::PlanCliff,
                    step_index,
                    signature: format!("plan_cliff:cross:{:?}_vs_{:?}", sq_plan.tier, hp_plan.tier),
                    sql: step.sql.clone(),
                    detail,
                    sqlite_plan: Some(sq_plan),
                    hpql_plan: Some(hp_plan),
                    sqlite_sample: None,
                    hpql_sample: None,
                }));
            }
            if (hp_plan.tier.is_declared_indexed() || hp_plan.streams_order)
                && baseline_plans.len() < MAX_BASELINE_PLANS
            {
                baseline_plans
                    .entry(step.sql.clone())
                    .or_insert_with(|| (step.params.clone(), hp_plan));
            }
        }
    }

    Ok(None)
}

#[allow(clippy::too_many_lines)]
fn execute_mutant_step(
    oracle: &mut SqliteOracle,
    hpql: &mut HpqlHandle,
    step_index: usize,
    step: &MutantQueryStep,
    opts: RunOptions,
    baseline_plans: &mut HashMap<String, (Vec<SqlParam>, PlanSummary)>,
    plans_checked: &mut usize,
) -> Result<Option<Mismatch>> {
    // 1. Run base query on both engines first (needed for metamorphic + mutation plan-cliff).
    let base_sqlite = oracle.exec(&step.base_sql, &step.base_params)?;
    let base_hpql = match hpql.exec_sql(&step.base_sql, &step.base_params) {
        Ok(r) => r,
        Err(p) => {
            return Ok(Some(Mismatch {
                kind: MismatchKind::Panic,
                step_index,
                signature: format!("panic:mutant_base:{}", step.mutation_name),
                sql: step.base_sql.clone(),
                detail: format!("HPQL panicked executing mutant base query: {p}"),
                sqlite_plan: None,
                hpql_plan: None,
                sqlite_sample: None,
                hpql_sample: None,
            }));
        }
    };
    if let Some(m) = compare_error_parity(
        step_index,
        "MutantBase",
        &step.base_sql,
        &base_sqlite,
        &base_hpql,
    ) {
        return Ok(Some(m));
    }
    if !matches!(base_sqlite, ExecResult::Err(_))
        && let Some(m) = compare_rows_parity(
            step_index,
            &step.base_sql,
            "mutant_base",
            &base_sqlite,
            &base_hpql,
            step.order_sensitive,
        )
    {
        return Ok(Some(m));
    }

    // 2. Run mutated query on both engines.
    let mut_sqlite = oracle.exec(&step.mutant_sql, &step.mutant_params)?;
    let mut_hpql = match hpql.exec_sql(&step.mutant_sql, &step.mutant_params) {
        Ok(r) => r,
        Err(p) => {
            return Ok(Some(Mismatch {
                kind: MismatchKind::Panic,
                step_index,
                signature: format!("panic:mutant:{}", step.mutation_name),
                sql: step.mutant_sql.clone(),
                detail: format!(
                    "HPQL panicked executing `{}` mutant: {p}",
                    step.mutation_name
                ),
                sqlite_plan: None,
                hpql_plan: None,
                sqlite_sample: None,
                hpql_sample: None,
            }));
        }
    };
    let mut_tag = format!("Mutant({})", step.mutation_name);
    if let Some(m) = compare_error_parity(
        step_index,
        &mut_tag,
        &step.mutant_sql,
        &mut_sqlite,
        &mut_hpql,
    ) {
        return Ok(Some(m));
    }
    if matches!(mut_sqlite, ExecResult::Err(_)) {
        return Ok(None);
    }

    let mut_order_sensitive =
        step.order_sensitive && !matches!(step.relation, MutationRelation::EquivalentMultiset);
    if let Some(m) = compare_rows_parity(
        step_index,
        &step.mutant_sql,
        &format!("mutant:{}", step.mutation_name),
        &mut_sqlite,
        &mut_hpql,
        mut_order_sensitive,
    ) {
        return Ok(Some(m));
    }

    // 3. Metamorphic check: HPQL(base) vs HPQL(mutant) when relation promises equivalence.
    if !matches!(base_hpql, ExecResult::Err(_)) {
        match step.relation {
            MutationRelation::Equivalent => {
                // Only assert equivalence when SQLite itself agrees base == mutant (guards against
                // edge cases where SQLite semantics make a rewrite non-equivalent, e.g. NULL ties).
                let sqlite_agrees = compare_rows_parity(
                    step_index,
                    &step.mutant_sql,
                    "oracle_check",
                    &base_sqlite,
                    &mut_sqlite,
                    step.order_sensitive,
                )
                .is_none();
                if sqlite_agrees
                    && let Some(m) = compare_rows_parity(
                        step_index,
                        &step.mutant_sql,
                        &format!("metamorphic:{}", step.mutation_name),
                        &base_hpql,
                        &mut_hpql,
                        step.order_sensitive,
                    )
                {
                    return Ok(Some(m));
                }
            }
            MutationRelation::EquivalentMultiset => {
                let sqlite_agrees = compare_rows_parity(
                    step_index,
                    &step.mutant_sql,
                    "oracle_check",
                    &base_sqlite,
                    &mut_sqlite,
                    false,
                )
                .is_none();
                if sqlite_agrees
                    && let Some(m) = compare_rows_parity(
                        step_index,
                        &step.mutant_sql,
                        &format!("metamorphic_multiset:{}", step.mutation_name),
                        &base_hpql,
                        &mut_hpql,
                        false,
                    )
                {
                    return Ok(Some(m));
                }
            }
            MutationRelation::Differential => {}
        }
    }

    // 4. PreparedSql fast-path parity on mutant query.
    if opts.check_prepared_parity && step.check_prepared {
        match hpql.exec_prepared_sql(&step.mutant_sql, &step.mutant_params) {
            Ok((prep_res, _, _)) => {
                let prep_tag = format!("MutantPrepared({})", step.mutation_name);
                if let Some(m) = compare_error_parity(
                    step_index,
                    &prep_tag,
                    &step.mutant_sql,
                    &mut_sqlite,
                    &prep_res,
                ) {
                    return Ok(Some(m));
                }
                if let Some(m) = compare_rows_parity(
                    step_index,
                    &step.mutant_sql,
                    &format!("mutant_prepared:{}", step.mutation_name),
                    &mut_sqlite,
                    &prep_res,
                    mut_order_sensitive,
                ) {
                    return Ok(Some(m));
                }
            }
            Err(p) => {
                return Ok(Some(Mismatch {
                    kind: MismatchKind::Panic,
                    step_index,
                    signature: format!("panic:mutant_prepared:{}", step.mutation_name),
                    sql: step.mutant_sql.clone(),
                    detail: format!("HPQL panicked executing PreparedSql on mutant: {p}"),
                    sqlite_plan: None,
                    hpql_plan: None,
                    sqlite_sample: None,
                    hpql_sample: None,
                }));
            }
        }
    }

    // 5. Plan-cliff check on mutant (both cross-engine AND base-vs-mutant regression!).
    if opts.check_plan_cliffs && step.check_plan {
        *plans_checked += 1;
        let sq_mut_plan = oracle.explain_query_plan(&step.mutant_sql, &step.mutant_params)?;
        let hp_base_plan = hpql
            .explain_query_plan(&step.base_sql, &step.base_params)
            .ok()
            .and_then(Result::ok);
        if let Some(ref bp) = hp_base_plan
            && (bp.tier.is_declared_indexed() || bp.streams_order)
            && baseline_plans.len() < MAX_BASELINE_PLANS
        {
            baseline_plans
                .entry(step.base_sql.clone())
                .or_insert_with(|| (step.base_params.clone(), bp.clone()));
        }
        let hp_mut_plan = match hpql.explain_query_plan(&step.mutant_sql, &step.mutant_params) {
            Ok(r) => r,
            Err(p) => {
                return Ok(Some(Mismatch {
                    kind: MismatchKind::Panic,
                    step_index,
                    signature: format!("panic:mutant_explain:{}", step.mutation_name),
                    sql: step.mutant_sql.clone(),
                    detail: format!("HPQL panicked in EXPLAIN QUERY PLAN on mutant: {p}"),
                    sqlite_plan: None,
                    hpql_plan: None,
                    sqlite_sample: None,
                    hpql_sample: None,
                }));
            }
        };
        if let (Ok(sq_lines), Ok(hp_mut)) = (sq_mut_plan, hp_mut_plan) {
            let sq_mut = parse_sqlite_plan(&sq_lines);
            if matches!(step.relation, MutationRelation::Equivalent)
                && let Some(hp_base) = hp_base_plan
                && let Some(detail) = detect_mutation_plan_cliff(
                    &step.mutation_name,
                    &step.mutant_sql,
                    &hp_base,
                    &hp_mut,
                    &sq_mut,
                )
            {
                return Ok(Some(Mismatch {
                    kind: MismatchKind::PlanCliff,
                    step_index,
                    signature: format!(
                        "plan_cliff:mutation:{}:{:?}_to_{:?}",
                        step.mutation_name, hp_base.tier, hp_mut.tier
                    ),
                    sql: step.mutant_sql.clone(),
                    detail,
                    sqlite_plan: Some(sq_mut),
                    hpql_plan: Some(hp_mut),
                    sqlite_sample: None,
                    hpql_sample: None,
                }));
            }
            if let Some(detail) = detect_cross_engine_plan_cliff(&step.mutant_sql, &sq_mut, &hp_mut)
            {
                return Ok(Some(Mismatch {
                    kind: MismatchKind::PlanCliff,
                    step_index,
                    signature: format!(
                        "plan_cliff:mutant_cross:{}:{:?}_vs_{:?}",
                        step.mutation_name, sq_mut.tier, hp_mut.tier
                    ),
                    sql: step.mutant_sql.clone(),
                    detail,
                    sqlite_plan: Some(sq_mut),
                    hpql_plan: Some(hp_mut),
                    sqlite_sample: None,
                    hpql_sample: None,
                }));
            }
        }
    }

    Ok(None)
}

fn classify_error(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("syntax error") || lower.contains("unexpected") || lower.contains("expected")
    {
        "syntax"
    } else if lower.contains("no such column") || lower.contains("unknown column") {
        "no_such_column"
    } else if lower.contains("no such table") || lower.contains("unknown table") {
        "no_such_table"
    } else if lower.contains("no such index") || lower.contains("unknown index") {
        "no_such_index"
    } else if lower.contains("foreign key") {
        "foreign_key"
    } else if lower.contains("unique")
        || lower.contains("primary key")
        || lower.contains("duplicate")
    {
        "unique"
    } else if lower.contains("not null") || lower.contains("check") || lower.contains("constraint")
    {
        "constraint"
    } else if lower.contains("transaction") || lower.contains("savepoint") {
        "tx_state"
    } else if lower.contains("storage") {
        "storage"
    } else if lower.contains("type") || lower.contains("mismatch") {
        "type"
    } else {
        "other"
    }
}

fn compare_error_parity(
    step_index: usize,
    step_tag: &str,
    sql: &str,
    sqlite: &ExecResult,
    hpql: &ExecResult,
) -> Option<Mismatch> {
    match (sqlite, hpql) {
        (ExecResult::Err(_), ExecResult::Err(_)) => None,
        (ExecResult::Err(se), other) => {
            let class = classify_error(se);
            Some(Mismatch {
                kind: MismatchKind::Error,
                step_index,
                signature: format!("error:sqlite_err_hpql_ok:{step_tag}:{class}"),
                sql: sql.to_owned(),
                detail: format!(
                    "SQLite returned error `{se}`, but HPQL succeeded with {}",
                    other.summary()
                ),
                sqlite_plan: None,
                hpql_plan: None,
                sqlite_sample: None,
                hpql_sample: None,
            })
        }
        (other, ExecResult::Err(he)) => {
            let class = classify_error(he);
            Some(Mismatch {
                kind: MismatchKind::Error,
                step_index,
                signature: format!("error:sqlite_ok_hpql_err:{step_tag}:{class}"),
                sql: sql.to_owned(),
                detail: format!(
                    "SQLite succeeded with {}, but HPQL returned error `{he}`",
                    other.summary()
                ),
                sqlite_plan: None,
                hpql_plan: None,
                sqlite_sample: None,
                hpql_sample: None,
            })
        }
        _ => None,
    }
}

fn compare_rows_parity(
    step_index: usize,
    sql: &str,
    context_tag: &str,
    expected: &ExecResult,
    actual: &ExecResult,
    order_sensitive: bool,
) -> Option<Mismatch> {
    match (expected, actual) {
        (
            ExecResult::Rows {
                columns: ec,
                rows: er,
            },
            ExecResult::OkNoRows,
        ) => {
            if er.is_empty() {
                None
            } else {
                Some(Mismatch {
                    kind: MismatchKind::RowSet,
                    step_index,
                    signature: format!("rowset:{context_tag}:rows_vs_norows"),
                    sql: sql.to_owned(),
                    detail: format!(
                        "SQLite returned {} rows ({ec} cols), HPQL returned no rows",
                        er.len()
                    ),
                    sqlite_plan: None,
                    hpql_plan: None,
                    sqlite_sample: Some(er.iter().take(MAX_SAMPLE_ROWS).cloned().collect()),
                    hpql_sample: Some(Vec::new()),
                })
            }
        }
        (
            ExecResult::OkNoRows,
            ExecResult::Rows {
                columns: ac,
                rows: ar,
            },
        ) => {
            if ar.is_empty() {
                None
            } else {
                Some(Mismatch {
                    kind: MismatchKind::RowSet,
                    step_index,
                    signature: format!("rowset:{context_tag}:norows_vs_rows"),
                    sql: sql.to_owned(),
                    detail: format!(
                        "SQLite returned no rows, HPQL returned {} rows ({ac} cols)",
                        ar.len()
                    ),
                    sqlite_plan: None,
                    hpql_plan: None,
                    sqlite_sample: Some(Vec::new()),
                    hpql_sample: Some(ar.iter().take(MAX_SAMPLE_ROWS).cloned().collect()),
                })
            }
        }
        (
            ExecResult::Rows {
                columns: ec,
                rows: er,
            },
            ExecResult::Rows {
                columns: ac,
                rows: ar,
            },
        ) => compare_row_matrices(
            step_index,
            sql,
            context_tag,
            *ec,
            er,
            *ac,
            ar,
            order_sensitive,
        ),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_row_matrices(
    step_index: usize,
    sql: &str,
    context_tag: &str,
    ec: usize,
    er: &[Vec<NormVal>],
    ac: usize,
    ar: &[Vec<NormVal>],
    order_sensitive: bool,
) -> Option<Mismatch> {
    if ec != ac && (!er.is_empty() || !ar.is_empty()) {
        return Some(Mismatch {
            kind: MismatchKind::RowSet,
            step_index,
            signature: format!("rowset:{context_tag}:col_count"),
            sql: sql.to_owned(),
            detail: format!("column count mismatch: SQLite={ec}, HPQL={ac}"),
            sqlite_plan: None,
            hpql_plan: None,
            sqlite_sample: Some(er.iter().take(MAX_SAMPLE_ROWS).cloned().collect()),
            hpql_sample: Some(ar.iter().take(MAX_SAMPLE_ROWS).cloned().collect()),
        });
    }

    if er == ar {
        return None;
    }

    // Compare multisets canonically to distinguish RowSet vs Ordering mismatches!
    let mut er_sorted = er.to_vec();
    let mut ar_sorted = ar.to_vec();
    er_sorted.sort();
    ar_sorted.sort();

    if er_sorted != ar_sorted {
        let first_diff = er_sorted
            .iter()
            .zip(ar_sorted.iter())
            .enumerate()
            .find(|(_, (a, b))| a != b)
            .map_or_else(
                || {
                    format!(
                        "row count differs: sqlite={} vs hpql={}",
                        er.len(),
                        ar.len()
                    )
                },
                |(i, (a, b))| format!("first sorted diff at row {i}: sqlite={a:?} vs hpql={b:?}"),
            );
        return Some(Mismatch {
            kind: MismatchKind::RowSet,
            step_index,
            signature: format!("rowset:{context_tag}:multiset"),
            sql: sql.to_owned(),
            detail: format!("row-set mismatch ({context_tag}): {first_diff}"),
            sqlite_plan: None,
            hpql_plan: None,
            sqlite_sample: Some(er.iter().take(MAX_SAMPLE_ROWS).cloned().collect()),
            hpql_sample: Some(ar.iter().take(MAX_SAMPLE_ROWS).cloned().collect()),
        });
    }

    // Same multiset! If order is deterministic, report an Ordering mismatch.
    if order_sensitive {
        let first_pos = er
            .iter()
            .zip(ar.iter())
            .enumerate()
            .find(|(_, (a, b))| a != b)
            .map_or_else(
                || "row order differs".to_owned(),
                |(i, (a, b))| format!("first order diff at index {i}: sqlite={a:?} vs hpql={b:?}"),
            );
        return Some(Mismatch {
            kind: MismatchKind::Ordering,
            step_index,
            signature: format!("ordering:{context_tag}"),
            sql: sql.to_owned(),
            detail: format!(
                "ordering mismatch ({context_tag}, same multiset of {} rows): {first_pos}",
                er.len()
            ),
            sqlite_plan: None,
            hpql_plan: None,
            sqlite_sample: Some(er.iter().take(MAX_SAMPLE_ROWS).cloned().collect()),
            hpql_sample: Some(ar.iter().take(MAX_SAMPLE_ROWS).cloned().collect()),
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_ordering_from_rowset_mismatches() {
        let sqlite = ExecResult::Rows {
            columns: 2,
            rows: vec![
                vec![NormVal::Int(1), NormVal::Text("a".to_owned())],
                vec![NormVal::Int(2), NormVal::Text("b".to_owned())],
            ],
        };
        let swapped = ExecResult::Rows {
            columns: 2,
            rows: vec![
                vec![NormVal::Int(2), NormVal::Text("b".to_owned())],
                vec![NormVal::Int(1), NormVal::Text("a".to_owned())],
            ],
        };
        let different = ExecResult::Rows {
            columns: 2,
            rows: vec![
                vec![NormVal::Int(1), NormVal::Text("a".to_owned())],
                vec![NormVal::Int(3), NormVal::Text("c".to_owned())],
            ],
        };

        // Unordered query: swapped multiset is equivalent.
        assert!(
            compare_rows_parity(0, "SELECT id, tag FROM t", "sql", &sqlite, &swapped, false)
                .is_none()
        );
        // Deterministic ORDER BY: swapped rows must report MismatchKind::Ordering!
        let ord = compare_rows_parity(
            0,
            "SELECT id, tag FROM t ORDER BY id ASC",
            "sql",
            &sqlite,
            &swapped,
            true,
        )
        .expect("ordering mismatch");
        assert_eq!(ord.kind, MismatchKind::Ordering);
        assert_eq!(ord.signature, "ordering:sql");

        // Different multiset must report MismatchKind::RowSet even when order_sensitive=true.
        let rs = compare_rows_parity(
            0,
            "SELECT id, tag FROM t ORDER BY id ASC",
            "sql",
            &sqlite,
            &different,
            true,
        )
        .expect("rowset mismatch");
        assert_eq!(rs.kind, MismatchKind::RowSet);
        assert_eq!(rs.signature, "rowset:sql:multiset");
    }

    #[test]
    fn classifies_error_signatures_by_step_and_reason() {
        let ok = ExecResult::OkNoRows;
        let syn = ExecResult::Err("syntax error at byte 12: expected expression".to_owned());
        let fk = ExecResult::Err("storage error: foreign key references unknown target".to_owned());

        let m1 = compare_error_parity(3, "Query", "SELECT 1", &ok, &syn).expect("err");
        assert_eq!(m1.kind, MismatchKind::Error);
        assert_eq!(m1.signature, "error:sqlite_ok_hpql_err:Query:syntax");

        let m2 = compare_error_parity(0, "Ddl", "CREATE TABLE ...", &ok, &fk).expect("err");
        assert_eq!(m2.signature, "error:sqlite_ok_hpql_err:Ddl:foreign_key");
        assert_ne!(m1.signature, m2.signature);
    }
}

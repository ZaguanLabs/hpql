//! Hierarchical delta-debugging (`ddmin`), DDL/schema stripping, and SQL-clause minimizer
//! for failing row-set, ordering, error, and plan-cliff workloads.

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::model::{
    Mismatch, MismatchKind, SqlStep, StepKind, StorageConfig, Workload, WorkloadStep,
};
use crate::mutator::{find_top_level_where_span, inline_positional_params};
use crate::oracle::SqliteOracle;
use crate::runner::{RunOptions, run_workload};

/// Controls how aggressively the minimizer shrinks a failing [`Workload`].
#[derive(Debug, Clone, Copy)]
pub struct MinimizeOptions {
    /// Maximum candidate evaluations before stopping early.
    pub max_evals: usize,
    /// When `true`, preserves both [`MismatchKind`] and the structured mismatch signature
    /// (preventing error/plan-cliff signature slipping during reduction).
    pub preserve_signature: bool,
    /// When `true`, after truncating to the triggering step, requires smaller candidates to
    /// reproduce the mismatch at that pinned triggering step (`cand.steps.len() - 1`) rather
    /// than slipping onto an unrelated earlier failure.
    pub pin_trigger_step: bool,
    /// Runner options used during replay verification.
    pub run_options: RunOptions,
}

impl Default for MinimizeOptions {
    fn default() -> Self {
        Self {
            max_evals: 300,
            preserve_signature: true,
            pin_trigger_step: true,
            run_options: RunOptions::default(),
        }
    }
}

/// Result of minimizing a failing workload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinimizedReport {
    pub original_steps: usize,
    pub minimized_steps: usize,
    pub original_sql_bytes: usize,
    pub minimized_sql_bytes: usize,
    pub evaluations: usize,
    pub workload: Workload,
    pub mismatch: Mismatch,
}

struct Minimizer<'a> {
    oracle: &'a mut SqliteOracle,
    opts: MinimizeOptions,
    target_kind: MismatchKind,
    target_sig_key: String,
    evals: usize,
}

impl<'a> Minimizer<'a> {
    fn new(oracle: &'a mut SqliteOracle, opts: MinimizeOptions, initial: &Mismatch) -> Self {
        Self {
            oracle,
            opts,
            target_kind: initial.kind,
            target_sig_key: signature_key(initial.kind, &initial.signature),
            evals: 0,
        }
    }

    const fn budget_exhausted(&self) -> bool {
        self.evals >= self.opts.max_evals
    }

    fn matches_target(&self, m: &Mismatch, cand_len: usize, enforce_pin: bool) -> bool {
        if m.kind != self.target_kind {
            return false;
        }
        if enforce_pin && self.opts.pin_trigger_step && m.step_index + 1 != cand_len {
            return false;
        }
        if !self.opts.preserve_signature {
            return true;
        }
        signature_key(m.kind, &m.signature) == self.target_sig_key
    }

    fn try_candidate(&mut self, cand: &Workload) -> Result<Option<Mismatch>> {
        if self.budget_exhausted() {
            return Ok(None);
        }
        self.evals += 1;
        let report = run_workload(self.oracle, cand, self.opts.run_options)?;
        Ok(report
            .mismatch
            .filter(|m| self.matches_target(m, cand.steps.len(), true)))
    }
}

fn signature_key(kind: MismatchKind, sig: &str) -> String {
    let take_n = match kind {
        MismatchKind::Error => 4,
        MismatchKind::PlanCliff => 3,
        MismatchKind::RowSet | MismatchKind::Ordering | MismatchKind::Panic => 2,
    };
    sig.split(':').take(take_n).collect::<Vec<_>>().join(":")
}

/// Minimizes `workload` while preserving the detected `initial_mismatch`.
///
/// Runs prefix truncation, mutant-to-SQL promotion, transaction & savepoint unwrapping,
/// Zeller `ddmin` step reduction, bound-parameter inlining, multi-row `INSERT` tuple shrinking,
/// `CREATE TABLE` constraint & unused-column pruning, failing SQL / `MutantQuery` clause
/// shrinking, literal simplification, and storage/reopen flag normalization to a fixed point.
#[allow(clippy::too_many_lines)]
pub fn minimize_workload(
    oracle: &mut SqliteOracle,
    workload: &Workload,
    initial_mismatch: &Mismatch,
    opts: MinimizeOptions,
) -> Result<MinimizedReport> {
    let original_steps = workload.steps.len();
    let original_sql_bytes = workload.sql_bytes();

    let mut min = Minimizer::new(oracle, opts, initial_mismatch);
    let mut best = workload.clone();
    let mut best_mismatch = initial_mismatch.clone();

    // Phase 0: Prefix truncation right to the triggering step.
    if best_mismatch.step_index + 1 < best.steps.len() {
        let mut trunc = best.clone();
        trunc.steps.truncate(best_mismatch.step_index + 1);
        if let Some(m) = min.try_candidate(&trunc)? {
            best = trunc;
            best_mismatch = m;
        }
    }

    // Phase 1: If the triggering step is a MutantQuery, try promoting its mutant_sql to a plain Sql step.
    if let Some(WorkloadStep::MutantQuery(mq)) = best.steps.last().cloned() {
        let mut promoted = best.clone();
        if let Some(last) = promoted.steps.last_mut() {
            *last = WorkloadStep::Sql(SqlStep {
                sql: mq.mutant_sql,
                params: mq.mutant_params,
                kind: StepKind::Query,
                order_sensitive: mq.order_sensitive,
                check_plan: mq.check_plan,
                check_prepared: mq.check_prepared,
            });
        }
        // Promotion changes context tag from `Mutant(...)` to `Query` / `sql`, so allow matching by kind
        // when the mismatch isn't strictly a mutation-specific cliff/metamorphic bug.
        let can_relax = !best_mismatch.signature.starts_with("plan_cliff:mutation:")
            && !best_mismatch.signature.starts_with("rowset:metamorphic")
            && !best_mismatch.signature.starts_with("ordering:metamorphic");
        if can_relax && !min.budget_exhausted() {
            min.evals += 1;
            let report = run_workload(min.oracle, &promoted, min.opts.run_options)?;
            if let Some(m) = report.mismatch
                && m.kind == best_mismatch.kind
                && m.step_index + 1 == promoted.steps.len()
            {
                min.target_sig_key = signature_key(m.kind, &m.signature);
                best = promoted;
                best_mismatch = m;
            }
        }
    }

    // Phase 1.5: Fast 1-eval bulk drop of non-final read-only queries/mutants/checked-pragmas
    // (cuts typical 80-step workloads in half immediately without spending dozens of ddmin evals).
    if best.steps.len() > 2
        && !min.budget_exhausted()
        && !best_mismatch.signature.starts_with("plan_cliff:lifecycle:")
    {
        let last_idx = best.steps.len() - 1;
        let mut stripped = best.clone();
        stripped.steps = best
            .steps
            .iter()
            .enumerate()
            .filter(|(idx, step)| {
                *idx == last_idx
                    || !matches!(
                        step,
                        WorkloadStep::MutantQuery(_)
                            | WorkloadStep::Sql(SqlStep {
                                kind: StepKind::Query | StepKind::PragmaChecked,
                                ..
                            })
                    )
            })
            .map(|(_, s)| s.clone())
            .collect();
        if stripped.steps.len() < best.steps.len()
            && let Some(m) = min.try_candidate(&stripped)?
        {
            best = stripped;
            best_mismatch = m;
        }
    }

    // Iterate shrinking phases to a fixed point.
    for _round in 0..8 {
        if min.budget_exhausted() {
            break;
        }
        let before_steps = best.steps.len();
        let before_bytes = best.sql_bytes();

        // Phase 2: Transaction block & savepoint unwrapping / removal.
        shrink_tx_blocks(&mut min, &mut best, &mut best_mismatch)?;
        shrink_savepoint_blocks(&mut min, &mut best, &mut best_mismatch)?;
        if min.budget_exhausted() {
            break;
        }

        // Phase 3: Zeller ddmin over prefix steps (keeping triggering step pinned at end).
        ddmin_steps(&mut min, &mut best, &mut best_mismatch)?;
        if min.budget_exhausted() {
            break;
        }

        // Phase 4: Inline bound `?` parameters to literals when not required for the bug.
        inline_step_params(&mut min, &mut best, &mut best_mismatch)?;
        if min.budget_exhausted() {
            break;
        }

        // Phase 5: Shrink multi-row INSERT VALUES (...), (...).
        shrink_multi_row_inserts(&mut min, &mut best, &mut best_mismatch)?;
        if min.budget_exhausted() {
            break;
        }

        // Phase 6: Simplify CREATE TABLE constraints & prune unused non-PK columns across DDL+INSERT.
        shrink_ddl_schemas(&mut min, &mut best, &mut best_mismatch)?;
        if min.budget_exhausted() {
            break;
        }

        // Phase 7: Simplify failing SQL / MutantQuery clauses & long string/JSON literals.
        shrink_failing_query(&mut min, &mut best, &mut best_mismatch)?;
        shrink_insert_literals(&mut min, &mut best, &mut best_mismatch)?;
        if min.budget_exhausted() {
            break;
        }

        // Phase 8: Normalize optional workload storage/reopen/pragma flags.
        normalize_workload_flags(&mut min, &mut best, &mut best_mismatch)?;

        let after_steps = best.steps.len();
        let after_bytes = best.sql_bytes();
        if after_steps == before_steps && after_bytes == before_bytes {
            break;
        }
    }

    let minimized_steps = best.steps.len();
    let minimized_sql_bytes = best.sql_bytes();
    Ok(MinimizedReport {
        original_steps,
        minimized_steps,
        original_sql_bytes,
        minimized_sql_bytes,
        evaluations: min.evals,
        workload: best,
        mismatch: best_mismatch,
    })
}

fn shrink_tx_blocks(
    min: &mut Minimizer<'_>,
    best: &mut Workload,
    best_mismatch: &mut Mismatch,
) -> Result<()> {
    let mut i = 0;
    while i + 1 < best.steps.len() && !min.budget_exhausted() {
        let is_begin = matches!(
            &best.steps[i],
            WorkloadStep::Sql(s) if s.sql.trim_start().to_ascii_uppercase().starts_with("BEGIN")
        );
        if !is_begin {
            i += 1;
            continue;
        }

        // Find matching COMMIT / ROLLBACK before the final triggering step.
        let mut end = None;
        for j in (i + 1)..best.steps.len().saturating_sub(1) {
            if let WorkloadStep::Sql(s) = &best.steps[j] {
                let u = s.sql.trim_start().to_ascii_uppercase();
                if u == "COMMIT"
                    || u.starts_with("COMMIT ")
                    || u == "END"
                    || u.starts_with("END ")
                    || ((u == "ROLLBACK" || u.starts_with("ROLLBACK TRANSACTION"))
                        && !u.contains(" TO "))
                {
                    end = Some(j);
                    break;
                }
            }
        }

        if let Some(end_idx) = end {
            // 1. Try deleting the entire transaction block.
            let mut drop_block = best.clone();
            drop_block.steps.drain(i..=end_idx);
            if let Some(m) = min.try_candidate(&drop_block)? {
                truncate_to_mismatch(&mut drop_block, &m);
                *best = drop_block;
                *best_mismatch = m;
                continue;
            }
            // 2. If it was a COMMIT block with no SAVEPOINT inside, try unwrapping BEGIN + COMMIT.
            let is_commit = matches!(
                &best.steps[end_idx],
                WorkloadStep::Sql(s) if {
                    let u = s.sql.trim_start().to_ascii_uppercase();
                    u == "COMMIT" || u.starts_with("COMMIT ") || u == "END" || u.starts_with("END ")
                }
            );
            let has_savepoint = best.steps[(i + 1)..end_idx].iter().any(|st| {
                matches!(
                    st,
                    WorkloadStep::Sql(s) if s.sql.to_ascii_uppercase().contains("SAVEPOINT")
                )
            });
            if is_commit && !has_savepoint {
                let mut unwrap_block = best.clone();
                unwrap_block.steps.remove(end_idx);
                unwrap_block.steps.remove(i);
                if let Some(m) = min.try_candidate(&unwrap_block)? {
                    truncate_to_mismatch(&mut unwrap_block, &m);
                    *best = unwrap_block;
                    *best_mismatch = m;
                    continue;
                }
            }
        }
        i += 1;
    }
    Ok(())
}

fn shrink_savepoint_blocks(
    min: &mut Minimizer<'_>,
    best: &mut Workload,
    best_mismatch: &mut Mismatch,
) -> Result<()> {
    let mut i = 0;
    while i + 1 < best.steps.len() && !min.budget_exhausted() {
        let sp_name = match &best.steps[i] {
            WorkloadStep::Sql(s) => s
                .sql
                .trim()
                .strip_prefix("SAVEPOINT ")
                .map(str::trim)
                .map(ToOwned::to_owned),
            _ => None,
        };
        let Some(name) = sp_name else {
            i += 1;
            continue;
        };

        // Look for matching RELEASE SAVEPOINT <name> or ROLLBACK TO SAVEPOINT <name>.
        let mut match_end = None;
        for j in (i + 1)..best.steps.len().saturating_sub(1) {
            if let WorkloadStep::Sql(s) = &best.steps[j] {
                let u = s.sql.trim().to_ascii_uppercase();
                let rel = format!("RELEASE SAVEPOINT {}", name.to_ascii_uppercase());
                let rbk = format!("ROLLBACK TO SAVEPOINT {}", name.to_ascii_uppercase());
                if u == rel || u == rbk {
                    match_end = Some((j, u == rel));
                    break;
                }
            }
        }

        if let Some((end_idx, is_release)) = match_end {
            // 1. Try deleting the entire savepoint block.
            let mut drop_sp = best.clone();
            drop_sp.steps.drain(i..=end_idx);
            if let Some(m) = min.try_candidate(&drop_sp)? {
                truncate_to_mismatch(&mut drop_sp, &m);
                *best = drop_sp;
                *best_mismatch = m;
                continue;
            }
            // 2. If released, try dropping only the SAVEPOINT + RELEASE markers.
            if is_release {
                let mut unwrap_sp = best.clone();
                unwrap_sp.steps.remove(end_idx);
                unwrap_sp.steps.remove(i);
                if let Some(m) = min.try_candidate(&unwrap_sp)? {
                    truncate_to_mismatch(&mut unwrap_sp, &m);
                    *best = unwrap_sp;
                    *best_mismatch = m;
                    continue;
                }
            }
        }
        i += 1;
    }
    Ok(())
}

fn ddmin_steps(
    min: &mut Minimizer<'_>,
    best: &mut Workload,
    best_mismatch: &mut Mismatch,
) -> Result<()> {
    if best.steps.len() <= 1 {
        return Ok(());
    }

    let mut n = 2usize;
    while best.steps.len() > 1 && !min.budget_exhausted() {
        let prefix_len = best.steps.len() - 1;
        if prefix_len == 0 {
            break;
        }
        let chunks = n.min(prefix_len);
        let chunk_size = prefix_len.div_ceil(chunks);
        let mut reduced = false;

        // First try keeping ONLY one chunk + final step (fast logarithmic collapse!).
        if chunks > 1 {
            for c in 0..chunks {
                if min.budget_exhausted() {
                    break;
                }
                let start = c * chunk_size;
                let end = (start + chunk_size).min(prefix_len);
                if start >= end {
                    continue;
                }
                let mut cand = best.clone();
                let mut new_steps = Vec::with_capacity((end - start) + 1);
                new_steps.extend_from_slice(&best.steps[start..end]);
                new_steps.push(best.steps[prefix_len].clone());
                cand.steps = new_steps;
                if let Some(m) = min.try_candidate(&cand)? {
                    truncate_to_mismatch(&mut cand, &m);
                    *best = cand;
                    *best_mismatch = m;
                    n = 2;
                    reduced = true;
                    break;
                }
            }
        }
        if reduced {
            continue;
        }

        // Next try removing each chunk (complement).
        for c in 0..chunks {
            if min.budget_exhausted() {
                break;
            }
            let start = c * chunk_size;
            let end = (start + chunk_size).min(prefix_len);
            if start >= end {
                continue;
            }
            let mut cand = best.clone();
            let mut new_steps = Vec::with_capacity(best.steps.len() - (end - start));
            new_steps.extend_from_slice(&best.steps[..start]);
            new_steps.extend_from_slice(&best.steps[end..]);
            cand.steps = new_steps;
            if let Some(m) = min.try_candidate(&cand)? {
                truncate_to_mismatch(&mut cand, &m);
                *best = cand;
                *best_mismatch = m;
                n = chunks.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        if chunks >= prefix_len {
            break;
        }
        n = (chunks * 2).min(prefix_len);
    }

    // Also try removing ALL prefix steps (does the final step fail on an empty DB?).
    if best.steps.len() > 1 && !min.budget_exhausted() {
        let mut solo = best.clone();
        if let Some(last) = solo.steps.pop() {
            solo.steps = vec![last];
            if let Some(m) = min.try_candidate(&solo)? {
                *best = solo;
                *best_mismatch = m;
            }
        }
    }

    Ok(())
}

fn inline_step_params(
    min: &mut Minimizer<'_>,
    best: &mut Workload,
    best_mismatch: &mut Mismatch,
) -> Result<()> {
    for idx in 0..best.steps.len() {
        if min.budget_exhausted() {
            break;
        }
        match &best.steps[idx] {
            WorkloadStep::Sql(s) if !s.params.is_empty() => {
                if let Some(inlined) = inline_positional_params(&s.sql, &s.params) {
                    let mut cand = best.clone();
                    if let WorkloadStep::Sql(cs) = &mut cand.steps[idx] {
                        cs.sql = inlined;
                        cs.params.clear();
                    }
                    if let Some(m) = min.try_candidate(&cand)? {
                        *best = cand;
                        *best_mismatch = m;
                    }
                }
            }
            WorkloadStep::MutantQuery(mq)
                if !mq.base_params.is_empty() || !mq.mutant_params.is_empty() =>
            {
                let mut cand = best.clone();
                let mut changed = false;
                if let WorkloadStep::MutantQuery(cmq) = &mut cand.steps[idx] {
                    if !cmq.base_params.is_empty()
                        && let Some(inlined) =
                            inline_positional_params(&cmq.base_sql, &cmq.base_params)
                    {
                        cmq.base_sql = inlined;
                        cmq.base_params.clear();
                        changed = true;
                    }
                    if !cmq.mutant_params.is_empty()
                        && let Some(inlined) =
                            inline_positional_params(&cmq.mutant_sql, &cmq.mutant_params)
                    {
                        cmq.mutant_sql = inlined;
                        cmq.mutant_params.clear();
                        changed = true;
                    }
                }
                if changed && let Some(m) = min.try_candidate(&cand)? {
                    *best = cand;
                    *best_mismatch = m;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn shrink_multi_row_inserts(
    min: &mut Minimizer<'_>,
    best: &mut Workload,
    best_mismatch: &mut Mismatch,
) -> Result<()> {
    for idx in 0..best.steps.len() {
        if min.budget_exhausted() {
            break;
        }
        let WorkloadStep::Sql(step) = &best.steps[idx] else {
            continue;
        };
        if !step.params.is_empty() {
            continue;
        }
        let Some((prefix, tuples, suffix)) = split_insert_values(&step.sql) else {
            continue;
        };
        if tuples.len() <= 1 {
            continue;
        }

        let mut kept = tuples;
        let mut ti = 0;
        while ti < kept.len() && kept.len() > 1 && !min.budget_exhausted() {
            let mut trial_tuples = kept.clone();
            trial_tuples.remove(ti);
            let new_sql = format!("{prefix}{}{suffix}", trial_tuples.join(", "));
            let mut cand = best.clone();
            if let WorkloadStep::Sql(cs) = &mut cand.steps[idx] {
                cs.sql = new_sql;
            }
            if let Some(m) = min.try_candidate(&cand)? {
                kept = trial_tuples;
                *best = cand;
                *best_mismatch = m;
            } else {
                ti += 1;
            }
        }
    }
    Ok(())
}

/// Strips optional modifiers and unused columns from `CREATE TABLE` statements (and matching `INSERT`s).
#[allow(clippy::too_many_lines)]
fn shrink_ddl_schemas(
    min: &mut Minimizer<'_>,
    best: &mut Workload,
    best_mismatch: &mut Mismatch,
) -> Result<()> {
    for idx in 0..best.steps.len() {
        if min.budget_exhausted() {
            break;
        }
        let WorkloadStep::Sql(step) = &best.steps[idx] else {
            continue;
        };
        if step.kind != StepKind::Ddl || !step.sql.to_ascii_uppercase().starts_with("CREATE TABLE ")
        {
            continue;
        }

        // 1. Strip redundant table/column modifiers one by one.
        let modifier_patterns = [
            " WITHOUT ROWID",
            " AUTOINCREMENT",
            " COLLATE NOCASE",
            " NOT NULL",
            " UNIQUE",
            " DEFAULT 0.0",
            " DEFAULT 0",
            " DEFAULT ''",
            " DEFAULT '{}'",
            " DEFAULT X''",
            " CHECK (v IS NULL OR v >= -1000)",
        ];
        for pat in modifier_patterns {
            if min.budget_exhausted() {
                break;
            }
            let current_sql = match &best.steps[idx] {
                WorkloadStep::Sql(s) => s.sql.clone(),
                _ => break,
            };
            if !current_sql.contains(pat) {
                continue;
            }
            // Don't strip NOT NULL from PK cols on WITHOUT ROWID tables unless WITHOUT ROWID is already gone.
            let trial_sql = current_sql.replacen(pat, "", 1);
            let mut cand = best.clone();
            if let WorkloadStep::Sql(cs) = &mut cand.steps[idx] {
                cs.sql = trial_sql;
            }
            if let Some(m) = min.try_candidate(&cand)? {
                *best = cand;
                *best_mismatch = m;
            }
        }

        // 2. Try dropping individual non-PK columns from CREATE TABLE + matching INSERT steps!
        let Some((tbl_name, col_defs, tail)) = parse_create_table_defs(match &best.steps[idx] {
            WorkloadStep::Sql(s) => &s.sql,
            _ => continue,
        }) else {
            continue;
        };
        let mut kept_defs = col_defs;
        let mut cidx = 0usize;
        while cidx < kept_defs.len() && kept_defs.len() > 1 && !min.budget_exhausted() {
            let def = kept_defs[cidx].trim();
            let def_upper = def.to_ascii_uppercase();
            if def_upper.starts_with("PRIMARY KEY") || def_upper.contains("PRIMARY KEY") {
                cidx += 1;
                continue;
            }
            let Some(col_name) = def.split_whitespace().next().map(ToOwned::to_owned) else {
                cidx += 1;
                continue;
            };
            // Don't drop a column that appears in a composite PRIMARY KEY(...) constraint.
            let in_table_pk = kept_defs.iter().any(|d| {
                let u = d.trim().to_ascii_uppercase();
                u.starts_with("PRIMARY KEY") && d.contains(&col_name)
            });
            if in_table_pk {
                cidx += 1;
                continue;
            }

            let mut next_defs = kept_defs.clone();
            next_defs.remove(cidx);
            let mut cand = best.clone();
            if let WorkloadStep::Sql(cs) = &mut cand.steps[idx] {
                cs.sql = format!("CREATE TABLE {tbl_name} ({}){tail}", next_defs.join(", "));
            }
            // Also strip this column from any single-statement INSERT INTO <tbl_name> (...) VALUES (...)
            for step_mut in &mut cand.steps {
                if let WorkloadStep::Sql(s) = step_mut
                    && s.params.is_empty()
                    && let Some(rewritten) = strip_col_from_insert(&s.sql, &tbl_name, &col_name)
                {
                    s.sql = rewritten;
                }
            }
            if let Some(m) = min.try_candidate(&cand)? {
                kept_defs = next_defs;
                *best = cand;
                *best_mismatch = m;
            } else {
                cidx += 1;
            }
        }
    }
    Ok(())
}

fn shrink_failing_query(
    min: &mut Minimizer<'_>,
    best: &mut Workload,
    best_mismatch: &mut Mismatch,
) -> Result<()> {
    let Some(last_idx) = best.steps.len().checked_sub(1) else {
        return Ok(());
    };
    match best.steps[last_idx].clone() {
        WorkloadStep::Sql(step) if step.params.is_empty() => {
            let mut current_sql = step.sql;
            for candidate_sql in generate_sql_shrinks(&current_sql, best_mismatch.kind) {
                if min.budget_exhausted() {
                    break;
                }
                if candidate_sql.len() >= current_sql.len() {
                    continue;
                }
                let mut cand = best.clone();
                if let WorkloadStep::Sql(cs) = &mut cand.steps[last_idx] {
                    cs.sql.clone_from(&candidate_sql);
                }
                if let Some(m) = min.try_candidate(&cand)? {
                    current_sql = candidate_sql;
                    *best = cand;
                    *best_mismatch = m;
                }
            }
        }
        WorkloadStep::MutantQuery(mq)
            if mq.base_params.is_empty() && mq.mutant_params.is_empty() =>
        {
            let mut cur_mut = mq.mutant_sql;
            for cand_sql in generate_sql_shrinks(&cur_mut, best_mismatch.kind) {
                if min.budget_exhausted() {
                    break;
                }
                if cand_sql.len() >= cur_mut.len() {
                    continue;
                }
                let mut cand = best.clone();
                if let WorkloadStep::MutantQuery(cmq) = &mut cand.steps[last_idx] {
                    cmq.mutant_sql.clone_from(&cand_sql);
                }
                if let Some(m) = min.try_candidate(&cand)? {
                    cur_mut = cand_sql;
                    *best = cand;
                    *best_mismatch = m;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Simplifies long JSON or text literals inside `INSERT` statements when not needed for the bug.
fn shrink_insert_literals(
    min: &mut Minimizer<'_>,
    best: &mut Workload,
    best_mismatch: &mut Mismatch,
) -> Result<()> {
    for idx in 0..best.steps.len() {
        if min.budget_exhausted() {
            break;
        }
        let WorkloadStep::Sql(step) = &best.steps[idx] else {
            continue;
        };
        if step.kind != StepKind::Dml || !step.params.is_empty() {
            continue;
        }
        let literals = find_long_single_quoted_literals(&step.sql, 12);
        for (start, end) in literals.into_iter().rev() {
            if min.budget_exhausted() {
                break;
            }
            let current_sql = match &best.steps[idx] {
                WorkloadStep::Sql(s) => s.sql.clone(),
                _ => break,
            };
            if end > current_sql.len() {
                continue;
            }
            let original = &current_sql[start..end];
            let replacement = if original.starts_with("'{") {
                "'{}'"
            } else {
                "'a'"
            };
            if replacement.len() >= original.len() {
                continue;
            }
            let mut trial = String::with_capacity(current_sql.len());
            trial.push_str(&current_sql[..start]);
            trial.push_str(replacement);
            trial.push_str(&current_sql[end..]);

            let mut cand = best.clone();
            if let WorkloadStep::Sql(cs) = &mut cand.steps[idx] {
                cs.sql = trial;
            }
            if let Some(m) = min.try_candidate(&cand)? {
                *best = cand;
                *best_mismatch = m;
            }
        }
    }
    Ok(())
}

fn normalize_workload_flags(
    min: &mut Minimizer<'_>,
    best: &mut Workload,
    best_mismatch: &mut Mismatch,
) -> Result<()> {
    let default_storage = StorageConfig::default();

    if best.storage.encrypted && !min.budget_exhausted() {
        let mut cand = best.clone();
        cand.storage.encrypted = false;
        if let Some(m) = min.try_candidate(&cand)? {
            *best = cand;
            *best_mismatch = m;
        }
    }
    if best.storage.auto_compact_segments.is_some() && !min.budget_exhausted() {
        let mut cand = best.clone();
        cand.storage.auto_compact_segments = None;
        if let Some(m) = min.try_candidate(&cand)? {
            *best = cand;
            *best_mismatch = m;
        }
    }
    if !best.storage.zone_maps && !min.budget_exhausted() {
        let mut cand = best.clone();
        cand.storage.zone_maps = true;
        if let Some(m) = min.try_candidate(&cand)? {
            *best = cand;
            *best_mismatch = m;
        }
    }
    if best.storage.cache_bytes != default_storage.cache_bytes && !min.budget_exhausted() {
        let mut cand = best.clone();
        cand.storage.cache_bytes = default_storage.cache_bytes;
        if let Some(m) = min.try_candidate(&cand)? {
            *best = cand;
            *best_mismatch = m;
        }
    }
    if best.initial_foreign_keys && !min.budget_exhausted() {
        let mut cand = best.clone();
        cand.initial_foreign_keys = false;
        if let Some(m) = min.try_candidate(&cand)? {
            *best = cand;
            *best_mismatch = m;
        }
    }
    if best.initial_recursive_triggers && !min.budget_exhausted() {
        let mut cand = best.clone();
        cand.initial_recursive_triggers = false;
        if let Some(m) = min.try_candidate(&cand)? {
            *best = cand;
            *best_mismatch = m;
        }
    }

    // Normalize any surviving ReopenSpec flags to defaults if not required for reproduction.
    for idx in 0..best.steps.len() {
        if min.budget_exhausted() {
            break;
        }
        if let WorkloadStep::Reopen(spec) = &best.steps[idx] {
            let needs_norm = spec.cache_bytes != default_storage.cache_bytes
                || !spec.zone_maps
                || spec.auto_compact_segments.is_some();
            if needs_norm {
                let mut cand = best.clone();
                if let WorkloadStep::Reopen(cs) = &mut cand.steps[idx] {
                    cs.cache_bytes = default_storage.cache_bytes;
                    cs.zone_maps = true;
                    cs.auto_compact_segments = None;
                }
                if let Some(m) = min.try_candidate(&cand)? {
                    *best = cand;
                    *best_mismatch = m;
                }
            }
        }
    }

    Ok(())
}

fn truncate_to_mismatch(cand: &mut Workload, m: &Mismatch) {
    if m.step_index + 1 < cand.steps.len() {
        cand.steps.truncate(m.step_index + 1);
    }
}

fn parse_create_table_defs(sql: &str) -> Option<(String, Vec<String>, String)> {
    let open = sql.find('(')?;
    let close = sql.rfind(')')?;
    if close <= open {
        return None;
    }
    let header = sql[..open].trim();
    let tbl_name = header.split_whitespace().last()?.to_owned();
    let inner = &sql[(open + 1)..close];
    let defs: Vec<String> = split_top_level_commas(inner)
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let tail = sql[(close + 1)..].to_owned();
    Some((tbl_name, defs, tail))
}

fn strip_col_from_insert(sql: &str, tbl_name: &str, col_name: &str) -> Option<String> {
    let upper = sql.to_ascii_uppercase();
    let needle = format!("INTO {} (", tbl_name.to_ascii_uppercase());
    let into_pos = upper.find(&needle)?;
    let col_open = into_pos + needle.len() - 1;
    let col_close_rel = sql[(col_open + 1)..].find(')')?;
    let col_close = col_open + 1 + col_close_rel;

    let cols: Vec<&str> = sql[(col_open + 1)..col_close]
        .split(',')
        .map(str::trim)
        .collect();
    let drop_idx = cols.iter().position(|&c| c == col_name)?;
    if cols.len() <= 1 {
        return None;
    }
    let (prefix_to_vals, tuples, suffix) = split_insert_values(sql)?;

    let new_cols: Vec<&str> = cols
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != drop_idx)
        .map(|(_, c)| *c)
        .collect();

    let mut new_tuples = Vec::with_capacity(tuples.len());
    for tup in tuples {
        let inner = tup.strip_prefix('(')?.strip_suffix(')')?;
        let vals = split_top_level_commas(inner);
        if vals.len() != cols.len() {
            return None;
        }
        let kept_vals: Vec<&str> = vals
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != drop_idx)
            .map(|(_, v)| v.trim())
            .collect();
        new_tuples.push(format!("({})", kept_vals.join(", ")));
    }

    let before_cols = &prefix_to_vals[..=col_open];
    let after_cols = &prefix_to_vals[col_close..];
    Some(format!(
        "{before_cols}{}{after_cols}{}{suffix}",
        new_cols.join(", "),
        new_tuples.join(", ")
    ))
}

fn find_long_single_quoted_literals(sql: &str, min_len: usize) -> Vec<(usize, usize)> {
    let bytes = sql.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if i.saturating_sub(start) >= min_len {
                spans.push((start, i));
            }
        } else {
            i += 1;
        }
    }
    spans
}

fn split_insert_values(sql: &str) -> Option<(String, Vec<String>, String)> {
    let upper = sql.to_ascii_uppercase();
    let vpos = upper.find(" VALUES ")?;
    let val_start = vpos + " VALUES ".len();
    let rest = &sql[val_start..];
    let bytes = rest.as_bytes();

    let mut tuples = Vec::new();
    let mut i = 0usize;
    let mut last_end = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'(' {
            break;
        }
        let start = i;
        let mut depth = 0usize;
        let mut in_single = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_single {
                if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'\'' => in_single = true,
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        i += 1;
                        tuples.push(rest[start..i].to_owned());
                        last_end = i;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    if tuples.is_empty() {
        return None;
    }
    Some((
        sql[..val_start].to_owned(),
        tuples,
        rest[last_end..].to_owned(),
    ))
}

fn generate_sql_shrinks(sql: &str, kind: MismatchKind) -> Vec<String> {
    let mut out = Vec::new();
    let upper = sql.to_ascii_uppercase();

    // 1. Drop LIMIT / OFFSET if present at top level.
    if let Some(pos) = find_top_level_keyword(sql, "LIMIT") {
        out.push(sql[..pos].trim_end().to_owned());
    }

    // 2. Drop ORDER BY if not an ordering bug.
    if kind != MismatchKind::Ordering
        && let Some(pos) = find_top_level_keyword(sql, "ORDER")
    {
        let tail = find_top_level_keyword(&sql[pos..], "LIMIT").map(|l| &sql[pos + l..]);
        let shrunk = match tail {
            Some(t) => format!("{} {t}", sql[..pos].trim_end()),
            None => sql[..pos].trim_end().to_owned(),
        };
        out.push(shrunk);
    }

    // 3. Remove DISTINCT keyword.
    if upper.starts_with("SELECT DISTINCT ") {
        out.push(format!("SELECT {}", &sql["SELECT DISTINCT ".len()..]));
    }

    // 4. Shrink SELECT projection list by dropping individual columns.
    if upper.starts_with("SELECT ")
        && let Some(from_pos) = find_top_level_keyword(sql, "FROM")
    {
        let prefix = if upper.starts_with("SELECT DISTINCT ") {
            "SELECT DISTINCT "
        } else {
            "SELECT "
        };
        let proj = sql[prefix.len()..from_pos].trim();
        let items = split_top_level_commas(proj);
        if items.len() > 1 {
            for skip in 0..items.len() {
                let kept: Vec<&str> = items
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != skip)
                    .map(|(_, s)| s.trim())
                    .collect();
                out.push(format!("{prefix}{} {}", kept.join(", "), &sql[from_pos..]));
            }
        }
    }

    // 5. Simplify WHERE clause: split on top-level AND/OR, strip outer parens, or drop WHERE.
    if let Some((ws, we)) = find_top_level_where_span(sql) {
        let where_expr = sql[ws..we].trim();
        for op in ["AND", "OR"] {
            let parts = split_top_level_bool(where_expr, op);
            if parts.len() > 1 {
                for p in parts {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() {
                        let mut s = String::new();
                        s.push_str(&sql[..ws]);
                        s.push_str(trimmed);
                        s.push_str(&sql[we..]);
                        out.push(s);
                    }
                }
            }
        }
        if where_expr.starts_with('(') && where_expr.ends_with(')') && where_expr.len() > 2 {
            let inner = &where_expr[1..where_expr.len() - 1];
            let mut s = String::new();
            s.push_str(&sql[..ws]);
            s.push_str(inner.trim());
            s.push_str(&sql[we..]);
            out.push(s);
        }
        if let Some(w_kw) = find_top_level_keyword(sql, "WHERE") {
            let before = sql[..w_kw].trim_end();
            let after = sql[we..].trim_start();
            let joined = if after.is_empty() {
                before.to_owned()
            } else {
                format!("{before} {after}")
            };
            out.push(joined);
        }
    }

    out
}

fn find_top_level_keyword(sql: &str, kw: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && b.is_ascii_alphabetic() => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if sql[start..i].eq_ignore_ascii_case(kw) {
                    return Some(start);
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&s[start..]);
    out
}

fn split_top_level_bool<'a>(s: &'a str, op: &str) -> Vec<&'a str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && b.is_ascii_alphabetic() => {
                let wstart = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if s[wstart..i].eq_ignore_ascii_case(op) {
                    out.push(&s[start..wstart]);
                    start = i;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&s[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_column_from_multi_row_insert() {
        let sql = "INSERT INTO t0 (id, v, score, tag) VALUES (1, 2, 3.5, 'a'), (4, 5, 6.5, 'b')";
        let stripped = strip_col_from_insert(sql, "t0", "score").expect("strip score");
        assert_eq!(
            stripped,
            "INSERT INTO t0 (id, v, tag) VALUES (1, 2, 'a'), (4, 5, 'b')"
        );
    }

    #[test]
    fn signature_key_preserves_error_specificity() {
        assert_eq!(
            signature_key(MismatchKind::Error, "error:sqlite_ok_hpql_err:Query:syntax"),
            "error:sqlite_ok_hpql_err:Query:syntax"
        );
        assert_ne!(
            signature_key(MismatchKind::Error, "error:sqlite_ok_hpql_err:Query:syntax"),
            signature_key(
                MismatchKind::Error,
                "error:sqlite_ok_hpql_err:Ddl:foreign_key"
            )
        );
    }
}

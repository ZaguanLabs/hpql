#![forbid(unsafe_code)]

//! End-to-end integration tests for `hpql-sqldiff`:
//! - Clean dual-engine workload parity across DDL, DML, triggers, FTS5, PRAGMAs,
//!   compactions, encrypted & unencrypted reopens, uncommitted-tx rollback, and query mutations
//! - Detection & delta-debugging minimization of `RowSet`, `Error` (with anti-slip verification),
//!   and `PlanCliff` (cross-engine and mutation-induced) mismatches
//! - Deterministic workload generation, JSON round-trip, and campaign artifact export

use hpql_sqldiff::generator::{GeneratorConfig, generate_workload};
use hpql_sqldiff::minimizer::{MinimizeOptions, minimize_workload};
use hpql_sqldiff::model::{
    CompactKind, MismatchKind, MutantQueryStep, MutationRelation, ReopenSpec, SqlParam, SqlStep,
    StepKind, StorageConfig, Workload, WorkloadStep,
};
use hpql_sqldiff::oracle::SqliteOracle;
use hpql_sqldiff::plan::PlanTier;
use hpql_sqldiff::runner::{RunOptions, run_workload};
use hpql_sqldiff::{CampaignConfig, run_campaign};
use tempfile::TempDir;

fn sql_step(sql: &str, kind: StepKind) -> WorkloadStep {
    WorkloadStep::Sql(SqlStep {
        sql: sql.to_owned(),
        params: Vec::new(),
        kind,
        order_sensitive: kind == StepKind::Query || kind == StepKind::PragmaChecked,
        check_plan: false,
        check_prepared: kind == StepKind::Query,
    })
}

fn query_step(sql: &str, params: Vec<SqlParam>, check_plan: bool) -> WorkloadStep {
    WorkloadStep::Sql(SqlStep {
        sql: sql.to_owned(),
        params,
        kind: StepKind::Query,
        order_sensitive: true,
        check_plan,
        check_prepared: true,
    })
}

#[test]
#[allow(clippy::too_many_lines)]
fn clean_workload_with_pragmas_compactions_reopens_and_mutations_passes() {
    let mut oracle = SqliteOracle::spawn().expect("spawn sqlite oracle");

    let workload = Workload {
        seed: 42,
        initial_foreign_keys: true,
        initial_recursive_triggers: true,
        storage: StorageConfig {
            encrypted: true,
            cache_bytes: 256 * 1024,
            zone_maps: true,
            auto_compact_segments: Some(2),
        },
        steps: vec![
            sql_step(
                "CREATE TABLE parents (id INTEGER PRIMARY KEY AUTOINCREMENT, v INTEGER NOT NULL DEFAULT 0 CHECK (v >= -100), tag TEXT COLLATE NOCASE, doc TEXT NOT NULL DEFAULT '{}', raw BLOB, v2 INTEGER GENERATED ALWAYS AS (v * 2) VIRTUAL)",
                StepKind::Ddl,
            ),
            sql_step("CREATE INDEX idx_parents_v ON parents (v)", StepKind::Ddl),
            sql_step(
                "CREATE TABLE children (cid INTEGER PRIMARY KEY, pid INTEGER REFERENCES parents(id) ON DELETE CASCADE, note TEXT)",
                StepKind::Ddl,
            ),
            sql_step(
                "CREATE TABLE audit (aid INTEGER PRIMARY KEY AUTOINCREMENT, src_id INTEGER, kind TEXT NOT NULL)",
                StepKind::Ddl,
            ),
            sql_step(
                "CREATE TRIGGER trg_ins AFTER INSERT ON parents BEGIN INSERT INTO audit (src_id, kind) VALUES (NEW.id, 'ins'); END",
                StepKind::Ddl,
            ),
            sql_step(
                "CREATE VIRTUAL TABLE docs_fts USING fts5(title, body, tokenize='unicode61')",
                StepKind::Ddl,
            ),
            // Seed rows with bound params + BLOB + JSON + Unicode
            WorkloadStep::Sql(SqlStep {
                sql: "INSERT INTO parents (id, v, tag, doc, raw) VALUES (?, ?, ?, ?, ?), (?, ?, ?, ?, ?)".to_owned(),
                params: vec![
                    SqlParam::Int(1),
                    SqlParam::Int(10),
                    SqlParam::Text("Alpha".to_owned()),
                    SqlParam::Text(r#"{"k":1,"tag":"red"}"#.to_owned()),
                    SqlParam::Blob(vec![0x00, 0xFF]),
                    SqlParam::Int(2),
                    SqlParam::Int(20),
                    SqlParam::Text("RÉSUMÉ".to_owned()),
                    SqlParam::Text(r#"{"k":2,"tag":"blue"}"#.to_owned()),
                    SqlParam::Blob(b"abc".to_vec()),
                ],
                kind: StepKind::Dml,
                order_sensitive: false,
                check_plan: false,
                check_prepared: false,
            }),
            sql_step(
                "INSERT INTO children (cid, pid, note) VALUES (100, 1, 'c1'), (101, 2, 'c2')",
                StepKind::Dml,
            ),
            sql_step(
                "INSERT INTO docs_fts (title, body) VALUES ('t1', 'run the storage engine fast'), ('t2', 'compaction keeps every row')",
                StepKind::Dml,
            ),
            // Indexed queries + plan checks
            query_step(
                "SELECT id, v, v2, tag, length(tag), length(raw) FROM parents WHERE v = ? ORDER BY id ASC",
                vec![SqlParam::Int(10)],
                true,
            ),
            query_step(
                "SELECT id, v FROM parents WHERE id = 2 ORDER BY id ASC",
                Vec::new(),
                true,
            ),
            // Equivalence-preserving + TLP + NoREC mutations
            WorkloadStep::MutantQuery(MutantQueryStep {
                mutation_name: "commute_comparison".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: "SELECT id, v FROM parents WHERE v = 10 ORDER BY id ASC".to_owned(),
                base_params: Vec::new(),
                mutant_sql: "SELECT id, v FROM parents WHERE 10 = v ORDER BY id ASC".to_owned(),
                mutant_params: Vec::new(),
                order_sensitive: true,
                check_plan: true,
                check_prepared: true,
            }),
            WorkloadStep::MutantQuery(MutantQueryStep {
                mutation_name: "tlp_partition".to_owned(),
                relation: MutationRelation::EquivalentMultiset,
                base_sql: "SELECT id, v FROM parents".to_owned(),
                base_params: Vec::new(),
                mutant_sql: "SELECT id, v FROM parents WHERE (v > 10) UNION ALL SELECT id, v FROM parents WHERE NOT (v > 10) UNION ALL SELECT id, v FROM parents WHERE (v > 10) IS NULL".to_owned(),
                mutant_params: Vec::new(),
                order_sensitive: false,
                check_plan: false,
                check_prepared: true,
            }),
            WorkloadStep::MutantQuery(MutantQueryStep {
                mutation_name: "norec_count".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: "SELECT COUNT(*) FROM parents WHERE (v >= 10)".to_owned(),
                base_params: Vec::new(),
                mutant_sql: "SELECT COALESCE(SUM(CASE WHEN (v >= 10) THEN 1 ELSE 0 END), 0) FROM parents".to_owned(),
                mutant_params: Vec::new(),
                order_sensitive: true,
                check_plan: false,
                check_prepared: true,
            }),
            // Transaction + nested savepoint rollback + commit
            sql_step("BEGIN", StepKind::TxControl),
            sql_step(
                "INSERT INTO parents (id, v, tag, doc) VALUES (3, 30, 'gamma', '{}')",
                StepKind::Dml,
            ),
            sql_step("SAVEPOINT sp1", StepKind::TxControl),
            sql_step(
                "INSERT INTO parents (id, v, tag, doc) VALUES (4, 40, 'temp', '{}')",
                StepKind::Dml,
            ),
            sql_step("ROLLBACK TO SAVEPOINT sp1", StepKind::TxControl),
            sql_step("RELEASE SAVEPOINT sp1", StepKind::TxControl),
            sql_step("COMMIT", StepKind::TxControl),
            // PRAGMAs
            sql_step("PRAGMA user_version = 1234", StepKind::PragmaSideEffect),
            sql_step("PRAGMA user_version", StepKind::PragmaChecked),
            sql_step("PRAGMA application_id = 5678", StepKind::PragmaSideEffect),
            sql_step("PRAGMA application_id", StepKind::PragmaChecked),
            sql_step("PRAGMA integrity_check", StepKind::PragmaChecked),
            // Compactions & storage perturbations (also verifies lifecycle plan stability!)
            WorkloadStep::Compact(CompactKind::Flush),
            WorkloadStep::Compact(CompactKind::MinorCompact),
            WorkloadStep::Compact(CompactKind::FullCompact),
            WorkloadStep::Compact(CompactKind::Checkpoint),
            WorkloadStep::Compact(CompactKind::Vacuum),
            // Uncommitted transaction + crash/reopen rollback parity
            sql_step("BEGIN", StepKind::TxControl),
            sql_step(
                "INSERT INTO parents (id, v, tag, doc) VALUES (99, 999, 'rolled_back', '{}')",
                StepKind::Dml,
            ),
            WorkloadStep::Reopen(ReopenSpec {
                cache_bytes: 0,
                zone_maps: false,
                auto_compact_segments: None,
                foreign_keys: true,
                recursive_triggers: true,
            }),
            // Post-reopen persistence + PRAGMA + FTS5 + FK cascade verification
            sql_step("PRAGMA user_version", StepKind::PragmaChecked),
            sql_step("PRAGMA application_id", StepKind::PragmaChecked),
            query_step(
                "SELECT id, v, v2, tag FROM parents ORDER BY id ASC",
                Vec::new(),
                false,
            ),
            query_step(
                "SELECT aid, src_id, kind FROM audit ORDER BY aid ASC",
                Vec::new(),
                false,
            ),
            query_step(
                "SELECT rowid, title FROM docs_fts WHERE docs_fts MATCH 'NEAR(\"run\" \"engine\", 4)' ORDER BY rowid ASC",
                Vec::new(),
                false,
            ),
            sql_step("DELETE FROM parents WHERE id = 1", StepKind::Dml),
            // PRAGMA foreign_key_list (`NO ACTION` default) + ON DELETE CASCADE total_changes()
            sql_step("PRAGMA foreign_key_list(children)", StepKind::PragmaChecked),
            query_step("SELECT changes(), total_changes()", Vec::new(), false),
            query_step(
                "SELECT cid, pid, note FROM children ORDER BY cid ASC",
                Vec::new(),
                false,
            ),
            // ROLLBACK preserves connection-level changes()/total_changes()
            sql_step("BEGIN", StepKind::TxControl),
            sql_step(
                "INSERT INTO parents (id, v, tag, doc) VALUES (77, 77, 'tmp', '{}')",
                StepKind::Dml,
            ),
            sql_step("ROLLBACK", StepKind::TxControl),
            query_step("SELECT changes(), total_changes()", Vec::new(), false),
        ],
    };

    let report = run_workload(&mut oracle, &workload, RunOptions::default()).expect("run workload");
    assert!(
        report.mismatch.is_none(),
        "expected clean parity, got mismatch: {:?}",
        report.mismatch
    );
    assert!(
        report.plans_checked >= 5,
        "expected plan checks including post-compact/post-reopen baseline stability checks, got {}",
        report.plans_checked
    );
}

#[test]
fn detects_and_minimizes_rowset_mismatch() {
    let mut oracle = SqliteOracle::spawn().expect("spawn sqlite oracle");

    // Noisy 16-step workload culminating in a deterministic RowSet mismatch caused by
    // SQLite's non-AUTOINCREMENT hidden-rowid reuse after deleting all rows vs HPQL's
    // monotonic transactional AUTO_INCREMENT sequence.
    let workload = Workload {
        seed: 4,
        initial_foreign_keys: true,
        initial_recursive_triggers: true,
        storage: StorageConfig {
            encrypted: true,
            cache_bytes: 64 * 1024,
            zone_maps: false,
            auto_compact_segments: Some(2),
        },
        steps: vec![
            sql_step(
                "CREATE TABLE noise_a (id INTEGER PRIMARY KEY, x INTEGER)",
                StepKind::Ddl,
            ),
            sql_step(
                "INSERT INTO noise_a (id, x) VALUES (1, 10), (2, 20)",
                StepKind::Dml,
            ),
            sql_step(
                "CREATE TABLE t_rowid (a INTEGER, tag TEXT DEFAULT '', doc TEXT NOT NULL DEFAULT '{}')",
                StepKind::Ddl,
            ),
            sql_step("CREATE INDEX idx_noise ON noise_a (x)", StepKind::Ddl),
            sql_step("BEGIN", StepKind::TxControl),
            sql_step("SAVEPOINT sp1", StepKind::TxControl),
            sql_step("INSERT INTO noise_a (id, x) VALUES (3, 30)", StepKind::Dml),
            sql_step("RELEASE SAVEPOINT sp1", StepKind::TxControl),
            sql_step("COMMIT", StepKind::TxControl),
            WorkloadStep::Sql(SqlStep {
                sql: "INSERT INTO t_rowid (a, tag, doc) VALUES (?, ?, ?), (?, ?, ?)".to_owned(),
                params: vec![
                    SqlParam::Int(10),
                    SqlParam::Text("alpha".to_owned()),
                    SqlParam::Text(r#"{"k":1}"#.to_owned()),
                    SqlParam::Int(20),
                    SqlParam::Text("beta".to_owned()),
                    SqlParam::Text(r#"{"k":2}"#.to_owned()),
                ],
                kind: StepKind::Dml,
                order_sensitive: false,
                check_plan: false,
                check_prepared: false,
            }),
            sql_step("DELETE FROM t_rowid WHERE a > 0", StepKind::Dml),
            WorkloadStep::Compact(CompactKind::Flush),
            WorkloadStep::Compact(CompactKind::FullCompact),
            WorkloadStep::Reopen(ReopenSpec {
                cache_bytes: 0,
                zone_maps: false,
                auto_compact_segments: Some(2),
                foreign_keys: true,
                recursive_triggers: true,
            }),
            sql_step("PRAGMA user_version = 7", StepKind::PragmaSideEffect),
            sql_step(
                "INSERT INTO t_rowid (a, tag, doc) VALUES (30, 'gamma', '{}')",
                StepKind::Dml,
            ),
            query_step(
                "SELECT id, x FROM noise_a ORDER BY id ASC",
                Vec::new(),
                false,
            ),
            query_step(
                "SELECT rowid, a FROM t_rowid ORDER BY rowid ASC",
                Vec::new(),
                false,
            ),
        ],
    };

    let run_rep = run_workload(&mut oracle, &workload, RunOptions::default()).expect("run");
    let initial = run_rep.mismatch.expect("expected RowSet mismatch");
    assert_eq!(initial.kind, MismatchKind::RowSet);

    let min = minimize_workload(&mut oracle, &workload, &initial, MinimizeOptions::default())
        .expect("minimize");
    assert!(
        min.minimized_steps <= 5,
        "expected <= 5 minimized steps, got {}:\n{}",
        min.minimized_steps,
        min.workload.to_transcript()
    );
    assert!(
        min.minimized_sql_bytes * 2 < min.original_sql_bytes,
        "expected >50% SQL byte reduction ({} -> {})",
        min.original_sql_bytes,
        min.minimized_sql_bytes
    );
    assert!(
        !min.workload.storage.encrypted,
        "encryption flag should normalize"
    );

    // Replaying the minimized workload must deterministically reproduce the same RowSet diff.
    let replay = run_workload(&mut oracle, &min.workload, RunOptions::default()).expect("replay");
    let replay_m = replay.mismatch.expect("replay must reproduce");
    assert_eq!(replay_m.kind, MismatchKind::RowSet);
}

#[test]
fn detects_and_minimizes_error_mismatch_without_signature_slip() {
    let mut oracle = SqliteOracle::spawn().expect("spawn sqlite oracle");

    // Includes the exact forward-FK trap (`t1 REFERENCES t0(id)`) that could cause a naive
    // minimizer to slip from a Query:syntax error onto a Ddl:foreign_key error when dropping `t0`.
    let workload = Workload {
        seed: 8,
        initial_foreign_keys: true,
        initial_recursive_triggers: false,
        storage: StorageConfig::default(),
        steps: vec![
            sql_step(
                "CREATE TABLE t0 (id INTEGER PRIMARY KEY, x INTEGER)",
                StepKind::Ddl,
            ),
            sql_step(
                "CREATE TABLE t1 (id INTEGER PRIMARY KEY, v INTEGER REFERENCES t0(id) ON DELETE CASCADE, tag TEXT)",
                StepKind::Ddl,
            ),
            sql_step("INSERT INTO t0 (id, x) VALUES (1, 10)", StepKind::Dml),
            sql_step(
                "INSERT INTO t1 (id, v, tag) VALUES (1, 1, 'a')",
                StepKind::Dml,
            ),
            WorkloadStep::Compact(CompactKind::MinorCompact),
            WorkloadStep::Reopen(ReopenSpec {
                cache_bytes: 64 * 1024,
                zone_maps: true,
                auto_compact_segments: None,
                foreign_keys: true,
                recursive_triggers: false,
            }),
            query_step(
                "SELECT id, row_number() OVER w FROM t1 WINDOW w AS (ORDER BY id)",
                Vec::new(),
                false,
            ),
        ],
    };

    let run_rep = run_workload(&mut oracle, &workload, RunOptions::default()).expect("run");
    let initial = run_rep.mismatch.expect("expected Error mismatch");
    assert_eq!(initial.kind, MismatchKind::Error);
    assert_eq!(initial.signature, "error:sqlite_ok_hpql_err:Query:syntax");

    let min = minimize_workload(&mut oracle, &workload, &initial, MinimizeOptions::default())
        .expect("minimize");
    assert_eq!(min.mismatch.kind, MismatchKind::Error);
    assert_eq!(
        min.mismatch.signature, "error:sqlite_ok_hpql_err:Query:syntax",
        "minimizer must NOT slip onto Ddl:foreign_key!"
    );
    assert!(
        min.minimized_steps <= 3,
        "expected <= 3 steps, got {}:\n{}",
        min.minimized_steps,
        min.workload.to_transcript()
    );
    assert!(
        min.mismatch.sql.contains("WINDOW"),
        "minimized failing query should still be the WINDOW query, got: {}",
        min.mismatch.sql
    );
}

#[test]
fn optimizer_plan_cliff_regressions_all_pass_cleanly() {
    let mut oracle = SqliteOracle::spawn().expect("spawn sqlite oracle");

    let workload = Workload {
        seed: 44,
        initial_foreign_keys: false,
        initial_recursive_triggers: false,
        storage: StorageConfig::default(),
        steps: vec![
            sql_step(
                "CREATE TABLE t1 (id INTEGER PRIMARY KEY, a INTEGER, v INTEGER, tag TEXT COLLATE NOCASE)",
                StepKind::Ddl,
            ),
            sql_step("CREATE INDEX idx_t1_a ON t1 (a DESC)", StepKind::Ddl),
            sql_step("CREATE INDEX idx_t1_tag ON t1 (tag)", StepKind::Ddl),
            sql_step(
                "CREATE TABLE t_nc_pk (k TEXT PRIMARY KEY COLLATE NOCASE, v INTEGER) WITHOUT ROWID",
                StepKind::Ddl,
            ),
            sql_step(
                "CREATE TABLE t_comp (k1 INTEGER, k2 INTEGER, doc TEXT, PRIMARY KEY (k1, k2)) WITHOUT ROWID",
                StepKind::Ddl,
            ),
            sql_step(
                "CREATE TABLE t_uq (id INTEGER PRIMARY KEY, tag TEXT NOT NULL UNIQUE)",
                StepKind::Ddl,
            ),
            sql_step(
                "INSERT INTO t1 VALUES (1, NULL, 10, 'beta'), (2, 5, 20, 'BETA'), (3, 9, 30, 'Alpha')",
                StepKind::Dml,
            ),
            sql_step(
                "INSERT INTO t_nc_pk VALUES ('Alpha', 1), ('beta', 2)",
                StepKind::Dml,
            ),
            sql_step(
                "INSERT INTO t_comp VALUES (1, 10, 'x'), (2, 20, 'y'), (3, 30, 'z')",
                StepKind::Dml,
            ),
            sql_step(
                "INSERT INTO t_uq VALUES (1, 'z'), (2, 'a'), (3, 'm')",
                StepKind::Dml,
            ),
            query_step(
                "SELECT id, tag FROM t1 WHERE a IS NULL ORDER BY id ASC",
                Vec::new(),
                true,
            ),
            query_step(
                "SELECT id, a FROM t1 WHERE a IS NOT NULL ORDER BY a DESC, id ASC",
                Vec::new(),
                true,
            ),
            query_step(
                "SELECT id, v FROM t1 WHERE tag = 'BETA' ORDER BY id ASC",
                Vec::new(),
                true,
            ),
            query_step(
                "SELECT id, v FROM t1 WHERE tag IN ('BETA') ORDER BY id ASC",
                Vec::new(),
                true,
            ),
            query_step(
                "SELECT COALESCE(MAX(id), -1) AS m1, MAX(id) + 1 AS m2 FROM t1",
                Vec::new(),
                true,
            ),
            query_step(
                "SELECT v FROM t_nc_pk WHERE k = 'BETA' COLLATE NOCASE",
                Vec::new(),
                true,
            ),
            query_step(
                "SELECT v FROM t_nc_pk WHERE v > 0 ORDER BY k ASC LIMIT 2",
                Vec::new(),
                true,
            ),
            query_step(
                "SELECT doc FROM t_comp WHERE k1 IN (1, 3) ORDER BY k1 ASC, k2 ASC",
                Vec::new(),
                true,
            ),
            query_step(
                "SELECT id FROM t_uq ORDER BY tag DESC, id ASC LIMIT 2 OFFSET 1",
                Vec::new(),
                true,
            ),
        ],
    };

    let rep = run_workload(&mut oracle, &workload, RunOptions::default()).expect("run");
    assert!(
        rep.mismatch.is_none(),
        "expected zero plan cliffs or row diffs, got: {:?}",
        rep.mismatch
    );
    assert!(rep.plans_checked >= 9);
}

#[test]
fn detects_and_minimizes_mutant_query_plan_cliff() {
    let mut oracle = SqliteOracle::spawn().expect("spawn sqlite oracle");

    // Noisy encrypted/compacted/reopened workload culminating in a mutation-induced PlanCliff:
    // `v = 10` uses IndexScan on HPQL, whereas rewriting it to `v IS 10` keeps IndexSeek on
    // SQLite (`SEARCH t1 USING INDEX idx_t1_v (v=?)`) while HPQL falls back to FULL_SCAN.
    let workload = Workload {
        seed: 45,
        initial_foreign_keys: false,
        initial_recursive_triggers: false,
        storage: StorageConfig {
            encrypted: true,
            ..StorageConfig::default()
        },
        steps: vec![
            sql_step("CREATE TABLE decoy (id INTEGER PRIMARY KEY)", StepKind::Ddl),
            sql_step("INSERT INTO decoy (id) VALUES (1)", StepKind::Dml),
            sql_step(
                "CREATE TABLE t1 (id INTEGER PRIMARY KEY, v INTEGER, tag TEXT)",
                StepKind::Ddl,
            ),
            sql_step("CREATE INDEX idx_t1_v ON t1 (v)", StepKind::Ddl),
            sql_step(
                "INSERT INTO t1 (id, v, tag) VALUES (1, 10, 'abc1'), (2, 20, 'xyz')",
                StepKind::Dml,
            ),
            WorkloadStep::Compact(CompactKind::FullCompact),
            WorkloadStep::Reopen(ReopenSpec {
                cache_bytes: 0,
                zone_maps: false,
                auto_compact_segments: None,
                foreign_keys: false,
                recursive_triggers: false,
            }),
            WorkloadStep::MutantQuery(MutantQueryStep {
                mutation_name: "eq_to_is_nonnull".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: "SELECT id, tag FROM t1 WHERE v = 10 ORDER BY id ASC".to_owned(),
                base_params: Vec::new(),
                mutant_sql: "SELECT id, tag FROM t1 WHERE v IS 10 ORDER BY id ASC".to_owned(),
                mutant_params: Vec::new(),
                order_sensitive: true,
                check_plan: true,
                check_prepared: true,
            }),
        ],
    };

    let run_rep = run_workload(&mut oracle, &workload, RunOptions::default()).expect("run");
    let initial = run_rep.mismatch.expect("expected PlanCliff on mutant");
    assert_eq!(initial.kind, MismatchKind::PlanCliff);
    assert_eq!(
        initial.hpql_plan.as_ref().map(|p| p.tier),
        Some(PlanTier::FullScan)
    );

    let min = minimize_workload(&mut oracle, &workload, &initial, MinimizeOptions::default())
        .expect("minimize");
    assert_eq!(min.mismatch.kind, MismatchKind::PlanCliff);
    assert_eq!(
        min.minimized_steps,
        3,
        "expected exact 3-step minimal plan-cliff reproducer (CREATE TABLE + CREATE INDEX + MutantQuery), got:\n{}",
        min.workload.to_transcript()
    );
    assert!(!min.workload.storage.encrypted);

    let replay = run_workload(&mut oracle, &min.workload, RunOptions::default()).expect("replay");
    assert_eq!(
        replay.mismatch.as_ref().map(|m| m.kind),
        Some(MismatchKind::PlanCliff)
    );
}

#[test]
fn generator_determinism_json_roundtrip_and_campaign_passes() {
    let cfg = GeneratorConfig {
        steps: 35,
        mutants_per_query: 2,
        ..GeneratorConfig::default()
    };
    let w1 = generate_workload(777, &cfg);
    let w2 = generate_workload(777, &cfg);
    assert_eq!(w1, w2, "same seed must produce identical workload");

    let json = serde_json::to_string(&w1).expect("serialize workload");
    let roundtrip: Workload = serde_json::from_str(&json).expect("deserialize workload");
    assert_eq!(w1, roundtrip);
    assert!(w1.to_transcript().contains("-- hpql-sqldiff workload"));

    // Run a 10-seed randomized campaign and verify zero mismatches across all seeds.
    let save_dir = TempDir::new().expect("tempdir");
    let camp = run_campaign(&CampaignConfig {
        start_seed: 1,
        seeds: 10,
        generator: GeneratorConfig {
            steps: 45,
            ..GeneratorConfig::default()
        },
        run: RunOptions::default(),
        minimize: true,
        minimize_opts: MinimizeOptions {
            max_evals: 80,
            ..MinimizeOptions::default()
        },
        stop_on_first: false,
        save_dir: Some(save_dir.path().to_path_buf()),
        verbose: false,
    })
    .expect("run campaign");

    assert_eq!(camp.seeds_run, 10);
    assert!(camp.total_steps_executed > 400);
    assert!(camp.total_plans_checked > 30);
    assert!(!camp.sqlite_version.is_empty());
    assert!(
        camp.failures.is_empty(),
        "expected 0 failures across 10 randomized seeds, got {}:\n{}",
        camp.failures.len(),
        camp.failures
            .iter()
            .map(|f| {
                format!(
                    "seed={}: {:?} ({})",
                    f.seed, f.initial_mismatch.kind, f.initial_mismatch.detail
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    );
}

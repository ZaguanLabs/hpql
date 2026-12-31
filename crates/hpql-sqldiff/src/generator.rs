//! Schema-aware randomized SQL / DDL / DML / PRAGMA / compaction / reopen workload generator.

use std::fmt::Write as _;

use crate::model::{
    CompactKind, ReopenSpec, SqlParam, SqlStep, StepKind, StorageConfig, Workload, WorkloadStep,
};
use crate::mutator::{QueryContext, generate_mutant_steps};
use crate::prng::Rng;

/// Configuration knobs for randomized workload generation.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct GeneratorConfig {
    /// Minimum initial tables to create (at least 1).
    pub min_tables: usize,
    /// Maximum initial tables to create.
    pub max_tables: usize,
    /// Number of initial seed rows inserted per table.
    pub initial_rows_per_table: usize,
    /// Number of randomized steps generated after initial schema + seed phase.
    pub steps: usize,
    /// Number of query mutations emitted whenever a mutation step is selected.
    pub mutants_per_query: usize,
    /// Enable DDL evolution (`CREATE/DROP INDEX`, `ALTER TABLE`, `CREATE/DROP TRIGGER`, `CREATE/DROP TABLE`).
    pub enable_ddl: bool,
    /// Enable `FTS5` virtual table generation (`MATCH`, `NEAR(...)`, `rebuild`).
    pub enable_fts5: bool,
    /// Enable explicit transactions and nested savepoints (`BEGIN`, `SAVEPOINT`, `ROLLBACK TO`, `RELEASE`, `COMMIT`, `ROLLBACK`).
    pub enable_transactions: bool,
    /// Enable random `PRAGMA` statements (both state toggles and readback checks).
    pub enable_pragmas: bool,
    /// Enable random compaction / flush / checkpoint / `VACUUM` steps.
    pub enable_compactions: bool,
    /// Enable random close + reopen points (testing persistence, encryption, caches, and plan stability).
    pub enable_reopens: bool,
    /// Enable equivalence-preserving, TLP/`NoREC`, and adversarial query mutations.
    pub enable_mutations: bool,
    /// Enable intentional constraint/error probes (UNIQUE, NOT NULL, FK, CHECK, RAISE, invalid DDL/SQL).
    pub enable_error_probes: bool,
    /// Enable `EXPLAIN QUERY PLAN` plan-cliff checking on generated queries.
    pub check_plans: bool,
    /// Enable `PreparedSql` (`CompiledGet`) parity checking on generated queries.
    pub check_prepared: bool,
    /// Allow encrypted HPQL database files.
    pub allow_encrypted: bool,
    /// Opt-in filter that avoids known `SQLite`-translator parser gaps (`IN ()`, `NULLS FIRST/LAST`,
    /// nested `->>` arrows) so fuzzing campaigns can explore deeper row-set, ordering, and plan-cliff bugs.
    pub avoid_known_syntax_gaps: bool,
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            min_tables: 2,
            max_tables: 3,
            initial_rows_per_table: 8,
            steps: 70,
            mutants_per_query: 2,
            enable_ddl: true,
            enable_fts5: true,
            enable_transactions: true,
            enable_pragmas: true,
            enable_compactions: true,
            enable_reopens: true,
            enable_mutations: true,
            enable_error_probes: true,
            check_plans: true,
            check_prepared: true,
            allow_encrypted: true,
            avoid_known_syntax_gaps: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColKind {
    Int,
    Real,
    Text,
    JsonText,
    Blob,
}

impl ColKind {
    const fn sql_type(self) -> &'static str {
        match self {
            Self::Int => "INTEGER",
            Self::Real => "REAL",
            Self::Text | Self::JsonText => "TEXT",
            Self::Blob => "BLOB",
        }
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct ColModel {
    name: String,
    kind: ColKind,
    nullable: bool,
    primary_key: bool,
    unique: bool,
    collate_nocase: bool,
    is_generated: bool,
    fk_parent: Option<(String, String)>,
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct IndexModel {
    name: String,
    cols: Vec<String>,
    first_col_desc: bool,
    unique: bool,
    partial: bool,
    is_expr: bool,
}

#[derive(Debug, Clone)]
struct TableModel {
    name: String,
    pk_cols: Vec<String>,
    is_integer_pk: bool,
    without_rowid: bool,
    cols: Vec<ColModel>,
    indexes: Vec<IndexModel>,
    triggers: Vec<String>,
    next_int_id: i64,
    known_int_keys: Vec<i64>,
    known_text_keys: Vec<String>,
}

impl TableModel {
    fn writable_cols(&self) -> Vec<&ColModel> {
        self.cols.iter().filter(|c| !c.is_generated).collect()
    }

    /// Key columns safe to project across both `SQLite` and HPQL.
    ///
    /// For PK-less tables, HPQL intentionally uses monotonic transactional `AUTO_INCREMENT`
    /// sequences for hidden `__hpql_rowid`, whereas `SQLite` reuses `max(rowid) + 1` after
    /// deleting the highest row(s). Ordering by `rowid ASC` stays identical, while projecting
    /// the leading data column avoids false diffs on reused hidden rowid integers.
    fn stable_key_proj(&self, alias: Option<&str>) -> Vec<String> {
        let prefix = alias.map_or_else(String::new, |a| format!("{a}."));
        if !self.pk_cols.is_empty() {
            return self
                .pk_cols
                .iter()
                .map(|c| format!("{prefix}{c}"))
                .collect();
        }
        if let Some(first) = self.cols.iter().find(|c| !c.is_generated) {
            return vec![format!("{prefix}{}", first.name)];
        }
        vec![format!("{prefix}rowid")]
    }

    fn pk_order_by(&self, alias: Option<&str>) -> String {
        let prefix = alias.map_or_else(String::new, |a| format!("{a}."));
        if self.pk_cols.is_empty() {
            format!("{prefix}rowid ASC")
        } else {
            self.pk_cols
                .iter()
                .map(|c| format!("{prefix}{c} ASC"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    }

    fn simple_index_names(&self) -> Vec<String> {
        self.indexes
            .iter()
            .filter(|idx| !idx.partial && !idx.is_expr)
            .map(|idx| idx.name.clone())
            .collect()
    }

    fn single_pk_col(&self) -> Option<&ColModel> {
        if self.pk_cols.len() == 1 {
            self.cols.iter().find(|c| c.name == self.pk_cols[0])
        } else {
            None
        }
    }

    fn single_int_pk_name(&self) -> Option<&str> {
        if self.is_integer_pk && self.pk_cols.len() == 1 {
            Some(self.pk_cols[0].as_str())
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Default)]
struct SchemaState {
    tables: Vec<TableModel>,
    fts_tables: Vec<String>,
    next_table_id: usize,
    next_index_id: usize,
    next_trigger_id: usize,
    next_col_id: usize,
    next_fts_id: usize,
    foreign_keys: bool,
    recursive_triggers: bool,
}

impl SchemaState {
    fn table(&self, name: &str) -> Option<&TableModel> {
        self.tables.iter().find(|t| t.name == name)
    }

    fn table_mut(&mut self, name: &str) -> Option<&mut TableModel> {
        self.tables.iter_mut().find(|t| t.name == name)
    }

    fn table_has_fk_children(&self, parent: &str) -> bool {
        self.tables.iter().any(|t| {
            t.name != parent
                && t.cols
                    .iter()
                    .any(|c| c.fk_parent.as_ref().is_some_and(|(p, _)| p == parent))
        })
    }
}

#[derive(Clone, Copy)]
enum Action {
    Select,
    MutateQuery,
    Insert,
    Update,
    Delete,
    Ddl,
    FtsOp,
    Pragma,
    TxControl,
    Compact,
    Reopen,
    ErrorProbe,
    StateDump,
}

/// Generates a deterministic randomized [`Workload`] for the given `seed` and [`GeneratorConfig`].
#[allow(clippy::too_many_lines)]
pub fn generate_workload(seed: u64, cfg: &GeneratorConfig) -> Workload {
    let mut rng = Rng::from_seed(seed);
    let initial_foreign_keys = rng.bool();
    let initial_recursive_triggers = rng.bool();
    let encrypted = cfg.allow_encrypted && rng.chance(1, 3);
    let cache_choices = [0usize, 64 * 1024, 512 * 1024, 2 * 1024 * 1024];
    let storage = StorageConfig {
        encrypted,
        cache_bytes: *rng.choose(&cache_choices).unwrap_or(&(512 * 1024)),
        zone_maps: rng.chance(3, 4),
        auto_compact_segments: if rng.chance(1, 3) { Some(3) } else { None },
    };

    let mut state = SchemaState {
        foreign_keys: initial_foreign_keys,
        recursive_triggers: initial_recursive_triggers,
        ..SchemaState::default()
    };

    let mut steps: Vec<WorkloadStep> = Vec::with_capacity(cfg.steps + 40);

    // 1. Create initial tables, indexes, and seed data.
    let min_t = cfg.min_tables.max(1);
    let max_t = cfg.max_tables.max(min_t);
    let num_tables = min_t + rng.usize(max_t - min_t + 1);
    for t_idx in 0..num_tables {
        let allow_fk = t_idx > 0 && rng.chance(2, 3);
        let ddl = gen_create_table(&mut rng, &mut state, allow_fk);
        steps.push(ddl_step(ddl));

        // Add 1..=2 secondary indexes (composite, partial, expression, or COLLATE NOCASE).
        let idx_count = 1 + rng.usize(2);
        let tbl_name = state
            .tables
            .last()
            .map(|t| t.name.clone())
            .unwrap_or_default();
        for _ in 0..idx_count {
            if let Some(idx_sql) = gen_create_index(&mut rng, &mut state, &tbl_name) {
                steps.push(ddl_step(idx_sql));
            }
        }
    }

    // Seed each table with diverse rows (including NULLs, boundary ints, Unicode, JSON, blobs, mixed case).
    let table_names: Vec<String> = state.tables.iter().map(|t| t.name.clone()).collect();
    for tbl_name in table_names {
        let rows = cfg.initial_rows_per_table.max(2);
        for _ in 0..rows {
            if let Some((sql, params)) = gen_insert(&mut rng, &mut state, &tbl_name, false) {
                steps.push(dml_step(sql, params));
            }
        }
    }

    // Optional initial FTS5 virtual table + seed docs.
    if cfg.enable_fts5 && rng.chance(1, 2) {
        for step in gen_create_fts_table(&mut rng, &mut state) {
            steps.push(step);
        }
    }

    // Optional initial audit table + trigger to test trigger execution early.
    if cfg.enable_ddl
        && rng.chance(1, 2)
        && !state.tables.is_empty()
        && let Some(trig_steps) = gen_create_trigger(&mut rng, &mut state)
    {
        for sql in trig_steps {
            steps.push(ddl_step(sql));
        }
    }

    // 2. Main randomized workload loop with transaction / savepoint tracking.
    let mut tx_outer_snapshot: Option<SchemaState> = None;
    let mut savepoints: Vec<(String, SchemaState)> = Vec::new();
    let mut sp_counter = 0usize;

    for step_idx in 0..cfg.steps {
        let in_tx = tx_outer_snapshot.is_some();
        let remaining = cfg.steps - step_idx;

        // Cleanly close any open transaction near the end so final checks run on committed state.
        if in_tx && remaining <= 3 {
            let commit = rng.chance(2, 3);
            let sql = if commit { "COMMIT" } else { "ROLLBACK" };
            if !commit && let Some(snap) = tx_outer_snapshot.take() {
                state = snap;
            } else {
                tx_outer_snapshot = None;
            }
            savepoints.clear();
            steps.push(tx_step(sql.to_owned()));
            continue;
        }

        let weights: Vec<(u64, Action)> = vec![
            (24, Action::Select),
            (
                if cfg.enable_mutations { 16 } else { 0 },
                Action::MutateQuery,
            ),
            (14, Action::Insert),
            (11, Action::Update),
            (8, Action::Delete),
            (if cfg.enable_ddl { 8 } else { 0 }, Action::Ddl),
            (
                if cfg.enable_fts5 && !state.fts_tables.is_empty() {
                    4
                } else {
                    0
                },
                Action::FtsOp,
            ),
            (
                if cfg.enable_pragmas && !in_tx { 6 } else { 0 },
                Action::Pragma,
            ),
            (
                if cfg.enable_transactions { 8 } else { 0 },
                Action::TxControl,
            ),
            (
                if cfg.enable_compactions && !in_tx {
                    5
                } else {
                    0
                },
                Action::Compact,
            ),
            (
                // Allow occasional reopen even while in_tx (tests uncommitted-tx rollback on close/reopen!)
                if cfg.enable_reopens && (!in_tx || rng.chance(1, 8)) {
                    4
                } else {
                    0
                },
                Action::Reopen,
            ),
            (
                if cfg.enable_error_probes { 5 } else { 0 },
                Action::ErrorProbe,
            ),
            (4, Action::StateDump),
        ];

        let Some(&action) = rng.weighted_choose(&weights) else {
            continue;
        };

        match action {
            Action::Select => {
                if let Some(q) = gen_select_query(&mut rng, &state, cfg) {
                    steps.push(WorkloadStep::Sql(SqlStep {
                        sql: q.sql,
                        params: q.params,
                        kind: StepKind::Query,
                        order_sensitive: q.order_sensitive,
                        check_plan: cfg.check_plans && q.check_plan,
                        check_prepared: cfg.check_prepared,
                    }));
                }
            }
            Action::MutateQuery => {
                if let Some(q) = gen_select_query(&mut rng, &state, cfg) {
                    let mutants = generate_mutant_steps(
                        &mut rng,
                        &q,
                        cfg.mutants_per_query,
                        cfg.check_plans,
                        cfg.check_prepared,
                    );
                    if mutants.is_empty() {
                        steps.push(WorkloadStep::Sql(SqlStep {
                            sql: q.sql,
                            params: q.params,
                            kind: StepKind::Query,
                            order_sensitive: q.order_sensitive,
                            check_plan: cfg.check_plans && q.check_plan,
                            check_prepared: cfg.check_prepared,
                        }));
                    } else {
                        for m in mutants {
                            steps.push(WorkloadStep::MutantQuery(m));
                        }
                    }
                }
            }
            Action::Insert => {
                if let Some(tbl) = rng.choose(&state.tables).map(|t| t.name.clone()) {
                    let allow_upsert = rng.chance(1, 2);
                    if let Some((sql, params)) =
                        gen_insert(&mut rng, &mut state, &tbl, allow_upsert)
                    {
                        steps.push(dml_step(sql, params));
                    }
                }
            }
            Action::Update => {
                if let Some(tbl) = rng.choose(&state.tables).map(|t| t.name.clone())
                    && let Some((sql, params)) = gen_update(&mut rng, &state, &tbl)
                {
                    steps.push(dml_step(sql, params));
                }
            }
            Action::Delete => {
                if let Some(tbl) = rng.choose(&state.tables).map(|t| t.name.clone())
                    && let Some((sql, params)) = gen_delete(&mut rng, &state, &tbl)
                {
                    steps.push(dml_step(sql, params));
                }
            }
            Action::Ddl => {
                if let Some(ddl_steps) = gen_random_ddl(&mut rng, &mut state) {
                    for sql in ddl_steps {
                        steps.push(ddl_step(sql));
                    }
                }
            }
            Action::FtsOp => {
                if let Some(fts_step) = gen_fts_op(&mut rng, &state) {
                    steps.push(fts_step);
                }
            }
            Action::Pragma => {
                for pstep in gen_random_pragma(&mut rng, &mut state) {
                    steps.push(WorkloadStep::Sql(pstep));
                }
            }
            Action::TxControl => {
                if in_tx {
                    let choice = rng.usize(5);
                    if choice == 0 && savepoints.len() < 3 {
                        sp_counter += 1;
                        let name = format!("sp{sp_counter}");
                        savepoints.push((name.clone(), state.clone()));
                        steps.push(tx_step(format!("SAVEPOINT {name}")));
                    } else if choice == 1 && !savepoints.is_empty() {
                        let idx = rng.usize(savepoints.len());
                        let (name, snap) = savepoints[idx].clone();
                        // ROLLBACK TO keeps the named savepoint active while discarding inner ones.
                        savepoints.truncate(idx + 1);
                        state = snap;
                        steps.push(tx_step(format!("ROLLBACK TO SAVEPOINT {name}")));
                    } else if choice == 2 && !savepoints.is_empty() {
                        let idx = rng.usize(savepoints.len());
                        let (name, _) = savepoints[idx].clone();
                        savepoints.truncate(idx);
                        steps.push(tx_step(format!("RELEASE SAVEPOINT {name}")));
                    } else if choice == 3 {
                        tx_outer_snapshot = None;
                        savepoints.clear();
                        steps.push(tx_step("COMMIT".to_owned()));
                    } else {
                        if let Some(snap) = tx_outer_snapshot.take() {
                            state = snap;
                        }
                        savepoints.clear();
                        steps.push(tx_step("ROLLBACK".to_owned()));
                    }
                } else {
                    tx_outer_snapshot = Some(state.clone());
                    savepoints.clear();
                    let begin_sql = *rng
                        .choose(&["BEGIN", "BEGIN IMMEDIATE", "BEGIN DEFERRED"])
                        .unwrap_or(&"BEGIN");
                    steps.push(tx_step(begin_sql.to_owned()));
                }
            }
            Action::Compact => {
                let kind = match rng.usize(6) {
                    0 => CompactKind::FullCompact,
                    1 => CompactKind::MinorCompact,
                    2 => CompactKind::Flush,
                    3 => CompactKind::Checkpoint,
                    4 => CompactKind::Vacuum,
                    _ => CompactKind::SetAutoCompact(if rng.bool() { Some(2) } else { None }),
                };
                steps.push(WorkloadStep::Compact(kind));
            }
            Action::Reopen => {
                // Closing an open transaction rolls back uncommitted changes on both SQLite & HPQL.
                if let Some(snap) = tx_outer_snapshot.take() {
                    state = snap;
                }
                savepoints.clear();
                let next_fk = if rng.chance(2, 3) {
                    state.foreign_keys
                } else {
                    !state.foreign_keys
                };
                let next_rt = if rng.chance(2, 3) {
                    state.recursive_triggers
                } else {
                    !state.recursive_triggers
                };
                state.foreign_keys = next_fk;
                state.recursive_triggers = next_rt;
                let spec = ReopenSpec {
                    cache_bytes: *rng.choose(&cache_choices).unwrap_or(&(512 * 1024)),
                    zone_maps: rng.chance(3, 4),
                    auto_compact_segments: if rng.chance(1, 3) { Some(2) } else { None },
                    foreign_keys: next_fk,
                    recursive_triggers: next_rt,
                };
                steps.push(WorkloadStep::Reopen(spec));
                // Verify persistent PRAGMAs survive reopen cleanly.
                steps.push(WorkloadStep::Sql(pragma_checked("PRAGMA user_version")));
            }
            Action::ErrorProbe => {
                if let Some((sql, params, kind)) = gen_error_probe(&mut rng, &state) {
                    steps.push(WorkloadStep::Sql(SqlStep {
                        sql,
                        params,
                        kind,
                        order_sensitive: false,
                        check_plan: false,
                        check_prepared: false,
                    }));
                }
            }
            Action::StateDump => {
                if let Some(tbl) = rng.choose(&state.tables) {
                    steps.push(state_dump_step(tbl, cfg.check_prepared));
                }
            }
        }
    }

    // Final full-table verification dumps across all surviving tables.
    for tbl in &state.tables {
        steps.push(state_dump_step(tbl, cfg.check_prepared));
    }

    Workload {
        seed,
        initial_foreign_keys,
        initial_recursive_triggers,
        storage,
        steps,
    }
}

const fn ddl_step(sql: String) -> WorkloadStep {
    WorkloadStep::Sql(SqlStep {
        sql,
        params: Vec::new(),
        kind: StepKind::Ddl,
        order_sensitive: false,
        check_plan: false,
        check_prepared: false,
    })
}

const fn dml_step(sql: String, params: Vec<SqlParam>) -> WorkloadStep {
    WorkloadStep::Sql(SqlStep {
        sql,
        params,
        kind: StepKind::Dml,
        order_sensitive: false,
        check_plan: false,
        check_prepared: false,
    })
}

const fn tx_step(sql: String) -> WorkloadStep {
    WorkloadStep::Sql(SqlStep {
        sql,
        params: Vec::new(),
        kind: StepKind::TxControl,
        order_sensitive: false,
        check_plan: false,
        check_prepared: false,
    })
}

fn state_dump_step(tbl: &TableModel, check_prepared: bool) -> WorkloadStep {
    let order = tbl.pk_order_by(None);
    let cols: String = tbl
        .cols
        .iter()
        .map(|c| c.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    WorkloadStep::Sql(SqlStep {
        sql: format!("SELECT {cols} FROM {} ORDER BY {order}", tbl.name),
        params: Vec::new(),
        kind: StepKind::Query,
        order_sensitive: true,
        check_plan: false,
        check_prepared,
    })
}

#[allow(clippy::too_many_lines)]
fn gen_create_table(rng: &mut Rng, state: &mut SchemaState, allow_fk: bool) -> String {
    let tid = state.next_table_id;
    state.next_table_id += 1;
    let name = format!("t{tid}");

    let pk_style = rng.usize(5);
    let mut cols: Vec<ColModel> = Vec::new();
    let mut defs: Vec<String> = Vec::new();
    let mut table_constraints: Vec<String> = Vec::new();
    let mut pk_cols: Vec<String> = Vec::new();
    let mut is_integer_pk = false;
    let mut without_rowid = false;

    match pk_style {
        0 | 1 => {
            // Standard INTEGER PRIMARY KEY [AUTOINCREMENT]
            let autoinc = pk_style == 1;
            is_integer_pk = true;
            pk_cols.push("id".to_owned());
            cols.push(ColModel {
                name: "id".to_owned(),
                kind: ColKind::Int,
                nullable: false,
                primary_key: true,
                unique: true,
                collate_nocase: false,
                is_generated: false,
                fk_parent: None,
            });
            defs.push(if autoinc {
                "id INTEGER PRIMARY KEY AUTOINCREMENT".to_owned()
            } else {
                "id INTEGER PRIMARY KEY".to_owned()
            });
        }
        2 => {
            // Non-integer TEXT PRIMARY KEY (with hidden rowid or WITHOUT ROWID)
            without_rowid = rng.bool();
            let nocase = rng.bool();
            pk_cols.push("k".to_owned());
            cols.push(ColModel {
                name: "k".to_owned(),
                kind: ColKind::Text,
                nullable: false,
                primary_key: true,
                unique: true,
                collate_nocase: nocase,
                is_generated: false,
                fk_parent: None,
            });
            let collate_sql = if nocase { " COLLATE NOCASE" } else { "" };
            defs.push(format!("k TEXT PRIMARY KEY NOT NULL{collate_sql}"));
        }
        3 => {
            // Composite PRIMARY KEY (k1, k2) [WITHOUT ROWID]
            without_rowid = rng.bool();
            pk_cols.push("k1".to_owned());
            pk_cols.push("k2".to_owned());
            for kname in ["k1", "k2"] {
                cols.push(ColModel {
                    name: kname.to_owned(),
                    kind: ColKind::Int,
                    nullable: false,
                    primary_key: true,
                    unique: false,
                    collate_nocase: false,
                    is_generated: false,
                    fk_parent: None,
                });
                defs.push(format!("{kname} INTEGER NOT NULL"));
            }
            table_constraints.push("PRIMARY KEY (k1, k2)".to_owned());
        }
        _ => {
            // PK-less table with implicit hidden rowid (plus a non-PK integer column `a`).
            cols.push(ColModel {
                name: "a".to_owned(),
                kind: ColKind::Int,
                nullable: true,
                primary_key: false,
                unique: false,
                collate_nocase: false,
                is_generated: false,
                fk_parent: None,
            });
            defs.push("a INTEGER".to_owned());
        }
    }

    // Add payload columns covering INT, REAL, TEXT (with optional COLLATE NOCASE), JSON TEXT, and optional BLOB.
    let mut col_specs = vec![
        ("v", ColKind::Int),
        ("score", ColKind::Real),
        ("tag", ColKind::Text),
        ("doc", ColKind::JsonText),
    ];
    if rng.chance(1, 3) {
        col_specs.push(("raw", ColKind::Blob));
    }

    let mut added_fk = false;
    for (idx, &(cname, kind)) in col_specs.iter().enumerate() {
        let mut nullable = rng.chance(3, 4);
        let unique = idx == 2 && rng.chance(1, 5);
        let collate_nocase = kind == ColKind::Text && rng.chance(1, 2);
        let mut fk_parent = None;
        let mut def = format!("{cname} {}", kind.sql_type());

        if !nullable {
            def.push_str(" NOT NULL");
        }
        if unique {
            def.push_str(" UNIQUE");
        }
        if collate_nocase {
            def.push_str(" COLLATE NOCASE");
        }

        // Optional DEFAULT literal
        if rng.chance(1, 3) {
            match kind {
                ColKind::Int => def.push_str(" DEFAULT 0"),
                ColKind::Real => def.push_str(" DEFAULT 0.0"),
                ColKind::Text => def.push_str(" DEFAULT ''"),
                ColKind::JsonText => def.push_str(" DEFAULT '{}'"),
                ColKind::Blob => def.push_str(" DEFAULT X''"),
            }
        }

        // Optional CHECK constraint on integer column `v`
        if cname == "v" && rng.chance(1, 3) {
            def.push_str(" CHECK (v IS NULL OR v >= -1000)");
        }

        // Optional foreign key referencing an existing single-column INTEGER PRIMARY KEY table
        if allow_fk && !added_fk && cname == "v" {
            let candidates: Vec<(String, String)> = state
                .tables
                .iter()
                .filter_map(|t| {
                    t.single_int_pk_name()
                        .map(|pk| (t.name.clone(), pk.to_owned()))
                })
                .collect();
            if let Some((ptbl, pcol)) = rng.choose(&candidates).cloned() {
                nullable = true;
                def = format!("{cname} INTEGER");
                let on_del = *rng
                    .choose(&[
                        "ON DELETE CASCADE",
                        "ON DELETE SET NULL",
                        "ON DELETE RESTRICT",
                    ])
                    .unwrap_or(&"ON DELETE SET NULL");
                let _ = write!(def, " REFERENCES {ptbl}({pcol}) {on_del}");
                fk_parent = Some((ptbl, pcol));
                added_fk = true;
            }
        }

        cols.push(ColModel {
            name: cname.to_owned(),
            kind,
            nullable,
            primary_key: false,
            unique,
            collate_nocase,
            is_generated: false,
            fk_parent,
        });
        defs.push(def);
    }

    // Optional generated column on tables with `v`
    if rng.chance(1, 3) {
        let mode = if rng.bool() { "VIRTUAL" } else { "STORED" };
        defs.push(format!("v2 INTEGER GENERATED ALWAYS AS (v * 2) {mode}"));
        cols.push(ColModel {
            name: "v2".to_owned(),
            kind: ColKind::Int,
            nullable: true,
            primary_key: false,
            unique: false,
            collate_nocase: false,
            is_generated: true,
            fk_parent: None,
        });
    }

    defs.extend(table_constraints);
    let wr = if without_rowid { " WITHOUT ROWID" } else { "" };
    let sql = format!("CREATE TABLE {name} ({}){wr}", defs.join(", "));

    state.tables.push(TableModel {
        name,
        pk_cols,
        is_integer_pk,
        without_rowid,
        cols,
        indexes: Vec::new(),
        triggers: Vec::new(),
        next_int_id: 1,
        known_int_keys: Vec::new(),
        known_text_keys: Vec::new(),
    });
    sql
}

fn gen_create_fts_table(rng: &mut Rng, state: &mut SchemaState) -> Vec<WorkloadStep> {
    let fid = state.next_fts_id;
    state.next_fts_id += 1;
    let name = format!("fts{fid}");
    let tok = if rng.bool() { "unicode61" } else { "trigram" };
    let mut out = vec![ddl_step(format!(
        "CREATE VIRTUAL TABLE {name} USING fts5(title, body, tokenize='{tok}')"
    ))];
    let docs = [
        ("alpha guide", "run the fast query engine safely"),
        ("beta notes", "compaction and reopen keep every row"),
        ("gamma index", "run the storage engine quickly"),
        ("delta plan", "index scan beats full scan"),
    ];
    for (title, body) in docs {
        out.push(dml_step(
            format!("INSERT INTO {name} (title, body) VALUES (?, ?)"),
            vec![
                SqlParam::Text(title.to_owned()),
                SqlParam::Text(body.to_owned()),
            ],
        ));
    }
    state.fts_tables.push(name);
    out
}

fn gen_fts_op(rng: &mut Rng, state: &SchemaState) -> Option<WorkloadStep> {
    let fts = rng.choose(&state.fts_tables)?;
    match rng.usize(5) {
        0 => Some(WorkloadStep::Sql(SqlStep {
            sql: format!(
                "SELECT rowid, title FROM {fts} WHERE {fts} MATCH 'engine' ORDER BY rowid ASC"
            ),
            params: Vec::new(),
            kind: StepKind::Query,
            order_sensitive: true,
            check_plan: false,
            check_prepared: false,
        })),
        1 => Some(WorkloadStep::Sql(SqlStep {
            sql: format!(
                "SELECT rowid, title FROM {fts} WHERE {fts} MATCH 'NEAR(\"run\" \"engine\", 5)' ORDER BY rowid ASC"
            ),
            params: Vec::new(),
            kind: StepKind::Query,
            order_sensitive: true,
            check_plan: false,
            check_prepared: false,
        })),
        2 => {
            let word = *rng
                .choose(&["engine", "query", "compaction", "storage", "index"])
                .unwrap_or(&"engine");
            Some(dml_step(
                format!("INSERT INTO {fts} (title, body) VALUES (?, ?)"),
                vec![
                    SqlParam::Text(format!("note {word}")),
                    SqlParam::Text(format!("fresh {word} entry for fts5")),
                ],
            ))
        }
        3 => Some(dml_step(
            format!("DELETE FROM {fts} WHERE rowid = 1"),
            Vec::new(),
        )),
        _ => Some(dml_step(
            format!("INSERT INTO {fts}({fts}) VALUES('rebuild')"),
            Vec::new(),
        )),
    }
}

#[allow(clippy::too_many_lines)]
fn gen_create_index(rng: &mut Rng, state: &mut SchemaState, tbl_name: &str) -> Option<String> {
    let idx_id = state.next_index_id;
    let tbl = state.table_mut(tbl_name)?;
    let non_gen: Vec<ColModel> = tbl
        .cols
        .iter()
        .filter(|c| !c.is_generated && c.kind != ColKind::Blob)
        .cloned()
        .collect();
    if non_gen.is_empty() {
        return None;
    }

    let idx_name = format!("idx_{tbl_name}_{idx_id}");
    state.next_index_id += 1;

    let tbl = state.table_mut(tbl_name)?;
    let style = rng.usize(5);
    match style {
        0 => {
            // Single-column index (optional DESC / COLLATE NOCASE)
            let col = rng.choose(&non_gen)?;
            let desc = if rng.bool() { " DESC" } else { "" };
            let coll = if col.kind == ColKind::Text && (col.collate_nocase || rng.bool()) {
                " COLLATE NOCASE"
            } else {
                ""
            };
            let sql = format!(
                "CREATE INDEX {idx_name} ON {tbl_name} ({}{coll}{desc})",
                col.name
            );
            tbl.indexes.push(IndexModel {
                name: idx_name,
                cols: vec![col.name.clone()],
                first_col_desc: !desc.is_empty(),
                unique: false,
                partial: false,
                is_expr: false,
            });
            Some(sql)
        }
        1 => {
            // Composite 2-column index
            let c1 = rng.choose(&non_gen)?;
            let c2 = rng.choose(&non_gen)?;
            if c1.name == c2.name {
                let sql = format!("CREATE INDEX {idx_name} ON {tbl_name} ({})", c1.name);
                tbl.indexes.push(IndexModel {
                    name: idx_name,
                    cols: vec![c1.name.clone()],
                    first_col_desc: false,
                    unique: false,
                    partial: false,
                    is_expr: false,
                });
                return Some(sql);
            }
            let d1 = if rng.chance(1, 3) { " DESC" } else { "" };
            let d2 = if rng.bool() { " DESC" } else { "" };
            let sql = format!(
                "CREATE INDEX {idx_name} ON {tbl_name} ({}{d1}, {}{d2})",
                c1.name, c2.name
            );
            tbl.indexes.push(IndexModel {
                name: idx_name,
                cols: vec![c1.name.clone(), c2.name.clone()],
                first_col_desc: !d1.is_empty(),
                unique: false,
                partial: false,
                is_expr: false,
            });
            Some(sql)
        }
        2 => {
            // Partial index with WHERE predicate
            let c1 = rng.choose(&non_gen)?;
            let int_col = non_gen.iter().find(|c| c.kind == ColKind::Int);
            let where_pred = if let Some(ic) = int_col {
                match rng.usize(4) {
                    0 => format!("{} IS NOT NULL", ic.name),
                    1 => format!("{} > 0", ic.name),
                    2 => format!("{} = 1", ic.name),
                    _ => format!("{} >= 0", ic.name),
                }
            } else {
                format!("{} IS NOT NULL", c1.name)
            };
            let sql = format!(
                "CREATE INDEX {idx_name} ON {tbl_name} ({}) WHERE {where_pred}",
                c1.name
            );
            tbl.indexes.push(IndexModel {
                name: idx_name,
                cols: vec![c1.name.clone()],
                first_col_desc: false,
                unique: false,
                partial: true,
                is_expr: false,
            });
            Some(sql)
        }
        3 => {
            // Functional / expression index
            let expr = if let Some(jcol) = non_gen.iter().find(|c| c.kind == ColKind::JsonText) {
                format!("(json_extract({}, '$.tag'))", jcol.name)
            } else if let Some(tcol) = non_gen.iter().find(|c| c.kind == ColKind::Text) {
                format!("(lower({}))", tcol.name)
            } else {
                let c = &non_gen[0];
                format!("({} + 1)", c.name)
            };
            let sql = format!("CREATE INDEX {idx_name} ON {tbl_name} ({expr})");
            tbl.indexes.push(IndexModel {
                name: idx_name,
                cols: Vec::new(),
                first_col_desc: false,
                unique: false,
                partial: false,
                is_expr: true,
            });
            Some(sql)
        }
        _ => {
            // UNIQUE index on a column + PK so existing data never conflicts
            let c1 = rng.choose(&non_gen)?;
            if !tbl.pk_cols.is_empty() && c1.name != tbl.pk_cols[0] {
                let pk0 = tbl.pk_cols[0].clone();
                let sql = format!(
                    "CREATE UNIQUE INDEX {idx_name} ON {tbl_name} ({}, {pk0})",
                    c1.name
                );
                tbl.indexes.push(IndexModel {
                    name: idx_name,
                    cols: vec![c1.name.clone(), pk0],
                    first_col_desc: false,
                    unique: true,
                    partial: false,
                    is_expr: false,
                });
                Some(sql)
            } else {
                let sql = format!("CREATE INDEX {idx_name} ON {tbl_name} ({})", c1.name);
                tbl.indexes.push(IndexModel {
                    name: idx_name,
                    cols: vec![c1.name.clone()],
                    first_col_desc: false,
                    unique: false,
                    partial: false,
                    is_expr: false,
                });
                Some(sql)
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn gen_create_trigger(rng: &mut Rng, state: &mut SchemaState) -> Option<Vec<String>> {
    let target_tbl = state.tables.iter().find(|t| {
        t.single_int_pk_name().is_some()
            && t.name != "audit_log"
            && t.cols.iter().any(|c| c.name == "v")
    })?;
    let target = target_tbl.name.clone();
    let pk_col = target_tbl.single_int_pk_name()?.to_owned();

    let tr_id = state.next_trigger_id;
    state.next_trigger_id += 1;
    let tr_name = format!("trg_{target}_{tr_id}");

    let style = rng.usize(5);
    if style == 0 {
        let sql = format!(
            "CREATE TRIGGER {tr_name} BEFORE INSERT ON {target} \
             WHEN NEW.v IS NOT NULL AND NEW.v < -500 \
             BEGIN SELECT RAISE(ABORT, 'v_too_small'); END"
        );
        if let Some(t) = state.table_mut(&target) {
            t.triggers.push(tr_name);
        }
        return Some(vec![sql]);
    }
    if style == 1 {
        let sql = format!(
            "CREATE TRIGGER {tr_name} BEFORE INSERT ON {target} \
             WHEN NEW.v = -777 \
             BEGIN SELECT RAISE(IGNORE); END"
        );
        if let Some(t) = state.table_mut(&target) {
            t.triggers.push(tr_name);
        }
        return Some(vec![sql]);
    }

    let mut out = Vec::new();
    let audit_name = "audit_log";
    if state.table(audit_name).is_none() {
        out.push(
            "CREATE TABLE audit_log (aid INTEGER PRIMARY KEY AUTOINCREMENT, src_id INTEGER, kind TEXT NOT NULL)"
                .to_owned(),
        );
        state.tables.push(TableModel {
            name: audit_name.to_owned(),
            pk_cols: vec!["aid".to_owned()],
            is_integer_pk: true,
            without_rowid: false,
            cols: vec![
                ColModel {
                    name: "aid".to_owned(),
                    kind: ColKind::Int,
                    nullable: false,
                    primary_key: true,
                    unique: true,
                    collate_nocase: false,
                    is_generated: false,
                    fk_parent: None,
                },
                ColModel {
                    name: "src_id".to_owned(),
                    kind: ColKind::Int,
                    nullable: true,
                    primary_key: false,
                    unique: false,
                    collate_nocase: false,
                    is_generated: false,
                    fk_parent: None,
                },
                ColModel {
                    name: "kind".to_owned(),
                    kind: ColKind::Text,
                    nullable: false,
                    primary_key: false,
                    unique: false,
                    collate_nocase: false,
                    is_generated: false,
                    fk_parent: None,
                },
            ],
            indexes: Vec::new(),
            triggers: Vec::new(),
            next_int_id: 1,
            known_int_keys: Vec::new(),
            known_text_keys: Vec::new(),
        });
    }

    let trg_sql = match style {
        2 => format!(
            "CREATE TRIGGER {tr_name} AFTER INSERT ON {target} \
             BEGIN INSERT INTO audit_log (src_id, kind) VALUES (NEW.{pk_col}, 'ins'); END"
        ),
        3 => format!(
            "CREATE TRIGGER {tr_name} AFTER UPDATE OF v ON {target} \
             WHEN NEW.v IS NOT OLD.v \
             BEGIN INSERT INTO audit_log (src_id, kind) VALUES (NEW.{pk_col}, 'upd'); END"
        ),
        _ => format!(
            "CREATE TRIGGER {tr_name} AFTER DELETE ON {target} \
             BEGIN INSERT INTO audit_log (src_id, kind) VALUES (OLD.{pk_col}, 'del'); END"
        ),
    };
    if let Some(t) = state.table_mut(&target) {
        t.triggers.push(tr_name);
    }
    out.push(trg_sql);
    Some(out)
}

#[allow(clippy::too_many_lines)]
fn gen_random_ddl(rng: &mut Rng, state: &mut SchemaState) -> Option<Vec<String>> {
    match rng.usize(7) {
        0 => {
            // CREATE INDEX on an existing table
            let tbl = rng.choose(&state.tables)?.name.clone();
            gen_create_index(rng, state, &tbl).map(|s| vec![s])
        }
        1 => {
            // DROP INDEX
            let candidates: Vec<(String, usize, String)> = state
                .tables
                .iter()
                .flat_map(|t| {
                    t.indexes
                        .iter()
                        .enumerate()
                        .map(move |(i, idx)| (t.name.clone(), i, idx.name.clone()))
                })
                .collect();
            let (tbl_name, idx_pos, idx_name) = rng.choose(&candidates)?.clone();
            if let Some(t) = state.table_mut(&tbl_name) {
                t.indexes.remove(idx_pos);
            }
            let if_exists = if rng.bool() { "IF EXISTS " } else { "" };
            Some(vec![format!("DROP INDEX {if_exists}{idx_name}")])
        }
        2 => {
            // ALTER TABLE ADD COLUMN
            let tbl_name = rng.choose(&state.tables)?.name.clone();
            let cid = state.next_col_id;
            state.next_col_id += 1;
            let cname = format!("ex{cid}");
            let kind = if rng.bool() {
                ColKind::Int
            } else {
                ColKind::Text
            };
            let (def_sql, not_null) = match kind {
                ColKind::Int if rng.bool() => (" NOT NULL DEFAULT 7", true),
                ColKind::Int => (" DEFAULT 0", false),
                ColKind::Text if rng.bool() => (" NOT NULL DEFAULT 'init'", true),
                _ => ("", false),
            };
            let sql = format!(
                "ALTER TABLE {tbl_name} ADD COLUMN {cname} {}{def_sql}",
                kind.sql_type()
            );
            if let Some(t) = state.table_mut(&tbl_name) {
                t.cols.push(ColModel {
                    name: cname,
                    kind,
                    nullable: !not_null,
                    primary_key: false,
                    unique: false,
                    collate_nocase: false,
                    is_generated: false,
                    fk_parent: None,
                });
            }
            Some(vec![sql])
        }
        3 => {
            // ALTER TABLE RENAME COLUMN (safe non-PK, non-indexed, non-generated, non-trigger-ref column)
            let tbl_name = rng
                .choose(&state.tables)
                .filter(|t| t.triggers.is_empty() && t.name != "audit_log")?
                .name
                .clone();
            let tbl = state.table(&tbl_name)?;
            let indexed_cols: Vec<String> = tbl
                .indexes
                .iter()
                .flat_map(|i| i.cols.iter().cloned())
                .collect();
            let renameable: Vec<String> = tbl
                .cols
                .iter()
                .filter(|c| {
                    !c.primary_key
                        && !c.is_generated
                        && c.fk_parent.is_none()
                        && c.name != "v"
                        && c.name != "doc"
                        && !indexed_cols.contains(&c.name)
                })
                .map(|c| c.name.clone())
                .collect();
            let old_name = rng.choose(&renameable)?.clone();
            let cid = state.next_col_id;
            state.next_col_id += 1;
            let new_name = format!("rc{cid}");
            if let Some(t) = state.table_mut(&tbl_name)
                && let Some(c) = t.cols.iter_mut().find(|c| c.name == old_name)
            {
                c.name.clone_from(&new_name);
            }
            Some(vec![format!(
                "ALTER TABLE {tbl_name} RENAME COLUMN {old_name} TO {new_name}"
            )])
        }
        4 => {
            // ALTER TABLE RENAME TO (safe table with no triggers and no FK children)
            let renameable: Vec<String> = state
                .tables
                .iter()
                .filter(|t| {
                    t.name != "audit_log"
                        && t.triggers.is_empty()
                        && !state.table_has_fk_children(&t.name)
                })
                .map(|t| t.name.clone())
                .collect();
            let old_name = rng.choose(&renameable)?.clone();
            let tid = state.next_table_id;
            state.next_table_id += 1;
            let new_name = format!("tr{tid}");
            if let Some(t) = state.table_mut(&old_name) {
                t.name.clone_from(&new_name);
            }
            Some(vec![format!("ALTER TABLE {old_name} RENAME TO {new_name}")])
        }
        5 => {
            // CREATE TRIGGER (or DROP TRIGGER if one already exists)
            let existing_trigs: Vec<(String, String)> = state
                .tables
                .iter()
                .flat_map(|t| {
                    t.triggers
                        .iter()
                        .map(move |tr| (t.name.clone(), tr.clone()))
                })
                .collect();
            if !existing_trigs.is_empty() && rng.bool() {
                let (tbl_name, tr_name) = rng.choose(&existing_trigs)?.clone();
                if let Some(t) = state.table_mut(&tbl_name) {
                    t.triggers.retain(|x| x != &tr_name);
                }
                Some(vec![format!("DROP TRIGGER IF EXISTS {tr_name}")])
            } else {
                gen_create_trigger(rng, state)
            }
        }
        _ => {
            // CREATE TABLE (if under cap) or DROP TABLE (if safe and > 2 tables)
            if state.tables.len() < 4 {
                Some(vec![gen_create_table(rng, state, true)])
            } else {
                let droppable: Vec<String> = state
                    .tables
                    .iter()
                    .filter(|t| {
                        t.name != "audit_log"
                            && t.triggers.is_empty()
                            && !state.table_has_fk_children(&t.name)
                    })
                    .map(|t| t.name.clone())
                    .collect();
                if droppable.len() > 1
                    && let Some(target) = rng.choose(&droppable).cloned()
                {
                    state.tables.retain(|t| t.name != target);
                    return Some(vec![format!("DROP TABLE IF EXISTS {target}")]);
                }
                let tbl = rng.choose(&state.tables)?.name.clone();
                gen_create_index(rng, state, &tbl).map(|s| vec![s])
            }
        }
    }
}

fn gen_random_pragma(rng: &mut Rng, state: &mut SchemaState) -> Vec<SqlStep> {
    match rng.usize(12) {
        0 => {
            state.foreign_keys = !state.foreign_keys;
            let v = if state.foreign_keys { "ON" } else { "OFF" };
            vec![
                pragma_side_effect(format!("PRAGMA foreign_keys = {v}")),
                pragma_checked("PRAGMA foreign_keys"),
            ]
        }
        1 => {
            state.recursive_triggers = !state.recursive_triggers;
            let v = if state.recursive_triggers {
                "ON"
            } else {
                "OFF"
            };
            vec![
                pragma_side_effect(format!("PRAGMA recursive_triggers = {v}")),
                pragma_checked("PRAGMA recursive_triggers"),
            ]
        }
        2 => {
            let ver = rng.range_i64(0, 50_000);
            vec![
                pragma_side_effect(format!("PRAGMA user_version = {ver}")),
                pragma_checked("PRAGMA user_version"),
                SqlStep {
                    sql: "SELECT user_version FROM pragma_user_version".to_owned(),
                    params: Vec::new(),
                    kind: StepKind::Query,
                    order_sensitive: true,
                    check_plan: false,
                    check_prepared: false,
                },
            ]
        }
        3 => {
            let app_id = rng.range_i64(0, 999_999);
            vec![
                pragma_side_effect(format!("PRAGMA application_id = {app_id}")),
                pragma_checked("PRAGMA application_id"),
            ]
        }
        4 => {
            let mode = *rng.choose(&["OFF", "NORMAL", "FULL"]).unwrap_or(&"NORMAL");
            vec![
                pragma_side_effect(format!("PRAGMA synchronous = {mode}")),
                pragma_checked("PRAGMA synchronous"),
            ]
        }
        5 => {
            let ms = *rng.choose(&[0, 500, 2500, 5000]).unwrap_or(&5000);
            vec![
                pragma_side_effect(format!("PRAGMA busy_timeout = {ms}")),
                pragma_checked("PRAGMA busy_timeout"),
            ]
        }
        6 => vec![pragma_side_effect("PRAGMA journal_mode = WAL".to_owned())],
        7 => {
            let mode = *rng
                .choose(&["PASSIVE", "FULL", "TRUNCATE"])
                .unwrap_or(&"TRUNCATE");
            vec![
                pragma_side_effect(format!("PRAGMA wal_checkpoint({mode})")),
                pragma_side_effect("PRAGMA incremental_vacuum".to_owned()),
            ]
        }
        8 => {
            let check = if rng.bool() {
                "PRAGMA integrity_check"
            } else {
                "PRAGMA quick_check"
            };
            vec![pragma_checked(check)]
        }
        9 => {
            if let Some(tbl) = rng.choose(&state.tables) {
                vec![pragma_checked(&format!(
                    "PRAGMA foreign_key_list({})",
                    tbl.name
                ))]
            } else {
                vec![pragma_checked("PRAGMA user_version")]
            }
        }
        10 => {
            if let Some(tbl) = rng.choose(&state.tables)
                && let Some(idx) = rng.choose(&tbl.indexes)
            {
                vec![pragma_checked(&format!("PRAGMA index_info({})", idx.name))]
            } else {
                vec![pragma_checked("PRAGMA quick_check")]
            }
        }
        _ => vec![
            pragma_side_effect("PRAGMA temp_store = MEMORY".to_owned()),
            pragma_side_effect("PRAGMA cache_size = -4096".to_owned()),
        ],
    }
}

const fn pragma_side_effect(sql: String) -> SqlStep {
    SqlStep {
        sql,
        params: Vec::new(),
        kind: StepKind::PragmaSideEffect,
        order_sensitive: false,
        check_plan: false,
        check_prepared: false,
    }
}

fn pragma_checked(sql: &str) -> SqlStep {
    SqlStep {
        sql: sql.to_owned(),
        params: Vec::new(),
        kind: StepKind::PragmaChecked,
        order_sensitive: true,
        check_plan: false,
        check_prepared: false,
    }
}

fn gen_col_value(
    rng: &mut Rng,
    state: &SchemaState,
    col: &ColModel,
    for_pk_seq: Option<i64>,
    unique_salt: i64,
) -> SqlParam {
    if let Some((ptbl, _)) = &col.fk_parent {
        if col.nullable && rng.chance(1, 3) {
            return SqlParam::Null;
        }
        if let Some(parent) = state.table(ptbl)
            && let Some(&k) = rng.choose(&parent.known_int_keys)
        {
            return SqlParam::Int(k);
        }
        if col.nullable {
            return SqlParam::Null;
        }
    }

    if col.nullable && !col.primary_key && rng.chance(1, 4) {
        return SqlParam::Null;
    }

    match col.kind {
        ColKind::Int => {
            if let Some(seq) = for_pk_seq {
                return SqlParam::Int(seq);
            }
            if col.unique {
                return SqlParam::Int(unique_salt * 17 + rng.range_i64(0, 15));
            }
            let interesting = [-5, -1, 0, 1, 2, 3, 5, 10, 42, 100];
            if rng.chance(3, 4) {
                SqlParam::Int(*rng.choose(&interesting).unwrap_or(&0))
            } else {
                SqlParam::Int(rng.range_i64(-20, 60))
            }
        }
        ColKind::Real => {
            let vals = [-2.5, -1.0, 0.0, 0.5, 1.0, 1.5, 2.25, 10.0, 42.5];
            SqlParam::Float(*rng.choose(&vals).unwrap_or(&0.0))
        }
        ColKind::Text => {
            if col.primary_key || col.unique {
                let prefix = if rng.bool() { "Key" } else { "key" };
                return SqlParam::Text(format!("{prefix}_{unique_salt}"));
            }
            let samples = [
                "", "Alpha", "alpha", "ALPHA", "Beta", "beta", "0", "1", "2", "42", "a_b", "a%b",
                "RÉSUMÉ", "gamma",
            ];
            SqlParam::Text((*rng.choose(&samples).unwrap_or(&"alpha")).to_owned())
        }
        ColKind::JsonText => {
            let tag = *rng
                .choose(&["red", "blue", "RED", "green"])
                .unwrap_or(&"red");
            let k = rng.range_i64(0, 5);
            let doc = if rng.chance(1, 8) {
                format!(r#"{{"k":null,"tag":"{tag}","arr":[]}}"#)
            } else {
                format!(r#"{{"k":{k},"tag":"{tag}","arr":[1,{k}]}}"#)
            };
            SqlParam::Text(doc)
        }
        ColKind::Blob => {
            let blobs: &[&[u8]] = &[b"", b"\x00", b"\x00\xFF", b"abc", b"\xDE\xAD\xBE\xEF"];
            let default_blob: &[u8] = b"\x00\xFF";
            SqlParam::Blob((*rng.choose(blobs).unwrap_or(&default_blob)).to_vec())
        }
    }
}

#[allow(clippy::too_many_lines)]
fn gen_insert(
    rng: &mut Rng,
    state: &mut SchemaState,
    tbl_name: &str,
    allow_upsert: bool,
) -> Option<(String, Vec<SqlParam>)> {
    let tbl_clone = state.table(tbl_name)?.clone();
    let writable = tbl_clone.writable_cols();
    if writable.is_empty() {
        return None;
    }

    let use_params = rng.chance(2, 3);
    let row_count = if allow_upsert { 1 } else { 1 + rng.usize(2) };
    let mut params = Vec::new();
    let mut tuples = Vec::with_capacity(row_count);
    let mut next_id = tbl_clone.next_int_id;
    let mut new_int_keys = Vec::new();
    let mut new_text_keys = Vec::new();

    for _ in 0..row_count {
        let mut exprs = Vec::with_capacity(writable.len());
        let reuse_existing = allow_upsert
            && rng.chance(1, 2)
            && (!tbl_clone.known_int_keys.is_empty() || !tbl_clone.known_text_keys.is_empty());

        for col in &writable {
            let val = if col.primary_key && tbl_clone.is_integer_pk {
                let id = if reuse_existing && let Some(&k) = rng.choose(&tbl_clone.known_int_keys) {
                    k
                } else {
                    let id = next_id;
                    next_id += 1;
                    new_int_keys.push(id);
                    id
                };
                SqlParam::Int(id)
            } else if col.primary_key && col.kind == ColKind::Text {
                let s = if reuse_existing && let Some(k) = rng.choose(&tbl_clone.known_text_keys) {
                    k.clone()
                } else {
                    let id = next_id;
                    next_id += 1;
                    let k = format!("{}_{id}", if rng.bool() { "K" } else { "k" });
                    new_text_keys.push(k.clone());
                    k
                };
                SqlParam::Text(s)
            } else if col.primary_key && col.kind == ColKind::Int {
                let id = next_id;
                next_id += 1;
                if col.name == "k1" {
                    SqlParam::Int(id % 4)
                } else {
                    SqlParam::Int(id)
                }
            } else {
                let salt = next_id;
                next_id += 1;
                gen_col_value(rng, state, col, None, salt)
            };

            if use_params {
                params.push(val);
                exprs.push("?".to_owned());
            } else {
                exprs.push(val.to_sql_literal());
            }
        }
        tuples.push(format!("({})", exprs.join(", ")));
    }

    if let Some(t) = state.table_mut(tbl_name) {
        t.next_int_id = next_id;
        for k in new_int_keys {
            if t.known_int_keys.len() < 48 {
                t.known_int_keys.push(k);
            }
        }
        for k in new_text_keys {
            if t.known_text_keys.len() < 48 {
                t.known_text_keys.push(k);
            }
        }
    }

    let col_list: String = writable
        .iter()
        .map(|c| c.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");

    let conflict_mode = if allow_upsert { rng.usize(5) } else { 0 };
    let mut sql = match conflict_mode {
        1 => format!(
            "INSERT OR IGNORE INTO {tbl_name} ({col_list}) VALUES {}",
            tuples.join(", ")
        ),
        2 => format!(
            "INSERT OR REPLACE INTO {tbl_name} ({col_list}) VALUES {}",
            tuples.join(", ")
        ),
        3 if !tbl_clone.pk_cols.is_empty() => {
            let pk_list = tbl_clone.pk_cols.join(", ");
            let updatable: Vec<&ColModel> = writable
                .iter()
                .copied()
                .filter(|c| !c.primary_key && !c.unique && c.fk_parent.is_none())
                .collect();
            let base = format!(
                "INSERT INTO {tbl_name} ({col_list}) VALUES {}",
                tuples.join(", ")
            );
            if let Some(ucol) = rng.choose(&updatable) {
                if rng.bool() {
                    format!(
                        "{base} ON CONFLICT ({pk_list}) DO UPDATE SET {c} = excluded.{c}",
                        c = ucol.name
                    )
                } else {
                    format!(
                        "{base} ON CONFLICT ({pk_list}) DO UPDATE SET {c} = excluded.{c} WHERE excluded.{c} IS NOT {tbl_name}.{c}",
                        c = ucol.name
                    )
                }
            } else {
                format!("{base} ON CONFLICT ({pk_list}) DO NOTHING")
            }
        }
        4 if row_count == 1 => {
            // Tableless `INSERT INTO ... SELECT ... WHERE 1 = 1`
            let inner = tuples[0].trim_start_matches('(').trim_end_matches(')');
            format!("INSERT OR IGNORE INTO {tbl_name} ({col_list}) SELECT {inner} WHERE 1 = 1")
        }
        _ => format!(
            "INSERT INTO {tbl_name} ({col_list}) VALUES {}",
            tuples.join(", ")
        ),
    };

    // Single-row INSERTs can deterministically exercise RETURNING.
    if row_count == 1 && rng.chance(1, 5) && !tbl_clone.pk_cols.is_empty() {
        let _ = write!(sql, " RETURNING {}", tbl_clone.pk_cols.join(", "));
    }

    Some((sql, params))
}

fn gen_update(
    rng: &mut Rng,
    state: &SchemaState,
    tbl_name: &str,
) -> Option<(String, Vec<SqlParam>)> {
    let tbl = state.table(tbl_name)?;
    let mutable: Vec<&ColModel> = tbl
        .cols
        .iter()
        .filter(|c| !c.primary_key && !c.is_generated && !c.unique && c.fk_parent.is_none())
        .collect();
    if mutable.is_empty() {
        return None;
    }

    let col = *rng.choose(&mutable)?;
    let mut params = Vec::new();
    let set_clause = match col.kind {
        ColKind::Int => match rng.usize(3) {
            0 => format!("{} = COALESCE({}, 0) + 1", col.name, col.name),
            1 => {
                let val = gen_col_value(rng, state, col, None, 99);
                params.push(val);
                format!("{} = ?", col.name)
            }
            _ => {
                let val = gen_col_value(rng, state, col, None, 77);
                format!("{} = {}", col.name, val.to_sql_literal())
            }
        },
        ColKind::Text => {
            if rng.bool() {
                let val = gen_col_value(rng, state, col, None, 55);
                params.push(val);
                format!("{} = ?", col.name)
            } else {
                format!("{} = COALESCE({}, '') || '_u'", col.name, col.name)
            }
        }
        ColKind::Real | ColKind::JsonText | ColKind::Blob => {
            let val = gen_col_value(rng, state, col, None, 66);
            params.push(val);
            format!("{} = ?", col.name)
        }
    };

    let (where_sql, where_params) = gen_dml_where(rng, tbl);
    params.extend(where_params);

    // Occasionally test Halloween-safe self-referencing subquery or aliased UPDATE + RETURNING.
    let sql = if rng.chance(1, 4)
        && let Some(pk_col) = tbl.single_int_pk_name()
    {
        format!(
            "UPDATE {tbl_name} SET {set_clause} WHERE {pk_col} IN (SELECT {pk_col} FROM {tbl_name} WHERE {where_sql})"
        )
    } else if rng.chance(1, 4) && !tbl.pk_cols.is_empty() {
        format!(
            "UPDATE {tbl_name} AS u SET {set_clause} WHERE {where_sql} RETURNING {}",
            tbl.pk_cols.join(", ")
        )
    } else {
        format!("UPDATE {tbl_name} SET {set_clause} WHERE {where_sql}")
    };
    Some((sql, params))
}

fn gen_delete(
    rng: &mut Rng,
    state: &SchemaState,
    tbl_name: &str,
) -> Option<(String, Vec<SqlParam>)> {
    let tbl = state.table(tbl_name)?;
    let (where_sql, params) = gen_dml_where(rng, tbl);
    let sql = if rng.chance(1, 4)
        && let Some(pk_col) = tbl.single_int_pk_name()
    {
        format!(
            "DELETE FROM {tbl_name} WHERE {pk_col} IN (SELECT {pk_col} FROM {tbl_name} WHERE {where_sql})"
        )
    } else if rng.chance(1, 5) && !tbl.pk_cols.is_empty() {
        format!(
            "DELETE FROM {tbl_name} WHERE {where_sql} RETURNING {}",
            tbl.pk_cols.join(", ")
        )
    } else {
        format!("DELETE FROM {tbl_name} WHERE {where_sql}")
    };
    Some((sql, params))
}

fn gen_dml_where(rng: &mut Rng, tbl: &TableModel) -> (String, Vec<SqlParam>) {
    if let Some(pk_col) = tbl.single_int_pk_name()
        && let Some(&k) = rng.choose(&tbl.known_int_keys)
        && rng.chance(2, 3)
    {
        if rng.bool() {
            return (format!("{pk_col} = ?"), vec![SqlParam::Int(k)]);
        }
        return (format!("{pk_col} = {k}"), Vec::new());
    }
    if let Some(pk) = tbl.single_pk_col()
        && pk.kind == ColKind::Text
        && let Some(k) = rng.choose(&tbl.known_text_keys)
    {
        return (format!("{} = ?", pk.name), vec![SqlParam::Text(k.clone())]);
    }
    if let Some(int_col) = tbl.cols.iter().find(|c| c.kind == ColKind::Int) {
        let bound = rng.range_i64(-5, 15);
        return (format!("{} > {bound}", int_col.name), Vec::new());
    }
    ("1 = 0".to_owned(), Vec::new())
}

#[allow(clippy::too_many_lines)]
fn gen_error_probe(
    rng: &mut Rng,
    state: &SchemaState,
) -> Option<(String, Vec<SqlParam>, StepKind)> {
    let tbl = rng.choose(&state.tables)?;
    match rng.usize(8) {
        0 if tbl.single_int_pk_name().is_some() && !tbl.known_int_keys.is_empty() => {
            // Duplicate PK insertion -> both engines must reject!
            let pk_col = tbl.single_int_pk_name()?;
            let dup_id = *rng.choose(&tbl.known_int_keys)?;
            let writable = tbl.writable_cols();
            let col_list: String = writable
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let vals: Vec<String> = writable
                .iter()
                .map(|c| {
                    if c.name == pk_col {
                        dup_id.to_string()
                    } else {
                        gen_col_value(rng, state, c, None, 999).to_sql_literal()
                    }
                })
                .collect();
            Some((
                format!(
                    "INSERT INTO {} ({col_list}) VALUES ({})",
                    tbl.name,
                    vals.join(", ")
                ),
                Vec::new(),
                StepKind::Dml,
            ))
        }
        1 => {
            // NOT NULL violation on a non-null non-PK column (if any)
            let nn = tbl
                .writable_cols()
                .into_iter()
                .find(|c| !c.nullable && !c.primary_key)?;
            let writable = tbl.writable_cols();
            let col_list: String = writable
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let vals: Vec<String> = writable
                .iter()
                .map(|c| {
                    if c.name == nn.name {
                        "NULL".to_owned()
                    } else if c.primary_key && tbl.is_integer_pk {
                        (tbl.next_int_id + 500).to_string()
                    } else {
                        gen_col_value(rng, state, c, None, 888).to_sql_literal()
                    }
                })
                .collect();
            Some((
                format!(
                    "INSERT INTO {} ({col_list}) VALUES ({})",
                    tbl.name,
                    vals.join(", ")
                ),
                Vec::new(),
                StepKind::Dml,
            ))
        }
        2 => {
            // HAVING without GROUP BY / aggregate -> error in SQLite & HPQL!
            Some((
                format!("SELECT * FROM {} HAVING 1 = 1", tbl.name),
                Vec::new(),
                StepKind::Query,
            ))
        }
        3 => {
            // INDEXED BY nonexistent index -> error in both!
            Some((
                format!("SELECT * FROM {} INDEXED BY no_such_idx_999", tbl.name),
                Vec::new(),
                StepKind::Query,
            ))
        }
        4 => {
            // Trigger / CHECK violation (`v = -2000`) when table has `v`
            if let Some(pk_col) = tbl.single_int_pk_name()
                && tbl.cols.iter().any(|c| c.name == "v")
            {
                let writable = tbl.writable_cols();
                let col_list: String = writable
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let vals: Vec<String> = writable
                    .iter()
                    .map(|c| {
                        if c.name == pk_col {
                            (tbl.next_int_id + 700).to_string()
                        } else if c.name == "v" {
                            "-2000".to_owned()
                        } else {
                            gen_col_value(rng, state, c, None, 777).to_sql_literal()
                        }
                    })
                    .collect();
                Some((
                    format!(
                        "INSERT INTO {} ({col_list}) VALUES ({})",
                        tbl.name,
                        vals.join(", ")
                    ),
                    Vec::new(),
                    StepKind::Dml,
                ))
            } else {
                None
            }
        }
        5 if tbl.without_rowid => {
            // Selecting `rowid` on a `WITHOUT ROWID` table -> error in both!
            Some((
                format!("SELECT rowid FROM {}", tbl.name),
                Vec::new(),
                StepKind::Query,
            ))
        }
        6 => {
            // Duplicate UNIQUE index key probe or invalid column reference in SELECT
            if let Some(u_idx) = tbl.indexes.iter().find(|i| i.unique) {
                Some((
                    format!(
                        "CREATE UNIQUE INDEX {} ON {} ({})",
                        u_idx.name,
                        tbl.name,
                        u_idx.cols.join(", ")
                    ),
                    Vec::new(),
                    StepKind::Ddl,
                ))
            } else {
                Some((
                    format!("SELECT no_such_col_xyz FROM {}", tbl.name),
                    Vec::new(),
                    StepKind::Query,
                ))
            }
        }
        _ => {
            // Duplicate table creation without IF NOT EXISTS -> error in both!
            Some((
                format!("CREATE TABLE {} (x INTEGER PRIMARY KEY)", tbl.name),
                Vec::new(),
                StepKind::Ddl,
            ))
        }
    }
}

/// Generates a rich randomized `SELECT` query plus structured context for the query mutator.
#[allow(clippy::too_many_lines)]
fn gen_select_query(
    rng: &mut Rng,
    state: &SchemaState,
    cfg: &GeneratorConfig,
) -> Option<QueryContext> {
    if state.tables.is_empty() {
        return None;
    }
    let tbl = rng.choose(&state.tables)?;
    match rng.usize(12) {
        0..=2 => gen_simple_indexed_select(rng, state, tbl, cfg),
        3 => Some(gen_3vl_affinity_select(rng, state, tbl, cfg)),
        4 => gen_json_select(rng, state, tbl, cfg),
        5 => gen_join_select(rng, state, tbl),
        6 => gen_subquery_select(rng, state, tbl),
        7 => gen_aggregate_select(rng, tbl),
        8 => gen_cte_or_setop_select(rng, tbl),
        9 => gen_window_select(rng, tbl),
        10 => gen_scalar_funcs_select(rng, tbl, cfg),
        _ => gen_keyset_or_meta_select(rng, state, tbl, cfg),
    }
}

fn pick_projection(rng: &mut Rng, tbl: &TableModel, alias: Option<&str>) -> Vec<String> {
    let prefix = alias.map_or_else(String::new, |a| format!("{a}."));
    let mut cols: Vec<String> = tbl.stable_key_proj(alias);
    let extras: Vec<&ColModel> = tbl
        .cols
        .iter()
        .filter(|c| !tbl.pk_cols.contains(&c.name))
        .collect();
    let count = 1 + rng.usize(extras.len().min(3));
    for _ in 0..count {
        if let Some(c) = rng.choose(&extras) {
            let item = format!("{prefix}{}", c.name);
            if !cols.contains(&item) {
                cols.push(item);
            }
        }
    }
    cols
}

#[allow(clippy::too_many_lines)]
fn gen_predicate_for_col(
    rng: &mut Rng,
    tbl: &TableModel,
    col: &ColModel,
    alias: Option<&str>,
    allow_params: bool,
    cfg: &GeneratorConfig,
) -> (String, Vec<SqlParam>) {
    let qcol = alias.map_or_else(|| col.name.clone(), |a| format!("{a}.{}", col.name));
    match col.kind {
        ColKind::Int => {
            let sample_v = if col.primary_key && tbl.is_integer_pk && !tbl.known_int_keys.is_empty()
            {
                *rng.choose(&tbl.known_int_keys).unwrap_or(&1)
            } else {
                *rng.choose(&[-1, 0, 1, 2, 3, 5, 10, 42]).unwrap_or(&1)
            };
            match rng.usize(9) {
                0 => {
                    if allow_params && rng.bool() {
                        (format!("{qcol} = ?"), vec![SqlParam::Int(sample_v)])
                    } else {
                        (format!("{qcol} = {sample_v}"), Vec::new())
                    }
                }
                1 => {
                    let op = *rng.choose(&["<", "<=", ">", ">=", "!="]).unwrap_or(&">=");
                    if allow_params && rng.bool() {
                        (format!("{qcol} {op} ?"), vec![SqlParam::Int(sample_v)])
                    } else {
                        (format!("{qcol} {op} {sample_v}"), Vec::new())
                    }
                }
                2 => {
                    let hi = sample_v.saturating_add(5);
                    (format!("{qcol} BETWEEN {sample_v} AND {hi}"), Vec::new())
                }
                3 => {
                    let v2 = sample_v.saturating_add(1);
                    let v3 = sample_v.saturating_add(2);
                    (format!("{qcol} IN ({sample_v}, {v2}, {v3})"), Vec::new())
                }
                4 => (format!("{qcol} IS NULL"), Vec::new()),
                5 => (format!("{qcol} IS NOT NULL"), Vec::new()),
                6 => (format!("{qcol} = '{sample_v}'"), Vec::new()),
                7 => {
                    let v2 = sample_v.saturating_add(1);
                    (format!("{qcol} NOT IN ({sample_v}, {v2})"), Vec::new())
                }
                _ => {
                    if rng.bool() {
                        (format!("{qcol} IS NOT {sample_v}"), Vec::new())
                    } else {
                        (format!("NOT ({qcol} = {sample_v})"), Vec::new())
                    }
                }
            }
        }
        ColKind::Real => {
            let v = *rng.choose(&[-1.0, 0.0, 0.5, 1.5, 10.0]).unwrap_or(&0.5);
            let op = *rng.choose(&["=", "<", "<=", ">", ">="]).unwrap_or(&">");
            if allow_params && rng.bool() {
                (format!("{qcol} {op} ?"), vec![SqlParam::Float(v)])
            } else {
                (format!("{qcol} {op} {v:?}"), Vec::new())
            }
        }
        ColKind::Text => {
            let s = if col.primary_key && !tbl.known_text_keys.is_empty() {
                rng.choose(&tbl.known_text_keys)
                    .cloned()
                    .unwrap_or_else(|| "k_1".to_owned())
            } else if col.collate_nocase {
                (*rng
                    .choose(&["ALPHA", "alpha", "Alpha", "BETA", "beta"])
                    .unwrap_or(&"alpha"))
                .to_owned()
            } else {
                (*rng
                    .choose(&["Alpha", "alpha", "Beta", "0", "1", "", "RÉSUMÉ"])
                    .unwrap_or(&"alpha"))
                .to_owned()
            };
            match rng.usize(7) {
                0 => {
                    if allow_params && rng.bool() {
                        (format!("{qcol} = ?"), vec![SqlParam::Text(s)])
                    } else {
                        (format!("{qcol} = '{}'", s.replace('\'', "''")), Vec::new())
                    }
                }
                1 => (
                    format!("{qcol} = '{}' COLLATE NOCASE", s.replace('\'', "''")),
                    Vec::new(),
                ),
                2 => (
                    format!("{qcol} = '{}' COLLATE BINARY", s.replace('\'', "''")),
                    Vec::new(),
                ),
                3 => (format!("{qcol} LIKE 'a%'"), Vec::new()),
                4 => (format!("{qcol} GLOB '[Aa]*'"), Vec::new()),
                5 => (format!("lower({qcol}) = 'alpha'"), Vec::new()),
                _ => (format!("{qcol} IS NOT NULL"), Vec::new()),
            }
        }
        ColKind::JsonText => match rng.usize(4) {
            0 => (format!("json_extract({qcol}, '$.tag') = 'red'"), Vec::new()),
            1 if !cfg.avoid_known_syntax_gaps => {
                (format!("{qcol} ->> '$.tag' = 'blue'"), Vec::new())
            }
            2 => (format!("json_extract({qcol}, '$.k') >= 1"), Vec::new()),
            _ => (format!("json_valid({qcol}) = 1"), Vec::new()),
        },
        ColKind::Blob => match rng.usize(3) {
            0 => (format!("{qcol} = X'00FF'"), Vec::new()),
            1 => (format!("length({qcol}) > 0"), Vec::new()),
            _ => (format!("{qcol} IS NOT NULL"), Vec::new()),
        },
    }
}

fn find_dead_join_candidate(
    rng: &mut Rng,
    state: &SchemaState,
    tbl: &TableModel,
) -> Option<(String, String, String)> {
    let local_int = tbl.cols.iter().find(|c| c.kind == ColKind::Int)?;
    let candidates: Vec<(String, String)> = state
        .tables
        .iter()
        .filter_map(|other| {
            other
                .single_int_pk_name()
                .map(|pk| (other.name.clone(), pk.to_owned()))
        })
        .collect();
    let (other_tbl, other_pk) = rng.choose(&candidates)?.clone();
    Some((other_tbl, other_pk, local_int.name.clone()))
}

fn gen_simple_indexed_select(
    rng: &mut Rng,
    state: &SchemaState,
    tbl: &TableModel,
    cfg: &GeneratorConfig,
) -> Option<QueryContext> {
    let select_items = pick_projection(rng, tbl, None);
    let mut params = Vec::new();

    // Favor indexed / PK columns so plan-cliff detection exercises real index seeks!
    let indexed_col = tbl
        .indexes
        .first()
        .and_then(|idx| idx.cols.first())
        .and_then(|cname| tbl.cols.iter().find(|c| c.name == *cname));
    let pk_col = tbl.single_pk_col();

    let target_col = if rng.chance(1, 2) {
        pk_col.or(indexed_col).or_else(|| tbl.cols.first())?
    } else {
        indexed_col.or(pk_col).or_else(|| rng.choose(&tbl.cols))?
    };

    let (p1, par1) = gen_predicate_for_col(rng, tbl, target_col, None, true, cfg);
    params.extend(par1);

    let where_clause = if rng.chance(2, 5)
        && let Some(c2) = rng.choose(&tbl.cols)
    {
        let (p2, par2) = gen_predicate_for_col(rng, tbl, c2, None, true, cfg);
        params.extend(par2);
        let comb = if rng.chance(3, 4) { "AND" } else { "OR" };
        Some(format!("({p1}) {comb} ({p2})"))
    } else {
        Some(p1)
    };

    let pk_order = tbl.pk_order_by(None);
    let has_order = rng.chance(3, 4);
    let order_by = if has_order {
        if rng.bool() {
            let dir = if rng.bool() { "ASC" } else { "DESC" };
            let sort_col = rng.choose(&tbl.cols)?;
            Some(format!("{} {dir}, {pk_order}", sort_col.name))
        } else {
            Some(pk_order.clone())
        }
    } else {
        None
    };

    let mut has_limit = false;
    let limit_clause = if order_by.is_some() && rng.chance(1, 3) {
        has_limit = true;
        let lim = 1 + rng.usize(5);
        if rng.bool() {
            let off = rng.usize(3);
            Some(format!("LIMIT {lim} OFFSET {off}"))
        } else {
            Some(format!("LIMIT {lim}"))
        }
    } else {
        None
    };

    let mut sql = format!("SELECT {} FROM {}", select_items.join(", "), tbl.name);
    if let Some(w) = &where_clause {
        let _ = write!(sql, " WHERE {w}");
    }
    if let Some(o) = &order_by {
        let _ = write!(sql, " ORDER BY {o}");
    }
    if let Some(l) = &limit_clause {
        let _ = write!(sql, " {l}");
    }

    Some(QueryContext {
        sql,
        params,
        table: tbl.name.clone(),
        single_pk_col: tbl.single_pk_col().map(|c| c.name.clone()),
        select_items,
        where_clause,
        order_by,
        pk_order_by: pk_order,
        order_sensitive: has_order,
        is_simple_single_table: true,
        is_aggregate: false,
        has_limit,
        check_plan: true,
        usable_indexes: tbl.simple_index_names(),
        dead_join_candidate: find_dead_join_candidate(rng, state, tbl),
        sample_tlp_pred: tbl
            .cols
            .iter()
            .find(|c| c.kind == ColKind::Int || c.kind == ColKind::Text)
            .map(|c| gen_predicate_for_col(rng, tbl, c, None, false, cfg).0),
    })
}

fn gen_3vl_affinity_select(
    rng: &mut Rng,
    state: &SchemaState,
    tbl: &TableModel,
    cfg: &GeneratorConfig,
) -> QueryContext {
    let select_items = pick_projection(rng, tbl, None);
    let int_col = tbl
        .cols
        .iter()
        .find(|c| c.kind == ColKind::Int)
        .unwrap_or(&tbl.cols[0]);
    let txt_col = tbl
        .cols
        .iter()
        .find(|c| c.kind == ColKind::Text)
        .unwrap_or(&tbl.cols[0]);
    let ic = &int_col.name;
    let tc = &txt_col.name;

    let where_expr = match rng.usize(10) {
        0 => format!("{ic} NOT IN (1, NULL)"),
        1 => format!("{ic} IN (1, NULL, 2)"),
        2 if !cfg.avoid_known_syntax_gaps => format!("{ic} NOT IN ()"),
        3 if !cfg.avoid_known_syntax_gaps => format!("{ic} IN ()"),
        4 => format!("({ic} > 0) IS NOT TRUE"),
        5 => format!("({ic} = 0) IS FALSE"),
        6 => format!("COALESCE({ic}, -1) >= 0 AND NULLIF({ic}, 1) IS NOT NULL"),
        7 => format!("IIF({ic} > 0, {ic}, -1) >= 0"),
        8 => format!("+{ic} = '1' OR {tc} = 1"),
        _ => format!("CASE WHEN {ic} IS NULL THEN 1 WHEN {ic} > 0 THEN 1 ELSE 0 END = 1"),
    };

    let pk_order = tbl.pk_order_by(None);
    let sql = format!(
        "SELECT {} FROM {} WHERE {where_expr} ORDER BY {pk_order}",
        select_items.join(", "),
        tbl.name
    );
    QueryContext {
        sql,
        params: Vec::new(),
        table: tbl.name.clone(),
        single_pk_col: tbl.single_pk_col().map(|c| c.name.clone()),
        select_items,
        where_clause: Some(where_expr),
        order_by: Some(pk_order.clone()),
        pk_order_by: pk_order,
        order_sensitive: true,
        is_simple_single_table: true,
        is_aggregate: false,
        has_limit: false,
        check_plan: false,
        usable_indexes: tbl.simple_index_names(),
        dead_join_candidate: find_dead_join_candidate(rng, state, tbl),
        sample_tlp_pred: Some(format!("{ic} > 0")),
    }
}

fn gen_json_select(
    rng: &mut Rng,
    state: &SchemaState,
    tbl: &TableModel,
    cfg: &GeneratorConfig,
) -> Option<QueryContext> {
    let jcol = tbl.cols.iter().find(|c| c.kind == ColKind::JsonText)?;
    let j = &jcol.name;
    let pk_proj = tbl.stable_key_proj(None).join(", ");
    let pk_order = tbl.pk_order_by(None);
    let expr = match rng.usize(5) {
        0 if !cfg.avoid_known_syntax_gaps => {
            format!("json_extract({j}, '$.k'), {j} ->> '$.tag', json_valid({j})")
        }
        0 => format!("json_extract({j}, '$.k'), json_extract({j}, '$.tag'), json_valid({j})"),
        1 => format!("json_type({j}, '$.k'), json_array_length({j}, '$.arr')"),
        2 => format!("json_extract(json_set({j}, '$.k', 99), '$.k')"),
        3 => format!("json_extract(json_remove({j}, '$.tag'), '$.tag')"),
        _ if !cfg.avoid_known_syntax_gaps => {
            format!("json_extract(json_object('a', {j} ->> '$.tag'), '$.a')")
        }
        _ => format!("json_extract(json_object('a', json_extract({j}, '$.tag')), '$.a')"),
    };
    let where_clause = if rng.bool() {
        Some(format!("json_extract({j}, '$.tag') = 'red'"))
    } else {
        Some(format!("json_valid({j}) = 1"))
    };
    let sql = format!(
        "SELECT {pk_proj}, {expr} FROM {} WHERE {} ORDER BY {pk_order}",
        tbl.name,
        where_clause.as_deref().unwrap_or("1=1")
    );
    Some(QueryContext {
        sql,
        params: Vec::new(),
        table: tbl.name.clone(),
        single_pk_col: tbl.single_pk_col().map(|c| c.name.clone()),
        select_items: vec![pk_proj, expr],
        where_clause,
        order_by: Some(pk_order.clone()),
        pk_order_by: pk_order,
        order_sensitive: true,
        is_simple_single_table: true,
        is_aggregate: false,
        has_limit: false,
        check_plan: true,
        usable_indexes: tbl.simple_index_names(),
        dead_join_candidate: find_dead_join_candidate(rng, state, tbl),
        sample_tlp_pred: Some(format!("json_extract({j}, '$.k') > 1")),
    })
}

fn gen_join_select(rng: &mut Rng, state: &SchemaState, lhs: &TableModel) -> Option<QueryContext> {
    let rhs = rng.choose(&state.tables)?;
    let lhs_int = lhs.cols.iter().find(|c| c.kind == ColKind::Int)?;
    let rhs_int = rhs.cols.iter().find(|c| c.kind == ColKind::Int)?;

    let lhs_pk_order = lhs.pk_order_by(Some("a"));
    let rhs_pk_order = rhs.pk_order_by(Some("b"));
    let order = format!("{lhs_pk_order}, {rhs_pk_order}");

    let join_kind = *rng
        .choose(&["INNER JOIN", "LEFT JOIN"])
        .unwrap_or(&"INNER JOIN");
    let sql = match rng.usize(5) {
        0 => format!(
            "SELECT a.{}, b.{} FROM {} AS a {join_kind} {} AS b ON a.{} = b.{} ORDER BY {order}",
            lhs_int.name, rhs_int.name, lhs.name, rhs.name, lhs_int.name, rhs_int.name
        ),
        1 if rhs.single_int_pk_name().is_some() => {
            // Dead 1-to-1 PK LEFT JOIN using actual PK column name!
            let rhs_pk = rhs.single_int_pk_name()?;
            format!(
                "SELECT a.{} FROM {} AS a LEFT JOIN {} AS b ON b.{rhs_pk} = a.{} ORDER BY {lhs_pk_order}",
                lhs_int.name, lhs.name, rhs.name, lhs_int.name
            )
        }
        2 => format!(
            "SELECT a.{}, d.x FROM {} AS a {join_kind} (SELECT {} AS x FROM {} WHERE {} IS NOT NULL) AS d ON a.{} = d.x ORDER BY {lhs_pk_order}, d.x ASC",
            lhs_int.name, lhs.name, rhs_int.name, rhs.name, rhs_int.name, lhs_int.name
        ),
        3 if lhs.cols.iter().any(|c| c.name == "v")
            && rhs.cols.iter().any(|c| c.name == "v")
            && let Some(lc) = lhs.cols.iter().find(|c| c.name != "v")
            && let Some(rc) = rhs.cols.iter().find(|c| c.name != "v") =>
        {
            // JOIN ... USING (v)
            format!(
                "SELECT v, a.{}, b.{} FROM {} AS a INNER JOIN {} AS b USING (v) ORDER BY {order}",
                lc.name, rc.name, lhs.name, rhs.name
            )
        }
        _ => format!(
            "SELECT a.{}, b.{} FROM {} AS a LEFT JOIN {} AS b ON a.{} = b.{} AND b.{} > 0 WHERE a.{} IS NOT NULL ORDER BY {order}",
            lhs_int.name,
            rhs_int.name,
            lhs.name,
            rhs.name,
            lhs_int.name,
            rhs_int.name,
            rhs_int.name,
            lhs_int.name
        ),
    };

    Some(QueryContext {
        sql,
        params: Vec::new(),
        table: lhs.name.clone(),
        single_pk_col: None,
        select_items: Vec::new(),
        where_clause: None,
        order_by: Some(order.clone()),
        pk_order_by: order,
        order_sensitive: true,
        is_simple_single_table: false,
        is_aggregate: false,
        has_limit: false,
        check_plan: false,
        usable_indexes: Vec::new(),
        dead_join_candidate: None,
        sample_tlp_pred: None,
    })
}

fn gen_subquery_select(
    rng: &mut Rng,
    state: &SchemaState,
    tbl: &TableModel,
) -> Option<QueryContext> {
    let other = rng.choose(&state.tables)?;
    let c1 = tbl.cols.iter().find(|c| c.kind == ColKind::Int)?;
    let c2 = other.cols.iter().find(|c| c.kind == ColKind::Int)?;
    let pk_order = tbl.pk_order_by(Some("a"));
    let proj = pick_projection(rng, tbl, Some("a")).join(", ");

    let sql = match rng.usize(5) {
        0 => format!(
            "SELECT {proj} FROM {} AS a WHERE a.{} IN (SELECT b.{} FROM {} AS b WHERE b.{} IS NOT NULL) ORDER BY {pk_order}",
            tbl.name, c1.name, c2.name, other.name, c2.name
        ),
        1 => {
            // Work around an upstream SQLite 3.51.3 wrong-result bug:
            // `NOT IN (SELECT b.v FROM t AS b)` using a leading `DESC` index on `v` misses
            // trailing `NULL`s and returns bogus rows (SQLite's IN-operator probe checks the
            // first index entry for NULL instead of the last).
            let has_desc_idx = other
                .indexes
                .iter()
                .any(|idx| idx.first_col_desc && idx.cols.first().is_some_and(|c| c == &c2.name));
            if has_desc_idx {
                format!(
                    "SELECT {proj} FROM {} AS a WHERE a.{} NOT IN (SELECT b.{} FROM {} AS b WHERE b.{} IS NOT NULL) ORDER BY {pk_order}",
                    tbl.name, c1.name, c2.name, other.name, c2.name
                )
            } else {
                format!(
                    "SELECT {proj} FROM {} AS a WHERE a.{} NOT IN (SELECT b.{} FROM {} AS b) ORDER BY {pk_order}",
                    tbl.name, c1.name, c2.name, other.name
                )
            }
        }
        2 => format!(
            "SELECT {proj} FROM {} AS a WHERE EXISTS (SELECT 1 FROM {} AS b WHERE b.{} = a.{}) ORDER BY {pk_order}",
            tbl.name, other.name, c2.name, c1.name
        ),
        3 => format!(
            "SELECT {proj} FROM {} AS a WHERE NOT EXISTS (SELECT 1 FROM {} AS b WHERE b.{} = a.{} AND b.{} > 0) ORDER BY {pk_order}",
            tbl.name, other.name, c2.name, c1.name, c2.name
        ),
        _ => format!(
            "SELECT {proj}, (SELECT COUNT(*) FROM {} AS b WHERE b.{} = a.{}) AS cnt FROM {} AS a ORDER BY {pk_order}",
            other.name, c2.name, c1.name, tbl.name
        ),
    };

    Some(QueryContext {
        sql,
        params: Vec::new(),
        table: tbl.name.clone(),
        single_pk_col: None,
        select_items: Vec::new(),
        where_clause: None,
        order_by: Some(pk_order.clone()),
        pk_order_by: pk_order,
        order_sensitive: true,
        is_simple_single_table: false,
        is_aggregate: false,
        has_limit: false,
        check_plan: false,
        usable_indexes: Vec::new(),
        dead_join_candidate: None,
        sample_tlp_pred: None,
    })
}

fn gen_aggregate_select(rng: &mut Rng, tbl: &TableModel) -> Option<QueryContext> {
    let int_col = tbl.cols.iter().find(|c| c.kind == ColKind::Int)?;
    let ic = &int_col.name;
    let txt_col = tbl.cols.iter().find(|c| c.kind == ColKind::Text);

    let (sql, order_sensitive, check_plan) = match rng.usize(8) {
        0 => (
            format!(
                "SELECT COUNT(*) AS c_all, COUNT({ic}) AS c_v, SUM({ic}) AS s_v, TOTAL({ic}) AS t_v, MIN({ic}) AS min_v, MAX({ic}) AS max_v FROM {}",
                tbl.name
            ),
            true,
            true,
        ),
        1 => (
            format!(
                "SELECT COALESCE(MAX({ic}), -1) AS m1, MAX({ic}) + 1 AS m2 FROM {}",
                tbl.name
            ),
            true,
            true,
        ),
        2 => (
            format!(
                "SELECT COUNT(*) AS c, SUM({ic}) AS s, MIN({ic}) AS m FROM {} WHERE 1 = 0",
                tbl.name
            ),
            true,
            false,
        ),
        3 => (
            format!(
                "SELECT COUNT(*) FILTER (WHERE {ic} > 0) AS c_pos, SUM({ic}) FILTER (WHERE {ic} IS NOT NULL) AS s_nn FROM {}",
                tbl.name
            ),
            true,
            false,
        ),
        4 => {
            let (gcol, proj_col) = match txt_col {
                Some(c) if c.collate_nocase => {
                    // For COLLATE NOCASE groups containing mixed case (e.g. 'Alpha' vs 'alpha'),
                    // SQLite's representative casing is scan-order dependent; project `lower(...)`
                    // so the grouped result is deterministic across engines.
                    (c.name.as_str(), format!("lower({})", c.name))
                }
                Some(c) => (c.name.as_str(), c.name.clone()),
                None => (ic.as_str(), ic.clone()),
            };
            (
                format!(
                    "SELECT {proj_col} AS grp, COUNT(*) AS cnt, SUM({ic}) AS tot FROM {} GROUP BY {gcol} HAVING COUNT(*) >= 1 ORDER BY grp ASC",
                    tbl.name
                ),
                true,
                false,
            )
        }
        5 => (
            format!(
                "SELECT COALESCE({ic}, -99) AS g, COUNT(DISTINCT {ic}) AS dc FROM {} GROUP BY 1 ORDER BY 1 ASC",
                tbl.name
            ),
            true,
            false,
        ),
        6 => (
            format!(
                "SELECT AVG({ic}) AS avg_v, TOTAL({ic}) AS tot_v FROM {}",
                tbl.name
            ),
            true,
            false,
        ),
        _ => (
            format!("SELECT COUNT(*) AS cnt FROM {} WHERE {ic} >= 0", tbl.name),
            true,
            true,
        ),
    };

    Some(QueryContext {
        sql,
        params: Vec::new(),
        table: tbl.name.clone(),
        single_pk_col: None,
        select_items: Vec::new(),
        where_clause: None,
        order_by: None,
        pk_order_by: tbl.pk_order_by(None),
        order_sensitive,
        is_simple_single_table: true,
        is_aggregate: true,
        has_limit: false,
        check_plan,
        usable_indexes: tbl.simple_index_names(),
        dead_join_candidate: None,
        sample_tlp_pred: None,
    })
}

fn gen_cte_or_setop_select(rng: &mut Rng, tbl: &TableModel) -> Option<QueryContext> {
    let int_col = tbl.cols.iter().find(|c| c.kind == ColKind::Int)?;
    let ic = &int_col.name;
    let cte_order = tbl
        .stable_key_proj(None)
        .into_iter()
        .map(|c| format!("{c} ASC"))
        .collect::<Vec<_>>()
        .join(", ");
    let proj = pick_projection(rng, tbl, None).join(", ");

    let sql = match rng.usize(5) {
        0 => format!(
            "WITH c AS NOT MATERIALIZED (SELECT {proj} FROM {} WHERE {ic} IS NOT NULL) SELECT * FROM c ORDER BY {cte_order}",
            tbl.name
        ),
        1 => format!(
            "WITH c AS MATERIALIZED (SELECT {proj} FROM {} WHERE {ic} IS NOT NULL) SELECT * FROM c ORDER BY {cte_order}",
            tbl.name
        ),
        2 => format!(
            "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 5) \
             SELECT s.n, (SELECT COUNT(*) FROM {} WHERE {ic} = s.n) FROM seq AS s ORDER BY s.n ASC",
            tbl.name
        ),
        3 => {
            let op = *rng
                .choose(&["UNION", "UNION ALL", "INTERSECT", "EXCEPT"])
                .unwrap_or(&"UNION");
            format!(
                "SELECT {ic} FROM {} WHERE {ic} >= 0 {op} SELECT {ic} FROM {} WHERE {ic} <= 5 ORDER BY 1 ASC",
                tbl.name, tbl.name
            )
        }
        _ => format!(
            "WITH unused AS (SELECT 1 AS u), used AS (SELECT {proj} FROM {}) SELECT * FROM used ORDER BY {cte_order}",
            tbl.name
        ),
    };

    Some(QueryContext {
        sql,
        params: Vec::new(),
        table: tbl.name.clone(),
        single_pk_col: None,
        select_items: Vec::new(),
        where_clause: None,
        order_by: Some(cte_order.clone()),
        pk_order_by: cte_order,
        order_sensitive: !tbl.pk_cols.is_empty(),
        is_simple_single_table: false,
        is_aggregate: false,
        has_limit: false,
        check_plan: false,
        usable_indexes: Vec::new(),
        dead_join_candidate: None,
        sample_tlp_pred: None,
    })
}

fn gen_window_select(rng: &mut Rng, tbl: &TableModel) -> Option<QueryContext> {
    let int_col = tbl.cols.iter().find(|c| c.kind == ColKind::Int)?;
    let ic = &int_col.name;
    let pk_order = tbl.pk_order_by(None);
    let pk_proj = tbl.stable_key_proj(None).join(", ");

    let win_expr = match rng.usize(5) {
        0 => format!("ROW_NUMBER() OVER (ORDER BY {pk_order})"),
        1 => format!("RANK() OVER (ORDER BY {ic} ASC), DENSE_RANK() OVER (ORDER BY {ic} ASC)"),
        2 => format!(
            "SUM({ic}) OVER (ORDER BY {pk_order} ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)"
        ),
        3 => format!(
            "ROW_NUMBER() OVER (PARTITION BY {ic} ORDER BY {pk_order}), COUNT(*) OVER (PARTITION BY {ic})"
        ),
        _ => format!(
            "LAG({ic}, 1, -1) OVER (ORDER BY {pk_order}), LEAD({ic}, 1, -1) OVER (ORDER BY {pk_order})"
        ),
    };

    let sql = format!(
        "SELECT {pk_proj}, {ic}, {win_expr} FROM {} ORDER BY {pk_order}",
        tbl.name
    );
    Some(QueryContext {
        sql,
        params: Vec::new(),
        table: tbl.name.clone(),
        single_pk_col: None,
        select_items: Vec::new(),
        where_clause: None,
        order_by: Some(pk_order.clone()),
        pk_order_by: pk_order,
        order_sensitive: true,
        is_simple_single_table: false,
        is_aggregate: false,
        has_limit: false,
        check_plan: false,
        usable_indexes: Vec::new(),
        dead_join_candidate: None,
        sample_tlp_pred: None,
    })
}

fn gen_scalar_funcs_select(
    rng: &mut Rng,
    tbl: &TableModel,
    cfg: &GeneratorConfig,
) -> Option<QueryContext> {
    let pk_order = tbl.pk_order_by(None);
    let pk_proj = tbl.stable_key_proj(None).join(", ");
    let txt_col = tbl.cols.iter().find(|c| c.kind == ColKind::Text);
    let int_col = tbl.cols.iter().find(|c| c.kind == ColKind::Int);
    let blob_col = tbl.cols.iter().find(|c| c.kind == ColKind::Blob);

    let expr = match rng.usize(4) {
        0 if txt_col.is_some() => {
            let tc = &txt_col?.name;
            format!("length({tc}), lower({tc}), upper({tc}), substr({tc}, 1, 3)")
        }
        1 if blob_col.is_some() => {
            let bc = &blob_col?.name;
            format!("length({bc}), hex({bc})")
        }
        2 if int_col.is_some() => {
            let ic = &int_col?.name;
            if cfg.avoid_known_syntax_gaps {
                format!("abs({ic}), CAST({ic} AS TEXT)")
            } else {
                format!("abs({ic}), CAST({ic} AS TEXT), typeof({ic})")
            }
        }
        _ if txt_col.is_some() => {
            let tc = &txt_col?.name;
            format!("trim({tc}), replace({tc}, 'a', 'z'), instr({tc}, 'a')")
        }
        _ if cfg.avoid_known_syntax_gaps => "1 + 2, abs(-5)".to_owned(),
        _ => "1 + 2, abs(-5), typeof(NULL)".to_owned(),
    };

    let sql = format!(
        "SELECT {pk_proj}, {expr} FROM {} ORDER BY {pk_order}",
        tbl.name
    );
    Some(QueryContext {
        sql,
        params: Vec::new(),
        table: tbl.name.clone(),
        single_pk_col: tbl.single_pk_col().map(|c| c.name.clone()),
        select_items: Vec::new(),
        where_clause: None,
        order_by: Some(pk_order.clone()),
        pk_order_by: pk_order,
        order_sensitive: true,
        is_simple_single_table: true,
        is_aggregate: false,
        has_limit: false,
        check_plan: false,
        usable_indexes: tbl.simple_index_names(),
        dead_join_candidate: None,
        sample_tlp_pred: None,
    })
}

fn gen_keyset_or_meta_select(
    rng: &mut Rng,
    state: &SchemaState,
    tbl: &TableModel,
    cfg: &GeneratorConfig,
) -> Option<QueryContext> {
    let int_col = tbl.cols.iter().find(|c| c.kind == ColKind::Int)?;
    let ic = &int_col.name;
    let pk_order = tbl.pk_order_by(None);
    let proj = pick_projection(rng, tbl, None).join(", ");

    let (sql, params) = match rng.usize(6) {
        0 if tbl.single_int_pk_name().is_some() => {
            let pk_col = tbl.single_int_pk_name()?;
            (
                format!(
                    "SELECT {proj} FROM {} WHERE ({ic}, {pk_col}) > (?, ?) ORDER BY {ic} ASC, {pk_col} ASC LIMIT ?",
                    tbl.name
                ),
                vec![SqlParam::Int(0), SqlParam::Int(1), SqlParam::Int(5)],
            )
        }
        1 if !cfg.avoid_known_syntax_gaps => (
            format!(
                "SELECT {proj} FROM {} ORDER BY {ic} DESC NULLS LAST, {pk_order} LIMIT ? OFFSET ?",
                tbl.name
            ),
            vec![SqlParam::Int(4), SqlParam::Int(1)],
        ),
        1 => (
            format!(
                "SELECT {proj} FROM {} ORDER BY {ic} DESC, {pk_order} LIMIT ? OFFSET ?",
                tbl.name
            ),
            vec![SqlParam::Int(4), SqlParam::Int(1)],
        ),
        2 if !cfg.avoid_known_syntax_gaps => (
            format!(
                "SELECT DISTINCT {ic} FROM {} ORDER BY {ic} ASC NULLS FIRST",
                tbl.name
            ),
            Vec::new(),
        ),
        2 => (
            format!("SELECT DISTINCT {ic} FROM {} ORDER BY {ic} ASC", tbl.name),
            Vec::new(),
        ),
        3 if tbl.is_integer_pk => (
            format!(
                "SELECT rowid, {proj} FROM {} ORDER BY rowid ASC LIMIT 5",
                tbl.name
            ),
            Vec::new(),
        ),
        4 if state.fts_tables.is_empty() => ("SELECT total_changes()".to_owned(), Vec::new()),
        _ => (
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'fts%_%' ORDER BY name ASC"
                .to_owned(),
            Vec::new(),
        ),
    };

    Some(QueryContext {
        sql,
        params,
        table: tbl.name.clone(),
        single_pk_col: None,
        select_items: Vec::new(),
        where_clause: None,
        order_by: Some(pk_order.clone()),
        pk_order_by: pk_order,
        order_sensitive: true,
        is_simple_single_table: false,
        is_aggregate: false,
        has_limit: true,
        check_plan: false,
        usable_indexes: Vec::new(),
        dead_join_candidate: None,
        sample_tlp_pred: None,
    })
}

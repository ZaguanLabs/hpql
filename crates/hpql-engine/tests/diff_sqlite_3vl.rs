#![forbid(unsafe_code)]

//! Differential 3-valued logic (3VL) regression suite comparing `hpql-engine`
//! against real `SQLite` (`python3` stdlib `sqlite3`).
//!
//! Each test executes the identical schema, data, query, and bound parameters
//! (including `Value::Null`, empty sets, partial/`DESC`/`UNIQUE` indexes, and
//! `CompiledGet` prepared plans) against both `SQLite` and `hpql-engine` and
//! asserts identical results, locking in fixes for every 3VL bug uncovered
//! during the audit of `hpql-engine`.

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;

use hpql_core::{HpqlError, Value};
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_lang::ast::{BinOp, ColRef, DeleteQuery, Expr};
use hpql_lang::sqlite::{SqlitePlan, translate_sqlite_with_schema};
use hpql_lang::{Statement, parse_statement};
use hpql_storage::PackedStorage;
use serde_json::json;

/// Normalized value representation for exact SQLite-vs-HPQL row comparison.
#[derive(Debug, Clone, PartialEq)]
enum NormVal {
    Null,
    Int(i64),
    Float(f64),
    Str(String),
}

impl NormVal {
    fn from_hpql(v: Value) -> Self {
        match v {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Int(i64::from(b)),
            Value::I32(n) => Self::Int(i64::from(n)),
            Value::I64(n) => Self::Int(n),
            Value::F64(f) => Self::Float(f),
            Value::Str(s) | Value::Json(s) => Self::Str(s),
            other => Self::Str(format!("{other:?}")),
        }
    }

    fn from_json(v: &serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Int(i64::from(*b)),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else {
                    Self::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            serde_json::Value::String(s) => Self::Str(s.clone()),
            other => Self::Str(other.to_string()),
        }
    }

    fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Int(n) => json!(n),
            Self::Float(f) => json!(f),
            Self::Str(s) => json!(s),
        }
    }

    fn to_hpql(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Int(n) => Value::I64(*n),
            Self::Float(f) => Value::F64(*f),
            Self::Str(s) => Value::Str(s.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum DiffOutcome {
    Rows(Vec<Vec<NormVal>>),
    Err(String),
}

fn run_sqlite(setup: &[&str], query: &str, params: &[NormVal]) -> DiffOutcome {
    let payload = json!({
        "setup": setup,
        "query": query,
        "params": params.iter().map(NormVal::to_json).collect::<Vec<_>>(),
    });
    let py = r#"
import json, sqlite3, sys
req = json.load(sys.stdin)
con = sqlite3.connect(":memory:")
cur = con.cursor()
for stmt in req["setup"]:
    cur.execute(stmt)
try:
    rows = [list(r) for r in cur.execute(req["query"], req["params"]).fetchall()]
    print(json.dumps({"ok": rows}))
except Exception as exc:
    print(json.dumps({"err": str(exc)}))
"#;
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(py)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 sqlite3 oracle");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write oracle stdin");
    let output = child.wait_with_output().expect("wait oracle");
    assert!(
        output.status.success(),
        "sqlite oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse oracle JSON");
    if let Some(err) = parsed.get("err").and_then(serde_json::Value::as_str) {
        return DiffOutcome::Err(err.to_owned());
    }
    let rows = parsed["ok"]
        .as_array()
        .expect("rows array")
        .iter()
        .map(|row| {
            row.as_array()
                .expect("row array")
                .iter()
                .map(NormVal::from_json)
                .collect()
        })
        .collect();
    DiffOutcome::Rows(rows)
}

fn new_hpql_sqlite_engine(setup: &[&str]) -> (Engine, Session) {
    let storage = Arc::new(PackedStorage::in_memory().expect("in-memory storage"));
    let engine = Engine::open(storage).expect("open engine");
    let mut session = Session::default();
    session.sqlite_mode = true;
    session.strict_indexes = false;
    let empty = Params::new();
    let lookup_cols = |eng: &Engine, db: &str, tbl_name: &str| -> Option<Vec<String>> {
        let cat = eng.catalog_snapshot().ok()?;
        let tbl = cat.databases.get(db)?.tables.get(tbl_name)?;
        Some(
            tbl.columns
                .iter()
                .filter(|c| !c.hidden)
                .map(|c| c.name.clone())
                .collect(),
        )
    };
    for &sql in setup {
        let db_name = session.database.clone();
        match translate_sqlite_with_schema(sql, |t| lookup_cols(&engine, &db_name, t))
            .unwrap_or_else(|e| panic!("translate setup `{sql}`: {e}"))
        {
            SqlitePlan::Hpql(h) | SqlitePlan::CreateIndex { hpql: h, .. } => {
                engine
                    .execute_str(&mut session, &h, &empty)
                    .unwrap_or_else(|e| panic!("exec setup `{sql}` -> `{h}`: {e}"));
            }
            SqlitePlan::HpqlMany(stmts) => {
                for h in stmts {
                    engine
                        .execute_str(&mut session, &h, &empty)
                        .unwrap_or_else(|e| panic!("exec setup `{sql}` -> `{h}`: {e}"));
                }
            }
            other => panic!("unexpected setup plan for `{sql}`: {other:?}"),
        }
    }
    (engine, session)
}

fn positional_params(params: &[NormVal]) -> Params {
    let mut map = Params::new();
    for (idx, val) in params.iter().enumerate() {
        map.insert((idx + 1).to_string(), val.to_hpql());
    }
    map
}

fn translate_for_engine(engine: &Engine, db: &str, query: &str) -> Result<Statement, HpqlError> {
    let hpql_sql = match translate_sqlite_with_schema(query, |t| {
        let cat = engine.catalog_snapshot().ok()?;
        let tbl = cat.databases.get(db)?.tables.get(t)?;
        Some(
            tbl.columns
                .iter()
                .filter(|c| !c.hidden)
                .map(|c| c.name.clone())
                .collect(),
        )
    })? {
        SqlitePlan::Hpql(h) => h,
        other => {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: format!("unexpected plan: {other:?}"),
            });
        }
    };
    parse_statement(&hpql_sql)
}

fn exec_stmt_norm(
    engine: &Engine,
    session: &mut Session,
    stmt: &Statement,
    params: &Params,
) -> DiffOutcome {
    match engine.execute(session, stmt, params) {
        Ok(QueryResult::Rows { rows, .. }) => DiffOutcome::Rows(
            rows.into_iter()
                .map(|r| r.values.into_iter().map(NormVal::from_hpql).collect())
                .collect(),
        ),
        Ok(other) => DiffOutcome::Err(format!("unexpected result: {other:?}")),
        Err(e) => DiffOutcome::Err(e.to_string()),
    }
}

fn run_hpql(
    setup: &[&str],
    query: &str,
    params: &[NormVal],
    use_compiled: bool,
    force_allow_scan: bool,
) -> DiffOutcome {
    let (engine, mut session) = new_hpql_sqlite_engine(setup);
    let mut stmt = match translate_for_engine(&engine, &session.database, query) {
        Ok(s) => s,
        Err(e) => return DiffOutcome::Err(e.to_string()),
    };
    if force_allow_scan && let Statement::Get(ref mut q) = stmt {
        q.allow_scan = true;
    }
    let p = positional_params(params);
    if use_compiled {
        let compiled = engine
            .compile_fast_get(&session.database, &stmt)
            .expect("compile_fast_get")
            .unwrap_or_else(|| panic!("expected CompiledGet fast path for `{query}`"));
        return match engine.execute_compiled_get_fast_sqlite(&compiled, &p) {
            Ok(Some((_, rows, _))) => DiffOutcome::Rows(
                rows.into_iter()
                    .map(|r| r.values.into_iter().map(NormVal::from_hpql).collect())
                    .collect(),
            ),
            Ok(None) => exec_stmt_norm(&engine, &mut session, &stmt, &p),
            Err(e) => DiffOutcome::Err(e.to_string()),
        };
    }
    exec_stmt_norm(&engine, &mut session, &stmt, &p)
}

fn assert_diff_eq(setup: &[&str], query: &str, params: &[NormVal]) {
    let sqlite_out = run_sqlite(setup, query, params);
    let hpql_out = run_hpql(setup, query, params, false, false);
    assert_eq!(
        hpql_out, sqlite_out,
        "HPQL diverged from SQLite on `{query}` with params {params:?}"
    );
}

fn assert_diff_eq_scan(setup: &[&str], query: &str, params: &[NormVal]) {
    let sqlite_out = run_sqlite(setup, query, params);
    let hpql_out = run_hpql(setup, query, params, false, true);
    assert_eq!(
        hpql_out, sqlite_out,
        "HPQL (allow_scan=true) diverged from SQLite on `{query}` with params {params:?}"
    );
}

fn assert_diff_eq_compiled(setup: &[&str], query: &str, params: &[NormVal]) {
    let sqlite_out = run_sqlite(setup, query, params);
    let hpql_out = run_hpql(setup, query, params, true, false);
    assert_eq!(
        hpql_out, sqlite_out,
        "HPQL CompiledGet diverged from SQLite on `{query}` with params {params:?}"
    );
}

// ============================================================================
// 1. Predicate & Partial-Index Implication Bugs (`exec.rs`, `fast_read.rs`, `scan.rs`)
// ============================================================================

/// `normalize_partial_expr` lowers bare `WHERE flag` to `flag = Bool(true)`.
/// Because `values_equal(Bool(true), I64(1))` is true, `filter_implies_partial_index`
/// selects a `WHERE flag = 1` partial index for `WHERE flag`, silently dropping
/// truthy integer rows with `flag = 2`.
#[test]
fn diff_01_partial_index_filter_implies_truthy_col_drops_flag_2() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, flag INTEGER)",
        "CREATE INDEX idx_flag1 ON t (id) WHERE flag = 1",
        "INSERT INTO t VALUES (1, 1), (2, 2), (3, 0), (4, NULL)",
    ];
    assert_diff_eq(&setup, "SELECT id FROM t WHERE flag ORDER BY id", &[]);
}

/// Converse: `partial_index_implies_expr` concludes that partial index `WHERE flag`
/// (which indexes `flag = 1` AND `flag = 2`) implies `flag = 1`, so index-only
/// `COUNT(*)` (`filter_fully_covered_by_index`) counts `flag = 2` as matching `flag = 1`.
#[test]
fn diff_02_partial_index_where_flag_count_drops_eq_1() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, flag INTEGER)",
        "CREATE INDEX idx_flag ON t (id) WHERE flag",
        "INSERT INTO t VALUES (1, 1), (2, 2), (3, 0), (4, NULL)",
    ];
    assert_diff_eq(&setup, "SELECT COUNT(*) FROM t WHERE flag = 1", &[]);
}

/// Same bug on `CompiledGet`: `filter_implies_partial_index` selects `idx_flag`
/// (`WHERE flag`) for `WHERE flag = 1 AND flag NOT IN (2, 3)`, and
/// `partial_index_implies_expr` then drops BOTH `flag = 1` and `flag NOT IN (2, 3)`
/// from `residual_preds` (treating `flag` as `flag = Bool(true)`), leaking `flag = 2`.
#[test]
fn diff_03_partial_index_where_flag_compiled_drops_residual_not_in() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, flag INTEGER)",
        "CREATE INDEX idx_flag ON t (id) WHERE flag",
        "INSERT INTO t VALUES (1, 1), (2, 2), (3, 0), (4, NULL)",
    ];
    assert_diff_eq_compiled(
        &setup,
        "SELECT id FROM t WHERE flag = 1 AND flag NOT IN (2, 3) ORDER BY id",
        &[],
    );
}

/// `atom_implies` evaluates `eval_binary_values` / `values_equal` without `SQLite`
/// numeric affinity: partial index `WHERE col = 1` implies `col != '1'` (and
/// `col NOT IN ('1')`), dropping the residual predicate on an INTEGER column even
/// though `1 != '1'` is FALSE in `SQLite`.
#[test]
fn diff_04_partial_index_implication_ignores_sqlite_numeric_affinity_count() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, col INTEGER)",
        "CREATE INDEX idx_col1 ON t (id) WHERE col = 1",
        "INSERT INTO t VALUES (1, 1), (2, 2), (3, NULL)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT COUNT(*) FROM t WHERE col = 1 AND col != '1'",
        &[],
    );
}

/// Same affinity bug in `CompiledGet` residual dropping with `NOT IN ('1')`.
#[test]
fn diff_05_partial_index_implication_ignores_sqlite_numeric_affinity_not_in() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, col INTEGER)",
        "CREATE INDEX idx_col1 ON t (id) WHERE col = 1",
        "INSERT INTO t VALUES (1, 1), (2, 2), (3, NULL)",
    ];
    assert_diff_eq_compiled(
        &setup,
        "SELECT id FROM t WHERE col = 1 AND col NOT IN ('1')",
        &[],
    );
}

// ============================================================================
// 2. `CompiledGet` Duplicate-Equality / `Value::Null` Param Dropping (`fast_read.rs`)
// ============================================================================

/// `compile_fast_get` picks only the first `pk = ?` equality for `PkLookup` and
/// strips ALL `pk = ...` predicates from `residual_preds`, silently dropping a
/// second `AND id = ?` bound to `Value::Null`.
#[test]
fn diff_06_compiled_pk_lookup_drops_second_eq_null_param() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER)",
        "INSERT INTO t VALUES (1, 10), (2, 20)",
    ];
    assert_diff_eq_compiled(
        &setup,
        "SELECT id FROM t WHERE id = ? AND id = ?",
        &[NormVal::Int(1), NormVal::Null],
    );
}

/// Same bug in `CompiledAccess::IndexScan`: `residual_preds` drops every
/// `col = ...` predicate on `prefix_cols`, dropping `AND a = ?` when `?` is `Value::Null`.
#[test]
fn diff_07_compiled_index_scan_drops_second_eq_null_param() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)",
        "CREATE INDEX idx_a ON t (a)",
        "INSERT INTO t VALUES (1, 10), (2, 10), (3, NULL)",
    ];
    assert_diff_eq_compiled(
        &setup,
        "SELECT id FROM t WHERE a = ? AND a = ? ORDER BY id",
        &[NormVal::Int(10), NormVal::Null],
    );
}

// ============================================================================
// 3. `NOT IN` Empty-Set & Collation Bugs (`fast_read.rs`, `exec.rs`, `subquery.rs`)
// ============================================================================

/// `PosPred::eval_atom_tribool` (`try_exec_fast_get`) checks `matches!(lhs, Value::Null)`
/// BEFORE checking `values.is_empty()`, dropping NULL rows on `x NOT IN ()`.
#[test]
fn diff_08_not_in_empty_list_null_lhs_fast_read_pospred() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, x INTEGER)",
        "INSERT INTO t VALUES (1, 10), (2, NULL)",
    ];
    let sqlite_out = run_sqlite(
        &setup,
        "SELECT id FROM t WHERE x NOT IN () ORDER BY id",
        &[],
    );
    let (engine, mut session) = new_hpql_sqlite_engine(&setup);
    let mut base = match parse_statement("GET t ORDER BY id SELECT id;").expect("parse") {
        Statement::Get(q) => *q,
        _ => unreachable!(),
    };
    base.filter = Some(Expr::InList {
        expr: Box::new(Expr::Col(ColRef {
            qualifier: None,
            name: "x".to_owned(),
        })),
        list: Vec::new(),
        negated: true,
    });
    let stmt = Statement::Get(Box::new(base));
    let got = exec_stmt_norm(&engine, &mut session, &stmt, &Params::new());
    assert_eq!(got, sqlite_out, "PosPred dropped NULL row on `x NOT IN ()`");
}

/// Same bug in `PredTemplate::eval_indexed`/`eval_slice` (`CompiledGet`).
#[test]
fn diff_09_not_in_empty_list_null_lhs_compiled_pred_template() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, x INTEGER)",
        "INSERT INTO t VALUES (1, 10), (2, NULL)",
    ];
    let sqlite_out = run_sqlite(
        &setup,
        "SELECT id FROM t WHERE x NOT IN () ORDER BY id",
        &[],
    );
    let (engine, session) = new_hpql_sqlite_engine(&setup);
    let mut base = match parse_statement("GET t ORDER BY id SELECT id;").expect("parse") {
        Statement::Get(q) => *q,
        _ => unreachable!(),
    };
    base.filter = Some(Expr::InList {
        expr: Box::new(Expr::Col(ColRef {
            qualifier: None,
            name: "x".to_owned(),
        })),
        list: Vec::new(),
        negated: true,
    });
    let stmt = Statement::Get(Box::new(base));
    let compiled = engine
        .compile_fast_get(&session.database, &stmt)
        .expect("compile")
        .expect("expected CompiledGet");
    let (_, rows, _) = engine
        .execute_compiled_get_fast_sqlite(&compiled, &Params::new())
        .expect("exec compiled")
        .expect("Some");
    let got = DiffOutcome::Rows(
        rows.into_iter()
            .map(|r| r.values.into_iter().map(NormVal::from_hpql).collect())
            .collect(),
    );
    assert_eq!(
        got, sqlite_out,
        "PredTemplate dropped NULL row on `x NOT IN ()`"
    );
}

/// Same bug in `try_exec_fast_delete` (`compile_delete_filter` -> `PosPred`).
#[test]
fn diff_10_not_in_empty_list_null_lhs_fast_delete_pospred() -> Result<(), HpqlError> {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, x INTEGER)",
        "INSERT INTO t VALUES (1, 10), (2, NULL)",
    ];
    let sqlite_out = run_sqlite(&setup, "SELECT id FROM t WHERE id = 2 AND x NOT IN ()", &[]);
    assert_eq!(sqlite_out, DiffOutcome::Rows(vec![vec![NormVal::Int(2)]]));

    let (engine, mut session) = new_hpql_sqlite_engine(&setup);
    let del_ast = Statement::Delete(DeleteQuery {
        with_recursive: false,
        ctes: Vec::new(),
        table: "t".to_owned(),
        alias: None,
        allow_scan: true,
        filter: Expr::Binary {
            left: Box::new(Expr::Binary {
                left: Box::new(Expr::Col(ColRef {
                    qualifier: None,
                    name: "id".to_owned(),
                })),
                op: BinOp::Eq,
                right: Box::new(Expr::Int(2)),
            }),
            op: BinOp::And,
            right: Box::new(Expr::InList {
                expr: Box::new(Expr::Col(ColRef {
                    qualifier: None,
                    name: "x".to_owned(),
                })),
                list: Vec::new(),
                negated: true,
            }),
        },
        returning: Vec::new(),
    });
    let QueryResult::Rows { affected, .. } =
        engine.execute(&mut session, &del_ast, &Params::new())?
    else {
        panic!("expected delete result");
    };
    assert_eq!(
        affected, 1,
        "try_exec_fast_delete (PosPred) failed to delete NULL row matching `x NOT IN ()`"
    );
    Ok(())
}

/// Same bug in `eval_covering_pred` (`fast_read.rs:5075`) during covering-index scan:
/// checks `matches!(lhs, Value::Null)` before `values.is_empty()`.
#[test]
fn diff_10b_not_in_empty_list_null_lhs_covering_pred() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, x INTEGER)",
        "CREATE INDEX idx_ax ON t (a, x)",
        "INSERT INTO t VALUES (1, 1, 10), (2, 1, NULL)",
    ];
    let sqlite_out = run_sqlite(
        &setup,
        "SELECT id FROM t WHERE a = 1 AND x NOT IN () ORDER BY id",
        &[],
    );
    let (engine, session) = new_hpql_sqlite_engine(&setup);
    let mut base = match parse_statement("GET t ORDER BY id SELECT id;").expect("parse") {
        Statement::Get(q) => *q,
        _ => unreachable!(),
    };
    base.filter = Some(Expr::Binary {
        left: Box::new(Expr::Binary {
            left: Box::new(Expr::Col(ColRef {
                qualifier: None,
                name: "a".to_owned(),
            })),
            op: BinOp::Eq,
            right: Box::new(Expr::Int(1)),
        }),
        op: BinOp::And,
        right: Box::new(Expr::InList {
            expr: Box::new(Expr::Col(ColRef {
                qualifier: None,
                name: "x".to_owned(),
            })),
            list: Vec::new(),
            negated: true,
        }),
    });
    let stmt = Statement::Get(Box::new(base));
    let compiled = engine
        .compile_fast_get(&session.database, &stmt)
        .expect("compile")
        .expect("expected CompiledGet covering scan");
    let (_, rows, _) = engine
        .execute_compiled_get_fast_sqlite(&compiled, &Params::new())
        .expect("exec compiled")
        .expect("Some");
    let got = DiffOutcome::Rows(
        rows.into_iter()
            .map(|r| r.values.into_iter().map(NormVal::from_hpql).collect())
            .collect(),
    );
    assert_eq!(
        got, sqlite_out,
        "eval_covering_pred dropped NULL row on `x NOT IN ()`"
    );
}

/// `eval_in_subquery_3vl` and `CachedInSubquery` ignore `COLLATE NOCASE` on LHS.
#[test]
fn diff_11_not_in_subquery_ignores_collate_nocase() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, name TEXT)",
        "INSERT INTO a VALUES (1, 'abc'), (2, 'xyz'), (3, NULL)",
        "INSERT INTO b VALUES (1, 'ABC')",
    ];
    assert_diff_eq(
        &setup,
        "SELECT id FROM a WHERE name COLLATE NOCASE NOT IN (SELECT name FROM b) ORDER BY id",
        &[],
    );
}

/// `eval_filter_3vl` binary subquery comparison arm (`exec.rs:12559`) ignores
/// `COLLATE NOCASE` when the subquery is correlated (cannot be constant-folded).
#[test]
fn diff_12_correlated_scalar_subquery_eq_ignores_collate_nocase() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, name TEXT)",
        "INSERT INTO a VALUES (1, 'abc'), (2, NULL)",
        "INSERT INTO b VALUES (1, 'ABC'), (2, 'XYZ')",
    ];
    assert_diff_eq(
        &setup,
        "SELECT a.id FROM a WHERE a.name COLLATE NOCASE = (SELECT b.name FROM b WHERE b.id = a.id) ORDER BY a.id",
        &[],
    );
}

// ============================================================================
// 4. `EXISTS` / Correlated Subquery Decorrelation & Scoping Bugs (`subquery.rs`, `exec.rs`)
// ============================================================================

/// `try_eval_decorrelated_exists` (triggered when `allow_scan = true`, e.g. `GET a SCAN`)
/// does not check `has_aggregates(&sub.select)`. Rewriting
/// `EXISTS (SELECT COUNT(*) FROM b WHERE b.fk = a.id)` strips `COUNT(*)` and returns
/// FALSE for unmatched / NULL outer rows, even though an ungrouped aggregate ALWAYS
/// returns 1 row so `EXISTS` is ALWAYS TRUE.
#[test]
fn diff_13_decorrelated_exists_with_ungrouped_count_aggregate() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, tag TEXT)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, fk INTEGER, val INTEGER)",
        "INSERT INTO a VALUES (1, 'matched'), (2, 'unmatched'), (3, NULL)",
        "INSERT INTO b VALUES (10, 1, 100)",
    ];
    assert_diff_eq_scan(
        &setup,
        "SELECT a.id FROM a WHERE EXISTS (SELECT COUNT(*) FROM b WHERE b.fk = a.id) ORDER BY a.id",
        &[],
    );
}

/// Same decorrelation bug for `NOT EXISTS (SELECT MAX(b.val) ...)`: returns unmatched
/// and NULL outer rows even though `MAX(b.val)` produces 1 `(NULL)` row so `NOT EXISTS` is FALSE.
#[test]
fn diff_14_decorrelated_not_exists_with_ungrouped_max_aggregate() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, tag TEXT)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, fk INTEGER, val INTEGER)",
        "INSERT INTO a VALUES (1, 'matched'), (2, 'unmatched'), (3, NULL)",
        "INSERT INTO b VALUES (10, 1, 100)",
    ];
    assert_diff_eq_scan(
        &setup,
        "SELECT a.id FROM a WHERE NOT EXISTS (SELECT MAX(b.val) FROM b WHERE b.fk = a.id) ORDER BY a.id",
        &[],
    );
}

/// `try_eval_decorrelated_exists` accepts `b.name = a.name COLLATE NOCASE` and
/// hashes `b.name` case-sensitively while `eval_expr(outer_expr)` strips `COLLATE NOCASE`.
#[test]
fn diff_15_decorrelated_exists_ignores_collate_nocase() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, name TEXT)",
        "INSERT INTO a VALUES (1, 'abc'), (2, 'def'), (3, NULL)",
        "INSERT INTO b VALUES (1, 'ABC')",
    ];
    assert_diff_eq_scan(
        &setup,
        "SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM b WHERE b.name = a.name COLLATE NOCASE) ORDER BY a.id",
        &[],
    );
}

/// Same bug in `try_eval_decorrelated_scalar_agg`: hashes/groups `b.name` case-sensitively
/// while stripping `COLLATE NOCASE` from `a.name COLLATE NOCASE`.
#[test]
fn diff_15b_decorrelated_scalar_agg_ignores_collate_nocase() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, name TEXT)",
        "INSERT INTO a VALUES (1, 'abc'), (2, NULL)",
        "INSERT INTO b VALUES (1, 'abc'), (2, 'ABC')",
    ];
    assert_diff_eq_scan(
        &setup,
        "SELECT a.id, (SELECT COUNT(*) FROM b WHERE b.name = a.name COLLATE NOCASE) FROM a ORDER BY a.id",
        &[],
    );
}

/// `subquery::check_col` returns `true` for every unqualified column and
/// `qualify_base_rows` only copies qualified (`a.col`) outer keys, so correlated
/// `EXISTS` referencing an unqualified outer-only column silently resolves it to `NULL`.
#[test]
fn diff_16_correlated_exists_unqualified_outer_col_becomes_null() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, a_only INTEGER)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, val INTEGER)",
        "INSERT INTO a VALUES (1, 10), (2, 20), (3, NULL)",
        "INSERT INTO b VALUES (1, 10)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT id FROM a WHERE EXISTS (SELECT 1 FROM b WHERE val = a_only) ORDER BY id",
        &[],
    );
}

/// Same scoping bug inverted with `IS NULL`: `a_only IS NULL` becomes TRUE for ALL
/// rows (including non-null `10` and `20`) because `a_only` resolves to `Value::Null`.
#[test]
fn diff_17_correlated_exists_unqualified_outer_col_is_null_matches_all_rows() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, a_only INTEGER)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, val INTEGER)",
        "INSERT INTO a VALUES (1, 10), (2, 20), (3, NULL)",
        "INSERT INTO b VALUES (1, 10)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT id FROM a WHERE EXISTS (SELECT 1 FROM b WHERE a_only IS NULL) ORDER BY id",
        &[],
    );
}

// ============================================================================
// 5. `CASE`, `COALESCE`, `IIF`, 3VL Float Truthiness, & `DESC` Index `MIN()` (`eval.rs`, `scan.rs`, `exec.rs`)
// ============================================================================

/// `is_truthy` returns `false` for non-zero `Value::F64`, breaking `CASE WHEN r`.
#[test]
fn diff_18_case_when_nonzero_float_treated_as_false() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, r REAL)",
        "INSERT INTO t VALUES (1, 0.5), (2, 0.0), (3, NULL)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT id, CASE WHEN r THEN 'yes' ELSE 'no' END FROM t ORDER BY id",
        &[],
    );
}

/// Same `is_truthy` bug corrupts 3VL `AND`/`OR`/`NOT` with `NULL`:
/// `0.5 AND NULL` becomes `0` instead of `NULL`; `0.5 OR NULL` becomes `NULL`
/// instead of `1`; `WHERE NOT (r AND NULL)` wrongly returns row `(1, 0.5)`.
#[test]
fn diff_19_3vl_and_or_not_with_nonzero_float_and_null() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, r REAL)",
        "INSERT INTO t VALUES (1, 0.5), (2, 0.0), (3, NULL)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT id FROM t WHERE NOT (r AND NULL) ORDER BY id",
        &[],
    );
}

/// `eval_expr_with_subquery_and_ctes` eagerly evaluates subquery arguments of `IIF`
/// before checking the condition, failing on an untaken multi-row subquery branch.
#[test]
fn diff_20_iif_does_not_short_circuit_untaken_subquery_branch() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, x INTEGER)",
        "CREATE TABLE multi (id INTEGER PRIMARY KEY, v INTEGER)",
        "INSERT INTO t VALUES (1, 10), (2, NULL)",
        "INSERT INTO multi VALUES (1, 100), (2, 200)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT id, IIF(x IS NOT NULL, x, (SELECT v FROM multi)) FROM t WHERE id = 1",
        &[],
    );
}

/// `table_minmax` stops on the first `NULL` whenever `spec.reverse` is true.
/// On a `DESC` index, `NULL` encodes as `0xFF` (sorted LAST), so `MIN(v)` scans
/// with `reverse = true`, hits `NULL` first, and returns `NULL` (making
/// `COALESCE(MIN(v), -1)` return `-1` instead of `10`).
#[test]
fn diff_21_coalesce_min_on_desc_index_with_nulls_returns_fallback() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER)",
        "CREATE INDEX idx_v_desc ON t (v DESC)",
        "INSERT INTO t VALUES (1, NULL), (2, 10), (3, 20)",
    ];
    assert_diff_eq(&setup, "SELECT COALESCE(MIN(v), -1) FROM t", &[]);
}

// ============================================================================
// 6. `HAVING` Rewrites & Aggregate Evaluation Bugs (`exec.rs`, `group.rs`)
// ============================================================================

/// `eval_having_expr_with_select` checks `bucket.first().is_some_and(|r| r.contains_key(name))`.
/// On an EMPTY table (`bucket.first() == None`), HPQL resolves `x` to the `SELECT`
/// alias `COUNT(*) AS x` (`0`) instead of table column `empty_t.x` (`NULL`), so
/// `HAVING x IS NULL` / `HAVING COALESCE(x, 99) = 99` returns `[]` instead of `[(0,)]`.
#[test]
fn diff_22_having_empty_table_column_shadowing_select_alias_is_null() {
    let setup = ["CREATE TABLE empty_t (id INTEGER PRIMARY KEY, x INTEGER)"];
    assert_diff_eq(
        &setup,
        "SELECT COUNT(*) AS x FROM empty_t HAVING COALESCE(x, 99) = 99",
        &[],
    );
}

/// Converse of the empty-table shadowing bug: `HAVING x = 0` falsely returns `[(0,)]`
/// instead of `[]` because `x` is resolved to alias `COUNT(*)` instead of `NULL` column `x`.
#[test]
fn diff_23_having_empty_table_column_shadowing_select_alias_eq_zero() {
    let setup = ["CREATE TABLE empty_t (id INTEGER PRIMARY KEY, x INTEGER)"];
    assert_diff_eq(
        &setup,
        "SELECT COUNT(*) AS x FROM empty_t HAVING x = 0",
        &[],
    );
}

/// `exec_get_inner` sets `need_table_qual` without checking `q.having`, so an
/// unaliased single-table query with correlated `EXISTS` / `NOT EXISTS` in `HAVING`
/// never qualifies `t.<col>`, causing `t.g` inside the subquery to evaluate to `NULL`.
#[test]
fn diff_24_having_correlated_exists_unaliased_table_loses_qualifier() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, g INTEGER)",
        "CREATE TABLE s (id INTEGER PRIMARY KEY, k INTEGER)",
        "INSERT INTO t VALUES (1, 10), (2, 10), (3, 20)",
        "INSERT INTO s VALUES (1, 10)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT g, COUNT(*) FROM t GROUP BY g HAVING EXISTS (SELECT 1 FROM s WHERE s.k = t.g) ORDER BY g",
        &[],
    );
}

/// `exec_get_inner` skips `exec_grouped` whenever `q.group_by.is_empty() && !has_aggregates(&q.select)`,
/// silently dropping `HAVING` and returning all base rows instead of rejecting non-aggregate `HAVING`.
#[test]
fn diff_25_having_without_group_by_or_select_agg_silently_dropped() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, x INTEGER)",
        "INSERT INTO t VALUES (1, 10), (2, 20)",
    ];
    let sqlite_out = run_sqlite(&setup, "SELECT 1 FROM t HAVING COUNT(*) > 100", &[]);
    let hpql_out = run_hpql(
        &setup,
        "SELECT 1 FROM t HAVING COUNT(*) > 100",
        &[],
        false,
        false,
    );
    assert!(
        matches!(sqlite_out, DiffOutcome::Err(_)),
        "expected SQLite error, got {sqlite_out:?}"
    );
    assert!(
        matches!(hpql_out, DiffOutcome::Err(_)),
        "HPQL silently dropped HAVING and returned rows: {hpql_out:?}"
    );
}

/// `eval_aggregate_func` errors with `TypeMismatch` on `LOWER(NULL)` in `HAVING`
/// when `MAX(s)` evaluates to `Value::Null` on an all-NULL group (or empty table).
#[test]
fn diff_26_having_lower_max_null_crashes_instead_of_null_propagation() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, g INTEGER, s TEXT)",
        "INSERT INTO t VALUES (1, 1, 'Alpha'), (2, 2, NULL)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT g FROM t GROUP BY g HAVING LOWER(MAX(s)) IS NULL ORDER BY g",
        &[],
    );
}

/// `eval_aggregate_expr` has no arm for `Expr::InSubquery`, so `HAVING COUNT(*) NOT IN (SELECT ...)`
/// falls through to `eval_expr` and crashes with `unknown function count`.
#[test]
fn diff_27_having_count_not_in_subquery_crashes() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, g INTEGER)",
        "CREATE TABLE bad (v INTEGER)",
        "INSERT INTO t VALUES (1, 1), (2, 1), (3, 2)",
        "INSERT INTO bad VALUES (2)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT g FROM t GROUP BY g HAVING COUNT(*) NOT IN (SELECT v FROM bad) ORDER BY g",
        &[],
    );
}

/// `eval_aggregate_func` has no arm for `between`, `nullif`, `iif`, or `Expr::Collate`
/// wrapping aggregates in `HAVING`, crashing with `unknown function`.
#[test]
fn diff_28_having_between_nullif_iif_collate_on_aggregates_crash() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, g INTEGER, x INTEGER, s TEXT)",
        "INSERT INTO t VALUES (1, 1, 10, 'Alpha'), (2, 1, 20, 'Beta'), (3, 2, NULL, NULL)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT g FROM t GROUP BY g HAVING NULLIF(SUM(x), 30) IS NULL ORDER BY g",
        &[],
    );
}

// ============================================================================
// 7. CTE Flattening, Dead `LEFT JOIN` Elimination, & Probe Join Bugs (`compose.rs`, `exec.rs`)
// ============================================================================

/// `try_inline_cte_into_inner_joins` attaches outer `ON a.v = COALESCE(y.v, 0)`
/// onto `INNER JOIN x` BEFORE the CTE's internal `LEFT JOIN y` runs, so `y.v`
/// resolves to `NULL` (`COALESCE(NULL, 0) = 0`), matching the wrong row `(2, 0)`
/// instead of `(1, 5)`.
#[test]
fn diff_29_cte_inner_join_flattening_evaluates_coalesce_before_cte_left_join() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, v INTEGER)",
        "CREATE TABLE x (id INTEGER PRIMARY KEY)",
        "CREATE TABLE y (id INTEGER PRIMARY KEY, xid INTEGER, v INTEGER)",
        "INSERT INTO a VALUES (1, 5), (2, 0)",
        "INSERT INTO x VALUES (10)",
        "INSERT INTO y VALUES (100, 10, 5)",
    ];
    assert_diff_eq(
        &setup,
        "WITH c AS (SELECT x.id, COALESCE(y.v, 0) AS v FROM x LEFT JOIN y ON x.id = y.xid) \
         SELECT a.id, c.v FROM a INNER JOIN c ON a.v = c.v ORDER BY a.id",
        &[],
    );
}

/// `join_on_is_at_most_one_row` treats `b.name = a.name COLLATE NOCASE` against a
/// case-sensitive `UNIQUE (name)` index as at-most-one-row and eliminates the
/// `LEFT JOIN`, collapsing 2 matched rows (`'abc'`, `'ABC'`) into 1.
#[test]
fn diff_30_dead_left_join_elimination_ignores_collate_nocase_multiplicity() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, name TEXT UNIQUE)",
        "INSERT INTO a VALUES (1, 'abc')",
        "INSERT INTO b VALUES (10, 'abc'), (11, 'ABC')",
    ];
    assert_diff_eq(
        &setup,
        "SELECT a.id FROM a LEFT JOIN b ON b.name = a.name COLLATE NOCASE ORDER BY a.id",
        &[],
    );
}

/// Same dead `LEFT JOIN` elimination bug via `SQLite` numeric affinity: `UNIQUE TEXT`
/// column `b.code` holds distinct strings `'1'` and `'01'`, which BOTH match `a.num = 1`.
#[test]
fn diff_31_dead_left_join_elimination_ignores_sqlite_numeric_affinity_multiplicity() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, num INTEGER)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, code TEXT UNIQUE)",
        "INSERT INTO a VALUES (1, 1)",
        "INSERT INTO b VALUES (10, '1'), (11, '01')",
    ];
    assert_diff_eq(
        &setup,
        "SELECT a.id FROM a LEFT JOIN b ON b.code = a.num ORDER BY a.id",
        &[],
    );
}

/// `extract_right_index_probe` / `exec_probe_join` strips `COLLATE NOCASE` from
/// `probe_expr` (`a.name COLLATE NOCASE`) and probes/compares case-sensitively,
/// turning matched `LEFT JOIN` rows into `NULL`-padded rows.
#[test]
fn diff_32_probe_join_ignores_collate_nocase() {
    let setup = [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, name TEXT)",
        "CREATE INDEX idx_b_name ON b (name)",
        "INSERT INTO a VALUES (1, 'abc'), (2, NULL)",
        "INSERT INTO b VALUES (10, 'ABC')",
    ];
    assert_diff_eq(
        &setup,
        "SELECT a.id, b.id FROM a LEFT JOIN b ON b.name = a.name COLLATE NOCASE ORDER BY a.id",
        &[],
    );
}

// ============================================================================
// 8. SQLite Quirks Audit Fixes (Phases 1-4 Differential Parity)
// ============================================================================

#[test]
fn diff_33_like_case_insensitive_and_non_string_like_glob() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, s TEXT, n INTEGER)",
        "CREATE INDEX idx_t_s ON t (s)",
        "INSERT INTO t VALUES (1, 'Alpha', 100), (2, 'alpha', 105), (3, 'ALPHA', 200), (4, 'Beta', 150)",
    ];
    assert_diff_eq(
        &setup,
        "SELECT id FROM t WHERE s LIKE 'alp%' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t NOT INDEXED WHERE s LIKE 'alp%' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t WHERE s LIKE 'A_P%' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t WHERE n LIKE '1%' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t WHERE n GLOB '1*0' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT 123 LIKE '1%3', 123 GLOB '1?3', 'abc' LIKE 123",
        &[],
    );
}

#[test]
fn diff_34_group_concat_and_string_agg_sqlite_syntax() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, grp INTEGER, name TEXT, tag TEXT)",
        "INSERT INTO t VALUES \
         (1, 1, 'a', 'x'), (2, 1, 'b', 'x'), (3, 1, NULL, 'y'), (4, 1, 'c', 'y'), \
         (5, 2, NULL, NULL), (6, 3, 'only', 'z')",
    ];
    assert_diff_eq(
        &setup,
        "SELECT grp, GROUP_CONCAT(name) FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT grp, GROUP_CONCAT(name, '|') FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT grp, GROUP_CONCAT(name, '-' ORDER BY id DESC) FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT grp, GROUP_CONCAT(DISTINCT tag) FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT grp, GROUP_CONCAT(name, NULL) FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT grp, GROUP_CONCAT(name, 0) FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT grp, STRING_AGG(name, ';') FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
}

#[test]
fn diff_35_json_arrows_booleans_and_valid() {
    let setup = [
        "CREATE TABLE j (id INTEGER PRIMARY KEY, doc TEXT)",
        r#"INSERT INTO j VALUES (1, '{"a":1,"s":"hi","n":null,"b":true,"arr":[10,20,30],"nested":{"k":"v"}}')"#,
    ];
    assert_diff_eq(
        &setup,
        "SELECT doc -> 'a', doc ->> 'a', doc -> 's', doc ->> 's', doc -> 'n', doc ->> 'n', doc -> 'b', doc ->> 'b' FROM j",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT doc -> '$.s', doc ->> '$.s', doc -> 'arr' -> 0, doc -> 'arr' ->> 1, doc -> 'arr' ->> -1, doc -> 'nested' ->> 'k' FROM j",
        &[],
    );
    assert_diff_eq(
        &setup,
        r#"SELECT '{"x":"hello"}' -> 'x', '{"x":"hello"}' ->> 'x', '[7,8,9]' -> -1, '[7,8,9]' ->> 0"#,
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT json_array(1 = 1, 1 = 2, NULL), json_object('a', 1 = 1, 'b', 1 = 2)",
        &[],
    );
    assert_diff_eq(
        &setup,
        r#"SELECT json_valid(123), json_valid(1.5), json_valid('{"a":1}'), json_valid('bad'), json_valid(NULL)"#,
        &[],
    );
}

#[test]
fn diff_36_collate_nocase_ddl_indexes_aggregates_and_windows() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT COLLATE NOCASE, grp TEXT COLLATE NOCASE, score INTEGER)",
        "CREATE INDEX idx_t_name ON t (name)",
        "INSERT INTO t VALUES (1, 'alpha', 'g1', 10), (2, 'ALPHA', 'G1', 20), (3, 'Beta', 'g1', 30), (4, 'gamma', 'g2', 40)",
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, raw TEXT)",
        "CREATE INDEX idx_t2_raw_nc ON t2 (raw COLLATE NOCASE)",
        "INSERT INTO t2 VALUES (1, 'Apple'), (2, 'apple'), (3, 'Banana')",
    ];
    // Indexed vs unindexed equality, range, IN, and COLLATE BINARY override
    assert_diff_eq(&setup, "SELECT id FROM t WHERE name = 'Alpha' ORDER BY id", &[]);
    assert_diff_eq(
        &setup,
        "SELECT id FROM t NOT INDEXED WHERE name = 'Alpha' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t WHERE name COLLATE BINARY = 'alpha' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t WHERE name > 'alpha' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t NOT INDEXED WHERE name > 'alpha' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t WHERE name BETWEEN 'a' AND 'beta' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t WHERE name IN ('ALPHA', 'GAMMA') ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t2 WHERE raw COLLATE NOCASE = 'APPLE' ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM t2 NOT INDEXED WHERE raw COLLATE NOCASE = 'APPLE' ORDER BY id",
        &[],
    );
    // RHS COLLATE NOCASE on IN list, BETWEEN, NULLIF, scalar MIN/MAX
    assert_diff_eq(
        &setup,
        "SELECT 'a' IN ('A' COLLATE NOCASE), 'b' BETWEEN 'A' COLLATE NOCASE AND 'C', NULLIF('abc', 'ABC' COLLATE NOCASE)",
        &[],
    );
    // GROUP BY, DISTINCT, aggregate MIN/MAX, and window PARTITION BY / RANK
    assert_diff_eq(
        &setup,
        "SELECT grp, COUNT(*), SUM(score) FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT COUNT(*) FROM (SELECT DISTINCT name FROM t)",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id, RANK() OVER (PARTITION BY grp ORDER BY name) FROM t ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id, SUM(score) OVER (PARTITION BY grp ORDER BY name) FROM t ORDER BY id",
        &[],
    );
}

#[test]
fn diff_37_affinity_float_int_precision_text_and_unary_plus() {
    let setup = [
        "CREATE TABLE nums (id INTEGER PRIMARY KEY, n INTEGER, f REAL)",
        "CREATE INDEX idx_nums_n ON nums (n)",
        "CREATE INDEX idx_nums_f ON nums (f)",
        "INSERT INTO nums VALUES (1, 1, 1.0), (2, 2, 9007199254740992.0), (3, 3, 2.5)",
        "CREATE TABLE codes (id INTEGER PRIMARY KEY, code TEXT)",
        "CREATE INDEX idx_codes_code ON codes (code)",
        "INSERT INTO codes VALUES (1, '1'), (2, '01'), (3, '2'), (4, '10'), (5, 'a')",
    ];
    // F64 probes on INTEGER PK & secondary index (=, IN, ranges)
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE id = 1.0", &[]);
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE id = 1.5", &[]);
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE id IN (1.0, 1.5, 3.0) ORDER BY id", &[]);
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE n = 1.0", &[]);
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE n = 1.5", &[]);
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE n > 1.5 ORDER BY id", &[]);
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE n >= 1.5 ORDER BY id", &[]);
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE n < 2.5 ORDER BY id", &[]);
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE n <= 1.5 ORDER BY id", &[]);
    // Large I64 (2^53 + 1) vs REAL (F64) indexed column
    assert_diff_eq(
        &setup,
        "SELECT id FROM nums WHERE f = 9007199254740992",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM nums WHERE f = 9007199254740993",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM nums WHERE f < 9007199254740993 ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM nums WHERE f >= 9007199254740993 ORDER BY id",
        &[],
    );
    // TEXT column vs no-affinity numeric literal/param vs INTEGER-affinity CAST/outer column
    assert_diff_eq(&setup, "SELECT id FROM codes WHERE code = 1 ORDER BY id", &[]);
    assert_diff_eq(
        &setup,
        "SELECT id FROM codes WHERE code = ? ORDER BY id",
        &[NormVal::Int(1)],
    );
    assert_diff_eq(&setup, "SELECT id FROM codes WHERE code > 2 ORDER BY id", &[]);
    assert_diff_eq(
        &setup,
        "SELECT id FROM codes WHERE code = CAST(1 AS INTEGER) ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id FROM codes WHERE code > CAST(2 AS INTEGER) ORDER BY id",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT nums.id, EXISTS(SELECT 1 FROM codes WHERE codes.code = nums.n AND codes.code = '01') FROM nums ORDER BY nums.id",
        &[],
    );
    // Unary `+` strips column affinity
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE +n = '1'", &[]);
    assert_diff_eq(&setup, "SELECT id FROM nums WHERE n = '1'", &[]);
    assert_diff_eq(&setup, "SELECT id FROM codes WHERE +code = 1", &[]);
}

#[test]
fn diff_38_cross_type_ordering_truthiness_and_is_true_false() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, s TEXT)",
        "INSERT INTO t VALUES (1, '1'), (2, '0'), (3, '1abc'), (4, 'abc'), (5, ' 2.5x'), (6, NULL)",
    ];
    // Cross-type storage-class ordering: NULL < NUM < TEXT < BLOB
    assert_diff_eq(
        &setup,
        "SELECT 1 < 'a', 'a' > 1, 1 < X'00', 'z' < X'00', 1.5 < '0', '0' > 999",
        &[],
    );
    // Numeric string truthiness in WHERE, NOT, IIF, CASE
    assert_diff_eq(&setup, "SELECT id FROM t WHERE s ORDER BY id", &[]);
    assert_diff_eq(
        &setup,
        "SELECT id, NOT s, IIF(s, 'T', 'F') FROM t ORDER BY id",
        &[],
    );
    // IS TRUE / IS FALSE / IS NOT TRUE / IS NOT FALSE
    assert_diff_eq(
        &setup,
        "SELECT 2 IS TRUE, 0 IS TRUE, NULL IS TRUE, NULL IS NOT TRUE, 0 IS FALSE, 2 IS FALSE, NULL IS FALSE, NULL IS NOT FALSE",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT id, s IS TRUE, s IS FALSE, s IS NOT TRUE FROM t ORDER BY id",
        &[],
    );
}

#[test]
fn diff_39_aggregates_ordinals_and_numeric_group_distinct() {
    let setup = [
        "CREATE TABLE t (id INTEGER PRIMARY KEY, grp INTEGER, name TEXT, val TEXT, score INTEGER)",
        "INSERT INTO t VALUES \
         (1, 1, 'a', '10', 5), (2, 1, 'b', '2.5', 20), (3, 1, 'c', 'abc', 15), \
         (4, 2, 'd', '7', 30), (5, 2, 'e', NULL, 10)",
    ];
    // SUM/AVG coerce numeric strings and treat non-numeric strings as 0
    assert_diff_eq(
        &setup,
        "SELECT grp, SUM(val), AVG(val) FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    // Bare column selection with MIN/MAX
    assert_diff_eq(
        &setup,
        "SELECT name, MAX(score) FROM t",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT grp, name, MIN(score) FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    assert_diff_eq(
        &setup,
        "SELECT grp, name, MAX(score) FROM t GROUP BY grp ORDER BY grp",
        &[],
    );
    // Positional GROUP BY 1 / ORDER BY 1
    assert_diff_eq(
        &setup,
        "SELECT grp, COUNT(*) AS cnt FROM t GROUP BY 1 ORDER BY 1 DESC",
        &[],
    );
    // Numeric equivalence (1 == 1.0) in GROUP BY and SELECT DISTINCT
    assert_diff_eq(
        &setup,
        "WITH u(x) AS (SELECT 1 UNION ALL SELECT 1.0 UNION ALL SELECT 2) SELECT COUNT(*) FROM (SELECT DISTINCT x FROM u)",
        &[],
    );
    assert_diff_eq(
        &setup,
        "WITH u(x) AS (SELECT 1 UNION ALL SELECT 1.0 UNION ALL SELECT 2) SELECT COUNT(*) FROM (SELECT x FROM u GROUP BY x)",
        &[],
    );
}

#[test]
fn diff_40_sqlite_scalar_functions_and_datetime() {
    let setup: [&str; 0] = [];
    // concat skips NULLs
    assert_diff_eq(
        &setup,
        "SELECT concat('a', NULL, 'b', 1), concat(NULL, NULL)",
        &[],
    );
    // substr SQLite pos=0, negative len, negative pos past start, numeric coercion
    assert_diff_eq(
        &setup,
        "SELECT substr('abcdef', 0, 3), substr('abcdef', 3, -2), substr('abcdef', -10, 3), substr('abcdef', -2, 5), substr(12345, 2, 2)",
        &[],
    );
    // 1-arg trim/ltrim/rtrim strips ASCII spaces only
    assert_diff_eq(
        &setup,
        "SELECT trim('  hi  '), length(trim(char(9) || ' a ' || char(10))), length(ltrim(char(9) || ' a')), length(rtrim('a ' || char(10)))",
        &[],
    );
    // round negative digits clamped to 0 and always returns REAL
    assert_diff_eq(
        &setup,
        "SELECT round(123.456, -1), round(5), round(2.5), round(1.25, 1)",
        &[],
    );
    // CAST AS NUMERIC & CAST(real AS TEXT)
    assert_diff_eq(
        &setup,
        "SELECT CAST('12abc' AS NUMERIC), CAST('12.0' AS NUMERIC), CAST('12.5abc' AS NUMERIC), CAST('abc' AS NUMERIC), CAST(1.0 AS TEXT), CAST(-0.0 AS TEXT)",
        &[],
    );
    // datetime subsec, fractional month/year, extra strftime specifiers
    assert_diff_eq(
        &setup,
        "SELECT datetime('2024-01-01 00:00:00.250', 'subsec'), time('12:34:56.789', 'subsec'), date('2024-01-01', '+1.5 months'), strftime('%F %T %R %u %U', '2024-03-05 09:05:07')",
        &[],
    );
}

#![forbid(unsafe_code)]

use std::sync::Arc;

use hpql_core::Value::{I32, Null};
use hpql_core::budget::QueryLimits;
use hpql_core::{HpqlError, Value};
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_lang::parse_statement;
use hpql_storage::RedbStorage;

fn run(db: &Engine, s: &mut Session, sql: &str) -> QueryResult {
    db.execute_str(s, sql, &Params::new())
        .unwrap_or_else(|e| panic!("{sql} {e}"))
}

fn plan(db: &Engine, sql: &str) -> String {
    let QueryResult::Explain(plan) = run(db, &mut Session::default(), &format!("EXPLAIN {sql}"))
    else {
        panic!("expected query plan");
    };
    plan
}

fn page(result: QueryResult) -> (Vec<Vec<Value>>, Option<String>) {
    let QueryResult::Rows {
        rows, next_cursor, ..
    } = result
    else {
        panic!("expected rows")
    };
    (rows.into_iter().map(|r| r.values).collect(), next_cursor)
}

fn numbers(result: QueryResult) -> Vec<i64> {
    page(result)
        .0
        .into_iter()
        .flatten()
        .map(|v| match v {
            Value::I64(n) => n,
            Value::I32(n) => i64::from(n),
            other => panic!("expected integer, got {other:?}"),
        })
        .collect()
}

fn database() -> (Engine, Session) {
    let db = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE events { id i64 PRIMARY KEY, repo_id i64, tick i64, kind i64, INDEX by_repo(repo_id), INDEX by_time(repo_id,tick) };",
    );
    run(
        &db,
        &mut s,
        "PUT events
        {id: 1, repo_id: 7, tick: 15, kind: 2},
        {id: 2, repo_id: 7, tick: 25, kind: 2},
        {id: 3, repo_id: 7, tick: 15, kind: 1},
        {id: 4, repo_id: 7, tick: 20, kind: 3},
        {id: 5, repo_id: 7, tick: 25, kind: 1},
        {id: 6, repo_id: 6, tick: 40, kind: 2},
        {id: 7, repo_id: 8, tick: 30, kind: 4};",
    );
    (db, s)
}

#[test]
fn ordered_index_pages_respect_prefix_filter_ties_and_offset() {
    let (db, mut s) = database();
    let sql = "GET events e WHERE e.repo_id = 7 AND e.kind != 3 ORDER BY e.tick DESC, e.id DESC LIMIT 2 OFFSET 1 SELECT e.id;";
    let explain = plan(&db, sql);
    assert!(
        explain.contains("USING by_time") && explain.contains("STREAM PAGE Desc"),
        "{explain}"
    );
    assert_eq!(
        page(run(&db, &mut s, sql)),
        (
            vec![vec![Value::I64(2)], vec![Value::I64(3)]],
            Some("3".into())
        )
    );
    let last = "GET events WHERE repo_id = 7 ORDER BY id DESC LIMIT 2 OFFSET 3 SELECT id;";
    assert!(plan(&db, last).contains("USING by_repo"));
    assert_eq!(
        page(run(&db, &mut s, last)),
        (vec![vec![Value::I64(2)], vec![Value::I64(1)]], None)
    );
    let asc = "GET events WHERE repo_id=7 ORDER BY tick, id LIMIT 5 SELECT id;";
    assert!(plan(&db, asc).contains("STREAM PAGE Asc"));
    assert_eq!(numbers(run(&db, &mut s, asc)), [1, 3, 4, 2, 5]);
}

#[test]
fn unsupported_order_and_locked_reads_use_the_complete_candidate_set() {
    let (db, mut s) = database();
    for sql in [
        "GET events WHERE repo_id=7 ORDER BY tick DESC LIMIT 2 SELECT id;",
        "GET events WHERE repo_id=7 ORDER BY tick DESC, id ASC LIMIT 2 SELECT id;",
        "GET events WHERE repo_id=7 ORDER BY tick+1 DESC LIMIT 2 SELECT id;",
    ] {
        assert!(plan(&db, sql).contains("SORT"));
        assert_eq!(numbers(run(&db, &mut s, sql)), [2, 5]);
    }
    assert!(!plan(&db, "GET events WHERE repo_id=7 LIMIT 1 FOR UPDATE;").contains("STREAM"));
    assert_eq!(
        page(run(
            &db,
            &mut s,
            "GET events SCAN ORDER BY id DESC LIMIT 0;"
        )),
        (vec![], None)
    );
}

#[test]
fn ttl_and_nulls_are_checked_before_taking_a_page_or_counting() {
    let (db, mut s) = database();
    run(
        &db,
        &mut s,
        "TABLE tokens { id i64 PRIMARY KEY, owner i64, expires timestamp, val i64?, INDEX owner_idx(owner), TTL expires };",
    );
    run(
        &db,
        &mut s,
        "PUT tokens {id:1,owner:2,expires:4102444800000000,val:1}, {id:2,owner:2,expires:4102444800000000,val:null}, {id:3,owner:2,expires:1,val:3};",
    );
    let sql = "GET tokens SCAN SELECT COUNT(*);";
    assert!(!plan(&db, sql).contains("TABLE_COUNT"));
    assert_eq!(numbers(run(&db, &mut s, sql)), [2]);
    assert_eq!(
        numbers(run(&db, &mut s, "GET tokens SCAN SELECT COUNT(val);")),
        [1]
    );
    assert_eq!(
        numbers(run(
            &db,
            &mut s,
            "GET tokens WHERE owner=2 ORDER BY id DESC LIMIT 1 OFFSET 1 SELECT id;"
        )),
        [1]
    );
}

const COUNT: &str = "GET events SCAN SELECT COUNT(*) AS n;";

#[test]
fn snapshot_count_and_reverse_pages_include_staged_changes() {
    let (db, mut s) = database();
    assert!(plan(&db, COUNT).contains("TABLE_COUNT"));
    let QueryResult::Rows { columns, .. } = run(&db, &mut s, COUNT) else {
        panic!()
    };
    assert_eq!(columns, ["n"]);
    assert!(numbers(run(&db, &mut s, "GET events SCAN LIMIT 0 SELECT COUNT(*);")).is_empty());
    assert!(
        numbers(run(
            &db,
            &mut s,
            "GET events SCAN OFFSET 1 SELECT COUNT(*);"
        ))
        .is_empty()
    );
    run(&db, &mut s, "BEGIN;");
    run(&db, &mut s, "UPDATE events WHERE id=1 SET tick=100;");
    run(&db, &mut s, "DELETE events WHERE id=5;");
    assert_eq!(numbers(run(&db, &mut s, COUNT)), [6]);
    run(&db, &mut s, "PUT events {id:8,repo_id:7,tick:50,kind:2};");
    assert_eq!(numbers(run(&db, &mut s, COUNT)), [7]);
    let sql = "GET events WHERE repo_id=7 ORDER BY tick DESC,id DESC LIMIT 3 SELECT id;";
    assert_eq!(numbers(run(&db, &mut s, sql)), [1, 8, 2]);
    run(&db, &mut s, "ROLLBACK;");
    assert_eq!(numbers(run(&db, &mut s, sql)), [5, 2, 4]);
}

#[test]
fn count_and_streamed_index_reads_detect_concurrent_changes() {
    for (read, concurrent) in [
        (COUNT, "PUT events {id:8,repo_id:7,tick:50,kind:2};"),
        (
            "GET events WHERE repo_id=7 ORDER BY id DESC LIMIT 1 SELECT kind;",
            "UPDATE events WHERE id=5 SET kind=100;",
        ),
    ] {
        let (db, mut s) = database();
        run(&db, &mut s, "BEGIN;");
        let before = run(&db, &mut s, read);
        run(&db, &mut Session::default(), concurrent);
        assert_eq!(run(&db, &mut s, read), before);
        run(&db, &mut s, "UPDATE events WHERE id=6 SET kind=8;");
        assert!(matches!(
            db.execute_str(&mut s, "COMMIT;", &Params::new()),
            Err(HpqlError::TransactionConflict)
        ));
    }
}

#[test]
fn distinct_pages_keep_the_source_key_of_the_last_unique_row() {
    let (db, mut s) = database();
    let first = "GET DISTINCT events SCAN ORDER BY id LIMIT 2 OFFSET 1 SELECT kind;";
    let (result, cursor) = page(run(&db, &mut s, first));
    assert_eq!(result, [vec![Value::I64(1)], vec![Value::I64(3)]]);
    assert_eq!(cursor.as_deref(), Some("4"));
    let sql = "GET DISTINCT events SCAN ORDER BY id AFTER $cursor LIMIT 2 SELECT kind;";
    let mut params = Params::new();
    params.insert("cursor".into(), Value::Str(cursor.unwrap()));
    let last = db.execute_str(&mut s, sql, &params).unwrap();
    assert_eq!(page(last), (vec![vec![Value::I64(4)]], None));
}

#[test]
fn groups_keep_encounter_order_and_sort_aggregates_before_paging() {
    let (db, mut s) = database();
    let sql = "GET events SCAN GROUP BY kind SELECT kind, COUNT(*);";
    assert_eq!(numbers(run(&db, &mut s, sql)), [2, 3, 1, 2, 3, 1, 4, 1]);
    for term in ["total", "COUNT(*)"] {
        let sql = format!(
            "GET events SCAN GROUP BY kind HAVING COUNT(*) > 0 ORDER BY {term} DESC, kind DESC LIMIT 2 OFFSET 1 SELECT kind, COUNT(*) AS total;"
        );
        assert_eq!(numbers(run(&db, &mut s, &sql)), [1, 2, 4, 1]);
    }
    let sql = "GET DISTINCT events SCAN GROUP BY kind ORDER BY COUNT(*) SELECT COUNT(*);";
    assert_eq!(numbers(run(&db, &mut s, sql)), [1, 2, 3]);
}

#[test]
fn wrapped_aggregates_scan_the_whole_bucket_and_short_circuit() {
    let (db, mut s) = database();
    let sql = "GET events WHERE repo_id=7 LIMIT 1 SELECT COALESCE(sum(tick),0);";
    assert!(!plan(&db, sql).contains("STREAM PAGE"));
    assert_eq!(page(run(&db, &mut s, sql)).0, [vec![Value::I64(100)]]);
    let sql = "GET events WHERE repo_id=7 SELECT IFNULL(coalesce(NULL, SUM(DISTINCT tick)),1/0);";
    assert_eq!(page(run(&db, &mut s, sql)).0, [vec![Value::I64(60)]]);
    let sql = "GET events WHERE repo_id=7 SELECT COALESCE(kind,1/0);";
    assert_eq!(numbers(run(&db, &mut s, sql)), [2, 2, 1, 3, 1]);
    let sql = "GET events SCAN GROUP BY repo_id HAVING IFNULL(SUM(tick),0)>35 ORDER BY COALESCE(MAX(tick),0) DESC SELECT repo_id, COALESCE(COUNT(*),0);";
    assert_eq!(numbers(run(&db, &mut s, sql)), [6, 1, 7, 5]);
}

#[test]
fn lfs_size_returns_one_fallback_row_for_empty_or_null_input() {
    let (db, mut s) = database();
    run(
        &db,
        &mut s,
        "TABLE objects {id i64 PRIMARY KEY, size i64?, repository_id i64, INDEX by_repo(repository_id)};",
    );
    let sql = "GET objects WHERE repository_id=$p1 SELECT COALESCE(sum(size),0), IFNULL(SUM(size),-1), SUM(size);";
    let params = Params::from([("p1".to_owned(), Value::I64(5))]);
    for insert in [
        "PUT objects {id:1,repository_id:7,size:2};",
        "PUT objects {id:2,repository_id:5,size:NULL};",
    ] {
        run(&db, &mut s, insert);
        assert_eq!(
            page(db.execute_str(&mut s, sql, &params).unwrap()).0,
            [vec![Value::I64(0), Value::I64(-1), Null]]
        );
    }
    run(
        &db,
        &mut s,
        "PUT objects {id:3,repository_id:5,size:22528};",
    );
    assert_eq!(
        page(db.execute_str(&mut s, sql, &params).unwrap()).0,
        [vec![Value::I64(22528); 3]]
    );
}

#[test]
fn mixed_integer_join_probes_preserve_duplicates_left_nulls_and_residuals() {
    let (db, mut s) = database();
    run(&db, &mut s, "TABLE repos { id i32 PRIMARY KEY, n i64 };");
    run(&db, &mut s, "PUT repos {id:7,n:5},{id:9,n:1};");
    let sql =
        "GET events e SCAN LEFT JOIN repos r ON e.repo_id=r.id AND e.kind=2 SELECT e.id,r.id;";
    assert!(plan(&db, sql).contains("LOOKUP PRIMARY"));
    let rows = page(run(&db, &mut s, sql)).0;
    let matches: Vec<_> = rows.into_iter().map(|r| r[1].clone()).collect();
    assert_eq!(matches, [I32(7), I32(7), Null, Null, Null, Null, Null]);
    let sql = "GET repos r SCAN LEFT JOIN events e ON e.repo_id=r.id AND e.kind=1 SELECT e.id;";
    assert!(plan(&db, sql).contains("LOOKUP by_repo"));
    assert_eq!(
        page(run(&db, &mut s, sql)).0,
        [vec![Value::I64(3)], vec![Value::I64(5)], vec![Null]]
    );
    let correlated = "GET repos r SCAN WHERE r.n != (GET events WHERE repo_id=r.id SELECT COUNT(*)) SELECT r.id;";
    assert_eq!(numbers(run(&db, &mut s, correlated)), [9]);
    run(&db, &mut s, "BEGIN;");
    run(&db, &mut s, "PUT events {id:8,repo_id:9,tick:50,kind:1};");
    assert_eq!(numbers(run(&db, &mut s, sql)), [3, 5, 8]);
    run(&db, &mut s, "ROLLBACK;");
}

#[test]
fn correlated_label_counts_probe_issue_keys_before_building_join_rows() {
    let (db, mut s) = database();
    run(&db, &mut s, "TABLE labels {id i64 PRIMARY KEY, n i64};");
    run(
        &db,
        &mut s,
        "TABLE links {id i64 PRIMARY KEY, label_id i64, issue_id i32};",
    );
    run(&db, &mut s, "PUT labels {id:1,n:2},{id:2,n:0},{id:3,n:1};");
    run(
        &db,
        &mut s,
        "PUT links {id:1,label_id:1,issue_id:1},{id:2,label_id:1,issue_id:1},{id:3,label_id:2,issue_id:2},{id:4,label_id:2,issue_id:999};",
    );
    let values = (10..210)
        .map(|id| format!("{{id:{id},repo_id:7,tick:20,kind:1}}"))
        .collect::<Vec<_>>()
        .join(",");
    run(&db, &mut s, &format!("PUT events {values};"));
    let sql = "GET labels SCAN WHERE labels.n != (GET links INNER JOIN events ON true WHERE links.label_id=labels.id AND links.issue_id=events.id AND events.kind=2 SELECT COUNT(*)) SELECT labels.id;";
    let limited = db
        .execute_limited(
            &mut s,
            &parse_statement(sql).unwrap(),
            &Params::new(),
            &QueryLimits::new(65536, 65536, 1000),
        )
        .unwrap();
    assert_eq!(numbers(limited), [2, 3]);
    let probe = "GET links x SCAN INNER JOIN events e ON true WHERE e.id=x.issue_id SELECT e.id;";
    assert!(plan(&db, probe).contains("LOOKUP PRIMARY"));
    assert_eq!(numbers(run(&db, &mut s, probe)), [1, 1, 2]);
    for fallback in [
        probe.replace("INNER", "LEFT"),
        probe.replace("e.id=x.issue_id", "e.id=x.issue_id OR x.id=4"),
        probe.replace("e.id=x.issue_id", "id=x.issue_id"),
    ] {
        assert!(!plan(&db, &fallback).contains("LOOKUP PRIMARY"));
    }
}

#[test]
fn small_pages_and_joins_fit_a_budget_that_excludes_the_full_scan() {
    let (db, mut s) = database();
    let values = (10..210)
        .map(|i| format!("{{id:{i},repo_id:10,tick:{i},kind:3}}"))
        .collect::<Vec<_>>()
        .join(",");
    run(&db, &mut s, &format!("PUT events {values};"));
    let limits = QueryLimits::new(32768, 32768, 200);
    let mut limited = |sql: &str| {
        db.execute_limited(
            &mut s,
            &parse_statement(sql).unwrap(),
            &Params::new(),
            &limits,
        )
    };
    for (sql, expected) in [
        (COUNT, vec![207]),
        (
            "GET events WHERE repo_id=10 AND tick<209 ORDER BY id DESC LIMIT 2 SELECT id;",
            vec![208, 207],
        ),
        (
            "GET events SCAN WHERE kind=3 LIMIT 2 SELECT id;",
            vec![4, 10],
        ),
        (
            "GET events SCAN ORDER BY id DESC LIMIT 2 SELECT id;",
            vec![209, 208],
        ),
        (
            "GET events e INNER JOIN events x ON e.repo_id=x.id WHERE e.id=10 SELECT x.id;",
            vec![10],
        ),
        (
            "GET events e INNER JOIN events x ON e.id=x.repo_id WHERE e.id=6 SELECT x.id;",
            vec![6],
        ),
    ] {
        assert_eq!(
            numbers(limited(sql).unwrap_or_else(|e| panic!("{sql} {e}"))),
            expected
        );
    }
    assert!(matches!(
        limited("GET events SCAN SELECT id;"),
        Err(HpqlError::ResourceLimit(_))
    ));
    let fallback = "GET events e SCAN INNER JOIN events x ON x.id=e.id SELECT COUNT(*);";
    assert_eq!(numbers(run(&db, &mut s, fallback)), [207]);
}

#[test]
fn integer_and_string_cursor_literals_continue_from_the_returned_row() {
    let (db, mut s) = database();
    for (table, ty, one, two, expected) in [
        ("small", "i32", "1", "2", "1"),
        ("large", "i64", "1", "2", "1"),
        ("text_ids", "str", "'001'", "'002'", "001"),
    ] {
        run(
            &db,
            &mut s,
            &format!("TABLE {table} {{ id {ty} PRIMARY KEY }};"),
        );
        assert_eq!(
            numbers(run(
                &db,
                &mut s,
                &format!("GET {table} SCAN SELECT COUNT(*);")
            )),
            [0]
        );
        run(
            &db,
            &mut s,
            &format!("PUT {table} {{id:{one}}},{{id:{two}}};"),
        );
        let query = format!("GET {table} SCAN ORDER BY id");
        let (_, cursor) = page(run(&db, &mut s, &format!("{query} LIMIT 1;")));
        assert_eq!(cursor.as_deref(), Some(expected));
        let next = run(
            &db,
            &mut s,
            &format!("{query} AFTER '{}' LIMIT 1;", cursor.unwrap()),
        );
        assert_eq!(
            next,
            run(&db, &mut s, &format!("{query} LIMIT 1 OFFSET 1;"))
        );
    }
}

#[test]
fn repeated_in_values_produce_one_probe_per_distinct_key() {
    let (db, mut s) = database();
    let sql = "GET events WHERE repo_id=7 AND tick IN (25,25,15,25) SELECT id;";
    let explain = plan(&db, sql);
    assert!(explain.contains("by_time (prefixes=2)"), "{explain}");
    assert_eq!(numbers(run(&db, &mut s, sql)), [2, 5, 1, 3]);
    let sql = "GET events SCAN WHERE repo_id=id SELECT id;";
    assert_eq!(numbers(run(&db, &mut s, sql)), [6]);
}

#[test]
fn replacing_a_composite_index_cannot_mix_old_and_new_sort_keys() {
    let (db, mut s) = database();
    let sql = "GET events WHERE repo_id=7 ORDER BY kind DESC,id DESC LIMIT 10 SELECT id;";
    let expected = run(&db, &mut s, sql);
    assert_eq!(numbers(expected.clone()), [4, 2, 1, 5, 3]);
    run(&db, &mut s, "ALTER TABLE events DROP INDEX by_time;");
    run(
        &db,
        &mut s,
        "ALTER TABLE events ADD INDEX by_time (repo_id, kind);",
    );
    assert!(plan(&db, sql).contains("USING by_time"));
    assert_eq!(run(&db, &mut s, sql), expected);
}

#[test]
fn replacing_an_index_is_atomic_under_the_work_limit() {
    let (db, mut s) = database();
    let sql = "GET events WHERE repo_id=7 ORDER BY tick DESC,id DESC LIMIT 10 SELECT id;";
    let expected = run(&db, &mut s, sql);
    let ddl = "ALTER TABLE events DROP INDEX by_time, ADD INDEX by_time (repo_id, kind);";
    let result = db.execute_limited(
        &mut s,
        &parse_statement(ddl).unwrap(),
        &Params::new(),
        &QueryLimits::new(1 << 20, 1 << 20, 10),
    );
    assert!(matches!(result, Err(HpqlError::ResourceLimit(_))));
    assert!(plan(&db, sql).contains("USING by_time"));
    assert_eq!(run(&db, &mut s, sql), expected);
    run(&db, &mut s, ddl);
    assert!(plan(&db, sql).contains("SORT"));
    assert_eq!(run(&db, &mut s, sql), expected);
}

#[test]
fn secondary_index_names_and_columns_must_be_unambiguous() {
    let (db, mut s) = database();
    for sql in [
        "TABLE test {id i64 PRIMARY KEY, a i64, b i64, INDEX by_value(a), INDEX by_value(b)};",
        "ALTER TABLE events ADD INDEX invalid(missing);",
        "ALTER TABLE events DROP COLUMN tick;",
    ] {
        assert!(
            db.execute_str(&mut s, sql, &Params::new()).is_err(),
            "{sql}"
        );
    }
    assert_eq!(numbers(run(&db, &mut s, COUNT)), [7]);
}

#[test]
fn aggregate_comparisons_keep_integer_precision_with_float_thresholds() {
    let (db, mut s) = database();
    run(&db, &mut s, "TABLE samples {id i64 PRIMARY KEY, n i64?};");
    run(
        &db,
        &mut s,
        "PUT samples {id:1,n:1},{id:2,n:9007199254740993},{id:3,n:NULL},{id:4,n:-2};",
    );
    for (condition, expected) in [
        ("SUM(n)>50.0", vec![2]),
        ("1.5>SUM(n)", vec![1, 4]),
        ("SUM(n)=1.0", vec![1]),
        ("SUM(n)>9007199254740992.0", vec![2]),
        ("9007199254740992.0=SUM(n)", vec![]),
        ("AVG(n)>1", vec![2]),
    ] {
        let sql = format!("GET samples SCAN GROUP BY id HAVING {condition} ORDER BY id SELECT id;");
        assert_eq!(numbers(run(&db, &mut s, &sql)), expected, "{condition}");
    }
    let sql = "GET samples SCAN GROUP BY id ORDER BY COALESCE(SUM(n), 1.5) SELECT id;";
    assert_eq!(numbers(run(&db, &mut s, sql)), [4, 1, 3, 2]);
}

#[test]
fn integer_sums_preserve_precision_and_reject_overflow() {
    let (db, mut s) = database();
    run(
        &db,
        &mut s,
        "TABLE totals {id i64 PRIMARY KEY, n i64, v f64};",
    );
    run(
        &db,
        &mut s,
        "PUT totals {id:1,n:9007199254740992,v:0.25},{id:2,n:1,v:1.75};",
    );
    let sql = "GET totals SCAN SELECT COALESCE(SUM(n),0), SUM(v), AVG(v);";
    assert_eq!(
        page(run(&db, &mut s, sql)).0,
        [vec![
            Value::I64(9_007_199_254_740_993),
            Value::F64(2.0),
            Value::F64(1.0)
        ]]
    );
    run(
        &db,
        &mut s,
        "PUT totals {id:3,n:9223372036854775807,v:0.0};",
    );
    assert!(
        matches!(db.execute_str(&mut s,sql,&Params::new()),Err(HpqlError::Storage(message)) if message.contains("SUM overflow"))
    );
}

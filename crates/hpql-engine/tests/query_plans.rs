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
fn derived_rankings_are_ordered_capped_and_local_to_the_query() {
    let (db, mut s) = database();
    let sql = "GET (GET (SELECT @c:=0) init,
                  (GET events SCAN ORDER BY id DESC SELECT id) actual
                  SELECT CASE WHEN @c=3 THEN 3 ELSE @c:=@c+1 END AS pos, actual.id) ranked
               GROUP BY pos ORDER BY pos SELECT pos, COUNT(*), SUM(id);";
    for _ in 0..2 {
        assert_eq!(numbers(run(&db, &mut s, sql)), [1, 1, 7, 2, 1, 6, 3, 5, 15]);
    }
    assert!(parse_statement("GET events SCAN SELECT @c;").is_err());
    assert!(parse_statement(&sql.replace("@c:=0", "@c:=1")).is_err());
    assert!(parse_statement(&sql.replace("@c+1", "@c+2")).is_err());
}

#[test]
fn rollup_recomputes_distinct_counts_at_each_level() {
    use Value::I64;
    let (db, mut s) = database();
    let sql = "GET events SCAN GROUP BY repo_id, label WITH ROLLUP
               SELECT repo_id, kind+1 AS label, COUNT(DISTINCT tick), COUNT(*);";
    let rows = page(run(&db, &mut s, sql)).0;
    assert_eq!(rows.len(), 9);
    assert!(rows.contains(&vec![I64(7), I64(3), I64(2), I64(2)]));
    assert!(rows.contains(&vec![I64(7), Null, I64(3), I64(5)]));
    assert!(rows.contains(&vec![Null, Null, I64(5), I64(7)]));
}

#[test]
fn archive_expressions_handle_ranges_time_and_fractional_metrics() {
    let (db, mut s) = database();
    assert_eq!(
        numbers(run(
            &db,
            &mut s,
            "GET events SCAN WHERE tick NOT BETWEEN 15 AND 25 ORDER BY id SELECT id;"
        )),
        [6, 7]
    );
    let rows = page(run(&db, &mut s,
        "GET events WHERE repo_id=7 SELECT ROUND(SUM(CASE WHEN ABS(tick-20)>4 THEN 0 ELSE 1 FDIV 3 * tick END),2), FLOOR(1 FDIV 2), 1 FDIV 0, ABS(NULL), CHAR_LENGTH('å文');")).0;
    assert_eq!(
        rows,
        [vec![
            Value::F64(6.67),
            Value::F64(0.0),
            Null,
            Null,
            Value::I64(2)
        ]]
    );
    run(
        &db,
        &mut s,
        "TABLE timings { id i64 PRIMARY KEY, ts timestamp };",
    );
    run(
        &db,
        &mut s,
        "PUT timings {id: 1, ts: '2026-12-19 23:59:59'};",
    );
    assert_eq!(
        numbers(run(
            &db,
            &mut s,
            "GET timings SCAN GROUP BY label SELECT HOUR(ts + INTERVAL 1 SECOND) AS label, COUNT(*);"
        )),
        [0, 1]
    );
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
    // Reverse index scan for trailing DESC column without explicit PK tie-breaker
    // streams directly from `by_time` without sorting (equal `tick=25` rows in reverse PK order).
    let desc_no_tie = "GET events WHERE repo_id=7 ORDER BY tick DESC LIMIT 2 SELECT id;";
    let desc_plan = plan(&db, desc_no_tie);
    assert!(
        desc_plan.contains("USING by_time") && desc_plan.contains("STREAM PAGE Desc"),
        "{desc_plan}"
    );
    assert_eq!(numbers(run(&db, &mut s, desc_no_tie)), [5, 2]);
    for sql in [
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

#[test]
fn composite_nul_keys_sortable_types_desc_index_and_ttl_ghost_cleanup() {
    let (db, mut s) = database();
    run(
        &db,
        &mut s,
        "TABLE kv { id i64 PRIMARY KEY, a str, b str, UNIQUE idx_ab (a, b) };",
    );
    let p1 = Params::from([
        ("a".into(), Value::Str("a\0\x06b".into())),
        ("b".into(), Value::Str("c".into())),
    ]);
    let p2 = Params::from([
        ("a".into(), Value::Str("a".into())),
        ("b".into(), Value::Str("b\0\x06c".into())),
    ]);
    db.execute_str(&mut s, "PUT kv { id: 1, a: $a, b: $b };", &p1)
        .unwrap();
    db.execute_str(&mut s, "PUT kv { id: 2, a: $a, b: $b };", &p2)
        .unwrap();
    assert_eq!(
        numbers(
            db.execute_str(&mut s, "GET kv WHERE a = $a AND b = $b SELECT id;", &p1)
                .unwrap()
        ),
        [1]
    );

    // -0.0 and +0.0 collide on UNIQUE f64 index; Decimal/Date/DESC index ordering works.
    run(
        &db,
        &mut s,
        "TABLE metrics { id i64 PRIMARY KEY, f f64 UNIQUE, price decimal(10, 2), d date, INDEX by_p (price DESC), INDEX by_d (d) };",
    );
    run(
        &db,
        &mut s,
        "PUT metrics { id: 1, f: 0.0, price: '-1.50', d: '2024-01-01' }, { id: 2, f: 1.5, price: '2.50', d: '1969-12-31' }, { id: 3, f: -2.0, price: '0.00', d: '2024-01-02' };",
    );
    assert!(
        db.execute_str(
            &mut s,
            "PUT metrics { id: 4, f: -0.0, price: '0.00', d: '2024-01-01' };",
            &Params::new()
        )
        .is_err()
    );
    assert_eq!(
        numbers(run(
            &db,
            &mut s,
            "GET metrics SCAN ORDER BY price DESC, id ASC LIMIT 3 SELECT id;"
        )),
        [2, 3, 1]
    );
    assert_eq!(
        numbers(run(
            &db,
            &mut s,
            "GET metrics SCAN ORDER BY d ASC, id ASC LIMIT 3 SELECT id;"
        )),
        [2, 1, 3]
    );

    // Overwriting an expired TTL row must purge its old secondary index entry.
    run(
        &db,
        &mut s,
        "TABLE cache { id i64 PRIMARY KEY, tag str, expires timestamp, INDEX by_tag (tag), TTL expires };",
    );
    run(
        &db,
        &mut s,
        "PUT cache { id: 1, tag: 'stale', expires: 1 };",
    );
    run(
        &db,
        &mut s,
        "PUT cache { id: 1, tag: 'fresh', expires: 4102444800000000 };",
    );
    assert!(numbers(run(&db, &mut s, "GET cache WHERE tag = 'stale' SELECT id;")).is_empty());
    assert_eq!(
        numbers(run(&db, &mut s, "GET cache WHERE tag = 'fresh' SELECT id;")),
        [1]
    );
}

#[test]
fn on_conflict_target_joins_on_update_cursors_and_strict_checks() {
    let (db, mut s) = database();
    run(
        &db,
        &mut s,
        "TABLE users { id i64 PRIMARY KEY, email str UNIQUE, code str UNIQUE };",
    );
    run(
        &db,
        &mut s,
        "TABLE child { id i64 PRIMARY KEY, pcode str? REFERENCES users(code) ON UPDATE CASCADE, INDEX by_pc (pcode) };",
    );
    run(
        &db,
        &mut s,
        "PUT users { id: 1, email: 'a@x', code: 'c1' }, { id: 2, email: 'b@x', code: 'c2' };",
    );
    run(&db, &mut s, "PUT child { id: 10, pcode: 'c1' };");

    // ON CONFLICT (id) must NOT overwrite row 1 when only `email` conflicts.
    assert!(
        db.execute_str(
            &mut s,
            "PUT users { id: 3, email: 'a@x', code: 'c3' } ON CONFLICT (id) UPDATE { code: 'bad' };",
            &Params::new()
        )
        .is_err()
    );
    // ON UPDATE CASCADE propagates parent code update to child.
    run(
        &db,
        &mut s,
        "UPDATE users WHERE id = 1 SET code = 'c1_new';",
    );
    assert_eq!(
        page(run(&db, &mut s, "GET child WHERE id = 10 SELECT pcode;")).0,
        [vec![Value::Str("c1_new".into())]]
    );

    // Unknown/duplicate PUT columns rejected; WHERE pk = NULL returns empty.
    assert!(
        db.execute_str(
            &mut s,
            "PUT users { id: 4, email: 'd@x', code: 'c4', bogus: 1 };",
            &Params::new()
        )
        .is_err()
    );
    assert!(numbers(run(&db, &mut s, "GET users WHERE id = NULL SELECT id;")).is_empty());

    // Derived subquery SELECT * and unknown TableStar rejection.
    let QueryResult::Rows { columns, rows, .. } = run(
        &db,
        &mut s,
        "GET users u SCAN INNER JOIN (GET child SCAN SELECT id AS cid, pcode) sub ON u.code = sub.pcode SELECT sub.*;",
    ) else {
        panic!("expected rows");
    };
    assert_eq!(columns, ["cid", "pcode"]);
    assert_eq!(rows.len(), 1);
    assert!(
        db.execute_str(
            &mut s,
            "GET users SCAN SELECT unknown_alias.*;",
            &Params::new()
        )
        .is_err()
    );

    // Deleted AFTER cursor advances past the deleted key instead of restarting at row 0.
    run(
        &db,
        &mut s,
        "PUT users { id: 3, email: 'c@x', code: 'c3' };",
    );
    run(&db, &mut s, "DELETE users WHERE id = 2;");
    assert_eq!(
        numbers(run(
            &db,
            &mut s,
            "GET users SCAN ORDER BY id AFTER '2' LIMIT 2 SELECT id;"
        )),
        [3]
    );

    // Strict mode blocks unindexed subquery/join without SCAN, and nested filter propagates errors.
    assert!(matches!(
        db.execute_str(
            &mut s,
            "GET users WHERE id = 1 AND EXISTS (GET events WHERE kind = 2 SELECT id);",
            &Params::new()
        ),
        Err(HpqlError::UnindexedQuery { .. })
    ));
    assert!(
        db.execute_str(
            &mut s,
            "GET users WHERE id = 1 SELECT child(WHERE 1 / 0 = 1) { id };",
            &Params::new()
        )
        .is_err()
    );
}

#[test]
fn vector_near_filtered_ranking_and_tx_delta_overlay() {
    let db = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    let mut a = Session::default();
    let mut b = Session::default();
    run(
        &db,
        &mut a,
        "TABLE docs { id i64 PRIMARY KEY, active bool, emb vec<f32, 2>, VECTOR INDEX vidx (emb) USING HNSW METRIC cosine };",
    );
    // 55 inactive vectors closely aligned with [1.0, 0.0], plus 5 active vectors farther away.
    for i in 1_u16..=55 {
        let y = f32::from(i) * 0.001;
        run(
            &db,
            &mut a,
            &format!("PUT docs {{ id: {i}, active: false, emb: [1.0, {y}] }};"),
        );
    }
    for (idx, id) in [101_i64, 102, 103, 104, 105].into_iter().enumerate() {
        let y = 0.2 + f32::from(u8::try_from(idx).unwrap()) * 0.1;
        run(
            &db,
            &mut a,
            &format!("PUT docs {{ id: {id}, active: true, emb: [1.0, {y}] }};"),
        );
    }
    let query = "GET docs WHERE active = true NEAR(emb, [1.0, 0.0], LIMIT 5) SELECT id;";
    assert_eq!(numbers(run(&db, &mut a, query)), [101, 102, 103, 104, 105]);

    // Inside an explicit transaction, staged insert/update/delete deltas must be overlaid live
    // without leaking to other sessions or requiring a full rebuild.
    run(&db, &mut a, "BEGIN;");
    run(
        &db,
        &mut a,
        "PUT docs { id: 200, active: true, emb: [1.0, 0.0] };",
    );
    run(
        &db,
        &mut a,
        "UPDATE docs WHERE id = 101 SET emb = [0.0, 1.0];",
    );
    run(&db, &mut a, "DELETE docs WHERE id = 102;");
    assert_eq!(numbers(run(&db, &mut a, query)), [200, 103, 104, 105, 101]);
    assert_eq!(numbers(run(&db, &mut b, query)), [101, 102, 103, 104, 105]);
    run(&db, &mut a, "COMMIT;");
    assert_eq!(numbers(run(&db, &mut b, query)), [200, 103, 104, 105, 101]);
}

#[test]
fn uncorrelated_subquery_hoisting_exists_limit_and_3vl_safety() {
    let db = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE outer_t { id i64 PRIMARY KEY, tag i64 };",
    );
    run(
        &db,
        &mut s,
        "TABLE inner_t { id i64 PRIMARY KEY, tag i64? };",
    );
    for i in 1..=120 {
        run(
            &db,
            &mut s,
            &format!("PUT outer_t {{ id: {i}, tag: {} }};", i % 10),
        );
    }
    for i in 1..=80 {
        run(
            &db,
            &mut s,
            &format!("PUT inner_t {{ id: {i}, tag: {} }};", i % 3),
        );
    }
    // Tight work budget would blow up if the 80-row subquery re-ran 120 times (~10k+ row decodes).
    let limits = QueryLimits::new(8 * 1024 * 1024, 1024 * 1024, 4_000);
    let in_stmt = parse_statement(
        "GET outer_t SCAN WHERE tag IN (GET inner_t SCAN SELECT tag) ORDER BY id LIMIT 5 SELECT id;",
    )
    .unwrap();
    let in_res = db
        .execute_limited(&mut s, &in_stmt, &Params::new(), &limits)
        .unwrap();
    assert_eq!(numbers(in_res), [1, 2, 10, 11, 12]);

    let exists_stmt = parse_statement(
        "GET outer_t SCAN WHERE EXISTS (GET inner_t SCAN WHERE tag = 2 ORDER BY id SELECT id) ORDER BY id LIMIT 3 SELECT id;",
    )
    .unwrap();
    let exists_res = db
        .execute_limited(&mut s, &exists_stmt, &Params::new(), &limits)
        .unwrap();
    assert_eq!(numbers(exists_res), [1, 2, 3]);

    let scalar_stmt = parse_statement(
        "GET outer_t SCAN WHERE tag = (GET inner_t SCAN ORDER BY tag DESC LIMIT 1 SELECT tag) ORDER BY id LIMIT 3 SELECT id;",
    )
    .unwrap();
    let scalar_res = db
        .execute_limited(&mut s, &scalar_stmt, &Params::new(), &limits)
        .unwrap();
    assert_eq!(numbers(scalar_res), [2, 12, 22]);

    // Correlated subquery sharing table alias with outer must NOT be hoisted.
    assert_eq!(
        numbers(run(
            &db,
            &mut s,
            "GET outer_t a SCAN WHERE a.id <= 4 AND EXISTS (GET inner_t b SCAN WHERE b.id = a.id AND b.tag = 1 SELECT b.id) ORDER BY a.id SELECT a.id;",
        )),
        [1, 4]
    );

    // 3VL NULL safety on hoisted NOT IN: any NULL in subquery makes NOT IN UNKNOWN -> 0 rows.
    run(&db, &mut s, "PUT inner_t { id: 999, tag: NULL };");
    assert!(
        numbers(run(
            &db,
            &mut s,
            "GET outer_t SCAN WHERE tag NOT IN (GET inner_t SCAN SELECT tag) SELECT id;",
        ))
        .is_empty()
    );
}

#[test]
fn indexed_fk_cascade_and_batched_nested_and_snapshot_reads() {
    let db = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE authors { id i64 PRIMARY KEY, code str UNIQUE };",
    );
    run(
        &db,
        &mut s,
        "TABLE books { id i64 PRIMARY KEY, author_id i64 REFERENCES authors(id) ON DELETE CASCADE, author_code str REFERENCES authors(code) ON UPDATE CASCADE, rating i64, published bool, INDEX by_author_rating (author_id, rating), INDEX by_code (author_code) };",
    );
    for a in 1..=15 {
        run(
            &db,
            &mut s,
            &format!("PUT authors {{ id: {a}, code: 'a{a}' }};"),
        );
        for k in 0..4 {
            let bid = a * 10 + k;
            let published = k != 0;
            run(
                &db,
                &mut s,
                &format!(
                    "PUT books {{ id: {bid}, author_id: {a}, author_code: 'a{a}', rating: {}, published: {published} }};",
                    k * 10
                ),
            );
        }
    }

    // Batched nested projection across 15 authors + lightweight autocommit snapshot read.
    let snap_limits = QueryLimits::new(512 * 1024, 512 * 1024, 50_000);
    let nested_stmt = parse_statement(
        "GET authors SCAN ORDER BY id SELECT id, books(WHERE published = true ORDER BY rating DESC LIMIT 2) { id };",
    )
    .unwrap();
    let (rows, _) = page(
        db.execute_limited(&mut s, &nested_stmt, &Params::new(), &snap_limits)
            .unwrap(),
    );
    assert_eq!(rows.len(), 15);
    assert_eq!(rows[0][0], Value::I64(1));
    let Value::NestedRows(ref first_books) = rows[0][1] else {
        panic!("expected nested rows");
    };
    assert_eq!(
        first_books
            .iter()
            .map(|r| r.values[0].clone())
            .collect::<Vec<_>>(),
        vec![Value::I64(13), Value::I64(12)]
    );

    // Indexed ON UPDATE CASCADE + ON DELETE CASCADE using precomputed incoming FKs.
    run(
        &db,
        &mut s,
        "UPDATE authors WHERE id = 1 SET code = 'a1_new';",
    );
    assert_eq!(
        numbers(run(
            &db,
            &mut s,
            "GET books WHERE author_code = 'a1_new' ORDER BY id SELECT id;",
        )),
        [10, 11, 12, 13]
    );
    run(&db, &mut s, "DELETE authors WHERE id = 1;");
    assert!(numbers(run(&db, &mut s, "GET books WHERE author_id = 1 SELECT id;",)).is_empty());
    assert_eq!(
        numbers(run(&db, &mut s, "GET books SCAN SELECT COUNT(*);")),
        [56]
    );
}

fn points() -> (Engine, Session) {
    let db = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE points { id i64 PRIMARY KEY, kind i64, v vec<f32,2>, INDEX by_kind (kind), VECTOR INDEX idx (v) USING HNSW METRIC cosine };",
    );
    for id in 1..=12 {
        run(
            &db,
            &mut s,
            &format!(
                "PUT points {{ id: {id}, kind: {id}, v: [1.0, {}.0] }};",
                id - 1
            ),
        );
    }
    (db, s)
}

#[test]
fn pinned_near_survives_delete_update_insert_and_local_overlay() {
    let (db, mut reader) = points();
    let mut writer = Session::default();
    let search = "GET points NEAR(v, [1.0, 0.0], LIMIT 1) SELECT id;";
    run(&db, &mut reader, "BEGIN;");
    run(
        &db,
        &mut writer,
        "UPDATE points WHERE id=1 SET v=[-1.0,0.0];",
    );
    assert_eq!(numbers(run(&db, &mut writer, search)), [2]);
    assert_eq!(numbers(run(&db, &mut reader, search)), [1]);
    run(&db, &mut writer, "DELETE points WHERE id=1;");
    run(
        &db,
        &mut writer,
        "PUT points {id: 0, kind: 1, v: [1.0,0.0]};",
    );
    assert_eq!(numbers(run(&db, &mut reader, search)), [1]);
    run(
        &db,
        &mut reader,
        "PUT points {id: -1, kind: 1, v: [1.0,0.0]};",
    );
    assert_eq!(numbers(run(&db, &mut reader, search)), [-1]);
    run(&db, &mut reader, "ROLLBACK;");
    assert_eq!(numbers(run(&db, &mut reader, search)), [0]);
}

#[test]
fn near_limits_only_after_join_and_subquery_eligibility() {
    let (db, mut s) = points();
    run(&db, &mut s, "TABLE allowed { id i64 PRIMARY KEY };");
    run(&db, &mut s, "PUT allowed {id:12};");
    for sql in [
        "GET points p INNER JOIN allowed a ON p.id=a.id NEAR(v,[1.0,0.0],LIMIT 1) SELECT p.id;",
        "GET points WHERE id IN (GET allowed SCAN SELECT id) NEAR(v,[1.0,0.0],LIMIT 1) SELECT id;",
    ] {
        assert_eq!(numbers(run(&db, &mut s, sql)), [12]);
    }
}

#[test]
fn indexed_near_is_bounded_even_if_empty_or_underfilled() {
    let (db, mut s) = points();
    for (kind, expected) in [(12, vec![12]), (99, vec![])] {
        let sql = format!("GET points p WHERE p.kind={kind} NEAR(v,[1.0,0.0],LIMIT 5) SELECT id;");
        assert!(plan(&db, &sql).contains("by_kind"));
        let limits = QueryLimits::new(1 << 20, 1 << 20, 50);
        let got = db
            .execute_limited(
                &mut s,
                &parse_statement(&sql).unwrap(),
                &Params::new(),
                &limits,
            )
            .unwrap();
        assert_eq!(numbers(got), expected);
    }
}

#[test]
fn filtered_counts_stream_aliases_without_retaining_each_candidate() {
    let (db, mut s) = database();
    run(
        &db,
        &mut s,
        "TABLE clicks {id i64 PRIMARY KEY,site i32,tick i64,INDEX site_time(site,tick)};",
    );
    let rows = (0..128)
        .map(|id| format!("{{id:{id},site:{},tick:{id}}}", id % 2))
        .collect::<Vec<_>>()
        .join(",");
    run(&db, &mut s, &format!("PUT clicks {rows};"));
    let limits = QueryLimits::new(16 * 1024, 16 * 1024, 100_000);
    for (sql, expected) in [
        (
            "GET clicks AS c WHERE c.site IN (1,1) AND c.tick >= 100 SELECT COUNT(*) AS hits;",
            14,
        ),
        ("GET clicks WHERE site=0 AND tick>=100 SELECT COUNT(*);", 14),
        ("GET clicks SCAN WHERE tick>=100 SELECT COUNT(*);", 28),
        (
            "GET clicks WHERE site IN (0,1,1) AND tick>=100 SELECT COUNT(*);",
            28,
        ),
    ] {
        assert!(plan(&db, sql).contains("STREAM COUNT"));
        assert_eq!(
            numbers(
                db.execute_limited(
                    &mut s,
                    &parse_statement(sql).unwrap(),
                    &Params::new(),
                    &limits
                )
                .unwrap()
            ),
            vec![expected]
        );
    }
    let sql = parse_statement("GET clicks SCAN WHERE tick>=100 SELECT COUNT(*);").unwrap();
    let work = QueryLimits::new(16 * 1024, 16 * 1024, 20);
    assert!(matches!(
        db.execute_limited(&mut s, &sql, &Params::new(), &work),
        Err(HpqlError::ResourceLimit(_))
    ));
}

#[test]
fn report_chunks_sort_by_numeric_suffix_with_local_if_bindings() {
    let (db, mut s) = database();
    run(
        &db,
        &mut s,
        "TABLE chunks { id i64 PRIMARY KEY, name str };",
    );
    run(
        &db,
        &mut s,
        "PUT chunks {id: 1, name: 'part_10_next'}, {id: 2, name: 'part'}, {id: 3, name: 'part_2'}, {id: 4, name: 'part_chunk_7'};",
    );
    let sql = "GET chunks SCAN ORDER BY CAST(IF(
        (@id := SUBSTRING(SUBSTRING(name, IF(SUBSTRING(name, 5, 7) = '_chunk_', 12, 6)), 1,
          IF((@pos := LOCATE('_', SUBSTRING(name, IF(SUBSTRING(name, 5, 7) = '_chunk_', 12, 6))) - 1) < 0, LENGTH(name), @pos)))
          = '', -1, @id) AS SIGNED) ASC SELECT id;";
    assert_eq!(numbers(run(&db, &mut s, sql)), [2, 3, 4, 1]);
    let row = page(run(&db, &mut s, "GET chunks WHERE id=2 SELECT SUBSTRING('téλ', -2, 1), LOCATE('λ','téλ'), LENGTH('téλ'), CHAR_LENGTH('téλ'), SUBSTRING(null, 2), IF(0, 1/0, 5), CAST(' -12_next' AS SIGNED);")).0;
    assert_eq!(
        row[0],
        [
            Value::Str("é".into()),
            Value::I64(3),
            Value::I64(5),
            Value::I64(3),
            Null,
            Value::I64(5),
            Value::I64(-12)
        ]
    );
    assert!(parse_statement("GET chunks SELECT IF((@x := id) = 1, 0, @y);").is_err());
    assert!(parse_statement("GET chunks SELECT @x;").is_err());
}

#[test]
fn composite_join_probes_preserve_primary_order_and_residuals() {
    let (db, mut s) = database();
    run(
        &db,
        &mut s,
        "TABLE metrics { id i64 PRIMARY KEY, bucket u32, name str, UNIQUE by_bucket(bucket, name) };",
    );
    run(
        &db,
        &mut s,
        "PUT metrics {id: 20, bucket: 7, name: 'a'}, {id: 10, bucket: 7, name: 'z'}, {id: 15, bucket: 7, name: 'skip'};",
    );
    let more = (100..500)
        .map(|id| format!("{{id:{id},bucket:{id},name:'other'}}"))
        .collect::<Vec<_>>()
        .join(",");
    run(&db, &mut s, &format!("PUT metrics {more};"));
    let sql = "GET events e LEFT JOIN metrics m ON m.bucket=e.repo_id AND m.name!='skip' WHERE e.id=1 SELECT m.id;";
    assert!(plan(&db, sql).contains("LOOKUP by_bucket"));
    let limits = QueryLimits::new(32768, 32768, 300);
    let joined = db
        .execute_limited(
            &mut s,
            &parse_statement(sql).unwrap(),
            &Params::new(),
            &limits,
        )
        .unwrap();
    assert_eq!(numbers(joined), [10, 20]);
    let multiple = "GET events e SCAN LEFT JOIN metrics m ON m.bucket=e.repo_id AND m.name!='skip' WHERE e.id IN (1,6) SELECT m.id;";
    assert_eq!(
        page(run(&db, &mut s, multiple)).0,
        [vec![Value::I64(10)], vec![Value::I64(20)], vec![Null]]
    );
}

#[test]
fn issue_45_correlated_expr_folding_exists_early_exit_and_reverse_streaming_fit_tight_work_budgets()
{
    let db = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE msgs { message_id str PRIMARY KEY, thread_id str, payload_json str, INDEX msgs_thread(thread_id) };",
    );
    run(
        &db,
        &mut s,
        "TABLE items { id str PRIMARY KEY, thread_id str, run_id str, ordinal i64, kind str, payload_json str, INDEX items_thread_ord(thread_id, ordinal), INDEX items_run_ord(run_id, ordinal) };",
    );
    let msg_vals = (1..=600)
        .map(|i| {
            format!(
                "{{message_id:'m{i}',thread_id:'t1',payload_json:'{{\"text\":\"hello {i}\"}}'}}"
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    run(&db, &mut s, &format!("PUT msgs {msg_vals};"));
    let item_vals = (1..=600)
        .map(|i| {
            let kind = if i == 1 {
                "command_execution"
            } else {
                "assistant_message"
            };
            format!(
                "{{id:'i{i}',thread_id:'t1',run_id:'r1',ordinal:{i},kind:'{kind}',payload_json:'{{\"messageId\":\"m{i}\"}}'}}"
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    run(&db, &mut s, &format!("PUT items {item_vals};"));

    // 1. Bottleneck 1: folding json_extract(outer.payload_json, '$.messageId') into PK_LOOKUP
    //    must complete in O(N) work (600 PK lookups, not 600*600 = 360,000 full-scan decodes).
    let q_fold = "GET items item WHERE item.thread_id = 't1' SELECT item.id, CASE WHEN EXISTS (GET msgs msg WHERE msg.message_id = json_extract(item.payload_json, '$.messageId') AND msg.thread_id = 't1' SELECT 1) THEN 1 ELSE 0 END AS found;";
    let fold_res = db
        .execute_limited(
            &mut s,
            &parse_statement(q_fold).unwrap(),
            &Params::new(),
            &QueryLimits::new(8 << 20, 8 << 20, 60_000),
        )
        .expect("outer expression folding must avoid O(N^2) full scan");
    let (fold_rows, _) = page(fold_res);
    assert_eq!(fold_rows.len(), 600);
    assert!(fold_rows.iter().all(|r| r[1] == Value::I64(1)));

    // 2 & 3. Bottleneck 2 + 3: reverse index scan on items_thread_ord + EXISTS LIMIT 1 early-exit
    //        must stream Desc without SORT and finish in O(75) work (not O(600*300)).
    let q_rev = "GET items e WHERE e.thread_id = 't1' AND e.kind = 'assistant_message' AND EXISTS (GET items w WHERE w.thread_id = 't1' AND w.run_id = e.run_id AND w.kind = 'command_execution' AND w.ordinal < e.ordinal SELECT 1) ORDER BY e.ordinal DESC LIMIT 75 SELECT e.ordinal;";
    let explain = plan(&db, q_rev);
    assert!(
        explain.contains("USING items_thread_ord")
            && explain.contains("STREAM PAGE Desc")
            && !explain.contains("SORT"),
        "{explain}"
    );
    let rev_res = db
        .execute_limited(
            &mut s,
            &parse_statement(q_rev).unwrap(),
            &Params::new(),
            &QueryLimits::new(4 << 20, 4 << 20, 12_000),
        )
        .expect("reverse streaming LIMIT 75 + EXISTS early exit must fit O(75) work budget");
    let expected: Vec<i64> = (526..=600).rev().collect();
    assert_eq!(numbers(rev_res), expected);
}

#[test]
#[allow(clippy::too_many_lines)]
fn sargability_passes_monotone_preimage_factoring_or_merge_and_like_prefix() {
    use hpql_engine::{VerifyFlags, VerifyScope};

    let db = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE events {
            id i64 PRIMARY KEY,
            user_id i64,
            status str,
            score f64,
            created_at timestamp,
            created_unix i64,
            name str,
            INDEX idx_user (user_id),
            INDEX idx_score (score),
            INDEX idx_ts (created_at),
            INDEX idx_unix (created_unix),
            INDEX idx_name (name)
        };",
    );
    // 2026-06-15 00:00:00 UTC = 1_781_481_600s; 2026-06-16 00:00:00 UTC = 1_781_568_000s; 2026-07-01 = 1_782_864_000s
    let rows = [
        (1_i64, 10_i64, "paid", 2.5_f64, 1_781_481_600_i64, "alice"),
        (2, 10, "pending", 3.2, 1_781_500_000, "alicia"),
        (3, 20, "paid", 3.9, 1_781_568_000, "bob"),
        (4, 20, "pending", 4.1, 1_782_864_000, "carol"),
        (5, 30, "refunded", 15.0, 1_782_900_000, "albert"),
        (6, 40, "paid", 25.0, 1_783_000_000, "dave"),
    ];
    for (id, uid, status, score, unix_s, name) in rows {
        let us = unix_s * 1_000_000;
        run(
            &db,
            &mut s,
            &format!(
                "PUT events {{ id: {id}, user_id: {uid}, status: '{status}', score: {score}, created_at: {us}, created_unix: {unix_s}, name: '{name}' }};"
            ),
        );
    }

    // 1. MonotonePreimage: date(created_at) = '2026-06-15' -> INDEX_RANGE_SCAN in strict mode!
    let q_date = "GET events WHERE date(created_at) = '2026-06-15' ORDER BY id SELECT id;";
    let p_date = plan(&db, q_date);
    assert!(p_date.contains("INDEX_RANGE_SCAN USING idx_ts"), "{p_date}");
    assert_eq!(numbers(run(&db, &mut s, q_date)), [1, 2]);

    // 2. MonotonePreimage: strftime('%Y-%m', created_unix, 'unixepoch') = '2026-06' -> INDEX_RANGE_SCAN!
    let q_unix = "GET events WHERE strftime('%Y-%m', created_unix, 'unixepoch') = '2026-06' ORDER BY id SELECT id;";
    let p_unix = plan(&db, q_unix);
    assert!(
        p_unix.contains("INDEX_RANGE_SCAN USING idx_unix"),
        "{p_unix}"
    );
    assert_eq!(numbers(run(&db, &mut s, q_unix)), [1, 2, 3]);

    // 3. MonotonePreimage: floor(score) = 3 on f64 -> INDEX_RANGE_SCAN!
    let q_floor = "GET events WHERE floor(score) = 3 ORDER BY id SELECT id;";
    let p_floor = plan(&db, q_floor);
    assert!(
        p_floor.contains("INDEX_RANGE_SCAN USING idx_score"),
        "{p_floor}"
    );
    assert_eq!(numbers(run(&db, &mut s, q_floor)), [2, 3]);

    // 4. MonotonePreimage: integer division id / 2 = 2 -> PK_RANGE_SCAN!
    let q_div = "GET events WHERE id / 2 = 2 ORDER BY id SELECT id;";
    let p_div = plan(&db, q_div);
    assert!(p_div.contains("PK_RANGE_SCAN"), "{p_div}");
    assert_eq!(numbers(run(&db, &mut s, q_div)), [4, 5]);

    // 5. PredicateFactoring: (user_id = 10 AND status = 'paid') OR (user_id = 20 AND status = 'pending') -> INDEX_MULTI_SCAN!
    let q_fact = "GET events WHERE (user_id = 10 AND status = 'paid') OR (user_id = 20 AND status = 'pending') ORDER BY id SELECT id;";
    let p_fact = plan(&db, q_fact);
    assert!(
        p_fact.contains("INDEX_MULTI_SCAN USING idx_user"),
        "{p_fact}"
    );
    assert_eq!(numbers(run(&db, &mut s, q_fact)), [1, 4]);

    // 6. OrRangeMerge: adjacent/overlapping ranges -> INDEX_RANGE_SCAN!
    let q_or_rng = "GET events WHERE (score >= 10.0 AND score <= 20.0) OR (score >= 20.0 AND score <= 30.0) ORDER BY id SELECT id;";
    let p_or_rng = plan(&db, q_or_rng);
    assert!(
        p_or_rng.contains("INDEX_RANGE_SCAN USING idx_score"),
        "{p_or_rng}"
    );
    assert_eq!(numbers(run(&db, &mut s, q_or_rng)), [5, 6]);

    // 7. LikePrefix & StartsWith & wildcard-free LIKE equality!
    let q_like_pfx = "GET events WHERE name LIKE 'ali%' ORDER BY id SELECT id;";
    let p_like_pfx = plan(&db, q_like_pfx);
    assert!(
        p_like_pfx.contains("INDEX_RANGE_SCAN USING idx_name"),
        "{p_like_pfx}"
    );
    assert_eq!(numbers(run(&db, &mut s, q_like_pfx)), [1, 2]);

    let q_like_eq = "GET events WHERE name LIKE 'alice' SELECT id;";
    let p_like_eq = plan(&db, q_like_eq);
    assert!(
        p_like_eq.contains("INDEX_SCAN USING idx_name"),
        "{p_like_eq}"
    );
    assert_eq!(numbers(run(&db, &mut s, q_like_eq)), [1]);

    let q_sw = "GET events WHERE name STARTS WITH 'al' ORDER BY id SELECT id;";
    let p_sw = plan(&db, q_sw);
    assert!(p_sw.contains("INDEX_RANGE_SCAN USING idx_name"), "{p_sw}");
    assert_eq!(numbers(run(&db, &mut s, q_sw)), [1, 2, 5]);

    // 8. Equivalence check: every query produces identical results with sargable opt disabled under SCAN.
    let _guard = VerifyScope::enter(VerifyFlags::DISABLE_SARGABLE_OPT);
    for (q, expected) in [
        (
            "GET events SCAN WHERE date(created_at) = '2026-06-15' ORDER BY id SELECT id;",
            vec![1, 2],
        ),
        (
            "GET events SCAN WHERE strftime('%Y-%m', created_unix, 'unixepoch') = '2026-06' ORDER BY id SELECT id;",
            vec![1, 2, 3],
        ),
        (
            "GET events SCAN WHERE floor(score) = 3 ORDER BY id SELECT id;",
            vec![2, 3],
        ),
        (
            "GET events SCAN WHERE id / 2 = 2 ORDER BY id SELECT id;",
            vec![4, 5],
        ),
        (
            "GET events SCAN WHERE (user_id = 10 AND status = 'paid') OR (user_id = 20 AND status = 'pending') ORDER BY id SELECT id;",
            vec![1, 4],
        ),
        (
            "GET events SCAN WHERE (score >= 10.0 AND score <= 20.0) OR (score >= 20.0 AND score <= 30.0) ORDER BY id SELECT id;",
            vec![5, 6],
        ),
        (
            "GET events SCAN WHERE name LIKE 'ali%' ORDER BY id SELECT id;",
            vec![1, 2],
        ),
        (
            "GET events SCAN WHERE name LIKE 'alice' SELECT id;",
            vec![1],
        ),
        (
            "GET events SCAN WHERE name STARTS WITH 'al' ORDER BY id SELECT id;",
            vec![1, 2, 5],
        ),
    ] {
        assert_eq!(numbers(run(&db, &mut s, q)), expected, "mismatch for {q}");
    }
}

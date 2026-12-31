use std::sync::Arc;

use hpql_core::Value;
use hpql_crypto::MasterKey;
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_storage::RedbStorage;

fn engine() -> Engine {
    Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap()
}

fn run(engine: &Engine, session: &mut Session, sql: &str) -> QueryResult {
    engine.execute_str(session, sql, &Params::new()).unwrap()
}

fn values(engine: &Engine, session: &mut Session, sql: &str) -> Vec<Value> {
    let QueryResult::Rows { rows, .. } = run(engine, session, sql) else {
        panic!("expected rows");
    };
    rows.into_iter().map(|r| r.values[0].clone()).collect()
}

const CREATE: &str = "TABLE items { id i64 PRIMARY KEY, n i64 UNIQUE };";
const INSERT: &str = "PUT items { id: 1, n: 10 };";
const GET: &str = "GET items WHERE id = 1 SELECT n;";

#[test]
fn private_writes_and_stable_snapshot() {
    let db = engine();
    let mut a = Session::default();
    let mut b = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, INSERT);
    assert_eq!(values(&db, &mut a, GET), [Value::I64(10)]);
    assert!(values(&db, &mut b, GET).is_empty());
    run(&db, &mut b, "BEGIN;");
    assert!(values(&db, &mut b, GET).is_empty());
    run(&db, &mut a, "UPDATE items WHERE id = 1 SET n = 20;");
    let by_index = "GET items WHERE n = 20 SELECT id;";
    assert_eq!(values(&db, &mut a, by_index), [Value::I64(1)]);
    run(&db, &mut a, "COMMIT;");
    assert!(values(&db, &mut b, by_index).is_empty());
    run(&db, &mut b, "COMMIT;");
    assert_eq!(values(&db, &mut b, GET), [Value::I64(20)]);
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, "DELETE items WHERE id = 1;");
    assert!(values(&db, &mut a, by_index).is_empty());
    assert_eq!(values(&db, &mut b, by_index), [Value::I64(1)]);
    run(&db, &mut a, "ROLLBACK;");
    assert_eq!(values(&db, &mut a, GET), [Value::I64(20)]);
}

#[test]
fn abandoned_session_does_not_persist() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.hpqldb");
    let key = MasterKey::generate();
    let open =
        || Engine::open(Arc::new(RedbStorage::open_encrypted(&path, &key).unwrap())).unwrap();
    {
        let db = open();
        let mut a = Session::default();
        run(&db, &mut a, CREATE);
        run(&db, &mut a, "BEGIN;");
        run(&db, &mut a, INSERT);
    }
    assert!(values(&open(), &mut Session::default(), GET).is_empty());
}

#[test]
fn stale_writer_cannot_clobber_a_commit() {
    let db = engine();
    let mut a = Session::default();
    let mut b = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, INSERT);
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, GET);
    run(&db, &mut b, "UPDATE items WHERE id = 1 SET n = 30;");
    run(&db, &mut a, "UPDATE items WHERE id = 1 SET n = 20;");
    assert!(db.execute_str(&mut a, "COMMIT;", &Params::new()).is_err());
    assert_eq!(values(&db, &mut b, GET), [Value::I64(30)]);
}

#[test]
fn failed_multirow_statement_is_atomic() {
    let db = engine();
    let mut a = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, INSERT);
    run(&db, &mut a, "PUT items { id: 2, n: 0 };");
    assert!(
        db.execute_str(
            &mut a,
            "UPDATE items WHERE id IN (1,2) SET n = 1000 / n;",
            &Params::new()
        )
        .is_err()
    );
    assert_eq!(values(&db, &mut a, GET), [Value::I64(10)]);
}

#[test]
fn unique_predicates_disallow_phantoms_but_disjoint_writers_can_commit() {
    let db = engine();
    let mut a = Session::default();
    let mut b = Session::default();
    run(&db, &mut a, CREATE);
    for n in [10, 20] {
        run(&db, &mut a, "BEGIN;");
        run(&db, &mut b, "BEGIN;");
        run(&db, &mut a, &format!("PUT items {{ id: {n}, n: {n} }};"));
        let other = if n == 10 { 10 } else { 21 };
        run(&db, &mut b, &format!("PUT items {{ id: 2, n: {other} }};"));
        run(&db, &mut a, "COMMIT;");
        let result = db.execute_str(&mut b, "COMMIT;", &Params::new());
        if n == 10 {
            assert!(matches!(
                result,
                Err(hpql_core::HpqlError::TransactionConflict)
            ));
        } else {
            result.unwrap();
        }
    }
    assert_eq!(
        values(&db, &mut b, "GET items WHERE id = 2 SELECT n;"),
        [Value::I64(21)]
    );
}

#[test]
fn updates_keep_primary_and_unique_indexes_consistent() {
    let db = engine();
    let mut a = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, INSERT);
    run(&db, &mut a, "PUT items { id: 2, n: 20 };");
    for sql in [
        "UPDATE items WHERE id = 1 SET n = 20;",
        "UPDATE items WHERE id = 1 SET id = 3;",
        "PUT items { id: 1, n: 30 } ON CONFLICT (id) UPDATE { n: 20 };",
    ] {
        assert!(
            matches!(
                db.execute_str(&mut a, sql, &Params::new()),
                Err(hpql_core::HpqlError::Storage(_))
            ),
            "{sql}"
        );
    }
    let result = run(&db, &mut a, "UPDATE items WHERE id IN (1,1) SET n = n + 1;");
    assert!(matches!(result, QueryResult::Rows { affected: 1, .. }));
    assert_eq!(values(&db, &mut a, GET), [Value::I64(11)]);
    assert_eq!(
        values(&db, &mut a, "GET items WHERE n = 20 SELECT id;"),
        [Value::I64(2)]
    );
}

#[test]
fn invalid_bulk_rows_do_not_overwrite_or_partially_insert() {
    let db = engine();
    let mut a = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, INSERT);
    let row = |id, n| {
        hpql_engine::RowMap::from([("id".into(), Value::I64(id)), ("n".into(), Value::I64(n))])
    };
    for bad in [row(1, 21), row(2, 22), row(3, 10), row(3, 20)] {
        assert!(
            db.bulk_insert_rows("default", "items", vec![row(2, 20), bad])
                .is_err()
        );
        assert_eq!(values(&db, &mut a, GET), [Value::I64(10)]);
        assert!(values(&db, &mut a, "GET items WHERE n = 20 SELECT id;").is_empty());
    }
    run(
        &db,
        &mut a,
        "TABLE child { id i64 PRIMARY KEY, n i64 REFERENCES items(id) ON DELETE CASCADE };",
    );
    assert!(
        db.bulk_insert_rows("default", "child", vec![row(1, 1), row(2, 2)])
            .is_err()
    );
    db.bulk_insert_rows("default", "child", vec![row(1, 1)])
        .unwrap();
    let get = "GET child WHERE id = 1 SELECT n;";
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, "DELETE items WHERE id = 1;");
    assert!(values(&db, &mut a, get).is_empty());
    assert_eq!(values(&db, &mut Session::default(), get), [Value::I64(1)]);
    run(&db, &mut a, "ROLLBACK;");
    assert_eq!(values(&db, &mut a, get), [Value::I64(1)]);
}

#[test]
fn vector_search_does_not_leak_private_rows() {
    let db = engine();
    let mut a = Session::default();
    let mut b = Session::default();
    run(
        &db,
        &mut a,
        "TABLE docs { id i64 PRIMARY KEY, v vec<f32, 2>, VECTOR INDEX idx (v) USING HNSW METRIC cosine };",
    );
    let search = "GET docs NEAR(v, [1.0, 0.0], LIMIT 1) SELECT id;";
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, "PUT docs { id: 1, v: [1.0, 0.0] };");
    assert_eq!(values(&db, &mut a, search), [Value::I64(1)]);
    assert!(values(&db, &mut b, search).is_empty());
    run(&db, &mut a, "COMMIT;");
    assert_eq!(values(&db, &mut b, search), [Value::I64(1)]);
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, "DELETE docs WHERE id = 1;");
    assert!(values(&db, &mut a, search).is_empty());
    run(&db, &mut a, "ROLLBACK;");
    assert_eq!(values(&db, &mut a, search), [Value::I64(1)]);
}

#[test]
fn schema_change_invalidates_old_transactions() {
    let db = engine();
    let mut a = Session::default();
    let mut b = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, INSERT);
    // Database-level admin commands still require autocommit.
    assert!(
        db.execute_str(&mut a, "CREATE DATABASE in_tx_admin;", &Params::new())
            .is_err()
    );
    // Table DDL is transactional, and still conflicts cleanly if another session changes schema.
    run(
        &db,
        &mut a,
        "CREATE TABLE in_tx_tbl { id i64 PRIMARY KEY };",
    );
    run(&db, &mut b, "DROP TABLE items;");
    run(&db, &mut b, CREATE);
    assert!(matches!(
        db.execute_str(&mut a, "COMMIT;", &Params::new()),
        Err(hpql_core::HpqlError::TransactionConflict)
    ));
    assert!(values(&db, &mut b, GET).is_empty());
    assert!(
        db.execute_str(&mut b, "GET in_tx_tbl SCAN SELECT id;", &Params::new())
            .is_err()
    );
}

#[test]
fn multirow_put_is_one_statement_and_reports_the_first_id() {
    let db = engine();
    let mut a = Session::default();
    run(&db, &mut a, CREATE);
    let invalid = "PUT items {id: 1, n: 10}, {id: 2, n: 10};";
    assert!(db.execute_str(&mut a, invalid, &Params::new()).is_err());
    assert!(values(&db, &mut a, GET).is_empty());
    let result = run(
        &db,
        &mut a,
        "PUT items {id: 1, n: 10}, {id: 2, n: 20} RETURN n;",
    );
    assert!(
        matches!(result, QueryResult::Rows {affected: 2, last_insert_id: Some(1), rows, ..} if rows.len() == 2)
    );
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, "DELETE items WHERE id = 1;");
    assert!(db.execute_str(&mut a, invalid, &Params::new()).is_err());
    assert!(db.execute_str(&mut a, "COMMIT;", &Params::new()).is_err());
    assert_eq!(values(&db, &mut a, GET), [Value::I64(10)]);
}

#[test]
fn concurrent_increments_on_a_single_key() {
    let db = engine();
    let mut a = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, INSERT);
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let mut session = Session::default();
                start.wait();
                for _ in 0..20 {
                    run(
                        &db,
                        &mut session,
                        "UPDATE items WHERE id = 1 SET n = n + 1;",
                    );
                }
            });
        }
    });
    assert_eq!(values(&db, &mut a, GET), [Value::I64(90)]);
}

#[test]
fn aggregate_locking_read_checks_the_snapshot_before_grouping() {
    let db = engine();
    let mut a = Session::default();
    let mut b = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, INSERT);
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, GET);
    run(&db, &mut b, "UPDATE items WHERE id = 1 SET n = 30;");
    let result = db.execute_str(
        &mut a,
        "GET items WHERE id = 1 FOR UPDATE SELECT SUM(n);",
        &Params::new(),
    );
    assert!(matches!(
        result,
        Err(hpql_core::HpqlError::TransactionConflict)
    ));
    run(&db, &mut a, "ROLLBACK;");
}

#[test]
fn a_change_to_a_read_dependency_blocks_an_unrelated_write() {
    let db = engine();
    let mut a = Session::default();
    let mut b = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, INSERT);
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, GET);
    run(&db, &mut b, "UPDATE items WHERE id = 1 SET n = 30;");
    run(&db, &mut a, "PUT items {id: 2, n: 40};");
    let result = db.execute_str(&mut a, "COMMIT;", &Params::new());
    assert!(matches!(
        result,
        Err(hpql_core::HpqlError::TransactionConflict)
    ));
    assert!(values(&db, &mut b, "GET items WHERE id = 2 SELECT n;").is_empty());
}

#[test]
fn first_counter_upsert_can_refresh_but_prior_reads_stay_pinned() {
    let db = engine();
    let (mut a, mut b) = (Session::default(), Session::default());
    let upsert = "PUT items {id: 1, n: 1} ON CONFLICT UPDATE {n = n + 1};";
    run(&db, &mut a, CREATE);
    for expected in [2, 4] {
        run(&db, &mut a, "BEGIN;");
        run(&db, &mut b, "BEGIN;");
        run(&db, &mut a, upsert);
        run(&db, &mut a, "COMMIT;");
        run(&db, &mut b, upsert);
        assert_eq!(values(&db, &mut b, GET), [Value::I64(expected)]);
        run(&db, &mut b, "COMMIT;");
    }

    run(&db, &mut b, "BEGIN;");
    assert_eq!(values(&db, &mut b, GET), [Value::I64(4)]);
    run(&db, &mut a, upsert);
    run(&db, &mut b, upsert);
    assert_eq!(values(&db, &mut b, GET), [Value::I64(5)]);
    assert!(matches!(
        db.execute_str(&mut b, "COMMIT;", &Params::new()),
        Err(hpql_core::HpqlError::TransactionConflict)
    ));
    assert_eq!(values(&db, &mut a, GET), [Value::I64(5)]);
}

#[test]
fn multirow_upsert_never_drops_earlier_writes() {
    let db = engine();
    let (mut a, mut b) = (Session::default(), Session::default());
    run(&db, &mut a, CREATE);
    run(&db, &mut b, "BEGIN;");
    run(&db, &mut a, INSERT);
    run(
        &db,
        &mut b,
        "PUT items {id:2,n:3}, {id:1,n:1} ON CONFLICT UPDATE {n=n+1};",
    );
    assert_eq!(
        values(&db, &mut b, "GET items WHERE id=2 SELECT n;"),
        [Value::I64(3)]
    );
    assert!(matches!(
        db.execute_str(&mut b, "COMMIT;", &Params::new()),
        Err(hpql_core::HpqlError::TransactionConflict)
    ));
    assert!(values(&db, &mut a, "GET items WHERE id=2 SELECT n;").is_empty());
}

#[test]
fn mixed_integer_arithmetic_keeps_column_bounds() {
    let db = engine();
    let mut s = Session::default();
    run(&db, &mut s, "TABLE counters {id i64 PRIMARY KEY, n i32};");
    run(&db, &mut s, "PUT counters {id:1, n:1};");
    run(&db, &mut s, "UPDATE counters WHERE id=1 SET n=4-n;");
    let read = "GET counters WHERE id=1 SELECT n;";
    assert_eq!(values(&db, &mut s, read), [Value::I32(3)]);
    run(
        &db,
        &mut s,
        "UPDATE counters WHERE id=1 SET n=n+2147483644;",
    );
    for expr in ["n+1", "n+9223372036854775807", "n/0"] {
        let sql = format!("UPDATE counters WHERE id=1 SET n={expr};");
        assert!(db.execute_str(&mut s, &sql, &Params::new()).is_err());
        assert_eq!(values(&db, &mut s, read), [Value::I32(i32::MAX)]);
    }
}

#[test]
fn scalar_update_reads_staged_rows_and_checks_cardinality() {
    let db = engine();
    let mut s = Session::default();
    run(&db, &mut s, CREATE);
    run(&db, &mut s, INSERT);
    run(
        &db,
        &mut s,
        "TABLE replies {id i64 PRIMARY KEY, item_id i64};",
    );
    run(&db, &mut s, "BEGIN;");
    run(
        &db,
        &mut s,
        "PUT replies {id:3,item_id:1},{id:4,item_id:1},{id:5,item_id:2};",
    );
    run(
        &db,
        &mut s,
        "UPDATE items WHERE id=1 SET n=(GET replies SCAN WHERE item_id=items.id SELECT COUNT(*));",
    );
    assert_eq!(values(&db, &mut s, GET), [Value::I64(2)]);
    run(&db, &mut s, "ROLLBACK;");
    assert_eq!(values(&db, &mut s, GET), [Value::I64(10)]);
    run(
        &db,
        &mut s,
        "PUT replies {id:3,item_id:1},{id:4,item_id:1};",
    );
    for query in [
        "GET replies SCAN SELECT id",
        "GET replies WHERE id=3 SELECT id,item_id",
    ] {
        let sql = format!("UPDATE items WHERE id=1 SET n=({query});");
        assert!(matches!(
            db.execute_str(&mut s, &sql, &Params::new()),
            Err(hpql_core::HpqlError::Syntax { .. })
        ));
        assert_eq!(values(&db, &mut s, GET), [Value::I64(10)]);
    }
}

#[test]
fn defaults_apply_only_to_omitted_columns_and_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let key = MasterKey::generate();
    let open =
        || Engine::open(Arc::new(RedbStorage::open_encrypted(&path, &key).unwrap())).unwrap();
    let db = open();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE jobs {id i64 PRIMARY KEY, active bool DEFAULT FALSE, note str? DEFAULT 'it''s ready', n i32 DEFAULT -1};",
    );
    run(&db, &mut s, "PUT jobs {id:1},{id:2,note:null,active:true};");
    assert!(
        db.execute_str(&mut s, "PUT jobs {id:3,active:null};", &Params::new())
            .is_err()
    );
    db.bulk_insert_rows(
        "default",
        "jobs",
        vec![hpql_engine::RowMap::from([("id".into(), Value::I64(3))])],
    )
    .unwrap();
    drop(db);
    let db = open();
    run(&db, &mut s, "PUT jobs {id:4};");
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "GET jobs SCAN ORDER BY id SELECT active,note,n;",
    ) else {
        panic!("expected rows")
    };
    let expected = [
        Value::Bool(false),
        Value::Str("it's ready".into()),
        Value::I32(-1),
    ];
    assert_eq!(rows.len(), 4);
    for i in [0, 2, 3] {
        assert_eq!(rows[i].values, expected);
    }
    assert_eq!(
        rows[1].values,
        [Value::Bool(true), Value::Null, Value::I32(-1)]
    );
}

#[test]
fn adding_a_default_backfills_atomically_and_changing_it_preserves_rows() {
    let db = engine();
    let mut s = Session::default();
    run(&db, &mut s, "TABLE jobs {id i64 PRIMARY KEY};");
    run(&db, &mut s, "PUT jobs {id:1},{id:2};");
    for sql in [
        "ALTER TABLE jobs ADD n i32 DEFAULT 2147483648;",
        "ALTER TABLE jobs ADD n i32 DEFAULT NULL;",
        "ALTER TABLE jobs ADD n i32 DEFAULT 0 UNIQUE;",
        "ALTER TABLE jobs ADD n i32 DEFAULT hidden();",
        "ALTER TABLE jobs ADD n i32 DEFAULT 1 DEFAULT 2;",
    ] {
        assert!(
            db.execute_str(&mut s, sql, &Params::new()).is_err(),
            "{sql}"
        );
    }
    run(
        &db,
        &mut s,
        "ALTER TABLE jobs ADD n i32? DEFAULT 1, ADD INDEX by_n (n);",
    );
    run(
        &db,
        &mut s,
        "ALTER TABLE jobs ALTER COLUMN n SET DEFAULT 2;",
    );
    run(&db, &mut s, "PUT jobs {id:3};");
    run(&db, &mut s, "ALTER TABLE jobs ALTER COLUMN n DROP DEFAULT;");
    run(&db, &mut s, "PUT jobs {id:4};");
    assert_eq!(
        values(&db, &mut s, "GET jobs WHERE n=1 ORDER BY id SELECT id;"),
        [Value::I64(1), Value::I64(2)]
    );
    assert_eq!(
        values(&db, &mut s, "GET jobs SCAN ORDER BY id SELECT n;"),
        [Value::I32(1), Value::I32(1), Value::I32(2), Value::Null]
    );
}

#[test]
fn replacing_a_column_never_reuses_dropped_values() {
    let db = engine();
    let mut s = Session::default();
    run(&db, &mut s, "TABLE jobs {id i64 PRIMARY KEY, n i64};");
    run(&db, &mut s, "PUT jobs {id: 1, n:99};");
    run(
        &db,
        &mut s,
        "ALTER TABLE jobs DROP COLUMN n, ADD n i32 DEFAULT 3, ALTER COLUMN n SET DEFAULT 4;",
    );
    run(&db, &mut s, "PUT jobs {id: 2};");
    assert_eq!(
        values(&db, &mut s, "GET jobs SCAN ORDER BY id SELECT n;"),
        [Value::I32(3), Value::I32(4)]
    );
}

#[test]
fn three_way_ddl_and_row_lock_never_deadlock_and_noop_ddl_preserves_tx() {
    let db = Arc::new(engine());
    let mut a = Session::default();
    let mut c = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, INSERT);

    // Failing or IF NOT EXISTS no-op DDL must NOT abort active transactions.
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, "PUT items { id: 2, n: 20 };");
    run(
        &db,
        &mut c,
        "TABLE IF NOT EXISTS items { id i64 PRIMARY KEY };",
    );
    assert!(db.execute_str(&mut c, CREATE, &Params::new()).is_err());
    run(&db, &mut a, "COMMIT;");
    assert_eq!(
        values(&db, &mut c, "GET items WHERE id = 2 SELECT n;"),
        [Value::I64(20)]
    );

    // Reproduce the classic 3-way deadlock: A holds row lock 1, B blocks on row lock 1,
    // C executes DDL, then A commits. Must finish well under the 5s row-lock timeout.
    run(&db, &mut a, "BEGIN;");
    run(&db, &mut a, "GET items WHERE id = 1 FOR UPDATE SELECT n;");
    let started = std::time::Instant::now();
    std::thread::scope(|scope| {
        let db_b = Arc::clone(&db);
        let b_handle = scope.spawn(move || {
            let mut b = Session::default();
            run(&db_b, &mut b, "UPDATE items WHERE id = 1 SET n = n + 1;");
        });
        std::thread::sleep(std::time::Duration::from_millis(30));
        run(&db, &mut c, "TABLE extra { id i64 PRIMARY KEY };");
        assert!(matches!(
            db.execute_str(&mut a, "COMMIT;", &Params::new()),
            Err(hpql_core::HpqlError::TransactionConflict)
        ));
        b_handle.join().unwrap();
    });
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "3-way DDL/row-lock scenario stalled: {:?}",
        started.elapsed()
    );
    assert_eq!(values(&db, &mut c, GET), [Value::I64(11)]);
}

#[test]
fn for_update_limit_only_locks_selected_page_rows() {
    let db = Arc::new(engine());
    let mut a = Session::default();
    run(&db, &mut a, CREATE);
    run(&db, &mut a, "PUT items { id: 1, n: 10 }, { id: 2, n: 20 };");
    run(&db, &mut a, "BEGIN;");
    // Session metadata statements must not break transaction first-statement state.
    run(&db, &mut a, "SET strict_indexes = true;");
    assert_eq!(
        values(
            &db,
            &mut a,
            "GET items SCAN ORDER BY id LIMIT 1 FOR UPDATE SELECT id;"
        ),
        [Value::I64(1)]
    );
    let started = std::time::Instant::now();
    let mut b = Session::default();
    run(&db, &mut b, "UPDATE items WHERE id = 2 SET n = 99;");
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    run(&db, &mut a, "COMMIT;");
    assert_eq!(
        values(&db, &mut b, "GET items WHERE id = 2 SELECT n;"),
        [Value::I64(99)]
    );
}

#[test]
fn ddl_validation_blocks_corruption_and_dangling_metadata() {
    let db = engine();
    let mut s = Session::default();
    run(&db, &mut s, CREATE);
    run(&db, &mut s, INSERT);
    run(
        &db,
        &mut s,
        "TABLE docs { id i64 PRIMARY KEY, v vec<f32, 2>, expires_at timestamp, VECTOR INDEX idx_v (v) USING HNSW METRIC cosine, TTL expires_at };",
    );
    run(
        &db,
        &mut s,
        "TABLE child { id i64 PRIMARY KEY, item_id i64 REFERENCES items(id) };",
    );
    for bad in [
        "ALTER TABLE docs DROP COLUMN v;",
        "ALTER TABLE docs DROP COLUMN expires_at;",
        "ALTER TABLE items ADD INDEX __uq_n (id);",
        "ALTER TABLE items ADD required str;",
        "ALTER TABLE items DROP COLUMN id;",
        "DROP TABLE items;",
        "TABLE bad { id i64? PRIMARY KEY };",
        "TABLE bad { id i64 PRIMARY KEY, x i64, x i64 };",
        "TABLE bad { id i64 PRIMARY KEY, d decimal(0, 0) };",
        "TABLE bad { id i64 PRIMARY KEY, d decimal(39, 0) };",
        "TABLE bad { id i64 PRIMARY KEY, d decimal(4, 5) };",
        "TABLE bad { id i64 PRIMARY KEY, v vec<f32, 0> };",
        "TABLE bad { id i64 PRIMARY KEY, v vec<f16, 4> };",
        "TABLE bad { id i64 PRIMARY KEY, pid i64 REFERENCES items(id) ON DELETE SET NULL };",
        "TABLE bad { id i64 PRIMARY KEY, pid i64 REFERENCES missing(id) };",
    ] {
        assert!(
            db.execute_str(&mut s, bad, &Params::new()).is_err(),
            "expected error for `{bad}`"
        );
    }
    // Non-null ADD COLUMN without DEFAULT is allowed on an empty table.
    run(&db, &mut s, "TABLE empty_tbl { id i64 PRIMARY KEY };");
    run(&db, &mut s, "ALTER TABLE empty_tbl ADD required str;");
    // Snapshot validation remains clean after all rejected DDL attempts.
    db.snapshot().unwrap();
}

#[test]
fn multi_db_transactional_ddl_survives_concurrent_sequence_lease_without_partial_commit() {
    let dir = tempfile::tempdir().unwrap();
    let key = MasterKey::generate();
    let storage =
        Arc::new(hpql_storage::MultiDbStorage::open_encrypted(dir.path(), &key, 16 << 20).unwrap());
    let db = Engine::open(storage).unwrap();

    let mut admin = Session::default();
    run(&db, &mut admin, "CREATE DATABASE app;");
    run(&db, &mut admin, "USE app;");
    run(
        &db,
        &mut admin,
        "TABLE seq_t { id i64 PRIMARY KEY AUTO_INCREMENT, v i64 };",
    );
    run(
        &db,
        &mut admin,
        "TABLE orders { id i64 PRIMARY KEY, amount i64 };",
    );

    // Start a transaction that mixes DML + transactional DDL.
    let mut tx_s = Session::default();
    run(&db, &mut tx_s, "USE app;");
    run(&db, &mut tx_s, "BEGIN;");
    run(&db, &mut tx_s, "PUT orders { id: 1, amount: 500 };");
    run(
        &db,
        &mut tx_s,
        "TABLE audit_log { id i64 PRIMARY KEY, note str };",
    );

    // Concurrently cross the 64-ID AUTO_INCREMENT lease boundary on another session,
    // which writes `CATALOG_KEY` to `system.hpqldb` without bumping `schema_generation`.
    let mut seq_s = Session::default();
    run(&db, &mut seq_s, "USE app;");
    for i in 0..70 {
        run(&db, &mut seq_s, &format!("PUT seq_t {{ v: {i} }};"));
    }

    // The mixed DML + DDL commit MUST succeed cleanly (no false `CATALOG_KEY` OCC conflict
    // that would leak `orders` while failing `system.hpqldb`).
    run(&db, &mut tx_s, "COMMIT;");

    assert_eq!(
        values(&db, &mut seq_s, "GET orders WHERE id = 1 SELECT amount;"),
        [Value::I64(500)]
    );
    run(&db, &mut seq_s, "PUT audit_log { id: 1, note: 'created' };");
    assert_eq!(
        values(&db, &mut seq_s, "GET audit_log WHERE id = 1 SELECT note;"),
        [Value::Str("created".into())]
    );
}

#[test]
fn deadlock_conflict_inside_tx_releases_held_row_locks_immediately() {
    let db = Arc::new(engine());
    let mut setup = Session::default();
    run(&db, &mut setup, CREATE);
    run(
        &db,
        &mut setup,
        "PUT items { id: 1, n: 10 }, { id: 2, n: 20 };",
    );

    let mut s1 = Session::default();
    let mut s2 = Session::default();
    run(&db, &mut s1, "BEGIN;");
    run(&db, &mut s2, "BEGIN;");
    run(&db, &mut s1, "UPDATE items WHERE id = 1 SET n = 11;");
    run(&db, &mut s2, "UPDATE items WHERE id = 2 SET n = 22;");

    // Thread 1 blocks waiting for row 2 (owned by s2).
    let db_t1 = Arc::clone(&db);
    let t1 = std::thread::spawn(move || {
        let mut s = s1;
        run(&db_t1, &mut s, "UPDATE items WHERE id = 2 SET n = 21;");
        run(&db_t1, &mut s, "COMMIT;");
    });
    std::thread::sleep(std::time::Duration::from_millis(40));

    // s2 tries to lock row 1 (owned by s1) -> deadlock `TransactionConflict`!
    // s2 MUST release its held lock on row 2 immediately (even BEFORE s2 calls ROLLBACK),
    // unblocking Thread 1 right away rather than stalling until s2 rolls back.
    let err = db
        .execute_str(
            &mut s2,
            "UPDATE items WHERE id = 1 SET n = 12;",
            &Params::new(),
        )
        .unwrap_err();
    assert!(matches!(err, hpql_core::HpqlError::TransactionConflict));

    // Thread 1 finishes promptly WITHOUT s2 having sent ROLLBACK yet!
    let started = std::time::Instant::now();
    t1.join().unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "deadlocked tx failed to release held row locks before ROLLBACK"
    );
    run(&db, &mut s2, "ROLLBACK;");
    assert_eq!(
        values(&db, &mut setup, "GET items WHERE id = 2 SELECT n;"),
        [Value::I64(21)]
    );
}

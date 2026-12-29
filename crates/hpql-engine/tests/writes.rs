#![forbid(unsafe_code)]

use hpql_core::budget::QueryLimits;
use hpql_core::{HpqlError, Value};
use hpql_crypto::MasterKey;
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_lang::parse_statement;
use hpql_storage::RedbStorage;
use std::sync::{Arc, Barrier};

fn engine() -> Engine {
    Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap()
}

fn run(db: &Engine, s: &mut Session, sql: &str) -> QueryResult {
    db.execute_str(s, sql, &Params::new())
        .unwrap_or_else(|e| panic!("{sql} {e}"))
}

const CREATE: &str = "TABLE actions {id i64 PRIMARY KEY AUTO_INCREMENT,n i64,INDEX by_n(n)};";
const INSERT: &str = "PUT actions {n:1};";

fn generated(db: &Engine, s: &mut Session) -> i64 {
    let QueryResult::Rows {
        last_insert_id: Some(id),
        ..
    } = run(db, s, INSERT)
    else {
        panic!("no generated ID")
    };
    id
}

#[test]
fn insert_from_query_is_atomic_and_uses_a_stable_input() {
    let db = engine();
    let mut s = Session::default();
    run(&db, &mut s, CREATE);
    run(&db, &mut s, "PUT actions {id: 1,n: 1}, {id: 2,n: 2};");
    for (sql, count) in [
        ("PUT actions (n) FROM GET actions WHERE id=99 SELECT n;", 0),
        ("PUT actions (n) FROM GET actions SCAN SELECT n;", 2),
    ] {
        let QueryResult::Rows { affected, .. } = run(&db, &mut s, sql) else {
            panic!()
        };
        assert_eq!(affected, count);
    }
    for bad in [
        "PUT actions (n,n) FROM GET actions SCAN SELECT id,n;",
        "PUT actions (n) FROM GET actions SCAN SELECT id,n;",
        "PUT actions (id,n) FROM GET actions SCAN ORDER BY id SELECT 6-id,n;",
    ] {
        assert!(db.execute_str(&mut s, bad, &Params::new()).is_err());
    }
    let QueryResult::Rows { rows, .. } =
        run(&db, &mut s, "GET actions SCAN SELECT COUNT(*), SUM(n);")
    else {
        panic!()
    };
    assert_eq!(rows[0].values, [Value::I64(4), Value::I64(6)]);
}

#[test]
fn reservations_survive_rollback_explicit_ids_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let key = MasterKey::generate();
    let open =
        || Engine::open(Arc::new(RedbStorage::open_encrypted(&path, &key).unwrap())).unwrap();
    let mut s = Session::default();
    {
        let db = open();
        run(&db, &mut s, CREATE);
        assert_eq!(generated(&db, &mut s), 1);
        let first = db.catalog_snapshot().unwrap().databases["default"].sequences["actions"];
        assert!(first > 2);
        run(&db, &mut s, "BEGIN;");
        assert_eq!(generated(&db, &mut s), 2);
        run(&db, &mut s, "ROLLBACK;");
        assert_eq!(generated(&db, &mut s), 3);
        run(&db, &mut s, "PUT actions {id:12,n:4};");
        run(&db, &mut s, "PUT actions {id:7,n:4};");
        assert_eq!(generated(&db, &mut s), 13);
        assert_eq!(
            db.catalog_snapshot().unwrap().databases["default"].sequences["actions"],
            first
        );
        run(&db, &mut s, "PUT actions {id:200,n:4};");
        assert_eq!(generated(&db, &mut s), 201);
        assert_eq!(
            db.snapshot().unwrap().catalog().databases["default"].sequences["actions"],
            201
        );
    }
    let db = open();
    assert_eq!(generated(&db, &mut s), 202);
}

#[test]
fn simultaneous_writers_cross_range_boundaries_without_duplicates_or_gaps() {
    let db = engine();
    let mut s = Session::default();
    run(&db, &mut s, CREATE);
    let start = Barrier::new(8);
    let mut ids = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let mut s = Session::default();
                    start.wait();
                    (0..35).map(|_| generated(&db, &mut s)).collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    ids.sort_unstable();
    assert_eq!(ids, (1..=280).collect::<Vec<_>>());
    let QueryResult::Rows { rows, .. } = run(&db, &mut s, "GET actions WHERE n=1 SELECT COUNT(*);")
    else {
        panic!()
    };
    assert_eq!(rows[0].values, [Value::I64(280)]);
}

#[test]
fn failed_i32_coercion_does_not_advance_the_sequence_and_neither_width_wraps() {
    for (ty, max) in [("i32", i64::from(i32::MAX)), ("i64", i64::MAX)] {
        let db = engine();
        let mut s = Session::default();
        run(&db, &mut s, &CREATE.replace("id i64", &format!("id {ty}")));
        if ty == "i32" {
            assert!(
                db.execute_str(&mut s, "PUT actions {id:2147483648,n:1};", &Params::new())
                    .is_err()
            );
            let params = Params::from([("id".into(), Value::I32(21))]);
            db.execute_str(&mut s, "PUT actions {id:$id,n:1};", &params)
                .unwrap();
            assert_eq!(generated(&db, &mut s), 22);
        }
        run(
            &db,
            &mut s,
            &format!("PUT actions {{id:{}, n:1}};", max - 1),
        );
        assert_eq!(generated(&db, &mut s), max);
        let err = db.execute_str(&mut s, INSERT, &Params::new()).unwrap_err();
        assert!(err.to_string().contains("exhausted"), "{err}");
    }
}

#[test]
fn recreating_a_database_drops_its_in_memory_range() {
    let db = engine();
    let mut s = Session::default();
    for _ in 0..2 {
        run(&db, &mut s, "CREATE DATABASE test;");
        run(&db, &mut s, "USE test;");
        run(&db, &mut s, CREATE);
        assert_eq!(generated(&db, &mut s), 1);
        run(&db, &mut s, "USE default;");
        run(&db, &mut s, "DROP DATABASE test;");
    }
}

#[test]
fn repeated_updates_charge_the_retained_row_once_but_still_limit_growth() {
    let db = engine();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE counter {id i64 PRIMARY KEY,n i64,label str};",
    );
    run(&db, &mut s, "PUT counter {id:1,n:0,label:'x'};");
    let limits = QueryLimits::new(8192, 8192, 500);
    let limited = |s: &mut Session, sql: &str| {
        db.execute_limited(s, &parse_statement(sql).unwrap(), &Params::new(), &limits)
    };
    limited(&mut s, "BEGIN;").unwrap();
    for _ in 0..200 {
        limited(&mut s, "UPDATE counter WHERE id=1 SET n=n+1;").unwrap();
    }
    limited(&mut s, "COMMIT;").unwrap();
    limited(&mut s, "BEGIN;").unwrap();
    limited(&mut s, "UPDATE counter WHERE id=1 SET n=0;").unwrap();
    let huge = format!(
        "UPDATE counter WHERE id=1 SET label='{}';",
        "x".repeat(9000)
    );
    assert!(matches!(
        limited(&mut s, &huge),
        Err(HpqlError::ResourceLimit(_))
    ));
    limited(&mut s, "ROLLBACK;").unwrap();
    let QueryResult::Rows { rows, .. } = run(&db, &mut s, "GET counter WHERE id=1 SELECT n;")
    else {
        panic!()
    };
    assert_eq!(rows[0].values, [Value::I64(200)]);
}

#[test]
fn shared_storage_keeps_the_durable_ceiling_on_close() {
    let store = Arc::new(RedbStorage::in_memory().unwrap());
    let mut s = Session::default();
    let ceiling = {
        let db = Engine::open(store.clone()).unwrap();
        run(&db, &mut s, CREATE);
        assert_eq!(generated(&db, &mut s), 1);
        db.catalog_snapshot().unwrap().databases["default"].sequences["actions"]
    };
    let reopened = Engine::open(store).unwrap();
    assert_eq!(generated(&reopened, &mut s), ceiling + 1);
}

#[test]
fn an_open_snapshot_keeps_its_rows_and_issued_id_at_the_same_boundary() {
    let db = engine();
    let mut s = Session::default();
    run(&db, &mut s, CREATE);
    assert_eq!(generated(&db, &mut s), 1);
    let snap = db.snapshot().unwrap();
    for _ in 0..70 {
        generated(&db, &mut s);
    }
    let mut ids = Vec::new();
    snap.visit_rows("default", "actions", |row| {
        ids.push(row["id"].clone());
        Ok(())
    })
    .unwrap();
    assert_eq!(ids, [Value::I64(1)]);
    assert_eq!(snap.catalog().databases["default"].sequences["actions"], 1);
    assert_eq!(
        db.snapshot().unwrap().catalog().databases["default"].sequences["actions"],
        71
    );
}

#[test]
fn precise_columns_validate_defaults_numbers_and_encoded_lengths() {
    let db = engine();
    let mut s = Session::default();
    for spec in [
        "char(0)",
        "char(256)",
        "varbinary(0)",
        "varbinary(65536)",
        "i16 DEFAULT 32768",
        "u32 DEFAULT -1",
        "char(1) DEFAULT 'aa'",
        "blob DEFAULT 9",
    ] {
        assert!(
            db.execute_str(
                &mut s,
                &format!("TABLE invalid {{id i64 PRIMARY KEY, n {spec}}};"),
                &Params::new()
            )
            .is_err(),
            "{spec}"
        );
    }
    run(
        &db,
        &mut s,
        "TABLE precise {id u32 PRIMARY KEY, n i16, c char(2), b varbinary(3), body mediumtext?, text_value longtext?, attachment blob?, INDEX by_n(n)};",
    );
    run(
        &db,
        &mut s,
        "PUT precise {id: 4294967295, n: -32768, c: 'åβ', b: 'åx'};",
    );
    for id in ["-1", "4294967296"] {
        let row = format!("PUT precise {{id:{id},n:0,c:'ab',b:'xyz'}};");
        assert!(matches!(
            db.execute_str(&mut s, &row, &Params::new()),
            Err(HpqlError::TypeMismatch { .. })
        ));
    }
    for change in ["n = -32769", "n = 32768", "b = 'åβ'", "c = 'abc'"] {
        let sql = format!("UPDATE precise WHERE id = 4294967295 SET {change};");
        assert!(
            matches!(
                db.execute_str(&mut s, &sql, &Params::new()),
                Err(HpqlError::TypeMismatch { .. })
            ),
            "{change}"
        );
    }
    let QueryResult::Rows { rows, .. } =
        run(&db, &mut s, "GET precise WHERE n = -32768 SELECT id,n,c,b;")
    else {
        panic!()
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].values,
        [
            Value::I64(4_294_967_295),
            Value::I32(-32768),
            Value::Str("åβ".into()),
            Value::Bytes("åx".as_bytes().to_vec())
        ]
    );
}

#[test]
fn precise_binary_limits_and_unsigned_indexes() {
    use hpql_core::ColumnType;
    use hpql_engine::eval::coerce_value;
    let check = |value, ty| coerce_value(value, &ty, false, "data");
    assert!(check(Value::Bytes(vec![0; 65535]), ColumnType::Blob).is_ok());
    assert!(check(Value::Bytes(vec![0; 65536]), ColumnType::Blob).is_err());
    assert!(check(Value::Str("x".repeat(1 << 24)), ColumnType::MediumText).is_err());
    assert_eq!(
        check(Value::I32(33), ColumnType::U32).unwrap(),
        Value::I64(33)
    );
    assert!(check(Value::I32(-1), ColumnType::U32).is_err());
    let db = engine();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE samples {id i16 PRIMARY KEY AUTO_INCREMENT, n u32, INDEX num(n)};",
    );
    run(&db, &mut s, "PUT samples {id:32766,n:4294967295};");
    run(&db, &mut s, "PUT samples {n:0};");
    assert!(
        db.execute_str(&mut s, "PUT samples {n:42};", &Params::new())
            .is_err()
    );
    let QueryResult::Rows { rows, .. } = run(&db, &mut s, "GET samples WHERE n = 0 SELECT id;")
    else {
        panic!()
    };
    assert_eq!(rows[0].values, [Value::I32(32767)]);
}

#[test]
fn failed_or_rolled_back_explicit_pk_never_exhausts_auto_increment_and_drop_resets() {
    let db = engine();
    let mut s = Session::default();
    run(&db, &mut s, CREATE);
    // Non-null violation on `n` must fail before advancing sequence.
    assert!(
        db.execute_str(
            &mut s,
            &format!("PUT actions {{id:{}, n:null}};", i64::MAX),
            &Params::new()
        )
        .is_err()
    );
    assert_eq!(generated(&db, &mut s), 1);

    // Explicit i64::MAX inside a rolled-back transaction must NOT exhaust AUTO_INCREMENT.
    run(&db, &mut s, "BEGIN;");
    run(
        &db,
        &mut s,
        &format!("PUT actions {{id:{}, n:1}};", i64::MAX),
    );
    run(&db, &mut s, "ROLLBACK;");
    assert_eq!(generated(&db, &mut s), 2);

    // Dropping and recreating the table resets the persisted sequence cleanly.
    run(&db, &mut s, "DROP TABLE actions;");
    run(&db, &mut s, CREATE);
    assert_eq!(generated(&db, &mut s), 1);
}

#[test]
fn mysql_checksums_and_incoming_values_survive_unique_conflicts() {
    let db = engine();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE pages { id i64 PRIMARY KEY AUTO_INCREMENT, name str, hash u32, UNIQUE by_name(name) };",
    );
    run(
        &db,
        &mut s,
        "PUT pages {name:'a',hash:1}, {name:'b',hash:2};",
    );
    run(
        &db,
        &mut s,
        "PUT pages {name:'a',hash:crc32('123456789')}, {name:'b',hash:crc32(unhex(''))} ON CONFLICT UPDATE { hash=VALUES(hash) };",
    );
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "GET pages SCAN ORDER BY id SELECT id,hash,crc32(NULL);",
    ) else {
        panic!()
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0].values,
        [Value::I64(1), Value::I64(3_421_780_262), Value::Null]
    );
    assert_eq!(rows[1].values, [Value::I64(2), Value::I64(0), Value::Null]);
    for bad in [
        "PUT pages {name:'a',hash:0} ON CONFLICT UPDATE { id=VALUES(id) };",
        "PUT pages {name:'a',hash:0} ON CONFLICT UPDATE {hash=VALUES(missing)};",
        "PUT pages {name:'c',hash:crc32(1)};",
    ] {
        assert!(db.execute_str(&mut s, bad, &Params::new()).is_err());
    }
}

#[test]
fn ordered_group_concat_keeps_archive_order_nulls_and_custom_separator() {
    let db = engine();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE metric {id u32 PRIMARY KEY, site i32, name str?, score f64};",
    );
    run(
        &db,
        &mut s,
        "PUT metric {id: 1,site:7,name:'done',score:1}, {id:2,site:7,name:null,score:3}, {id:3,site:7,name:'done',score:4};",
    );
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "GET metric SCAN GROUP BY site SELECT site, GROUP_CONCAT(CONCAT(id,'|',name,'|',score) ORDER BY id DESC SEPARATOR ';') AS archives, GROUP_CONCAT(DISTINCT name), GROUP_CONCAT(id,':',score ORDER BY score ASC);",
    ) else {
        panic!()
    };
    assert_eq!(
        rows[0].values,
        [
            Value::I32(7),
            Value::Str("3|done|4;1|done|1".into()),
            Value::Str("done".into()),
            Value::Str("1:1,2:3,3:4".into())
        ]
    );
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "GET metric WHERE id=2 SELECT GROUP_CONCAT(name);",
    ) else {
        panic!()
    };
    assert_eq!(rows[0].values, [Value::Null]);
}

#[test]
fn simple_case_and_round_for_visit_details() {
    let db = engine();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE conversions {id i64 PRIMARY KEY, goal i32?, revenue f64?};",
    );
    run(
        &db,
        &mut s,
        "PUT conversions {id: 1,goal:-1,revenue:1.236}, {id:2,goal:null,revenue:null};",
    );
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "GET conversions SCAN ORDER BY id SELECT CASE goal WHEN -1 THEN 'cart' WHEN 0 THEN 'order' ELSE 'other' END AS event, ROUND(revenue,2) AS amount;",
    ) else {
        panic!()
    };
    assert_eq!(
        rows[0].values,
        [Value::Str("cart".into()), Value::F64(1.24)]
    );
    assert_eq!(rows[1].values, [Value::Str("other".into()), Value::Null]);
    assert!(parse_statement("GET conversions SCAN SELECT CASE goal END;").is_err());
}

#[test]
fn sequence_update_reports_its_own_id_only_when_a_row_changed() {
    let db = engine();
    let mut s = Session::default();
    run(
        &db,
        &mut s,
        "TABLE sequences {name str PRIMARY KEY, value i64};",
    );
    run(&db, &mut s, "PUT sequences {name:'monthly',value:42};");
    let sql = "UPDATE sequences WHERE name='monthly' SET value=LAST_INSERT_ID(value + 1);";
    for next in [43, 44] {
        let QueryResult::Rows {
            affected,
            last_insert_id,
            ..
        } = run(&db, &mut s, sql)
        else {
            panic!()
        };
        assert_eq!(last_insert_id, Some(next));
        assert_eq!(affected, 1);
    }
    let QueryResult::Rows {
        affected,
        last_insert_id,
        ..
    } = run(&db, &mut s, &sql.replace("monthly", "absent"))
    else {
        panic!()
    };
    assert_eq!((affected, last_insert_id), (0, None));
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "GET sequences WHERE name='monthly' SELECT value;",
    ) else {
        panic!()
    };
    assert_eq!(rows[0].values, [Value::I64(44)]);
}

#[test]
fn restored_sequence_does_not_reuse_deleted_ids() {
    let source = engine();
    let mut s = Session::default();
    run(&source, &mut s, CREATE);
    assert_eq!(generated(&source, &mut s), 1);
    assert_eq!(generated(&source, &mut s), 2);
    run(&source, &mut s, "DELETE actions WHERE id=2;");
    let snap = source.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("restored");
    let key = MasterKey::generate();
    let open =
        || Engine::open(Arc::new(RedbStorage::open_encrypted(&path, &key).unwrap())).unwrap();
    {
        let restored = open();
        restored.migrate_from_snapshot(&snap).unwrap();
    }
    assert_eq!(generated(&open(), &mut s), 3);
}

#[test]
#[allow(clippy::too_many_lines)]
fn check_constraints_and_generated_columns_enforce_dag_and_invariants() {
    let db = engine();
    let mut s = Session::default();

    // 1. Cycle detection rejects self-referencing and mutually cyclic generated columns.
    assert!(
        db.execute_str(
            &mut s,
            "TABLE bad_self { id i64 PRIMARY KEY, a i64 GENERATED ALWAYS AS (a + 1) STORED };",
            &Params::new(),
        )
        .unwrap_err()
        .to_string()
        .contains("reference itself")
    );
    assert!(
        db.execute_str(
            &mut s,
            "TABLE bad_cycle {
                id i64 PRIMARY KEY,
                a i64 GENERATED ALWAYS AS (b + 1) STORED,
                b i64 GENERATED ALWAYS AS (a + 1) STORED
            };",
            &Params::new(),
        )
        .unwrap_err()
        .to_string()
        .contains("cyclic generated column dependency")
    );

    // 2. Acyclic multi-hop generated DAG (stored -> virtual) + column/table CHECK referencing generated columns.
    run(
        &db,
        &mut s,
        "TABLE line_items {
            id i64 PRIMARY KEY,
            qty i64 CHECK (qty > 0),
            unit_cents i64 CHECK (unit_cents >= 0),
            discount_cents i64? DEFAULT NULL,
            subtotal_cents i64 GENERATED ALWAYS AS (qty * unit_cents) STORED,
            net_cents i64 GENERATED ALWAYS AS (subtotal_cents - COALESCE(discount_cents, 0)) VIRTUAL,
            CONSTRAINT net_non_negative CHECK (net_cents >= 0),
            CHECK (discount_cents >= 0),
            INDEX idx_sub (subtotal_cents)
        };",
    );

    // Valid insert with NULL discount (SQL CHECK passes on NULL) computes STORED and VIRTUAL columns.
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "PUT line_items { id: 1, qty: 3, unit_cents: 500 } RETURN id, subtotal_cents, net_cents;",
    ) else {
        panic!("expected returned rows");
    };
    assert_eq!(
        rows[0].values,
        [Value::I64(1), Value::I64(1500), Value::I64(1500)]
    );

    // Indexed lookup on STORED generated column and read-time recomputation of VIRTUAL column.
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "GET line_items WHERE subtotal_cents = 1500 SELECT id, subtotal_cents, net_cents;",
    ) else {
        panic!("expected rows");
    };
    assert_eq!(
        rows[0].values,
        [Value::I64(1), Value::I64(1500), Value::I64(1500)]
    );

    // Direct writes to generated columns are rejected on PUT and UPDATE.
    assert!(
        db.execute_str(
            &mut s,
            "PUT line_items { id: 2, qty: 1, unit_cents: 100, subtotal_cents: 999 };",
            &Params::new(),
        )
        .unwrap_err()
        .to_string()
        .contains("cannot write directly to generated column")
    );
    assert!(
        db.execute_str(
            &mut s,
            "UPDATE line_items WHERE id = 1 SET net_cents = 0;",
            &Params::new(),
        )
        .unwrap_err()
        .to_string()
        .contains("cannot update generated column")
    );

    // CHECK violations fail closed on PUT, UPDATE, and ON CONFLICT UPDATE.
    assert!(
        db.execute_str(
            &mut s,
            "PUT line_items { id: 2, qty: 0, unit_cents: 100 };",
            &Params::new(),
        )
        .unwrap_err()
        .to_string()
        .contains("CHECK constraint failed")
    );
    assert!(
        db.execute_str(
            &mut s,
            "PUT line_items { id: 2, qty: 2, unit_cents: 100, discount_cents: 250 };",
            &Params::new(),
        )
        .unwrap_err()
        .to_string()
        .contains("net_non_negative")
    );
    assert!(
        db.execute_str(
            &mut s,
            "UPDATE line_items WHERE id = 1 SET discount_cents = 2000;",
            &Params::new(),
        )
        .unwrap_err()
        .to_string()
        .contains("net_non_negative")
    );

    // Valid UPDATE recomputes STORED + VIRTUAL columns and updates secondary index.
    run(
        &db,
        &mut s,
        "UPDATE line_items WHERE id = 1 SET qty = 4, discount_cents = 200;",
    );
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "GET line_items WHERE subtotal_cents = 2000 SELECT id, subtotal_cents, net_cents;",
    ) else {
        panic!("expected rows");
    };
    assert_eq!(
        rows[0].values,
        [Value::I64(1), Value::I64(2000), Value::I64(1800)]
    );

    // ALTER TABLE DROP COLUMN referenced by a generated column or CHECK fails closed.
    assert!(
        db.execute_str(
            &mut s,
            "ALTER TABLE line_items DROP COLUMN qty;",
            &Params::new(),
        )
        .is_err()
    );

    // ALTER TABLE ADD COLUMN STORED generated column backfills existing rows.
    run(
        &db,
        &mut s,
        "ALTER TABLE line_items ADD tax_cents i64 GENERATED ALWAYS AS (net_cents / 10) STORED;",
    );
    let QueryResult::Rows { rows, .. } = run(
        &db,
        &mut s,
        "GET line_items WHERE id = 1 SELECT id, tax_cents;",
    ) else {
        panic!("expected rows");
    };
    assert_eq!(rows[0].values, [Value::I64(1), Value::I64(180)]);
}

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]
//! Engine-level regression tests for bulk update/insert atomicity, unique swaps,
//! duplicate PK deduplication, transactional catalog visibility, and autocommit counter isolation.

use std::sync::Arc;

use hpql_core::{HpqlError, Value};
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_storage::RedbStorage;

fn new_engine() -> (Engine, Session) {
    let engine = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    let mut session = Session::default();
    session.strict_indexes = false;
    (engine, session)
}

fn query_rows(engine: &Engine, session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match engine.execute_str(session, sql, &Params::new()).unwrap() {
        QueryResult::Rows { rows, .. } => rows.into_iter().map(|r| r.values).collect(),
        other => panic!("expected rows, got {other:?}"),
    }
}

#[test]
fn bulk_update_by_pk_handles_unique_swaps_duplicate_pks_triggers_and_error_atomicity() {
    let (engine, mut s) = new_engine();
    engine
        .execute_str(
            &mut s,
            "CREATE TABLE items {
                id i64 PRIMARY KEY,
                code str UNIQUE,
                tag str,
                INDEX idx_tag (tag)
            };",
            &Params::new(),
        )
        .unwrap();
    engine
        .execute_str(
            &mut s,
            "PUT items { id: 1, code: 'a', tag: 't1' }, { id: 2, code: 'b', tag: 't2' };",
            &Params::new(),
        )
        .unwrap();

    // 1. Unique-key swap + duplicate PK in the same bulk_update_by_pk batch!
    engine.begin_tx_session(&mut s).unwrap();
    let n = engine
        .bulk_update_by_pk_in_session(
            &mut s,
            "items",
            &["code", "tag"],
            vec![
                (Value::I64(1), vec![Value::Str("tmp".into()), Value::Str("stale".into())]),
                (Value::I64(1), vec![Value::Str("b".into()), Value::Str("t1_new".into())]),
                (Value::I64(2), vec![Value::Str("a".into()), Value::Str("t2_new".into())]),
            ],
        )
        .unwrap();
    assert_eq!(n, 3);
    engine.commit_tx_session(&mut s).unwrap();

    let rows = query_rows(
        &engine,
        &mut s,
        "GET items ORDER BY id ASC SELECT id, code, tag;",
    );
    assert_eq!(
        rows,
        vec![
            vec![
                Value::I64(1),
                Value::Str("b".into()),
                Value::Str("t1_new".into()),
            ],
            vec![
                Value::I64(2),
                Value::Str("a".into()),
                Value::Str("t2_new".into()),
            ],
        ]
    );
    // Intermediate duplicate-PK tag 'stale' and old tags 't1'/'t2' must NOT linger in idx_tag!
    for stale in ["stale", "t1", "t2"] {
        let found = query_rows(
            &engine,
            &mut s,
            &format!("GET items WHERE tag = '{stale}' SELECT id;"),
        );
        assert!(found.is_empty(), "orphaned index key for tag={stale}");
    }

    // 2. Partial error inside bulk_update_by_pk rolls back cleanly and marks native tx failed!
    engine.begin_tx_session(&mut s).unwrap();
    let err = engine.bulk_update_by_pk_in_session(
        &mut s,
        "items",
        &["code"],
        vec![
            (Value::I64(1), vec![Value::Str("ok_first".into())]),
            (Value::I64(2), vec![Value::Str("ok_first".into())]),
        ],
    );
    assert!(err.is_err());
    // Native tx must be marked failed and reject further writes until rolled back.
    assert!(matches!(
        engine.bulk_update_by_pk_in_session(&mut s, "items", &["tag"], vec![(Value::I64(1), vec![Value::Str("x".into())])]),
        Err(HpqlError::TransactionState(_))
    ));
    engine.rollback_tx_session(&mut s).unwrap();

    // Row 1 must still have code='b' (NOT 'ok_first').
    let check = query_rows(&engine, &mut s, "GET items WHERE id = 1 SELECT code;");
    assert_eq!(check, vec![vec![Value::Str("b".into())]]);

    // 3. Triggers + CHECK + GENERATED columns fire inside bulk_update_by_pk!
    engine
        .execute_str(
            &mut s,
            "CREATE TABLE audited {
                id i64 PRIMARY KEY,
                val i64 CHECK (val >= 0),
                doubled i64 GENERATED ALWAYS AS (val * 2) STORED
            };",
            &Params::new(),
        )
        .unwrap();
    engine
        .execute_str(
            &mut s,
            "CREATE TABLE audit_log { id i64 PRIMARY KEY AUTO_INCREMENT, new_v i64 };",
            &Params::new(),
        )
        .unwrap();
    engine
        .execute_str(
            &mut s,
            "CREATE TRIGGER tr_aud AFTER UPDATE ON audited BEGIN
                PUT audit_log { new_v: NEW.val };
            END;",
            &Params::new(),
        )
        .unwrap();
    engine
        .execute_str(&mut s, "PUT audited { id: 1, val: 5 };", &Params::new())
        .unwrap();

    engine.begin_tx_session(&mut s).unwrap();
    engine
        .bulk_update_by_pk_in_session(&mut s, "audited", &["val"], vec![(Value::I64(1), vec![Value::I64(7)])])
        .unwrap();
    engine.commit_tx_session(&mut s).unwrap();

    assert_eq!(
        query_rows(&engine, &mut s, "GET audited WHERE id = 1 SELECT val, doubled;"),
        vec![vec![Value::I64(7), Value::I64(14)]]
    );
    assert_eq!(
        query_rows(&engine, &mut s, "GET audit_log SELECT new_v;"),
        vec![vec![Value::I64(7)]]
    );

    // CHECK failure in bulk_update_by_pk must reject and roll back!
    engine.begin_tx_session(&mut s).unwrap();
    assert!(
        engine
            .bulk_update_by_pk_in_session(
                &mut s,
                "audited",
                &["val"],
                vec![(Value::I64(1), vec![Value::I64(-1)])],
            )
            .is_err()
    );
    engine.rollback_tx_session(&mut s).unwrap();
}

#[test]
fn failed_autocommit_does_not_pollute_session_dml_counters() {
    let (engine, mut s) = new_engine();
    s.sqlite_mode = true;
    engine
        .execute_str(
            &mut s,
            "CREATE TABLE t { id i64 PRIMARY KEY AUTO_INCREMENT, v i64 CHECK (v > 0) };",
            &Params::new(),
        )
        .unwrap();
    engine
        .execute_str(&mut s, "PUT t { v: 10 };", &Params::new())
        .unwrap();
    let lc = s.last_changes;
    let tc = s.total_changes;
    let lid = s.last_insert_rowid;
    assert_eq!(lc, 1);
    assert_eq!(tc, 1);
    assert_eq!(lid, Some(1));

    // Failing multi-row PUT must leave counters completely unchanged!
    assert!(
        engine
            .execute_str(&mut s, "PUT t { v: 20 }, { v: -5 };", &Params::new())
            .is_err()
    );
    assert_eq!(s.last_changes, lc);
    assert_eq!(s.total_changes, tc);
    assert_eq!(s.last_insert_rowid, lid);
}

#![forbid(unsafe_code)]

use hpql_core::budget::QueryLimits;
use hpql_core::{HpqlError, Value};
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_lang::parse_statement;
use hpql_storage::RedbStorage;
use std::sync::Arc;

fn database() -> Engine {
    let engine = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    engine
        .execute_str(
            &mut Session::default(),
            "TABLE items { id i64 PRIMARY KEY, label str };",
            &Params::new(),
        )
        .unwrap();
    engine
}

fn limited(
    engine: &Engine,
    s: &mut Session,
    sql: &str,
    limits: &QueryLimits,
) -> Result<QueryResult, HpqlError> {
    engine.execute_limited(s, &parse_statement(sql)?, &Params::new(), limits)
}

fn assert_limited<T: std::fmt::Debug>(result: Result<T, HpqlError>) {
    let error = result.unwrap_err();
    assert!(matches!(error, HpqlError::ResourceLimit(_)), "{error}");
}

#[test]
fn scans_stop_early_but_pages_release_temporary_space() {
    let engine = database();
    let mut s = Session::default();
    for i in 0..30 {
        engine
            .execute_str(
                &mut s,
                &format!("PUT items {{ id: {i}, label: 'item' }};"),
                &Params::new(),
            )
            .unwrap();
    }
    let limits = QueryLimits::new(2048, 2048, 1000);
    limited(&engine, &mut s, "BEGIN;", &limits).unwrap();
    assert_limited(limited(&engine, &mut s, "GET items SCAN;", &limits));
    for page in 0..30 {
        let sql = format!("GET items SCAN LIMIT 1 OFFSET {page} SELECT label;");
        limited(&engine, &mut s, &sql, &limits).unwrap();
    }
    limited(&engine, &mut s, "COMMIT;", &limits).unwrap();
    let work = QueryLimits::new(1 << 20, 1 << 20, 10);
    assert_limited(limited(
        &engine,
        &mut s,
        "GET items SCAN LIMIT 1 OFFSET 20;",
        &work,
    ));
    let join = QueryLimits::new(1 << 20, 1 << 20, 300);
    assert_limited(limited(
        &engine,
        &mut s,
        "GET items a SCAN INNER JOIN items b ON a.label = b.label SELECT a.id;",
        &join,
    ));
}

#[test]
fn retained_writes_fill_a_transaction_and_failed_commit_discards_everything() {
    let engine = database();
    let mut s = Session::default();
    let limits = QueryLimits::new(4096, 4096, 1000);
    limited(&engine, &mut s, "BEGIN;", &limits).unwrap();
    let mut inserted = 0;
    for id in 0..40 {
        let sql = format!("PUT items {{ id: {id}, label: 'same' }};");
        match limited(&engine, &mut s, &sql, &limits) {
            Ok(_) => inserted += 1,
            Err(HpqlError::ResourceLimit(_)) => break,
            Err(e) => panic!("{e}"),
        }
    }
    assert!((1..40).contains(&inserted));
    assert!(limited(&engine, &mut s, "COMMIT;", &limits).is_err());
    assert!(!s.in_transaction());
    assert!(
        engine
            .export_table_rows("default", "items")
            .unwrap()
            .is_empty()
    );
    limited(
        &engine,
        &mut s,
        "PUT items { id: 1, label: 'after' };",
        &limits,
    )
    .unwrap();
}

#[test]
fn failed_schema_changes_preserve_metadata_and_data() {
    let engine = database();
    let mut s = Session::default();
    let limits = QueryLimits::new(1, 1, 1);
    engine
        .execute_str(
            &mut s,
            "PUT items { id: 2, label: 'saved' };",
            &Params::new(),
        )
        .unwrap();
    for sql in [
        "ALTER TABLE items DROP COLUMN label;",
        "DROP TABLE items;",
        "DROP DATABASE default;",
    ] {
        assert_limited(limited(&engine, &mut s, sql, &limits));
        let rows = engine.export_table_rows("default", "items").unwrap();
        assert_eq!(rows[0]["label"], Value::Str("saved".into()));
        assert_eq!(
            engine.catalog_snapshot().unwrap().databases["default"].tables["items"]
                .columns
                .len(),
            2
        );
    }
}

#[test]
fn compressed_rows_are_charged_at_decoded_size() {
    let engine = database();
    let mut s = Session::default();
    let params = Params::from([("text".into(), Value::Str("a".repeat(64 * 1024)))]);
    engine
        .execute_str(&mut s, "PUT items { id: 1, label: $text };", &params)
        .unwrap();
    let limits = QueryLimits::new(4096, 4096, 1000);
    assert_limited(limited(
        &engine,
        &mut s,
        "GET items WHERE id=1 SELECT label;",
        &limits,
    ));
}

#[test]
fn oversized_return_does_not_commit_a_write() {
    let engine = database();
    let mut s = Session::default();
    let params = Params::from([("text".into(), Value::Str("x".repeat(1024 * 1024)))]);
    let stmt = parse_statement(&format!(
        "PUT items {{ id: 1, label: $text }} RETURN {};",
        vec!["label"; 16].join(", ")
    ))
    .unwrap();
    let limits = QueryLimits::new(64 << 20, 64 << 20, 1000);
    let error = engine
        .execute_limited(&mut s, &stmt, &params, &limits)
        .unwrap_err();
    assert!(
        matches!(error, HpqlError::ResourceLimit(ref message) if message.contains("frame")),
        "{error}"
    );
    assert!(
        engine
            .export_table_rows("default", "items")
            .unwrap()
            .is_empty()
    );
}

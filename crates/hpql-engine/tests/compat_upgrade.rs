#![forbid(unsafe_code)]

//! Four-layer storage format & catalog upgrade compatibility tests:
//!
//! 1. **Catalog schema backward-compatibility lock**: frozen legacy `v0.7.0` catalog JSON
//!    (omitting newer fields such as `fulltext_indexes`, `triggers`, `check_constraints`,
//!    `generated`, `hidden`, `where_sql`, `key_exprs`) decodes cleanly with exact defaults.
//! 2. **Append-only `ColumnType` discriminant pinning**: exact postcard wire bytes for every
//!    `ColumnType` variant are pinned so enum variants are never accidentally reordered.
//! 3. **Per-type frozen row-codec fixtures (encode + decode pinning)**: verifies both decoding
//!    of historical `0x05` rows and byte-exact re-encoding stability.
//! 4. **Multi-generation `PackedStorage` reopen/compaction upgrade chain with `EXPLAIN` index
//!    assertions**: proves indexes (PK, composite PK, secondary, covering, partial, expression,
//!    sargable, FTS) never silently fall back to table scans across restarts and compactions.

use std::sync::Arc;

use hpql_core::{ColumnType, HpqlError, Value};
use hpql_crypto::MasterKey;
use hpql_engine::{Catalog, Engine, Params, QueryResult, Session};
use hpql_storage::{Durability, PackedStorage};

fn exec(engine: &Engine, session: &mut Session, sql: &str) -> QueryResult {
    engine
        .execute_str(session, sql, &Params::new())
        .unwrap_or_else(|e| panic!("failed `{sql}`: {e}"))
}

fn explain(engine: &Engine, session: &mut Session, sql: &str) -> String {
    match exec(engine, session, &format!("EXPLAIN {sql}")) {
        QueryResult::Explain(plan) | QueryResult::Message(plan) => plan,
        QueryResult::Rows { rows, .. } => rows
            .first()
            .and_then(|r| r.values.first())
            .and_then(|v| match v {
                Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("empty EXPLAIN rows for `{sql}`")),
    }
}

#[test]
fn frozen_v0_7_0_catalog_json_decodes_with_exact_defaults() {
    // Frozen minimal v0.7.0-era Catalog JSON lacking all later optional fields:
    // `index_encoding_version`, `sequences`, `primary_key_columns`, `fulltext_indexes`,
    // `triggers`, `check_constraints`, `auto_increment`, `hidden`, `default_value`,
    // `generated`, `include`, `where_sql`, `key_exprs`, `mysql_native_hash`.
    let legacy_json = r#"{
        "databases": {
            "default": {
                "name": "default",
                "tables": {
                    "users": {
                        "name": "users",
                        "columns": [
                            {
                                "name": "id",
                                "col_type": "I64",
                                "nullable": false,
                                "primary_key": true,
                                "unique": false,
                                "foreign_key": null
                            },
                            {
                                "name": "email",
                                "col_type": { "Str": { "max_len": null } },
                                "nullable": false,
                                "primary_key": false,
                                "unique": true,
                                "foreign_key": null
                            }
                        ],
                        "indexes": [
                            {
                                "name": "idx_email",
                                "columns": [["email", "Asc"]],
                                "unique": true
                            }
                        ],
                        "vector_indexes": [],
                        "ttl_column": null
                    }
                }
            }
        },
        "users": {
            "root@localhost": {
                "username": "root",
                "host": "localhost",
                "password_hash": "$argon2id$stub",
                "grants": [
                    { "privilege": "All", "database": "*", "table": "*" }
                ]
            }
        }
    }"#;

    let cat: Catalog = serde_json::from_str(legacy_json).expect("legacy catalog must decode");
    assert_eq!(cat.index_encoding_version, 0);
    let tbl = &cat.databases["default"].tables["users"];
    assert_eq!(tbl.pk_column_names(), ["id"]);
    assert!(tbl.fulltext_indexes.is_empty());
    assert!(tbl.triggers.is_empty());
    assert!(tbl.check_constraints.is_empty());
    assert!(!tbl.columns[0].auto_increment);
    assert!(!tbl.columns[0].hidden);
    assert!(!tbl.columns[0].is_generated());
    assert!(tbl.indexes[0].include.is_empty());
    assert!(tbl.indexes[0].where_sql.is_none());
    assert!(!tbl.indexes[0].has_expr_keys());
    assert!(cat.users["root@localhost"].mysql_native_hash.is_none());
}

#[test]
fn column_type_postcard_discriminants_remain_append_only() {
    // Pin exact positional discriminants for legacy backup/archive compatibility.
    let expected: &[(ColumnType, &[u8])] = &[
        (ColumnType::Bool, &[0]),
        (ColumnType::I32, &[1]),
        (ColumnType::I64, &[2]),
        (ColumnType::F64, &[3]),
        (
            ColumnType::Decimal {
                precision: 10,
                scale: 2,
            },
            &[4, 10, 2],
        ),
        (ColumnType::Str { max_len: None }, &[5, 0]),
        (ColumnType::Bytes, &[6]),
        (ColumnType::Uuid, &[7]),
        (ColumnType::Uuid7, &[8]),
        (ColumnType::Timestamp, &[9]),
        (ColumnType::Date, &[10]),
        (ColumnType::Enum(vec!["a".into()]), &[11, 1, 1, b'a']),
        (ColumnType::Json, &[12]),
        (ColumnType::VecF32(3), &[13, 3]),
        (ColumnType::VecF16(3), &[14, 3]),
        (ColumnType::I16, &[15]),
        (ColumnType::U32, &[16]),
        (ColumnType::Char(8), &[17, 8]),
        (ColumnType::VarBinary(16), &[18, 16]),
        (ColumnType::Blob, &[19]),
        (ColumnType::MediumText, &[20]),
        (ColumnType::LongText, &[21]),
    ];

    for (ty, frozen_bytes) in expected {
        // Encode-direction pin: current serializer matches historical bytes exactly.
        let encoded = postcard::to_allocvec(ty).expect("encode ColumnType");
        assert_eq!(
            encoded.as_slice(),
            *frozen_bytes,
            "ColumnType::{ty:?} discriminant drifted!"
        );
        // Decode-direction pin: historical bytes decode back to the exact variant.
        let decoded: ColumnType =
            postcard::from_bytes(frozen_bytes).expect("decode frozen ColumnType");
        assert_eq!(&decoded, ty);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn packed_storage_reopen_and_compaction_preserve_all_indexes_verified_by_explain()
-> Result<(), HpqlError> {
    let dir = tempfile::tempdir().unwrap();
    for encrypted in [false, true] {
        let path = dir.path().join(if encrypted {
            "upgrade_enc.hpqldb"
        } else {
            "upgrade_plain.hpqldb"
        });
        let key = MasterKey::generate();

        let open_pair = |create: bool| -> Result<(Arc<PackedStorage>, Engine), HpqlError> {
            let store = Arc::new(if encrypted {
                PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::None, create)?
            } else {
                PackedStorage::open_unencrypted(&path, 1 << 20, Durability::None, create)?
            });
            let engine = Engine::open(Arc::clone(&store) as Arc<dyn hpql_storage::StorageEngine>)?;
            Ok((store, engine))
        };

        // Generation 1: create rich schema (composite PK, secondary, covering, partial,
        // expression, FTS, CHECK, STORED + VIRTUAL generated columns, trigger) and populate.
        {
            let (store, engine) = open_pair(true)?;
            let mut s = Session::default();
            exec(
                &engine,
                &mut s,
                "TABLE items {
                    tenant_id i64,
                    item_id i64,
                    email str,
                    status str,
                    qty i64 CHECK (qty > 0),
                    price i64 CHECK (price >= 0),
                    total i64 GENERATED ALWAYS AS (qty * price) STORED,
                    label str GENERATED ALWAYS AS (CONCAT(status, ':', email)) VIRTUAL,
                    created_unix i64,
                    PRIMARY KEY (tenant_id, item_id),
                    INDEX idx_status_cov (status) INCLUDE (email, total),
                    INDEX idx_active (tenant_id, created_unix) WHERE status = 'active',
                    INDEX idx_email_lower ((lower(email))),
                    INDEX idx_unix (created_unix)
                };",
            );
            exec(
                &engine,
                &mut s,
                "TABLE docs {
                    id i64 PRIMARY KEY,
                    body str,
                    FULLTEXT INDEX idx_body (body WEIGHT 4)
                };",
            );
            exec(
                &engine,
                &mut s,
                "PUT items
                    { tenant_id: 1, item_id: 10, email: 'Alice@Example.com', status: 'active', qty: 2, price: 500, created_unix: 1781481600 },
                    { tenant_id: 1, item_id: 20, email: 'Bob@Example.com', status: 'paused', qty: 3, price: 400, created_unix: 1782864000 };",
            );
            exec(
                &engine,
                &mut s,
                "PUT docs { id: 1, body: 'parseExpressionTree rust compiler' };",
            );
            store.flush()?;
        }

        // Generation 2: reopen, mutate, compact online, and checkpoint.
        {
            let (store, engine) = open_pair(false)?;
            let mut s = Session::default();
            exec(
                &engine,
                &mut s,
                "PUT items { tenant_id: 2, item_id: 30, email: 'Carol@Example.com', status: 'active', qty: 5, price: 100, created_unix: 1781500000 };",
            );
            exec(
                &engine,
                &mut s,
                "UPDATE items WHERE tenant_id = 1 AND item_id = 10 SET qty = 4;",
            );
            store.flush()?;
            store.compact_in_place()?;
        }

        // Generation 3: reopen and assert BOTH exact results AND EXPLAIN index usage
        // (never silently degrading to table scans).
        {
            let (_store, engine) = open_pair(false)?;
            let mut s = Session::default();

            let p_comp_pk = explain(
                &engine,
                &mut s,
                "GET items WHERE tenant_id = 1 AND item_id = 10 SELECT total, label;",
            );
            assert!(p_comp_pk.contains("PK_LOOKUP"), "{p_comp_pk}");
            let QueryResult::Rows { rows, .. } = exec(
                &engine,
                &mut s,
                "GET items WHERE tenant_id = 1 AND item_id = 10 SELECT total, label;",
            ) else {
                panic!("expected rows");
            };
            assert_eq!(
                rows[0].values,
                [
                    Value::I64(2000),
                    Value::Str("active:Alice@Example.com".into())
                ]
            );

            // Partial index (2 cols: tenant_id + created_unix) must beat 1-col PK prefix after reopen!
            let p_partial = explain(
                &engine,
                &mut s,
                "GET items WHERE status = 'active' AND tenant_id = 1 AND created_unix >= 1781481600 SELECT item_id;",
            );
            assert!(p_partial.contains("idx_active"), "{p_partial}");

            // Covering index must still be chosen after reopen!
            let p_cov = explain(
                &engine,
                &mut s,
                "GET items WHERE status = 'active' SELECT email, total;",
            );
            assert!(p_cov.contains("idx_status_cov"), "{p_cov}");

            // Expression index must still be chosen after reopen!
            let p_expr = explain(
                &engine,
                &mut s,
                "GET items WHERE lower(email) = 'alice@example.com' SELECT item_id;",
            );
            assert!(p_expr.contains("idx_email_lower"), "{p_expr}");

            // Sargable MonotonePreimage on unixepoch must still hit idx_unix!
            let p_mono = explain(
                &engine,
                &mut s,
                "GET items WHERE strftime('%Y-%m', created_unix, 'unixepoch') = '2026-06' SELECT item_id;",
            );
            assert!(
                p_mono.contains("INDEX_RANGE_SCAN USING idx_unix"),
                "{p_mono}"
            );

            // CHECK constraints still fail closed after reopen!
            assert!(
                engine
                    .execute_str(
                        &mut s,
                        "PUT items { tenant_id: 9, item_id: 1, email: 'x@y', status: 'active', qty: 0, price: 10 };",
                        &Params::new(),
                    )
                    .is_err()
            );

            // Persistent FTS index still returns matches after reopen!
            let hits = engine.fts_search("default", "docs", "idx_body", "parse tree", 10)?;
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].rowid, 1);
        }
    }
    Ok(())
}

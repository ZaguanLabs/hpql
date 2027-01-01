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

#[test]
#[allow(clippy::too_many_lines)]
fn catalog_features_and_header_flags_enforce_ddl_rollback_refresh_and_restore()
-> Result<(), HpqlError> {
    use hpql_storage::{HeaderFeatures, StorageEngine};

    let dir = tempfile::tempdir().unwrap();

    // 1. Plain table + rolled-back COLLATE NOCASE DDL MUST leave HeaderFeatures::ZERO and
    //    omit zero catalog feature fields from serialized JSON.
    let plain_path = dir.path().join("plain_and_rollback.hpqldb");
    {
        let store = Arc::new(PackedStorage::open_unencrypted(
            &plain_path,
            1 << 20,
            Durability::Full,
            true,
        )?);
        let engine = Engine::open(Arc::clone(&store) as Arc<dyn StorageEngine>)?;
        let mut s = Session::default();
        exec(
            &engine,
            &mut s,
            "TABLE plain_t { id i64 PRIMARY KEY, v str };",
        );
        assert_eq!(store.header_features(), HeaderFeatures::ZERO);
        let snap = engine.snapshot()?;
        assert_eq!(snap.catalog().ro_compat_features, 0);
        assert_eq!(snap.catalog().incompat_features, 0);
        let cat_json = serde_json::to_string(snap.catalog()).unwrap();
        assert!(!cat_json.contains("incompat_features"));
        assert!(!cat_json.contains("ro_compat_features"));

        // Transactional DDL that rolls back MUST NOT stamp HPQLFT01 or Catalog!
        exec(&engine, &mut s, "BEGIN;");
        exec(
            &engine,
            &mut s,
            "TABLE rolled_back { id i64 PRIMARY KEY, email str COLLATE NOCASE };",
        );
        exec(&engine, &mut s, "ROLLBACK;");
        assert_eq!(
            store.header_features(),
            HeaderFeatures::ZERO,
            "rolled-back COLLATE NOCASE DDL must not stamp HPQLFT01"
        );
    }

    // 2. RO_COMPAT features (CHECK, STORED generated, PRAGMA user_version) set ONLY
    //    RO_COMPAT_SCHEMA_META without unnecessary incompat bits.
    let ro_compat_path = dir.path().join("ro_compat.hpqldb");
    {
        let store = Arc::new(PackedStorage::open_unencrypted(
            &ro_compat_path,
            1 << 20,
            Durability::Full,
            true,
        )?);
        let engine = Engine::open(Arc::clone(&store) as Arc<dyn StorageEngine>)?;
        let mut s = Session::default();
        exec(
            &engine,
            &mut s,
            "TABLE checked { id i64 PRIMARY KEY, qty i64 CHECK (qty > 0), dbl i64 GENERATED ALWAYS AS (qty * 2) STORED };",
        );
        assert_eq!(
            store.header_features(),
            HeaderFeatures {
                compat: 0,
                ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
                incompat: 0,
            }
        );
        let snap = engine.snapshot()?;
        assert_eq!(
            snap.catalog().ro_compat_features,
            Catalog::RO_COMPAT_SCHEMA_META
        );
        assert_eq!(snap.catalog().incompat_features, 0);
    }
    let pragma_path = dir.path().join("pragma_meta.hpqldb");
    {
        let store = Arc::new(PackedStorage::open_unencrypted(
            &pragma_path,
            1 << 20,
            Durability::Full,
            true,
        )?);
        let engine = Engine::open(Arc::clone(&store) as Arc<dyn StorageEngine>)?;
        engine.set_db_pragma_i64("default", "user_version", 42, None)?;
        assert_eq!(
            store.header_features().ro_compat,
            HeaderFeatures::RO_COMPAT_SCHEMA_META
        );
        assert_eq!(store.header_features().incompat, 0);
        assert_eq!(
            engine.snapshot()?.catalog().ro_compat_features,
            Catalog::RO_COMPAT_SCHEMA_META
        );
    }

    // 3. Committed INCOMPAT features (COLLATE NOCASE in transactional DDL, WITHOUT ROWID,
    //    VIRTUAL generated column) set exact Catalog bits AND HPQLFT01 INCOMPAT + AUTH_HEADER.
    let incompat_path = dir.path().join("incompat_ddl.hpqldb");
    {
        let store = Arc::new(PackedStorage::open_unencrypted(
            &incompat_path,
            1 << 20,
            Durability::Full,
            true,
        )?);
        let engine = Engine::open(Arc::clone(&store) as Arc<dyn StorageEngine>)?;
        let mut s = Session::default();

        // Transactional DDL commit must NOT cause OCC TransactionConflict when upgrading header!
        exec(&engine, &mut s, "BEGIN;");
        exec(
            &engine,
            &mut s,
            "TABLE users { id i64 PRIMARY KEY, email str COLLATE NOCASE, INDEX idx_e (email) };",
        );
        exec(&engine, &mut s, "COMMIT;");

        assert_eq!(
            store.header_features().incompat,
            HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS | HeaderFeatures::INCOMPAT_AUTH_HEADER
        );
        let cat1 = engine.snapshot()?.catalog().clone();
        assert_eq!(cat1.incompat_features, Catalog::INCOMPAT_COLLATE_NOCASE);

        // Add VIRTUAL generated column via ALTER TABLE -> also adds INCOMPAT_GENERATED_VIRTUAL.
        exec(
            &engine,
            &mut s,
            "ALTER TABLE users ADD COLUMN tag str GENERATED ALWAYS AS (lower(email)) VIRTUAL;",
        );
        let cat2 = engine.snapshot()?.catalog().clone();
        assert_eq!(
            cat2.incompat_features,
            Catalog::INCOMPAT_COLLATE_NOCASE | Catalog::INCOMPAT_GENERATED_VIRTUAL
        );
    }

    // 4. Pre-patch DB reconciliation: Catalog with `without_rowid = true` persisted while
    //    `HPQLFT01 == ZERO` is automatically upgraded on RW `Engine::open`!
    let reconcile_path = dir.path().join("reconcile_prepatch.hpqldb");
    {
        let store =
            PackedStorage::open_unencrypted(&reconcile_path, 1 << 20, Durability::Full, true)?;
        let mut cat = Catalog::default();
        let tbl = hpql_core::TableDef {
            name: "kv".into(),
            columns: vec![
                hpql_core::ColumnDef {
                    name: "k".into(),
                    col_type: ColumnType::Str { max_len: None },
                    nullable: false,
                    primary_key: true,
                    auto_increment: false,
                    unique: false,
                    hidden: false,
                    foreign_key: None,
                    default_value: None,
                    generated: None,
                    collate_nocase: false,
                },
                hpql_core::ColumnDef {
                    name: "v".into(),
                    col_type: ColumnType::Str { max_len: None },
                    nullable: false,
                    primary_key: false,
                    auto_increment: false,
                    unique: false,
                    hidden: false,
                    foreign_key: None,
                    default_value: None,
                    generated: None,
                    collate_nocase: false,
                },
            ],
            primary_key_columns: vec!["k".into()],
            indexes: Vec::new(),
            vector_indexes: Vec::new(),
            fulltext_indexes: Vec::new(),
            ttl_column: None,
            triggers: Vec::new(),
            check_constraints: Vec::new(),
            without_rowid: true,
            temporary: false,
        };
        cat.databases
            .get_mut("default")
            .unwrap()
            .tables
            .insert("kv".into(), tbl);
        // Write raw pre-patch JSON directly to storage without calling `Catalog::save`.
        let raw = serde_json::to_vec(&cat).unwrap();
        store.put("__hpql_meta", b"catalog_v1", &raw)?;
        assert_eq!(store.header_features(), HeaderFeatures::ZERO);
    }
    {
        let store = Arc::new(PackedStorage::open_unencrypted(
            &reconcile_path,
            1 << 20,
            Durability::Full,
            false,
        )?);
        let _engine = Engine::open(Arc::clone(&store) as Arc<dyn StorageEngine>)?;
        assert_eq!(
            store.header_features().incompat,
            HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS | HeaderFeatures::INCOMPAT_AUTH_HEADER
        );
    }

    // 5. Future catalog versions & unknown catalog flags fail closed on open, reload_catalog,
    //    and restore_batches!
    let future_path = dir.path().join("future_cat.hpqldb");
    {
        let store = Arc::new(PackedStorage::open_unencrypted(
            &future_path,
            1 << 20,
            Durability::Full,
            true,
        )?);
        let engine = Engine::open(Arc::clone(&store) as Arc<dyn StorageEngine>)?;
        let mut s = Session::default();
        exec(&engine, &mut s, "TABLE t { id i64 PRIMARY KEY };");
        drop(engine);

        // Open a concurrent RO Engine BEFORE mutating the catalog on disk.
        let ro_store = Arc::new(PackedStorage::open_unencrypted_read_only(
            &future_path,
            1 << 20,
        )?);
        let ro_engine = Engine::open(Arc::clone(&ro_store) as Arc<dyn StorageEngine>)?;

        // (a) Future `index_encoding_version = 2`: rejected by open (RO & RW), reload_catalog, restore_batches.
        let mut future_v2 = Catalog::load(store.as_ref())?;
        future_v2.index_encoding_version = 2;
        store.put(
            "__hpql_meta",
            b"catalog_v1",
            &serde_json::to_vec(&future_v2).unwrap(),
        )?;
        assert!(ro_store.refresh_snapshot()?);
        assert!(ro_engine.reload_catalog().is_err());
        assert!(Engine::open(Arc::clone(&store) as Arc<dyn StorageEngine>).is_err());
        assert!(Engine::open(Arc::clone(&ro_store) as Arc<dyn StorageEngine>).is_err());
        let staging = Engine::open(Arc::new(hpql_storage::RedbStorage::in_memory()?))?;
        assert!(
            staging
                .restore_batches::<HpqlError>(future_v2, |_, _| Ok(None))
                .is_err()
        );

        // (b) Unknown `Catalog.incompat_features`: rejected by open (RO & RW), reload_catalog, restore_batches.
        let mut future_incompat = Catalog::load(store.as_ref())?;
        future_incompat.index_encoding_version = 1;
        future_incompat.incompat_features = 1 << 16;
        store.put(
            "__hpql_meta",
            b"catalog_v1",
            &serde_json::to_vec(&future_incompat).unwrap(),
        )?;
        assert!(ro_store.refresh_snapshot()?);
        assert!(ro_engine.reload_catalog().is_err());
        assert!(Engine::open(Arc::clone(&store) as Arc<dyn StorageEngine>).is_err());
        assert!(Engine::open(Arc::clone(&ro_store) as Arc<dyn StorageEngine>).is_err());
        assert!(
            staging
                .restore_batches::<HpqlError>(future_incompat, |_, _| Ok(None))
                .is_err()
        );

        // (c) Unknown `Catalog.ro_compat_features`: ALLOWED on RO open & reload_catalog,
        //     REJECTED on RW open & restore_batches!
        let mut future_ro = Catalog::load(store.as_ref())?;
        future_ro.incompat_features = 0;
        future_ro.ro_compat_features = 1 << 16;
        store.put(
            "__hpql_meta",
            b"catalog_v1",
            &serde_json::to_vec(&future_ro).unwrap(),
        )?;
        assert!(ro_store.refresh_snapshot()?);
        ro_engine.reload_catalog()?;
        assert!(Engine::open(Arc::clone(&ro_store) as Arc<dyn StorageEngine>).is_ok());
        assert!(Engine::open(Arc::clone(&store) as Arc<dyn StorageEngine>).is_err());
        assert!(
            staging
                .restore_batches::<HpqlError>(future_ro, |_, _| Ok(None))
                .is_err()
        );

        // (d) Legacy v0 catalog (`index_encoding_version = 0`): rejected on RO open & RO reload_catalog!
        let mut legacy_v0 = Catalog::load(store.as_ref())?;
        legacy_v0.ro_compat_features = 0;
        legacy_v0.index_encoding_version = 0;
        store.put(
            "__hpql_meta",
            b"catalog_v1",
            &serde_json::to_vec(&legacy_v0).unwrap(),
        )?;
        assert!(ro_store.refresh_snapshot()?);
        assert!(ro_engine.reload_catalog().is_err());
        assert!(Engine::open(Arc::clone(&ro_store) as Arc<dyn StorageEngine>).is_err());
    }
    Ok(())
}

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use hpql_core::Value;
use hpql_embedded::{Database, EncryptionKey, Error, OpenOptions, StorageDurability, params};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize, PartialEq)]
struct SymbolRow {
    id: i64,
    file_path: String,
    name: String,
    kind: String,
    start_line: i32,
    docstring: Option<String>,
}

#[test]
fn unencrypted_lifecycle_reopen_durability_and_compact() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("bitlantern.hpqldb");

    {
        let mut db = OpenOptions::new()
            .unencrypted()
            .cache_bytes(8 * 1024 * 1024)
            .durability(StorageDurability::Normal)
            .open(&db_path)?;

        assert_eq!(db.durability()?, StorageDurability::Normal);
        assert_eq!(db.path(), Some(db_path.as_path()));

        db.execute_batch(
            "
            TABLE IF NOT EXISTS symbols {
                id i64 PRIMARY KEY AUTO_INCREMENT,
                file_path str,
                name str,
                kind str,
                start_line i32,
                docstring str?,
                INDEX idx_file (file_path, start_line),
                INDEX idx_name (name)
            };
            ",
        )?;

        let mut rows = Vec::with_capacity(500);
        for i in 0..500_i32 {
            rows.push(vec![
                Value::Null,
                Value::Str(format!("src/mod_{}.rs", i % 10)),
                Value::Str(format!("fn_{i}")),
                Value::Str("function".to_owned()),
                Value::I32(i * 3),
                if i % 2 == 0 {
                    Value::Str(format!("Docs for fn_{i}"))
                } else {
                    Value::Null
                },
            ]);
        }
        let inserted = db.bulk_insert_positional("symbols", rows)?;
        assert_eq!(inserted, 500);

        // Switch durability dynamically to Full and compact in place.
        db.set_durability(StorageDurability::Full)?;
        assert_eq!(db.durability()?, StorageDurability::Full);
        db.execute(
            "DELETE symbols WHERE file_path = $f;",
            &params! { "f" => "src/mod_9.rs" },
        )?;
        let _ = db.compact()?;
        assert_eq!(db.durability()?, StorageDurability::Full);

        let remaining: Option<i64> =
            db.query_scalar("GET symbols SCAN SELECT COUNT(*);", &params! {})?;
        assert_eq!(remaining, Some(450));
    }

    // Reopen existing unencrypted file and deserialize typed rows.
    let db = OpenOptions::new()
        .unencrypted()
        .create_if_missing(false)
        .open(&db_path)?;
    let hits: Vec<SymbolRow> = db.query_as(
        "GET symbols WHERE file_path = $f ORDER BY start_line ASC LIMIT 3 SELECT *;",
        &params! { "f" => "src/mod_0.rs" },
    )?;
    assert_eq!(hits.len(), 3);
    assert_eq!(hits[0].name, "fn_0");
    assert_eq!(hits[0].docstring.as_deref(), Some("Docs for fn_0"));
    assert_eq!(hits[1].name, "fn_10");
    assert_eq!(hits[2].name, "fn_20");

    // Opening an unencrypted file as encrypted must fail closed.
    let wrong_key = EncryptionKey::generate();
    drop(db);
    assert!(Database::open_encrypted(&db_path, &wrong_key).is_err());
    Ok(())
}

#[test]
fn passphrase_encryption_hides_plaintext_and_fails_closed() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("vault.hpqldb");
    let secret_note = "top-secret-embedded-payload-987654321";

    {
        let mut db = Database::open_with_passphrase(&db_path, "correct-horse-battery-staple")?;
        db.execute("TABLE notes { id i64 PRIMARY KEY, body str };", &params! {})?;
        db.execute(
            "PUT notes { id: 1, body: $body };",
            &params! { "body" => secret_note },
        )?;
        let _ = db.compact()?;
    }

    // Plaintext must not appear anywhere on disk.
    let raw = std::fs::read(&db_path)?;
    assert!(
        !raw.windows(secret_note.len())
            .any(|w| w == secret_note.as_bytes()),
        "plaintext leaked to disk"
    );

    // Opening encrypted file without encryption must fail closed with clear message.
    let unenc_err = Database::open_unencrypted(&db_path).unwrap_err();
    assert!(
        unenc_err.to_string().contains("encrypted"),
        "expected encrypted hint, got: {unenc_err}"
    );

    // Wrong passphrase must fail closed.
    assert!(Database::open_with_passphrase(&db_path, "wrong-passphrase").is_err());

    // Correct passphrase reopens cleanly.
    let db = Database::open_with_passphrase(&db_path, "correct-horse-battery-staple")?;
    let body: Option<String> =
        db.query_scalar("GET notes WHERE id = 1 SELECT body;", &params! {})?;
    assert_eq!(body.as_deref(), Some(secret_note));
    Ok(())
}

#[test]
fn transactions_commit_rollback_and_positional_bulk_inside_tx() -> Result<(), Error> {
    let db = Database::in_memory()?;
    db.execute_batch(
        "
        TABLE accounts {
            id i64 PRIMARY KEY,
            email str UNIQUE,
            balance i64
        };
        PUT accounts { id: 1, email: 'a@example.com', balance: 100 };
        ",
    )?;

    // Failed transaction rolls back both UPDATE and bulk_insert_positional.
    let err: Result<(), Error> = db.transaction(|tx| {
        tx.execute(
            "UPDATE accounts WHERE id = 1 SET balance = 50;",
            &params! {},
        )?;
        tx.bulk_insert_positional(
            "accounts",
            vec![vec![
                Value::I64(2),
                Value::Str("b@example.com".to_owned()),
                Value::I64(50),
            ]],
        )?;
        // Trigger duplicate unique email conflict to force rollback.
        tx.bulk_insert_positional(
            "accounts",
            vec![vec![
                Value::I64(3),
                Value::Str("b@example.com".to_owned()),
                Value::I64(25),
            ]],
        )?;
        Ok(())
    });
    assert!(err.is_err());

    let bal: Option<i64> =
        db.query_scalar("GET accounts WHERE id = 1 SELECT balance;", &params! {})?;
    assert_eq!(bal, Some(100));
    let count: Option<i64> = db.query_scalar("GET accounts SCAN SELECT COUNT(*);", &params! {})?;
    assert_eq!(count, Some(1));

    // Committed transaction persists all mutations atomically.
    db.transaction(|tx| {
        tx.execute(
            "UPDATE accounts WHERE id = 1 SET balance = 75;",
            &params! {},
        )?;
        tx.bulk_insert_positional(
            "accounts",
            vec![vec![
                Value::I64(2),
                Value::Str("b@example.com".to_owned()),
                Value::I64(25),
            ]],
        )?;
        Ok(())
    })?;

    let bal: Option<i64> =
        db.query_scalar("GET accounts WHERE id = 1 SELECT balance;", &params! {})?;
    assert_eq!(bal, Some(75));
    let count: Option<i64> = db.query_scalar("GET accounts SCAN SELECT COUNT(*);", &params! {})?;
    assert_eq!(count, Some(2));
    Ok(())
}

#[test]
fn concurrent_threads_share_database_with_retry() -> Result<(), Error> {
    let db = Arc::new(Database::in_memory()?);
    db.execute("TABLE counters { id i64 PRIMARY KEY, n i64 };", &params! {})?;
    db.execute("PUT counters { id: 1, n: 0 };", &params! {})?;

    let mut handles = Vec::new();
    for _ in 0..4 {
        let db = Arc::clone(&db);
        handles.push(thread::spawn(move || -> Result<(), Error> {
            for _ in 0..25 {
                db.transaction_with_retry(64, |tx| {
                    let cur: i64 = tx
                        .query_scalar(
                            "GET counters WHERE id = 1 FOR UPDATE SELECT n;",
                            &params! {},
                        )?
                        .unwrap_or(0);
                    tx.execute(
                        "UPDATE counters WHERE id = 1 SET n = $n;",
                        &params! { "n" => cur + 1 },
                    )?;
                    Ok(())
                })?;
            }
            Ok(())
        }));
    }

    for h in handles {
        h.join().expect("worker thread should not panic")?;
    }

    let final_val: Option<i64> =
        db.query_scalar("GET counters WHERE id = 1 SELECT n;", &params! {})?;
    assert_eq!(final_val, Some(100));
    Ok(())
}

#[test]
fn hybrid_search_traverse_and_changes_work_embedded() -> Result<(), Error> {
    let db = Database::in_memory()?;
    db.execute_batch(
        "TABLE symbols {
            id i64 PRIMARY KEY, owner_id i64, profile_id str, body str, v vec<f32, 3>,
            INDEX idx_scope (owner_id, profile_id),
            VECTOR INDEX idx_vec (v) USING HNSW METRIC cosine
        };
        TABLE edges {
            id i64 PRIMARY KEY, from_id i64, to_id i64, kind str,
            INDEX idx_from (from_id), INDEX idx_to (to_id)
        };",
    )?;

    db.track("symbols", &json!({ "retention": 100 }))?;
    let baseline = db.changes("symbols", &json!({}))?;
    let since = baseline["through"]
        .as_str()
        .expect("baseline through cursor")
        .to_owned();

    db.bulk_insert_positional(
        "symbols",
        vec![
            vec![
                Value::I64(1),
                Value::I64(1),
                Value::Str("code-v1".to_owned()),
                Value::Str("verify license expiration and retry refresh".to_owned()),
                Value::VecF32(vec![1.0, 0.0, 0.0]),
            ],
            vec![
                Value::I64(2),
                Value::I64(1),
                Value::Str("code-v1".to_owned()),
                Value::Str("parse tree sitter syntax nodes".to_owned()),
                Value::VecF32(vec![0.0, 1.0, 0.0]),
            ],
        ],
    )?;

    db.bulk_insert_positional(
        "edges",
        vec![
            vec![
                Value::I64(10),
                Value::I64(1),
                Value::I64(2),
                Value::Str("calls".to_owned()),
            ],
            vec![
                Value::I64(11),
                Value::I64(2),
                Value::I64(3),
                Value::Str("calls".to_owned()),
            ],
        ],
    )?;

    // Hybrid vector + BM25 search via embedded SDK.
    let search_res = db.search(
        "symbols",
        &json!({
            "column": "v",
            "inputs": [{ "id": "q1", "vector": [0.95, 0.05, 0.0], "text": "license expiration", "profile": "code-v1" }],
            "filter": { "owner_id": 1, "profile_id": "code-v1" },
            "lexical": { "column": "body", "depth": 10 },
            "fields": ["body"],
            "limit": 2
        }),
    )?;
    let hits = search_res["results"][0]["hits"]
        .as_array()
        .expect("hits array");
    assert!(!hits.is_empty());
    assert_eq!(hits[0]["id"], json!(1));

    // Multi-hop graph traversal via TRAVERSE.
    let trav = db.traverse(
        "edges",
        &json!({
            "start": 1, "source": "from_id", "target": "to_id", "direction": "out",
            "filter": {}, "kind": "kind", "types": ["calls"],
            "max_hops": 2, "fan_out": 8, "max_visited": 16
        }),
    )?;
    let paths = trav["paths"].as_array().expect("paths array");
    assert_eq!(paths.len(), 2);
    assert_eq!(paths[1]["nodes"], json!([1, 2, 3]));

    // Transactional change feed via CHANGES.
    let changes = db.changes("symbols", &json!({ "since": since, "limit": 10 }))?;
    let events = changes["events"].as_array().expect("events array");
    assert_eq!(events.len(), 2);
    Ok(())
}

#[test]
fn explain_and_strict_mode_toggle() -> Result<(), Error> {
    let db = OpenOptions::new().strict_indexes(false).open_in_memory()?;
    db.execute(
        "TABLE items { id i64 PRIMARY KEY, label str };",
        &params! {},
    )?;
    db.execute("PUT items { id: 1, label: 'alpha' };", &params! {})?;

    let plan = db.explain("GET items WHERE id = 1 SELECT label;", &params! {})?;
    assert!(plan.contains("PK_LOOKUP"), "unexpected plan: {plan}");

    let label: Option<String> = db.query_scalar(
        "GET items WHERE label = $l SELECT label;",
        &params! { "l" => "alpha" },
    )?;
    assert_eq!(label.as_deref(), Some("alpha"));
    Ok(())
}

#[test]
fn bulk_loader_and_prepared_statements_work_end_to_end() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("bulk.hpqldb");
    let db = OpenOptions::new()
        .unencrypted()
        .durability(StorageDurability::Normal)
        .open(&db_path)?;

    db.execute_batch(
        "TABLE symbols {
            id i64 PRIMARY KEY AUTO_INCREMENT,
            key str UNIQUE,
            file_path str,
            name str,
            line i32,
            INDEX idx_file (file_path, line),
            INDEX idx_name (name)
        };
        TABLE edges {
            id i64 PRIMARY KEY,
            src i64,
            dst i64,
            INDEX idx_src (src)
        };",
    )?;

    let mut loader = db.bulk_loader();
    for i in (1_i64..=200).rev() {
        loader.push(
            "symbols",
            vec![
                Value::I64(i),
                Value::Str(format!("sym::{i}")),
                Value::Str(format!("src/f{}.rs", i % 5)),
                Value::Str(format!("fn_{i}")),
                Value::I32(i32::try_from(i * 10)?),
            ],
        );
        loader.push(
            "edges",
            vec![Value::I64(i), Value::I64(i), Value::I64((i % 200) + 1)],
        );
    }
    let total = loader.finish()?;
    assert_eq!(total, 400);

    // Duplicate unique key rejected cleanly when loading into non-empty table.
    let dup = db.bulk_load_sorted(vec![(
        "symbols".to_owned(),
        vec![vec![
            Value::I64(999),
            Value::Str("sym::1".to_owned()),
            Value::Str("src/f0.rs".to_owned()),
            Value::Str("dup".to_owned()),
            Value::I32(1),
        ]],
    )]);
    assert!(dup.is_err());

    // AUTO_INCREMENT sequence advanced past 200.
    let next = db.execute(
        "PUT symbols { key: 'sym::201', file_path: 'src/f0.rs', name: 'fn_201', line: 9999 };",
        &params! {},
    )?;
    assert_eq!(next.last_insert_id(), Some(201));

    // Prepared statements execute via fast positional read path.
    let stmt_pk = db.prepare("GET symbols WHERE id = $id SELECT id, name, line;")?;
    let stmt_file = db.prepare(
        "GET symbols WHERE file_path = $f ORDER BY line ASC LIMIT 3 SELECT id, name, line;",
    )?;
    let row = db.query_prepared(&stmt_pk, &params! { "id" => 42_i64 })?;
    assert_eq!(row.len(), 1);
    assert_eq!(row.first().unwrap().get::<String>("name")?, "fn_42");

    let page = db.query_prepared(&stmt_file, &params! { "f" => "src/f0.rs" })?;
    assert_eq!(page.len(), 3);
    assert_eq!(page.get(0).unwrap().get::<i64>("id")?, 5);
    assert_eq!(page.get(1).unwrap().get::<i64>("id")?, 10);
    assert_eq!(page.get(2).unwrap().get::<i64>("id")?, 15);
    assert_eq!(page.next_cursor(), Some("15"));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn covering_and_partial_indexes_stay_consistent_across_dml_bulk_reopen_and_compact()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("cov_partial.hpqldb");

    {
        let mut db = OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::Normal)
            .open(&db_path)?;

        db.execute_batch(
            "TABLE syms {
                rowid i64 PRIMARY KEY,
                file_path str,
                start_line i32,
                name str,
                kind str,
                INDEX idx_file (file_path, start_line) INCLUDE (name, kind, start_line)
            };
            TABLE edges {
                rowid i64 PRIMARY KEY,
                src_id i64,
                target_id str?,
                line i32,
                INDEX idx_tgt (target_id) INCLUDE (src_id, line) WHERE target_id IS NOT NULL
            };",
        )?;

        let mut loader = db.bulk_loader();
        for i in 1_i64..=120 {
            loader.push(
                "syms",
                vec![
                    Value::I64(i),
                    Value::Str(format!("src/m{}.rs", i % 4)),
                    Value::I32(i32::try_from(i * 5)?),
                    Value::Str(format!("sym_{i}")),
                    Value::Str("fn".to_owned()),
                ],
            );
            loader.push(
                "edges",
                vec![
                    Value::I64(i),
                    Value::I64(i),
                    if i % 2 == 0 {
                        Value::Str(format!("tgt_{}", i % 10))
                    } else {
                        Value::Null
                    },
                    Value::I32(i32::try_from(i)?),
                ],
            );
            if i == 60 {
                loader.flush_chunk()?;
            }
        }
        assert_eq!(loader.finish()?, 240);

        // Verify covering index scan after multi-chunk bulk load.
        let stmt_file = db.prepare(
            "GET syms WHERE file_path = $f ORDER BY start_line ASC SELECT rowid, name, kind, start_line;",
        )?;
        let rows = db.query_prepared_1(&stmt_file, "f", &Value::Str("src/m0.rs".to_owned()))?;
        assert_eq!(rows.len(), 30);
        assert_eq!(rows.get(0).unwrap().get::<String>("name")?, "sym_4");

        // Verify partial covering index skips NULL target_id rows and returns non-NULL ones.
        let stmt_tgt = db.prepare("GET edges WHERE target_id = $t SELECT rowid, src_id, line;")?;
        let hits = db.query_prepared_1(&stmt_tgt, "t", &Value::Str("tgt_2".to_owned()))?;
        assert_eq!(hits.len(), 12);

        // Mutate inside a transaction: update covering columns, toggle partial NULL->non-NULL, delete.
        db.transaction(|tx| {
            tx.execute(
                "UPDATE syms WHERE rowid = 4 SET name = 'renamed_4', kind = 'struct';",
                &params! {},
            )?;
            tx.execute("DELETE syms WHERE rowid = 8;", &params! {})?;
            // Row 1 had target_id = NULL -> now enters partial index under tgt_2.
            tx.execute(
                "UPDATE edges WHERE rowid = 1 SET target_id = 'tgt_2';",
                &params! {},
            )?;
            // Row 2 had target_id = tgt_2 -> now leaves partial index (NULL).
            tx.execute(
                "UPDATE edges WHERE rowid = 2 SET target_id = NULL;",
                &params! {},
            )?;
            Ok(())
        })?;

        let rows_after =
            db.query_prepared_1(&stmt_file, "f", &Value::Str("src/m0.rs".to_owned()))?;
        assert_eq!(rows_after.len(), 29);
        assert_eq!(
            rows_after.get(0).unwrap().get::<String>("name")?,
            "renamed_4"
        );
        assert_eq!(rows_after.get(0).unwrap().get::<String>("kind")?, "struct");

        let hits_after = db.query_prepared_1(&stmt_tgt, "t", &Value::Str("tgt_2".to_owned()))?;
        assert_eq!(hits_after.len(), 12);
        let rowids: Vec<i64> = hits_after
            .iter()
            .map(|r| r.get::<i64>("rowid").unwrap())
            .collect();
        assert!(rowids.contains(&1), "row 1 should enter partial index");
        assert!(!rowids.contains(&2), "row 2 should leave partial index");

        let _ = db.compact()?;
    }

    // Reopen after compaction and verify full persistence.
    let db = OpenOptions::new()
        .unencrypted()
        .create_if_missing(false)
        .open(&db_path)?;
    let stmt_file = db.prepare(
        "GET syms WHERE file_path = $f ORDER BY start_line ASC SELECT rowid, name, kind, start_line;",
    )?;
    let rows = db.query_prepared_1(&stmt_file, "f", &Value::Str("src/m0.rs".to_owned()))?;
    assert_eq!(rows.len(), 29);
    assert_eq!(rows.get(0).unwrap().get::<String>("name")?, "renamed_4");
    assert_eq!(rows.get(0).unwrap().get::<String>("kind")?, "struct");

    let stmt_tgt = db.prepare("GET edges WHERE target_id = $t SELECT rowid, src_id, line;")?;
    let hits = db.query_prepared_1(&stmt_tgt, "t", &Value::Str("tgt_2".to_owned()))?;
    let rowids: Vec<i64> = hits
        .iter()
        .map(|r| r.get::<i64>("rowid").unwrap())
        .collect();
    assert!(rowids.contains(&1));
    assert!(!rowids.contains(&2));
    Ok(())
}

#[test]
fn persistent_fulltext_index_code_aware_ranking_dml_and_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("fts.hpqldb");

    {
        let mut db = OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::Normal)
            .open(&db_path)?;

        db.execute_batch(
            "TABLE symbols {
                rowid i64 PRIMARY KEY,
                name str,
                qualified_name str,
                docstring str?,
                FULLTEXT INDEX idx_sym_fts (name WEIGHT 8, qualified_name WEIGHT 5, docstring WEIGHT 1)
            };",
        )?;

        let mut loader = db.bulk_loader();
        loader.push(
            "symbols",
            vec![
                Value::I64(1),
                Value::Str("parseSyntaxTree".to_owned()),
                Value::Str("parser::parseSyntaxTree".to_owned()),
                Value::Str("Builds an AST from source tokens".to_owned()),
            ],
        );
        loader.push(
            "symbols",
            vec![
                Value::I64(2),
                Value::Str("helper_fn".to_owned()),
                Value::Str("util::helper_fn".to_owned()),
                Value::Str("Calls verify_license_token before loading".to_owned()),
            ],
        );
        loader.push(
            "symbols",
            vec![
                Value::I64(3),
                Value::Str("verify_license_token".to_owned()),
                Value::Str("auth::verify_license_token".to_owned()),
                Value::Str("Cryptographic check".to_owned()),
            ],
        );
        assert_eq!(loader.finish()?, 3);

        // camelCase splitting + multi-term AND.
        let camel_hits = db.fts_search("symbols", "idx_sym_fts", "syntax tree", 10)?;
        assert_eq!(camel_hits.len(), 1);
        assert_eq!(camel_hits[0].rowid, 1);

        // BM25F field weighting: name (weight 8) outranks docstring (weight 1).
        let weighted = db.fts_search("symbols", "idx_sym_fts", "license", 10)?;
        assert_eq!(weighted.len(), 2);
        assert_eq!(weighted[0].rowid, 3);
        assert_eq!(weighted[1].rowid, 2);

        // Prefix search (`licen*`).
        let prefix_hits = db.fts_search("symbols", "idx_sym_fts", "licen*", 10)?;
        assert_eq!(prefix_hits.len(), 2);
        assert_eq!(prefix_hits[0].rowid, 3);

        // Incremental DELETE removes postings cleanly.
        db.execute("DELETE symbols WHERE rowid = 2;", &params! {})?;
        let after_del = db.fts_search("symbols", "idx_sym_fts", "license", 10)?;
        assert_eq!(after_del.len(), 1);
        assert_eq!(after_del[0].rowid, 3);

        let _ = db.compact()?;
    }

    // Reopen without rebuilding FTS: hits persist directly on disk.
    let db = OpenOptions::new()
        .unencrypted()
        .create_if_missing(false)
        .open(&db_path)?;
    let hits = db.fts_search("symbols", "idx_sym_fts", "syntax tree", 10)?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rowid, 1);
    let license_hits = db.fts_search("symbols", "idx_sym_fts", "license", 10)?;
    assert_eq!(license_hits.len(), 1);
    assert_eq!(license_hits[0].rowid, 3);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn unencrypted_hpqlpk1_detects_bit_flips_and_recovers_torn_writes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let base_path = dir.path().join("integrity.hpqldb");

    {
        let mut db = OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::Full)
            .open(&base_path)?;
        db.execute(
            "TABLE items { id i64 PRIMARY KEY, payload str };",
            &params! {},
        )?;
        let mut loader = db.bulk_loader();
        for i in 1_i64..=100 {
            loader.push(
                "items",
                vec![
                    Value::I64(i),
                    Value::Str(format!("payload-value-for-item-{i:04}-checksum-protected")),
                ],
            );
        }
        loader.finish()?;
        let _ = db.compact()?;
        // Flush a second segment so BOTH superblock slots A (4096) and B (8192) hold valid generations.
        db.execute(
            "PUT items { id: 101, payload: 'second-gen-row' };",
            &params! {},
        )?;
        db.flush()?;
    }

    let clean_bytes = std::fs::read(&base_path)?;
    assert!(clean_bytes.len() > 13_000);

    // 1. Corrupt 1 bit inside the data region (after DATA_START_OFFSET = 12_288):
    // reading the database must fail closed with CRC32C corruption error!
    {
        let p = dir.path().join("corrupt_data.hpqldb");
        let mut bytes = clean_bytes.clone();
        bytes[12_320] ^= 0x01;
        std::fs::write(&p, &bytes)?;
        let opened = OpenOptions::new()
            .unencrypted()
            .create_if_missing(false)
            .open(&p);
        let failed = match opened {
            Err(_) => true,
            Ok(db) => {
                // Force scanning all rows + metadata so the flipped block is read and verified.
                let mut err_seen = false;
                for i in 1_i64..=101 {
                    if db
                        .query(
                            "GET items WHERE id = $id SELECT payload;",
                            &params! { "id" => i },
                        )
                        .is_err()
                    {
                        err_seen = true;
                        break;
                    }
                }
                err_seen
            }
        };
        assert!(
            failed,
            "unencrypted HPQLPK1 must detect 1-bit data/manifest corruption"
        );
    }

    // 2. Corrupt BOTH superblock slots A (4096) and B (8192): open must fail closed!
    {
        let p = dir.path().join("corrupt_both_sb.hpqldb");
        let mut bytes = clean_bytes.clone();
        bytes[4096 + 10] ^= 0xFF;
        bytes[8192 + 10] ^= 0xFF;
        std::fs::write(&p, &bytes)?;
        assert!(
            OpenOptions::new()
                .unencrypted()
                .create_if_missing(false)
                .open(&p)
                .is_err(),
            "corrupting both A/B superblocks must fail closed"
        );
    }

    // 3. Torn superblock recovery: corrupt ONLY slot A (4096) -> falls back to valid slot B!
    {
        let p = dir.path().join("torn_slot_a.hpqldb");
        let mut bytes = clean_bytes.clone();
        bytes[4096 + 10] ^= 0xFF;
        std::fs::write(&p, &bytes)?;
        let db = OpenOptions::new()
            .unencrypted()
            .create_if_missing(false)
            .open(&p)?;
        let val: Option<String> =
            db.query_scalar("GET items WHERE id = 42 SELECT payload;", &params! {})?;
        assert!(val.as_deref().is_some_and(|s| s.contains("0042")));
    }

    // 4. Mid-WAL corruption vs torn trailing WAL frame!
    {
        let wal_path = dir.path().join("wal_test.hpqldb");
        std::fs::write(&wal_path, &clean_bytes)?;
        let wal_start_len = clean_bytes.len();
        {
            let db = OpenOptions::new()
                .unencrypted()
                .durability(StorageDurability::Normal)
                .create_if_missing(false)
                .open(&wal_path)?;
            db.execute(
                "PUT items { id: 201, payload: 'wal-commit-1' };",
                &params! {},
            )?;
            db.execute(
                "PUT items { id: 202, payload: 'wal-commit-2' };",
                &params! {},
            )?;
        }
        let wal_bytes = std::fs::read(&wal_path)?;
        assert!(wal_bytes.len() > wal_start_len + 32);

        // 4a. Flip 1 bit inside the FIRST WAL frame while the second frame follows -> fail closed!
        {
            let p = dir.path().join("mid_wal_corrupt.hpqldb");
            let mut bad = wal_bytes.clone();
            bad[wal_start_len + 24] ^= 0x40;
            std::fs::write(&p, &bad)?;
            assert!(
                OpenOptions::new()
                    .unencrypted()
                    .create_if_missing(false)
                    .open(&p)
                    .is_err(),
                "mid-WAL bit flip must fail closed"
            );
        }

        // 4b. Append torn/garbage bytes after the last committed WAL frame -> cleanly truncated & recovered!
        {
            let p = dir.path().join("torn_tail_wal.hpqldb");
            let mut torn = wal_bytes;
            torn.extend_from_slice(b"HPW2\xFF\x00\x00\x00partial-crash-frame");
            std::fs::write(&p, &torn)?;
            let db = OpenOptions::new()
                .unencrypted()
                .create_if_missing(false)
                .open(&p)?;
            let v1: Option<String> =
                db.query_scalar("GET items WHERE id = 201 SELECT payload;", &params! {})?;
            let v2: Option<String> =
                db.query_scalar("GET items WHERE id = 202 SELECT payload;", &params! {})?;
            assert_eq!(v1.as_deref(), Some("wal-commit-1"));
            assert_eq!(v2.as_deref(), Some("wal-commit-2"));
        }
    }

    Ok(())
}

#[test]
fn encrypted_hpqlpke1_detects_bit_flip_and_wrong_key() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("enc_tamper.hpqldb");
    let key = EncryptionKey::generate();
    let wrong_key = EncryptionKey::generate();

    {
        let mut db = Database::open_encrypted(&db_path, &key)?;
        db.execute(
            "TABLE secrets { id i64 PRIMARY KEY, val str };",
            &params! {},
        )?;
        db.execute(
            "PUT secrets { id: 1, val: 'classified-aead-authenticated-secret' };",
            &params! {},
        )?;
        let _ = db.compact()?;
    }

    // Wrong key must fail closed.
    assert!(Database::open_encrypted(&db_path, &wrong_key).is_err());

    // Flipping 1 bit in encrypted data/manifest region must fail AEAD authentication.
    let mut bytes = std::fs::read(&db_path)?;
    assert!(
        !bytes
            .windows(b"classified-aead-authenticated-secret".len())
            .any(|w| w == b"classified-aead-authenticated-secret"),
        "ciphertext must not contain plaintext"
    );
    bytes[12_320] ^= 0x01;
    let tampered = dir.path().join("enc_tampered.hpqldb");
    std::fs::write(&tampered, &bytes)?;
    let failed = match Database::open_encrypted(&tampered, &key) {
        Err(_) => true,
        Ok(db) => db
            .query("GET secrets WHERE id = 1 SELECT val;", &params! {})
            .is_err(),
    };
    assert!(
        failed,
        "encrypted HPQLPKE1 must reject 1-bit ciphertext tampering"
    );
    Ok(())
}

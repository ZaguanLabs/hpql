#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use hpql_core::Value;
use hpql_embedded::{
    Database, EncryptionKey, Error, FtsQueryMode, FtsSearchOptions, OpenOptions, StorageDurability,
    params,
};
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
        let db = OpenOptions::new()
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
        let db = Database::open_with_passphrase(&db_path, "correct-horse-battery-staple")?;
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
        let db = OpenOptions::new()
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
        let db = OpenOptions::new()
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
        let db = OpenOptions::new()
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
        let db = Database::open_encrypted(&db_path, &key)?;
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

#[test]
fn bug1_walk_rows_and_walk_prefix_raw_drain_memtable_past_segment_max()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("bug1.hpqldb");
    let db = OpenOptions::new()
        .unencrypted()
        .durability(StorageDurability::Normal)
        .open(&db_path)?;

    db.execute(
        "TABLE items {
            id i64 PRIMARY KEY,
            group_id i64,
            name str,
            INDEX idx_group (group_id) INCLUDE (name),
            FULLTEXT INDEX fts_name (name WEIGHT 1)
        };",
        &params! {},
    )?;

    // 1. Bulk-load and flush a clean base segment with ids 1..=10 (max PK = 10, group_id = 1).
    let mut loader = db.bulk_loader();
    for i in 1..=10_i64 {
        loader.push(
            "items",
            vec![
                Value::I64(i),
                Value::I64(1),
                Value::Str(format!("alpha_item_{i}")),
            ],
        );
    }
    loader.finish()?;

    // 2. Insert new rows into WAL memtable with keys strictly greater than segment max!
    db.transaction(|tx| {
        for i in 11..=15_i64 {
            tx.execute(
                "PUT items { id: $id, group_id: $g, name: $n };",
                &params! {
                    "id" => i,
                    "g" => if i <= 13 { 1_i64 } else { 2_i64 },
                    "n" => format!("alpha_item_{i}"),
                },
            )?;
        }
        Ok(())
    })?;

    // Full scan MUST include memtable rows 11..=15 (previously truncated at segment max 10!).
    let all = db.query("GET items SCAN ORDER BY id ASC SELECT id;", &params! {})?;
    let ids: Vec<i64> = all
        .iter()
        .map(|r| r.get_at::<i64>(0))
        .collect::<Result<_, _>>()?;
    assert_eq!(ids, (1..=15_i64).collect::<Vec<_>>());

    // Secondary covering index scan for group_id = 1 MUST include memtable rows 11..=13!
    let prep_cov = db.prepare("GET items WHERE group_id = $g SELECT id, name;")?;
    let g1 = db.query_prepared_1(&prep_cov, "g", &Value::I64(1))?;
    assert_eq!(g1.len(), 13);

    // Secondary index scan for group_id = 2 (entirely in memtable, past segment max!) MUST return 14..=15!
    let g2 = db.query_prepared_1(&prep_cov, "g", &Value::I64(2))?;
    let g2_ids: Vec<i64> = g2
        .iter()
        .map(|r| r.get_at::<i64>(0))
        .collect::<Result<_, _>>()?;
    assert_eq!(g2_ids, vec![14, 15]);

    // FTS walk_prefix_raw MUST also drain memtable postings past segment max doc_id!
    let fts_hits = db.fts_search("items", "fts_name", "alpha", 20)?;
    assert_eq!(fts_hits.len(), 15);
    Ok(())
}

#[test]
fn bug2_fulltext_index_validates_primary_key_type() -> Result<(), Box<dyn std::error::Error>> {
    let db = Database::in_memory()?;
    let err = db
        .execute(
            "TABLE bad_fts { id bytes PRIMARY KEY, body str, FULLTEXT INDEX fts_body (body WEIGHT 1) };",
            &params! {},
        )
        .expect_err("FULLTEXT INDEX on bytes PK must be rejected at DDL time");
    assert!(
        err.to_string()
            .contains("i32, i64, uuid, uuid7, or str primary key"),
        "unexpected error: {err}"
    );

    // i32 PK must succeed and work.
    db.execute(
        "TABLE good_fts { id i32 PRIMARY KEY, body str, FULLTEXT INDEX fts_body (body WEIGHT 1) };",
        &params! {},
    )?;
    db.execute(
        "PUT good_fts { id: 7, body: 'parse_json_stream' };",
        &params! {},
    )?;
    let hits = db.fts_search("good_fts", "fts_body", "parse", 5)?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rowid, 7);
    assert_eq!(hits[0].pk, Value::I32(7));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn bug3_bug4_and_fr6_fts_unicode_single_char_or_mode_and_filter_rows()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::in_memory()?;
    db.execute(
        "TABLE symbols {
            id i64 PRIMARY KEY,
            name str,
            lang str,
            kind str,
            FULLTEXT INDEX fts_sym (name WEIGHT 8, kind WEIGHT 1)
        };",
        &params! {},
    )?;

    db.bulk_insert_positional(
        "symbols",
        vec![
            vec![
                Value::I64(1),
                Value::Str("x".into()),
                Value::Str("rust".into()),
                Value::Str("var".into()),
            ],
            vec![
                Value::I64(2),
                Value::Str("λ".into()),
                Value::Str("haskell".into()),
                Value::Str("func".into()),
            ],
            vec![
                Value::I64(3),
                Value::Str("café_handler".into()),
                Value::Str("rust".into()),
                Value::Str("func".into()),
            ],
            vec![
                Value::I64(4),
                Value::Str("関数テスト".into()),
                Value::Str("go".into()),
                Value::Str("func".into()),
            ],
            vec![
                Value::I64(5),
                Value::Str("parseHttpRequest".into()),
                Value::Str("rust".into()),
                Value::Str("func".into()),
            ],
            vec![
                Value::I64(6),
                Value::Str("parseJsonPayload".into()),
                Value::Str("python".into()),
                Value::Str("func".into()),
            ],
            vec![
                Value::I64(7),
                Value::Str("httpResponseWriter".into()),
                Value::Str("rust".into()),
                Value::Str("struct".into()),
            ],
        ],
    )?;

    // BUG-3: 1-char exact ASCII + Unicode + accented + CJK tokens all searchable!
    assert_eq!(
        db.fts_search("symbols", "fts_sym", "x", 5)?
            .first()
            .map(|h| h.rowid),
        Some(1)
    );
    assert_eq!(
        db.fts_search("symbols", "fts_sym", "λ", 5)?
            .first()
            .map(|h| h.rowid),
        Some(2)
    );
    assert_eq!(
        db.fts_search("symbols", "fts_sym", "café", 5)?
            .first()
            .map(|h| h.rowid),
        Some(3)
    );
    assert_eq!(
        db.fts_search("symbols", "fts_sym", "関数テスト", 5)?
            .first()
            .map(|h| h.rowid),
        Some(4)
    );

    // FR-6: OR mode with min_should_match.
    let or1 = db.fts_search_with_options(
        "symbols",
        "fts_sym",
        "http json",
        FtsSearchOptions::new(10).mode(FtsQueryMode::Or {
            min_should_match: 1,
        }),
    )?;
    let or1_ids: Vec<i64> = or1.iter().map(|h| h.rowid).collect();
    assert!(or1_ids.contains(&5) && or1_ids.contains(&6) && or1_ids.contains(&7));

    let or2 = db.fts_search_with_options(
        "symbols",
        "fts_sym",
        "parse http json",
        FtsSearchOptions::new(10).mode(FtsQueryMode::Or {
            min_should_match: 2,
        }),
    )?;
    let or2_ids: Vec<i64> = or2.iter().map(|h| h.rowid).collect();
    assert!(or2_ids.contains(&5) && or2_ids.contains(&6));
    assert!(!or2_ids.contains(&7));

    // FR-6: fts_search_rows with filter pushdown + column projection!
    let (hits, rows) = db.fts_search_rows(
        "symbols",
        "fts_sym",
        "parse",
        FtsSearchOptions::new(10),
        Some("lang = $lang AND kind = $kind"),
        &params! { "lang" => "rust", "kind" => "func" },
        &["id", "name", "lang"],
    )?;
    assert_eq!(hits.len(), 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.first().unwrap().get::<i64>("id")?, 5);
    assert_eq!(
        rows.first().unwrap().get::<String>("name")?,
        "parseHttpRequest"
    );
    assert_eq!(rows.first().unwrap().get::<String>("lang")?, "rust");

    // BUG-4: explicit posting cap option works when requested, default is uncapped.
    let capped = db.fts_search_with_options(
        "symbols",
        "fts_sym",
        "func",
        FtsSearchOptions::new(10).max_postings_per_term(Some(2)),
    )?;
    assert_eq!(capped.len(), 2);
    let uncapped =
        db.fts_search_with_options("symbols", "fts_sym", "func", FtsSearchOptions::new(10))?;
    assert_eq!(uncapped.len(), 5);
    Ok(())
}

#[test]
fn fr1_and_fr9_concurrent_read_only_readers_refresh_and_online_compact()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("concurrent_ro.hpqldb");

    let writer = Arc::new(
        OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::Normal)
            .open(&db_path)?,
    );
    writer.execute(
        "TABLE files { id i64 PRIMARY KEY, path str, INDEX idx_path (path) };",
        &params! {},
    )?;
    writer.execute("PUT files { id: 1, path: 'src/main.rs' };", &params! {})?;
    writer.flush()?;

    // Open TWO concurrent read-only handles while writer holds exclusive lock!
    let reader1 = OpenOptions::new().read_only(true).open(&db_path)?;
    let reader2 = OpenOptions::new().read_only(true).open(&db_path)?;
    assert!(reader1.is_read_only());
    assert!(!writer.is_read_only());

    // Second writer MUST still fail with lock error (not Corrupt!).
    let second_writer = OpenOptions::new().open(&db_path);
    assert!(matches!(
        second_writer,
        Err(hpql_embedded::Error::Storage(_))
    ));

    // Writes on read-only handles must be rejected cleanly.
    let ro_write = reader1.execute("PUT files { id: 99, path: 'bad.rs' };", &params! {});
    assert!(ro_write.is_err());

    // Readers see initial committed data.
    let p1: Option<String> =
        reader1.query_scalar("GET files WHERE id = 1 SELECT path;", &params! {})?;
    assert_eq!(p1.as_deref(), Some("src/main.rs"));

    // Writer commits WAL update (not yet flushed) -> reader1 refreshes incrementally!
    writer.execute("PUT files { id: 2, path: 'src/lib.rs' };", &params! {})?;
    assert!(reader1.refresh_snapshot()?);
    assert!(!reader1.refresh_snapshot()?); // idempotent when nothing changed
    let p2: Option<String> =
        reader1.query_scalar("GET files WHERE id = 2 SELECT path;", &params! {})?;
    assert_eq!(p2.as_deref(), Some("src/lib.rs"));

    // Prepare statement on writer BEFORE online compact(&self)!
    let prep = writer.prepare("GET files WHERE id = $id SELECT path;")?;

    // Writer deletes + inserts + runs ONLINE compact(&self) via Arc<Database>!
    writer.execute("DELETE files WHERE id = 1;", &params! {})?;
    writer.execute("PUT files { id: 3, path: 'src/db.rs' };", &params! {})?;
    let _ = writer.compact()?;

    // Pre-existing PreparedStatement on writer continues working after online compact!
    let p3 = writer.query_prepared_1(&prep, "id", &Value::I64(3))?;
    assert_eq!(p3.first().unwrap().get_at::<String>(0)?, "src/db.rs");

    // Both read-only handles detect inode replacement on refresh_snapshot()!
    assert!(reader1.refresh_snapshot()?);
    assert!(reader2.refresh_snapshot()?);
    assert_eq!(
        reader1.query_scalar::<i64>("GET files SCAN SELECT COUNT(*);", &params! {})?,
        Some(2)
    );
    assert_eq!(
        reader2.query_scalar::<String>("GET files WHERE id = 3 SELECT path;", &params! {})?,
        Some("src/db.rs".into())
    );
    Ok(())
}

#[test]
fn fr2_and_fr5_zero_rowmap_fullscan_query_each_and_tx_parity()
-> Result<(), Box<dyn std::error::Error>> {
    use std::ops::ControlFlow;

    let db = Database::in_memory()?;
    db.execute(
        "TABLE entries { id i64 PRIMARY KEY, grp i64, val str, INDEX idx_grp (grp) };",
        &params! {},
    )?;
    db.bulk_insert_positional(
        "entries",
        (1..=50_i64)
            .map(|i| {
                vec![
                    Value::I64(i),
                    Value::I64(i % 5),
                    Value::Str(format!("v{i}")),
                ]
            })
            .collect(),
    )?;

    // Streaming FullScan with early stop via ControlFlow::Break!
    let prep_scan = db.prepare("GET entries SCAN ORDER BY id ASC SELECT id, val;")?;
    let mut collected = Vec::new();
    db.query_each(&prep_scan, &params! {}, |row| {
        let id = row.get_at::<i64>(0)?;
        collected.push(id);
        if collected.len() == 10 {
            Ok(ControlFlow::Break(()))
        } else {
            Ok(ControlFlow::Continue(()))
        }
    })?;
    assert_eq!(collected, (1..=10_i64).collect::<Vec<_>>());

    // Streaming index scan via query_each_1!
    let prep_grp = db.prepare("GET entries WHERE grp = $g SELECT id, val;")?;
    let mut grp_ids = Vec::new();
    db.query_each_1(&prep_grp, "g", &Value::I64(2), |row| {
        grp_ids.push(row.get_at::<i64>(0)?);
        Ok(ControlFlow::Continue(()))
    })?;
    assert_eq!(grp_ids.len(), 10);

    // FR-5: EmbeddedTx parity (query_prepared_1, query_prepared_args, query_each seeing uncommitted writes).
    let prep_pk = db.prepare("GET entries WHERE id = $id SELECT val;")?;
    db.transaction(|tx| {
        tx.execute(
            "PUT entries { id: 51, grp: 2, val: 'uncommitted_51' };",
            &params! {},
        )?;
        let r1 = tx.query_prepared_1(&prep_pk, "id", &Value::I64(51))?;
        assert_eq!(r1.first().unwrap().get_at::<String>(0)?, "uncommitted_51");

        let r_args = tx.query_prepared_args(&prep_grp, &[("g", Value::I64(2))])?;
        assert_eq!(r_args.len(), 11);

        let mut tx_count = 0usize;
        tx.query_each_1(&prep_grp, "g", &Value::I64(2), |_| {
            tx_count += 1;
            Ok(ControlFlow::Continue(()))
        })?;
        assert_eq!(tx_count, 11);
        Ok(())
    })?;
    Ok(())
}

#[test]
fn fr3_fast_positional_update_and_bulk_update_by_pk() -> Result<(), Box<dyn std::error::Error>> {
    let db = Database::in_memory()?;
    db.execute(
        "TABLE files {
            id i64 PRIMARY KEY,
            path str UNIQUE,
            mtime i64,
            tag str?,
            INDEX idx_tag (tag) INCLUDE (mtime) WHERE tag IS NOT NULL,
            FULLTEXT INDEX fts_path (path WEIGHT 1, tag WEIGHT 1)
        };",
        &params! {},
    )?;
    db.bulk_insert_positional(
        "files",
        vec![
            vec![
                Value::I64(1),
                Value::Str("a.rs".into()),
                Value::I64(100),
                Value::Null,
            ],
            vec![
                Value::I64(2),
                Value::Str("b.rs".into()),
                Value::I64(200),
                Value::Str("core".into()),
            ],
            vec![
                Value::I64(3),
                Value::Str("c.rs".into()),
                Value::I64(300),
                Value::Str("util".into()),
            ],
        ],
    )?;

    // Fast positional UPDATE touching only unindexed column `mtime`!
    db.execute(
        "UPDATE files WHERE id = $id SET mtime = $m;",
        &params! { "m" => 150_i64, "id" => 1_i64 },
    )?;
    assert_eq!(
        db.query_scalar::<i64>("GET files WHERE id = 1 SELECT mtime;", &params! {})?,
        Some(150)
    );

    // Fast positional UPDATE toggling partial index + covering index + FTS!
    db.execute(
        "UPDATE files WHERE id = 1 SET tag = 'core', mtime = 999;",
        &params! {},
    )?;
    let core_rows = db.query(
        "GET files WHERE tag = 'core' ORDER BY id ASC SELECT id, mtime;",
        &params! {},
    )?;
    assert_eq!(core_rows.len(), 2);
    assert_eq!(core_rows.get(0).unwrap().get_at::<i64>(1)?, 999);

    // tx.bulk_update_by_pk updating multiple rows (including skipping missing PK 999)!
    let updated = db.transaction(|tx| {
        tx.bulk_update_by_pk(
            "files",
            &["mtime", "tag"],
            vec![
                (Value::I64(1), vec![Value::I64(1001), Value::Null]),
                (
                    Value::I64(2),
                    vec![Value::I64(2002), Value::Str("engine".into())],
                ),
                (Value::I64(999), vec![Value::I64(0), Value::Null]),
            ],
        )
    })?;
    assert_eq!(updated, 2);

    // Row 1 exited partial index `idx_tag`; row 2 moved to 'engine' in both idx_tag and FTS!
    let core_after = db.query("GET files WHERE tag = 'core' SELECT id;", &params! {})?;
    assert_eq!(core_after.len(), 0);
    let eng_after = db.query(
        "GET files WHERE tag = 'engine' SELECT id, mtime;",
        &params! {},
    )?;
    assert_eq!(eng_after.len(), 1);
    assert_eq!(eng_after.first().unwrap().get_at::<i64>(1)?, 2002);
    let fts_eng = db.fts_search("files", "fts_path", "engine", 5)?;
    assert_eq!(fts_eng.len(), 1);
    assert_eq!(fts_eng[0].rowid, 2);

    // Unique constraint violation in bulk_update_by_pk must fail atomically!
    let dup_err = db.transaction(|tx| {
        tx.bulk_update_by_pk(
            "files",
            &["path"],
            vec![(Value::I64(2), vec![Value::Str("a.rs".into())])],
        )
    });
    assert!(dup_err.is_err());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn fr4_range_scans_partial_is_not_null_and_o1_min_max() -> Result<(), Box<dyn std::error::Error>> {
    let db = Database::in_memory()?;
    db.execute(
        "TABLE syms {
            id i64 PRIMARY KEY,
            file_id i64,
            start_line i64,
            scope_path str?,
            score i64?,
            INDEX idx_file_line (file_id, start_line),
            INDEX idx_scope (scope_path) WHERE scope_path IS NOT NULL,
            INDEX idx_score (score)
        };",
        &params! {},
    )?;

    // Empty table MIN/MAX returns NULL.
    assert_eq!(
        db.query_scalar::<Option<i64>>("GET syms SCAN SELECT MAX(id);", &params! {})?,
        Some(None)
    );

    let mut rows = Vec::new();
    for i in 1..=100_i64 {
        let fid = if i <= 50 { 1 } else { 2 };
        let line = i * 10;
        let scope = if i % 10 == 0 {
            Value::Str(format!("mod_{i}"))
        } else {
            Value::Null
        };
        let rank_val = if i % 2 == 0 {
            Value::I64(i * 3)
        } else {
            Value::Null
        };
        rows.push(vec![
            Value::I64(i),
            Value::I64(fid),
            Value::I64(line),
            scope,
            rank_val,
        ]);
    }
    db.bulk_insert_positional("syms", rows)?;

    // 1. O(1) MIN/MAX on PK and secondary index (with NULLs!).
    let exp_max = db.explain("GET syms SCAN SELECT MAX(id);", &params! {})?;
    assert!(
        exp_max.contains("TABLE_MIN_MAX"),
        "expected TABLE_MIN_MAX: {exp_max}"
    );
    assert_eq!(
        db.query_scalar::<i64>("GET syms SCAN SELECT MAX(id);", &params! {})?,
        Some(100)
    );
    assert_eq!(
        db.query_scalar::<i64>("GET syms SCAN SELECT MIN(id);", &params! {})?,
        Some(1)
    );
    assert_eq!(
        db.query_scalar::<i64>("GET syms SCAN SELECT MIN(score);", &params! {})?,
        Some(6)
    );
    assert_eq!(
        db.query_scalar::<i64>("GET syms SCAN SELECT MAX(score);", &params! {})?,
        Some(300)
    );

    // 2. Partial-index IS NOT NULL scan in strict mode (without SCAN!).
    let exp_partial = db.explain(
        "GET syms WHERE scope_path IS NOT NULL SELECT id, scope_path;",
        &params! {},
    )?;
    assert!(
        exp_partial.contains("INDEX_SCAN USING idx_scope"),
        "unexpected plan: {exp_partial}"
    );
    let scoped = db.query(
        "GET syms WHERE scope_path IS NOT NULL SELECT id, scope_path;",
        &params! {},
    )?;
    assert_eq!(scoped.len(), 10);

    // 3. PK range scan in strict mode!
    let exp_pk_range = db.explain(
        "GET syms WHERE id >= 20 AND id <= 25 ORDER BY id ASC SELECT id;",
        &params! {},
    )?;
    assert!(
        exp_pk_range.contains("PK_RANGE_SCAN"),
        "unexpected plan: {exp_pk_range}"
    );
    let pk_rows = db.query(
        "GET syms WHERE id >= 20 AND id <= 25 ORDER BY id ASC SELECT id;",
        &params! {},
    )?;
    let pk_ids: Vec<i64> = pk_rows
        .iter()
        .map(|r| r.get_at::<i64>(0))
        .collect::<Result<_, _>>()?;
    assert_eq!(pk_ids, vec![20, 21, 22, 23, 24, 25]);

    // 4. Composite prefix + trailing range scan (BETWEEN & prepared)!
    let exp_idx_range = db.explain(
        "GET syms WHERE file_id = 1 AND start_line BETWEEN 100 AND 150 ORDER BY start_line ASC SELECT id, start_line;",
        &params! {},
    )?;
    assert!(
        exp_idx_range.contains("INDEX_RANGE_SCAN USING idx_file_line"),
        "unexpected plan: {exp_idx_range}"
    );
    let prep_range = db.prepare(
        "GET syms WHERE file_id = $fid AND start_line >= $lo AND start_line <= $hi ORDER BY start_line ASC SELECT id, start_line;",
    )?;
    let r = db.query_prepared_args(
        &prep_range,
        &[
            ("fid", Value::I64(1)),
            ("lo", Value::I64(100)),
            ("hi", Value::I64(150)),
        ],
    )?;
    let got_lines: Vec<i64> = r
        .iter()
        .map(|row| row.get_at::<i64>(1))
        .collect::<Result<_, _>>()?;
    assert_eq!(got_lines, vec![100, 110, 120, 130, 140, 150]);
    Ok(())
}

#[test]
fn fr7_traverse_supports_partial_non_null_endpoint_index() -> Result<(), Box<dyn std::error::Error>>
{
    let db = Database::in_memory()?;
    db.execute(
        "TABLE edges {
            id i64 PRIMARY KEY,
            source_id i64,
            target_id i64?,
            kind str,
            INDEX idx_src (source_id) INCLUDE (target_id, kind),
            INDEX idx_tgt (target_id) INCLUDE (source_id, kind) WHERE target_id IS NOT NULL
        };",
        &params! {},
    )?;
    db.bulk_insert_positional(
        "edges",
        vec![
            vec![
                Value::I64(1),
                Value::I64(10),
                Value::I64(20),
                Value::Str("calls".into()),
            ],
            vec![
                Value::I64(2),
                Value::I64(20),
                Value::I64(30),
                Value::Str("calls".into()),
            ],
            vec![
                Value::I64(3),
                Value::I64(30),
                Value::Null,
                Value::Str("unresolved".into()),
            ],
        ],
    )?;

    // Reverse traversal using partial index `idx_tgt` (WHERE target_id IS NOT NULL)!
    let rev_plan = db.prepare_traverse_i64("edges", "target_id", "source_id", Some("kind"))?;
    let callers = db.execute_traverse_i64(&rev_plan, 30, Some("calls"), 3, 64, 100)?;
    assert_eq!(callers, vec![(20, 1), (10, 2)]);

    // Structured TRAVERSE with direction: "in" using partial `idx_tgt`!
    let res = db.traverse(
        "edges",
        &serde_json::json!({
            "start": 30,
            "source": "source_id",
            "target": "target_id",
            "direction": "in",
            "filter": {},
            "kind": "kind",
            "types": ["calls"],
            "max_hops": 3,
            "fan_out": 16,
            "max_visited": 100
        }),
    )?;
    assert_eq!(res["paths"].as_array().map(Vec::len), Some(2));
    Ok(())
}

#[test]
fn fr8_corrupt_error_is_typed_distinct_from_transient_storage_error()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("typed_corrupt.hpqldb");

    {
        let db = OpenOptions::new().unencrypted().open(&db_path)?;
        db.execute("TABLE t { id i64 PRIMARY KEY, body str };", &params! {})?;
        db.execute("PUT t { id: 1, body: 'integrity-payload' };", &params! {})?;
        let _ = db.compact()?;
    }

    // 1. Truncated file (< 12 KiB) returns HpqlError::Corrupt!
    let trunc_path = dir.path().join("truncated.hpqldb");
    std::fs::write(&trunc_path, b"HPQLPK1\0short")?;
    assert!(matches!(
        OpenOptions::new().unencrypted().open(&trunc_path),
        Err(hpql_embedded::Error::Corrupt(_))
    ));

    // 2. Corrupted header checksum returns HpqlError::Corrupt!
    let mut hdr_bad = std::fs::read(&db_path)?;
    hdr_bad[24] ^= 0xFF;
    let hdr_path = dir.path().join("bad_hdr.hpqldb");
    std::fs::write(&hdr_path, &hdr_bad)?;
    assert!(matches!(
        OpenOptions::new().unencrypted().open(&hdr_path),
        Err(hpql_embedded::Error::Corrupt(_))
    ));

    // 3. Corrupted both superblocks returns HpqlError::Corrupt!
    let mut sb_bad = std::fs::read(&db_path)?;
    sb_bad[4096] ^= 0xFF;
    sb_bad[8192] ^= 0xFF;
    let sb_path = dir.path().join("bad_sb.hpqldb");
    std::fs::write(&sb_path, &sb_bad)?;
    assert!(matches!(
        OpenOptions::new().unencrypted().open(&sb_path),
        Err(hpql_embedded::Error::Corrupt(_))
    ));

    // 4. Corrupted data/manifest region returns HpqlError::Corrupt!
    let mut blk_bad = std::fs::read(&db_path)?;
    let mid = blk_bad.len().saturating_sub(16);
    blk_bad[mid] ^= 0x01;
    let blk_path = dir.path().join("bad_blk.hpqldb");
    std::fs::write(&blk_path, &blk_bad)?;
    let res = OpenOptions::new()
        .unencrypted()
        .open(&blk_path)
        .and_then(|db| db.query("GET t WHERE id = 1 SELECT body;", &params! {}));
    assert!(
        matches!(res, Err(hpql_embedded::Error::Corrupt(_))),
        "expected Error::Corrupt, got {res:?}"
    );
    Ok(())
}

#[test]
fn fr10_owned_bulk_loader_across_thread_and_checkpoint() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("owned_bulk.hpqldb");
    let db = Arc::new(
        OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::Normal)
            .open(&db_path)?,
    );
    db.execute(
        "TABLE docs { id i64 PRIMARY KEY, title str, INDEX idx_title (title) };",
        &params! {},
    )?;

    let mut loader = db.bulk_loader_owned();
    let handle = std::thread::spawn(move || -> Result<usize, hpql_embedded::Error> {
        for chunk in 0..3_i64 {
            for i in 1..=25_i64 {
                let id = chunk * 25 + i;
                loader.push(
                    "docs",
                    vec![Value::I64(id), Value::Str(format!("doc_{id:03}"))],
                );
            }
            loader.flush_chunk()?;
        }
        loader.finish()
    });
    let total = handle.join().expect("writer thread panicked")?;
    assert_eq!(total, 75);
    db.checkpoint()?;

    let count: Option<i64> = db.query_scalar("GET docs SCAN SELECT COUNT(*);", &params! {})?;
    assert_eq!(count, Some(75));
    let hit: Option<i64> =
        db.query_scalar("GET docs WHERE title = 'doc_042' SELECT id;", &params! {})?;
    assert_eq!(hit, Some(42));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn fr11_transactional_streaming_merge_forward_reverse_index_range_and_early_stop()
-> Result<(), Box<dyn std::error::Error>> {
    use std::ops::ControlFlow;

    let dir = tempfile::tempdir()?;
    let db = OpenOptions::new()
        .unencrypted()
        .open(dir.path().join("fr11.hpqldb"))?;
    db.execute(
        "TABLE rels {
            id i64 PRIMARY KEY,
            src i64,
            tgt i64?,
            kind str,
            note str,
            INDEX idx_src (src) INCLUDE (tgt, kind),
            INDEX idx_kind (kind)
        };",
        &params! {},
    )?;

    // Seed 100 committed rows with IDs 10, 20, ..., 1000.
    let mut seed = Vec::new();
    for i in 1..=100_i64 {
        seed.push(vec![
            Value::I64(i * 10),
            Value::I64(i % 5),
            Value::I64(i * 100),
            Value::Str(if i % 2 == 0 { "calls" } else { "imports" }.into()),
            Value::Str(format!("orig_{i}")),
        ]);
    }
    db.bulk_insert_positional("rels", seed)?;
    let _ = db.compact()?;

    let q_scan_asc =
        db.prepare("GET rels SCAN ORDER BY id ASC SELECT id, src, tgt, kind, note;")?;
    let q_scan_desc = db.prepare("GET rels SCAN ORDER BY id DESC SELECT id, note;")?;
    let q_cov_scan = db.prepare("GET rels SCAN SELECT id, src, tgt, kind;")?;
    let q_by_kind_asc = db.prepare("GET rels WHERE kind = $k ORDER BY id ASC SELECT id, note;")?;
    let q_by_kind_desc =
        db.prepare("GET rels WHERE kind = $k ORDER BY id DESC SELECT id, note;")?;
    let q_pk_range_asc =
        db.prepare("GET rels WHERE id BETWEEN $lo AND $hi ORDER BY id ASC SELECT id, note;")?;
    let q_pk_range_desc =
        db.prepare("GET rels WHERE id BETWEEN $lo AND $hi ORDER BY id DESC SELECT id, note;")?;
    let q_idx_range = db.prepare(
        "GET rels WHERE src >= $lo AND src <= $hi ORDER BY src ASC, id ASC SELECT id, src, note;",
    )?;

    db.transaction(|tx| {
        // Pass 1 mutations inside open transaction:
        // - Insert before min PK (id = 5)
        // - Insert between committed PKs (id = 255)
        // - Insert past max PK (id = 1050)
        // - Update non-indexed column on committed row (id = 20)
        // - Update indexed column `kind` on committed row (id = 30: imports -> calls)
        // - Delete committed row (id = 40)
        tx.execute(
            "PUT rels { id: 5, src: 0, tgt: 50, kind: 'calls', note: 'before_min' };",
            &params! {},
        )?;
        tx.execute(
            "PUT rels { id: 255, src: 2, tgt: 2550, kind: 'calls', note: 'mid_insert' };",
            &params! {},
        )?;
        tx.execute(
            "PUT rels { id: 1050, src: 4, tgt: 10500, kind: 'calls', note: 'past_max' };",
            &params! {},
        )?;
        tx.bulk_update_by_pk(
            "rels",
            &["note"],
            vec![(Value::I64(20), vec![Value::Str("updated_20".into())])],
        )?;
        tx.bulk_update_by_pk(
            "rels",
            &["kind", "note"],
            vec![(
                Value::I64(30),
                vec![
                    Value::Str("calls".into()),
                    Value::Str("reindexed_30".into()),
                ],
            )],
        )?;
        tx.execute("DELETE rels WHERE id = 40;", &params! {})?;

        // Full scan ASC via query_each (streaming two-cursor merge on data table)
        let mut asc_ids = Vec::new();
        let mut note_20 = String::new();
        let mut note_30 = String::new();
        tx.query_each(&q_scan_asc, &params! {}, |row| {
            let id: i64 = row.get_at(0)?;
            let note: String = row.get_at(4)?;
            if id == 20 {
                note_20 = note;
            } else if id == 30 {
                note_30 = note;
            }
            asc_ids.push(id);
            Ok(ControlFlow::Continue(()))
        })?;
        assert_eq!(asc_ids.len(), 102); // 100 + 3 inserts - 1 delete
        assert_eq!(asc_ids.first(), Some(&5));
        assert_eq!(asc_ids.last(), Some(&1050));
        assert!(asc_ids.windows(2).all(|w| w[0] < w[1]));
        assert!(!asc_ids.contains(&40));
        assert!(asc_ids.contains(&255));
        assert_eq!(note_20, "updated_20");
        assert_eq!(note_30, "reindexed_30");

        // Full scan DESC via query_each
        let mut desc_ids = Vec::new();
        tx.query_each(&q_scan_desc, &params! {}, |row| {
            desc_ids.push(row.get_at::<i64>(0)?);
            Ok(ControlFlow::Continue(()))
        })?;
        let mut expected_desc = asc_ids.clone();
        expected_desc.reverse();
        assert_eq!(desc_ids, expected_desc);

        // Early stop via ControlFlow::Break(())
        let mut stopped_early = Vec::new();
        tx.query_each(&q_scan_asc, &params! {}, |row| {
            stopped_early.push(row.get_at::<i64>(0)?);
            if stopped_early.len() == 4 {
                Ok(ControlFlow::Break(()))
            } else {
                Ok(ControlFlow::Continue(()))
            }
        })?;
        assert_eq!(stopped_early, vec![5, 10, 20, 30]);

        // Covering full scan inside dirty transaction
        assert!(q_cov_scan.uses_covering_index());
        let mut cov_ids = Vec::new();
        tx.query_each(&q_cov_scan, &params! {}, |row| {
            cov_ids.push(row.get_at::<i64>(0)?);
            Ok(ControlFlow::Continue(()))
        })?;
        cov_ids.sort_unstable();
        assert_eq!(cov_ids, asc_ids);

        // Secondary index scan ASC & DESC inside dirty transaction (both idx & data changed!)
        let mut calls_asc = Vec::new();
        tx.query_each_1(&q_by_kind_asc, "k", &Value::Str("calls".into()), |row| {
            calls_asc.push((row.get_at::<i64>(0)?, row.get_at::<String>(1)?));
            Ok(ControlFlow::Continue(()))
        })?;
        // 50 original even rows - 1 deleted (40) + 1 reindexed (30) + 3 inserted (5, 255, 1050) = 53
        assert_eq!(calls_asc.len(), 53);
        assert_eq!(calls_asc.first(), Some(&(5, "before_min".into())));
        assert_eq!(calls_asc.last(), Some(&(1050, "past_max".into())));
        assert!(
            calls_asc
                .iter()
                .any(|(id, n)| *id == 20 && n == "updated_20")
        );
        assert!(
            calls_asc
                .iter()
                .any(|(id, n)| *id == 30 && n == "reindexed_30")
        );
        assert!(!calls_asc.iter().any(|(id, _)| *id == 40));

        let mut calls_desc = Vec::new();
        tx.query_each_1(&q_by_kind_desc, "k", &Value::Str("calls".into()), |row| {
            calls_desc.push(row.get_at::<i64>(0)?);
            Ok(ControlFlow::Continue(()))
        })?;
        let expected_calls_desc: Vec<i64> = calls_asc.iter().rev().map(|(id, _)| *id).collect();
        assert_eq!(calls_desc, expected_calls_desc);

        // PK range scans (ASC & DESC) inside dirty transaction
        let range_asc = tx.query_prepared_args(
            &q_pk_range_asc,
            &[("lo", Value::I64(5)), ("hi", Value::I64(50))],
        )?;
        let r_ids: Vec<i64> = range_asc
            .iter()
            .map(|r| r.get_at::<i64>(0))
            .collect::<Result<_, _>>()?;
        assert_eq!(r_ids, vec![5, 10, 20, 30, 50]);

        let range_desc = tx.query_prepared_args(
            &q_pk_range_desc,
            &[("lo", Value::I64(5)), ("hi", Value::I64(50))],
        )?;
        let r_desc_ids: Vec<i64> = range_desc
            .iter()
            .map(|r| r.get_at::<i64>(0))
            .collect::<Result<_, _>>()?;
        assert_eq!(r_desc_ids, vec![50, 30, 20, 10, 5]);

        // Index range scan inside dirty transaction
        let idx_range = tx.query_prepared_args(
            &q_idx_range,
            &[("lo", Value::I64(0)), ("hi", Value::I64(0))],
        )?;
        let idx_range_ids: Vec<i64> = idx_range
            .iter()
            .map(|r| r.get_at::<i64>(0))
            .collect::<Result<_, _>>()?;
        assert_eq!(idx_range_ids.first(), Some(&5));
        assert!(idx_range_ids.windows(2).all(|w| w[0] < w[1]));

        // Pass 2 mutation inside the SAME transaction, then commit and verify parity
        tx.bulk_update_by_pk(
            "rels",
            &["note"],
            vec![(Value::I64(50), vec![Value::Str("pass2_50".into())])],
        )?;
        Ok(())
    })?;

    let post_note: Option<String> =
        db.query_scalar("GET rels WHERE id = 50 SELECT note;", &params! {})?;
    assert_eq!(post_note.as_deref(), Some("pass2_50"));
    let post_count: Option<i64> = db.query_scalar("GET rels SCAN SELECT COUNT(*);", &params! {})?;
    assert_eq!(post_count, Some(102));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn fr12_fullscan_covering_index_selection_and_value_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    use std::ops::ControlFlow;

    let db = Database::in_memory()?;
    db.execute(
        "TABLE symbols {
            rowid i64 PRIMARY KEY,
            id str UNIQUE,
            file_id i64,
            name str,
            kind str,
            signature str,
            doc str,
            body str,
            INDEX idx_file (file_id) INCLUDE (name)
        };",
        &params! {},
    )?;
    db.execute(
        "TABLE rels {
            rowid i64 PRIMARY KEY,
            src i64,
            tgt i64?,
            confidence f64?,
            kind str,
            file_id i64,
            col_a str,
            col_b str,
            col_c str,
            INDEX idx_src (src) INCLUDE (tgt, confidence),
            INDEX idx_conf_desc (confidence DESC) INCLUDE (kind)
        };",
        &params! {},
    )?;

    db.bulk_insert_positional(
        "symbols",
        vec![
            vec![
                Value::I64(1),
                Value::Str("src/lib.rs::Alpha".into()),
                Value::I64(10),
                Value::Str("Alpha".into()),
                Value::Str("fn".into()),
                Value::Str("fn alpha()".into()),
                Value::Str("doc".into()),
                Value::Str("body".into()),
            ],
            vec![
                Value::I64(2),
                Value::Str("src/λ.rs::β\0nul".into()),
                Value::I64(10),
                Value::Str("Beta".into()),
                Value::Str("struct".into()),
                Value::Str("struct Beta".into()),
                Value::Str("doc".into()),
                Value::Str("body".into()),
            ],
        ],
    )?;

    db.bulk_insert_positional(
        "rels",
        vec![
            vec![
                Value::I64(1),
                Value::I64(100),
                Value::I64(200),
                Value::F64(0.95),
                Value::Str("calls".into()),
                Value::I64(1),
                Value::Str("a".into()),
                Value::Str("b".into()),
                Value::Str("c".into()),
            ],
            vec![
                Value::I64(2),
                Value::I64(-50),
                Value::Null,
                Value::Null,
                Value::Str("unresolved".into()),
                Value::I64(1),
                Value::Str("a".into()),
                Value::Str("b".into()),
                Value::Str("c".into()),
            ],
            vec![
                Value::I64(3),
                Value::I64(300),
                Value::I64(400),
                Value::F64(-0.25),
                Value::Str("weak".into()),
                Value::I64(2),
                Value::Str("a".into()),
                Value::Str("b".into()),
                Value::Str("c".into()),
            ],
        ],
    )?;

    // 1. UNIQUE(id) covers `GET symbols SCAN SELECT rowid, id;`
    let q_sym_ids = db.prepare("GET symbols SCAN SELECT rowid, id;")?;
    assert!(q_sym_ids.uses_covering_index());
    let mut sym_pairs = Vec::new();
    db.query_each(&q_sym_ids, &params! {}, |row| {
        sym_pairs.push((row.get_at::<i64>(0)?, row.get_at::<String>(1)?));
        Ok(ControlFlow::Continue(()))
    })?;
    sym_pairs.sort_by_key(|(id, _)| *id);
    assert_eq!(
        sym_pairs,
        vec![
            (1, "src/lib.rs::Alpha".to_owned()),
            (2, "src/λ.rs::β\0nul".to_owned()),
        ]
    );

    // Ad-hoc query uses the same covering path and matches prepared output.
    let adhoc = db.query("GET symbols SCAN SELECT rowid, id;", &params! {})?;
    let mut adhoc_pairs: Vec<(i64, String)> = adhoc
        .iter()
        .map(|r| Ok((r.get_at::<i64>(0)?, r.get_at::<String>(1)?)))
        .collect::<Result<_, hpql_embedded::Error>>()?;
    adhoc_pairs.sort_by_key(|(id, _)| *id);
    assert_eq!(adhoc_pairs, sym_pairs);

    // 2. Strict mode still rejects FullScan without explicit `SCAN`.
    let q_no_scan = db.prepare("GET symbols SELECT rowid, id;")?;
    assert!(db.query_prepared(&q_no_scan, &params! {}).is_err());

    // 3. Covering FullScan on `idx_src (src) INCLUDE (tgt, confidence)` with WHERE filter.
    let q_rel_cov = db.prepare("GET rels SCAN SELECT src, tgt, confidence;")?;
    assert!(q_rel_cov.uses_covering_index());
    let rel_rows = db.query_prepared(&q_rel_cov, &params! {})?;
    assert_eq!(rel_rows.len(), 3);
    let mut src_vals: Vec<(i64, Option<i64>)> = rel_rows
        .iter()
        .map(|r| Ok((r.get_at::<i64>(0)?, r.get_at::<Option<i64>>(1)?)))
        .collect::<Result<_, hpql_embedded::Error>>()?;
    src_vals.sort_by_key(|(s, _)| *s);
    assert_eq!(
        src_vals,
        vec![(-50, None), (100, Some(200)), (300, Some(400))]
    );

    // Non-range filter (`!=`) cannot use `idx_conf_desc` range scan -> uses covering FullScan on `idx_src`!
    let q_rel_filtered =
        db.prepare("GET rels SCAN WHERE tgt IS NOT NULL AND confidence != -0.25 SELECT src, tgt;")?;
    assert!(q_rel_filtered.uses_covering_index());
    let filt = db.query_prepared(&q_rel_filtered, &params! {})?;
    assert_eq!(filt.len(), 1);
    assert_eq!(filt.first().unwrap().get_at::<i64>(0)?, 100);
    assert_eq!(filt.first().unwrap().get_at::<i64>(1)?, 200);

    // 4. DESC covering index (`idx_conf_desc`) serves both ORDER BY confidence DESC and ASC!
    let q_desc =
        db.prepare("GET rels SCAN ORDER BY confidence DESC SELECT rowid, confidence, kind;")?;
    assert!(q_desc.uses_covering_index());
    let desc_rows = db.query_prepared(&q_desc, &params! {})?;
    let desc_ids: Vec<i64> = desc_rows
        .iter()
        .map(|r| r.get_at::<i64>(0))
        .collect::<Result<_, _>>()?;
    assert_eq!(desc_ids, vec![1, 3, 2]); // 0.95, -0.25, NULL

    let q_asc = db.prepare(
        "GET rels SCAN ORDER BY confidence ASC, rowid DESC SELECT rowid, confidence, kind;",
    )?;
    assert!(q_asc.uses_covering_index());
    let asc_rows = db.query_prepared(&q_asc, &params! {})?;
    let asc_ids: Vec<i64> = asc_rows
        .iter()
        .map(|r| r.get_at::<i64>(0))
        .collect::<Result<_, _>>()?;
    assert_eq!(asc_ids, vec![2, 3, 1]); // NULL, -0.25, 0.95

    // 5. Non-covered projection or incompatible PK order does NOT claim covering index.
    let q_non_cov = db.prepare("GET symbols SCAN SELECT rowid, body;")?;
    assert!(!q_non_cov.uses_covering_index());
    let q_pk_order = db.prepare("GET symbols SCAN ORDER BY rowid ASC SELECT rowid, id;")?;
    assert!(!q_pk_order.uses_covering_index());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn fr13_kway_streaming_merge_many_segments_monotonic_bulk_and_segment_count()
-> Result<(), Box<dyn std::error::Error>> {
    use std::ops::ControlFlow;

    #[derive(Debug, PartialEq, Eq)]
    struct Fr13Snapshot {
        cnt: i64,
        all_asc: Vec<(i64, i64)>,
        all_desc: Vec<(i64, i64)>,
        file4: Vec<(i64, i64)>,
        calls_asc: Vec<(i64, i64)>,
        calls_desc: Vec<(i64, i64)>,
        range_asc: Vec<(i64, i64)>,
        range_desc: Vec<(i64, i64)>,
    }

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("fr13_many_segs.hpqldb");
    let db = OpenOptions::new()
        .unencrypted()
        .durability(StorageDurability::None)
        .open(&db_path)?;
    db.execute(
        "TABLE items {
            id i64 PRIMARY KEY,
            uid str UNIQUE,
            file_id i64,
            kind str,
            val i64,
            INDEX idx_file (file_id) INCLUDE (kind, val),
            INDEX idx_kind (kind) INCLUDE (file_id, val)
        };",
        &params! {},
    )?;

    // Commit 15 separate BulkLoader batches (15 segments >> old 5-segment overlay threshold!).
    let batches = 15_i64;
    let per_batch = 30_i64;
    for b in 0..batches {
        let mut loader = db.bulk_loader();
        for j in 0..per_batch {
            let id = b * per_batch + j + 1;
            loader.push(
                "items",
                vec![
                    Value::I64(id),
                    Value::Str(format!("u_{id:05}")),
                    Value::I64(b + 1),
                    Value::Str(if id % 3 == 0 { "calls" } else { "refs" }.into()),
                    Value::I64(id * 10),
                ],
            );
        }
        let n = loader.finish()?;
        assert_eq!(n, usize::try_from(per_batch)?);
    }
    assert!(
        db.segment_count()? >= 15,
        "expected >= 15 segments, got {}",
        db.segment_count()?
    );

    // Cross-batch UNIQUE enforcement still rejects duplicates even with monotonic PKs!
    {
        let mut dup_loader = db.bulk_loader();
        dup_loader.push(
            "items",
            vec![
                Value::I64(999_999),
                Value::Str("u_00042".into()),
                Value::I64(99),
                Value::Str("calls".into()),
                Value::I64(1),
            ],
        );
        assert!(dup_loader.finish().is_err());
    }

    // Disjoint multi-segment O(K) COUNT(*) before any tombstones!
    let count_before: Option<i64> =
        db.query_scalar("GET items SCAN SELECT COUNT(*);", &params! {})?;
    assert_eq!(count_before, Some(batches * per_batch));

    // Add flushed delta segment with tombstones & overwrites + live WAL mem_entries!
    db.execute("DELETE items WHERE id = 15;", &params! {})?;
    db.execute("UPDATE items WHERE id = 120 SET val = 9999;", &params! {})?;
    db.flush()?;
    db.execute("DELETE items WHERE id = 300;", &params! {})?;
    db.execute("UPDATE items WHERE id = 420 SET val = 8888;", &params! {})?;
    db.execute(
        "PUT items { id: 500, uid: 'u_00500', file_id: 16, kind: 'calls', val: 5000 };",
        &params! {},
    )?;

    let segs_before = db.segment_count()?;
    assert!(segs_before >= 16);

    let q_all_asc = db.prepare("GET items SCAN ORDER BY id ASC SELECT id, val;")?;
    let q_all_desc = db.prepare("GET items SCAN ORDER BY id DESC SELECT id, val;")?;
    let q_file = db.prepare("GET items WHERE file_id = $f ORDER BY id ASC SELECT id, val;")?;
    let q_kind_asc = db.prepare("GET items WHERE kind = $k ORDER BY id ASC SELECT id, val;")?;
    let q_kind_desc =
        db.prepare("GET items WHERE kind = $k ORDER BY id DESC LIMIT 10 SELECT id, val;")?;
    let q_range =
        db.prepare("GET items WHERE id BETWEEN 115 AND 125 ORDER BY id ASC SELECT id, val;")?;
    let q_range_desc =
        db.prepare("GET items WHERE id BETWEEN 115 AND 125 ORDER BY id DESC SELECT id, val;")?;

    let snapshot_queries = |db: &Database| -> Result<Fr13Snapshot, hpql_embedded::Error> {
        let cnt: i64 = db
            .query_scalar("GET items SCAN SELECT COUNT(*);", &params! {})?
            .unwrap_or(-1);
        let mut all_asc = Vec::new();
        db.query_each(&q_all_asc, &params! {}, |r| {
            all_asc.push((r.get_at::<i64>(0)?, r.get_at::<i64>(1)?));
            Ok(ControlFlow::Continue(()))
        })?;
        let mut all_desc = Vec::new();
        db.query_each(&q_all_desc, &params! {}, |r| {
            all_desc.push((r.get_at::<i64>(0)?, r.get_at::<i64>(1)?));
            Ok(ControlFlow::Continue(()))
        })?;
        let collect_pairs =
            |rows: hpql_embedded::Rows| -> Result<Vec<(i64, i64)>, hpql_embedded::Error> {
                rows.iter()
                    .map(|r| Ok((r.get_at::<i64>(0)?, r.get_at::<i64>(1)?)))
                    .collect()
            };
        let file4 = collect_pairs(db.query_prepared_1(&q_file, "f", &Value::I64(4))?)?;
        let calls_asc =
            collect_pairs(db.query_prepared_1(&q_kind_asc, "k", &Value::Str("calls".into()))?)?;
        let calls_desc =
            collect_pairs(db.query_prepared_1(&q_kind_desc, "k", &Value::Str("calls".into()))?)?;
        let range_asc = collect_pairs(db.query_prepared(&q_range, &params! {})?)?;
        let range_desc = collect_pairs(db.query_prepared(&q_range_desc, &params! {})?)?;
        Ok(Fr13Snapshot {
            cnt,
            all_asc,
            all_desc,
            file4,
            calls_asc,
            calls_desc,
            range_asc,
            range_desc,
        })
    };

    let before = snapshot_queries(&db)?;
    // 450 - 2 deletes (15, 300) + 1 insert (500) = 449
    assert_eq!(before.cnt, 449);
    assert_eq!(before.all_asc.len(), 449);
    assert_eq!(before.all_desc.len(), 449);
    assert!(before.all_asc.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(before.all_desc.windows(2).all(|w| w[0].0 > w[1].0));
    assert!(before.all_asc.contains(&(120, 9999)));
    assert!(before.all_asc.contains(&(420, 8888)));
    assert!(before.all_asc.contains(&(500, 5000)));
    assert!(!before.all_asc.iter().any(|(id, _)| *id == 15 || *id == 300));
    assert_eq!(before.file4.len(), 30); // file_id=4 (IDs 91..=120)
    assert_eq!(before.calls_desc.len(), 10); // LIMIT 10 early stop on k-way reverse merge

    // Compact to 1 segment and verify 100% bit-for-bit identical results!
    assert!(db.compact()?);
    assert_eq!(db.segment_count()?, 1);
    let after = snapshot_queries(&db)?;
    assert_eq!(before, after);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn bug6_and_fr16_cached_point_lookups_sorted_bulk_update_and_auto_compact()
-> Result<(), Box<dyn std::error::Error>> {
    use std::ops::ControlFlow;

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("bug6_fr16.hpqldb");
    let db = OpenOptions::new()
        .unencrypted()
        .cache_bytes(4 * 1024 * 1024)
        .durability(StorageDurability::None)
        .auto_compact_segments(Some(6))
        .open(&db_path)?;
    assert_eq!(db.auto_compact_segments()?, Some(6));

    db.execute(
        "TABLE items {
            id i64 PRIMARY KEY,
            cat str,
            val i64,
            payload str,
            INDEX idx_cat (cat)
        };",
        &params! {},
    )?;

    // 10 sequential BulkLoader batches with auto_compact_segments(Some(6)) stays bounded <= 6!
    let mut next_id = 1_i64;
    for b in 0..10_i64 {
        let mut loader = db.bulk_loader();
        for _ in 0..50_i64 {
            loader.push(
                "items",
                vec![
                    Value::I64(next_id),
                    Value::Str(format!("cat_{}", b % 4)),
                    Value::I64(next_id),
                    Value::Str(format!("payload_{next_id:05}")),
                ],
            );
            next_id += 1;
        }
        loader.finish()?;
        assert!(
            db.segment_count()? <= 6,
            "auto_compact_segments(6) should bound segments, got {}",
            db.segment_count()?
        );
    }

    // Disable auto-compact and push 8 more disjoint batches to exercise DisjointSorted cursor!
    db.set_auto_compact_segments(None)?;
    assert_eq!(db.auto_compact_segments()?, None);
    for b in 0..8_i64 {
        let mut loader = db.bulk_loader();
        for _ in 0..50_i64 {
            loader.push(
                "items",
                vec![
                    Value::I64(next_id),
                    Value::Str(format!("cat_{}", b % 4)),
                    Value::I64(next_id),
                    Value::Str(format!("payload_{next_id:05}")),
                ],
            );
            next_id += 1;
        }
        loader.finish()?;
    }
    assert!(db.segment_count()? >= 8);

    // Non-covering secondary index scan across disjoint segments + dirty tx + unsorted bulk_update_by_pk
    // (including a duplicate PK to verify stable sorting preserves last-write-wins!).
    let q_cat = db.prepare("GET items WHERE cat = $c SELECT id, val, payload;")?;
    db.transaction(|tx| {
        let updates = vec![
            (Value::I64(750), vec![Value::I64(7500)]),
            (Value::I64(10), vec![Value::I64(1000)]),
            (Value::I64(400), vec![Value::I64(4000)]),
            (Value::I64(10), vec![Value::I64(1001)]), // duplicate PK -> must win!
            (Value::I64(250), vec![Value::I64(2500)]),
        ];
        let affected = tx.bulk_update_by_pk("items", &["val"], updates)?;
        assert_eq!(affected, 5);

        let mut seen_10 = None;
        let mut seen_750 = None;
        let mut count = 0usize;
        tx.query_each_1(&q_cat, "c", &Value::Str("cat_0".into()), |r| {
            let id: i64 = r.get_at(0)?;
            let val: i64 = r.get_at(1)?;
            if id == 10 {
                seen_10 = Some(val);
            } else if id == 750 {
                seen_750 = Some(val);
            }
            count += 1;
            Ok(ControlFlow::Continue(()))
        })?;
        assert_eq!(seen_10, Some(1001));
        assert!(count > 100);
        // cat_0 has batches 0, 4, 8 (first loop) + 0, 4 (second loop); id 750 is in batch 4 -> cat_0
        assert_eq!(seen_750, Some(7500));
        Ok(())
    })?;

    drop(db);
    let reopened = OpenOptions::new().unencrypted().open(&db_path)?;
    assert_eq!(
        reopened.query_scalar::<i64>("GET items WHERE id = 10 SELECT val;", &params! {})?,
        Some(1001)
    );
    assert_eq!(
        reopened.query_scalar::<i64>("GET items WHERE id = 750 SELECT val;", &params! {})?,
        Some(7500)
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn fr14_write_transaction_conflict_fail_closed_and_read_coarsening()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::{Arc, Barrier};

    let dir = tempfile::tempdir()?;
    let db = Arc::new(
        OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::None)
            .open(dir.path().join("fr14.hpqldb"))?,
    );
    db.execute("TABLE nodes { id i64 PRIMARY KEY, v i64 };", &params! {})?;

    // Seed 4,200 rows (> COARSE_KEY_THRESHOLD = 4,096).
    let rows: Vec<Vec<Value>> = (1..=4_200_i64)
        .map(|i| vec![Value::I64(i), Value::I64(i * 2)])
        .collect();
    db.bulk_insert_positional("nodes", rows)?;
    let _ = db.compact()?;

    let q_one = db.prepare("GET nodes WHERE id = $id SELECT v;")?;

    // 1. Normal transaction reading > 4,096 distinct keys coarsens cleanly & commits!
    db.transaction(|tx| {
        for id in 1..=4_200_i64 {
            let r = tx.query_prepared_1(&q_one, "id", &Value::I64(id))?;
            assert_eq!(r.len(), 1);
        }
        tx.bulk_update_by_pk(
            "nodes",
            &["v"],
            vec![(Value::I64(1), vec![Value::I64(999)])],
        )?;
        Ok(())
    })?;
    assert_eq!(
        db.query_scalar::<i64>("GET nodes WHERE id = 1 SELECT v;", &params! {})?,
        Some(999)
    );

    // 2. Exclusive write_transaction reads + writes with track_reads = false.
    db.write_transaction(|tx| {
        let r = tx.query_prepared_1(&q_one, "id", &Value::I64(2))?;
        assert_eq!(r.first().unwrap().get_at::<i64>(0)?, 4);
        tx.bulk_update_by_pk(
            "nodes",
            &["v"],
            vec![(Value::I64(2), vec![Value::I64(222)])],
        )?;
        Ok(())
    })?;
    assert_eq!(
        db.query_scalar::<i64>("GET nodes WHERE id = 2 SELECT v;", &params! {})?,
        Some(222)
    );

    // 3. Fail-closed conflict detection if an external commit intervenes during write_transaction!
    let b_started = Arc::new(Barrier::new(2));
    let b_committed = Arc::new(Barrier::new(2));
    let db_bg = Arc::clone(&db);
    let bs = Arc::clone(&b_started);
    let bc = Arc::clone(&b_committed);
    let handle = std::thread::spawn(move || -> Result<(), hpql_embedded::Error> {
        bs.wait();
        db_bg.execute("UPDATE nodes WHERE id = 3 SET v = 333;", &params! {})?;
        bc.wait();
        Ok(())
    });

    let conflict_res = db.write_transaction(|tx| {
        b_started.wait();
        b_committed.wait();
        tx.bulk_update_by_pk(
            "nodes",
            &["v"],
            vec![(Value::I64(4), vec![Value::I64(444)])],
        )?;
        Ok(())
    });
    handle.join().expect("bg thread panicked")?;
    assert!(
        matches!(conflict_res, Err(hpql_embedded::Error::TransactionConflict)),
        "expected TransactionConflict on intervening commit, got {conflict_res:?}"
    );
    // Neither silent overwrite nor lost update: id=3 has 333, id=4 stays 8!
    assert_eq!(
        db.query_scalar::<i64>("GET nodes WHERE id = 3 SELECT v;", &params! {})?,
        Some(333)
    );
    assert_eq!(
        db.query_scalar::<i64>("GET nodes WHERE id = 4 SELECT v;", &params! {})?,
        Some(8)
    );

    // 4. write_transaction_with_retry succeeds cleanly.
    db.write_transaction_with_retry(4, |tx| {
        tx.bulk_update_by_pk(
            "nodes",
            &["v"],
            vec![(Value::I64(4), vec![Value::I64(444)])],
        )?;
        Ok(())
    })?;
    assert_eq!(
        db.query_scalar::<i64>("GET nodes WHERE id = 4 SELECT v;", &params! {})?,
        Some(444)
    );
    Ok(())
}

#[test]
fn fr15_large_transaction_commits_directly_to_segment_and_refreshes_reader()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("fr15_direct_seg.hpqldb");

    let db = OpenOptions::new()
        .unencrypted()
        .cache_bytes(2 * 1024 * 1024)
        .durability(StorageDurability::Normal)
        .open(&db_path)?;
    db.execute(
        "TABLE blobs {
            id i64 PRIMARY KEY,
            tag str,
            body str,
            INDEX idx_tag (tag)
        };",
        &params! {},
    )?;

    // Leave a small WAL commit in MemTable BEFORE the large commit to verify ordering!
    db.execute(
        "PUT blobs { id: 0, tag: 'small', body: 'from-wal' };",
        &params! {},
    )?;

    let reader = OpenOptions::new()
        .unencrypted()
        .read_only(true)
        .open(&db_path)?;
    assert_eq!(
        reader.query_scalar::<String>("GET blobs WHERE id = 0 SELECT body;", &params! {})?,
        Some("from-wal".to_owned())
    );

    // Stage > 8 MiB of rows in one transaction (10,000 rows x ~1 KiB = ~10 MiB > DEFAULT_MEM_FLUSH_BYTES).
    let payload = "x".repeat(1_000);
    let rows: Vec<Vec<Value>> = (1..=10_000_i64)
        .map(|i| {
            vec![
                Value::I64(i),
                Value::Str(format!("t_{}", i % 10)),
                Value::Str(format!("{payload}_{i}")),
            ]
        })
        .collect();
    db.write_transaction(|tx| {
        tx.bulk_insert_positional("blobs", rows)?;
        Ok(())
    })?;

    // Direct-to-segment commit published immutable segments without needing explicit flush!
    assert!(db.segment_count()? >= 2);
    assert!(reader.refresh_snapshot()?);
    assert_eq!(
        reader.query_scalar::<i64>("GET blobs SCAN SELECT COUNT(*);", &params! {})?,
        Some(10_001)
    );
    assert_eq!(
        reader.query_scalar::<i64>("GET blobs WHERE tag = 't_7' SELECT COUNT(*);", &params! {})?,
        Some(1_000)
    );

    drop(reader);
    drop(db);
    let reopened = OpenOptions::new().unencrypted().open(&db_path)?;
    assert_eq!(
        reopened.query_scalar::<String>("GET blobs WHERE id = 0 SELECT body;", &params! {})?,
        Some("from-wal".to_owned())
    );
    assert_eq!(
        reopened.query_scalar::<i64>("GET blobs SCAN SELECT COUNT(*);", &params! {})?,
        Some(10_001)
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines, clippy::float_cmp)]
fn fr17_zero_copy_rowref_borrowed_column_access() -> Result<(), Box<dyn std::error::Error>> {
    use std::ops::ControlFlow;

    let db = Database::in_memory()?;
    db.execute(
        "TABLE items {
            id i64 PRIMARY KEY,
            name str,
            opt_note str?,
            score f64,
            cnt i32,
            flag bool,
            raw bytes,
            desc_tag str,
            INDEX idx_cov (name) INCLUDE (opt_note, score, cnt, flag, raw),
            INDEX idx_desc (desc_tag DESC) INCLUDE (name)
        };",
        &params! {},
    )?;

    let nul_str = "alpha\0beta".to_owned();
    db.bulk_insert_positional(
        "items",
        vec![
            vec![
                Value::I64(1),
                Value::Str("alpha".into()),
                Value::Str("note_1".into()),
                Value::F64(1.25),
                Value::I32(10),
                Value::Bool(true),
                Value::Bytes(vec![1, 2, 3]),
                Value::Str("z_tag".into()),
            ],
            vec![
                Value::I64(2),
                Value::Str(nul_str.clone()),
                Value::Null,
                Value::F64(-3.5),
                Value::I32(-42),
                Value::Bool(false),
                Value::Bytes(vec![0xDE, 0xAD]),
                Value::Str("a_tag".into()),
            ],
            vec![
                Value::I64(3),
                Value::Str("gamma".into()),
                Value::Str("note_3".into()),
                Value::F64(9.0),
                Value::I32(99),
                Value::Bool(true),
                Value::Bytes(Vec::new()),
                Value::Str("m_tag".into()),
            ],
        ],
    )?;

    // 1. Data-table FullScan via query_each (StreamRowBacking::Indexed).
    let q_full = db.prepare(
        "GET items SCAN ORDER BY id ASC SELECT id, name, opt_note, score, cnt, flag, raw;",
    )?;
    let mut seen_full = Vec::new();
    db.query_each(&q_full, &params! {}, |row| {
        assert_eq!(row.len(), 7);
        assert!(!row.is_empty());
        let id = row.i64_col(0).expect("id i64");
        let name = row.str_col(1).expect("name str").to_owned();
        let note = row.str_col(2).map(str::to_owned);
        let note_null = row.is_null_col(2);
        let score = row.f64_col(3).expect("score f64");
        let cnt = row.i32_col(4).expect("cnt i32");
        let flag = row.bool_col(5).expect("flag bool");
        let raw = row.bytes_col(6).expect("raw bytes").to_vec();
        assert_eq!(note.is_none(), note_null);
        // Lazy get_at & lazy values()/to_json() still work seamlessly on the same RowRef!
        assert_eq!(row.get_at::<i64>(0)?, id);
        if id == 2 {
            assert_eq!(row.values().len(), 7);
            assert_eq!(row.to_json()["id"], serde_json::json!(2));
        }
        seen_full.push((id, name, note, score, cnt, flag, raw));
        Ok(ControlFlow::Continue(()))
    })?;
    assert_eq!(seen_full.len(), 3);
    assert_eq!(seen_full[0].1, "alpha");
    assert_eq!(seen_full[0].2.as_deref(), Some("note_1"));
    assert_eq!(seen_full[0].3, 1.25);
    assert_eq!(seen_full[0].4, 10);
    assert!(seen_full[0].5);
    assert_eq!(seen_full[0].6, vec![1, 2, 3]);
    assert_eq!(seen_full[1].1, nul_str);
    assert_eq!(seen_full[1].2, None);
    assert_eq!(seen_full[1].3, -3.5);
    assert_eq!(seen_full[1].4, -42);
    assert!(!seen_full[1].5);
    assert_eq!(seen_full[1].6, vec![0xDE, 0xAD]);

    // 2. Covering FullScan over idx_cov (tests DirectStr, ScratchStr with embedded NUL, Pk, IncludeCol).
    let q_cov_full =
        db.prepare("GET items SCAN SELECT id, name, opt_note, score, cnt, flag, raw;")?;
    assert!(q_cov_full.uses_covering_index());
    let mut cov_rows = Vec::new();
    db.query_each(&q_cov_full, &params! {}, |row| {
        cov_rows.push((
            row.i64_col(0).unwrap(),
            row.str_col(1).unwrap().to_owned(),
            row.is_null_col(2),
            row.f64_col(3).unwrap(),
            row.i32_col(4).unwrap(),
            row.bool_col(5).unwrap(),
            row.bytes_col(6).unwrap().to_vec(),
        ));
        Ok(ControlFlow::Continue(()))
    })?;
    assert_eq!(cov_rows.len(), 3);
    assert!(cov_rows.iter().any(|r| r.0 == 2
        && r.1 == nul_str
        && r.2
        && r.4 == -42
        && r.6 == vec![0xDE, 0xAD]));

    // 3. Covering IndexScan with PrefixParam (`WHERE name = $n`).
    let q_cov_idx =
        db.prepare("GET items WHERE name = $n SELECT id, name, opt_note, score, cnt, flag, raw;")?;
    assert!(q_cov_idx.uses_covering_index());
    let mut hits = 0usize;
    db.query_each_1(&q_cov_idx, "n", &Value::Str(nul_str.clone()), |row| {
        assert_eq!(row.i64_col(0), Some(2));
        assert_eq!(row.str_col(1), Some(nul_str.as_str()));
        assert!(row.is_null_col(2));
        assert_eq!(row.f64_col(3), Some(-3.5));
        assert_eq!(row.i32_col(4), Some(-42));
        assert_eq!(row.bool_col(5), Some(false));
        assert_eq!(row.bytes_col(6), Some(&[0xDE, 0xAD][..]));
        hits += 1;
        Ok(ControlFlow::Continue(()))
    })?;
    assert_eq!(hits, 1);

    // 4. Covering DESC key scan (tests XOR-inverted ScratchStr decoding in zero-copy stream).
    let q_desc =
        db.prepare("GET items SCAN ORDER BY desc_tag DESC, id ASC SELECT id, desc_tag, name;")?;
    assert!(q_desc.uses_covering_index());
    let mut desc_tags = Vec::new();
    db.query_each(&q_desc, &params! {}, |row| {
        desc_tags.push((
            row.i64_col(0).unwrap(),
            row.str_col(1).unwrap().to_owned(),
            row.str_col(2).unwrap().to_owned(),
        ));
        Ok(ControlFlow::Continue(()))
    })?;
    assert_eq!(
        desc_tags,
        vec![
            (1, "z_tag".to_owned(), "alpha".to_owned()),
            (3, "m_tag".to_owned(), "gamma".to_owned()),
            (2, "a_tag".to_owned(), nul_str),
        ]
    );

    // 5. PkLookup & PkRangeScan via query_each + tx.query_each + materialized Rows::iter().
    let q_pk = db.prepare("GET items WHERE id = $id SELECT id, name, score;")?;
    let mut pk_ok = false;
    db.query_each_1(&q_pk, "id", &Value::I64(3), |row| {
        assert_eq!(row.i64_col(0), Some(3));
        assert_eq!(row.str_col(1), Some("gamma"));
        assert_eq!(row.f64_col(2), Some(9.0));
        pk_ok = true;
        Ok(ControlFlow::Continue(()))
    })?;
    assert!(pk_ok);

    let q_range = db.prepare("GET items WHERE id >= $lo AND id <= $hi SELECT id, name;")?;
    db.transaction(|tx| {
        tx.execute(
            "PUT items { id: 4, name: 'delta', opt_note: 'tx', score: 4.0, cnt: 4, flag: true, raw: $b, desc_tag: 'd_tag' };",
            &params! { "b" => vec![4u8] },
        )?;
        let mut range_names = Vec::new();
        tx.query_each_args(
            &q_range,
            &[("lo", Value::I64(3)), ("hi", Value::I64(4))],
            |row| {
                range_names.push((row.i64_col(0).unwrap(), row.str_col(1).unwrap().to_owned()));
                Ok(ControlFlow::Continue(()))
            },
        )?;
        assert_eq!(
            range_names,
            vec![(3, "gamma".to_owned()), (4, "delta".to_owned())]
        );
        Ok(())
    })?;

    let rows = db.query_prepared_1(&q_pk, "id", &Value::I64(1))?;
    let first = rows.first().expect("row 1");
    assert_eq!(first.i64_col(0), Some(1));
    assert_eq!(first.str_col(1), Some("alpha"));
    assert_eq!(first.f64_col(2), Some(1.25));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn fr18_flat_staged_bulk_update_partial_patch_and_tx_merge()
-> Result<(), Box<dyn std::error::Error>> {
    use std::ops::ControlFlow;

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("fr18_flat.hpqldb");
    let db = OpenOptions::new()
        .unencrypted()
        .cache_bytes(2 * 1024 * 1024)
        .durability(StorageDurability::Normal)
        .open(&db_path)?;

    db.execute(
        "TABLE rels {
            id i64 PRIMARY KEY,
            src i64,
            kind str,
            payload str,
            resolved_id i64?,
            INDEX idx_src_cov (src) INCLUDE (kind, resolved_id),
            INDEX idx_resolved (resolved_id) WHERE resolved_id IS NOT NULL,
            INDEX idx_kind (kind)
        };",
        &params! {},
    )?;

    let seed: Vec<Vec<Value>> = (1..=300_i64)
        .map(|i| {
            vec![
                Value::I64(i),
                Value::I64(i % 10),
                Value::Str(format!("kind_{}", i % 3)),
                Value::Str(format!("untouched_payload_{i:04}_wide_string")),
                Value::Null,
            ]
        })
        .collect();
    db.bulk_insert_positional("rels", seed)?;
    let _ = db.compact()?;

    let q_cov = db.prepare("GET rels WHERE src = $s SELECT id, kind, resolved_id;")?;
    assert!(q_cov.uses_covering_index());
    let q_scan_asc =
        db.prepare("GET rels SCAN ORDER BY id ASC SELECT id, payload, resolved_id;")?;
    let q_scan_desc =
        db.prepare("GET rels SCAN ORDER BY id DESC SELECT id, payload, resolved_id;")?;

    db.write_transaction(|tx| {
        // Pass 1: 200 updates (>= 64 -> stages via FlatChangeBatch, partial-patch data rows,
        // INCLUDE-only shortcut on idx_src_cov, partial-index insert on idx_resolved).
        let pass1: Vec<(Value, Vec<Value>)> = (1..=200_i64)
            .map(|id| (Value::I64(id), vec![Value::I64(id * 10)]))
            .collect();
        assert_eq!(tx.bulk_update_by_pk("rels", &["resolved_id"], pass1)?, 200);

        // Pass 2: 100 overlapping updates (flat-on-flat merge + last-write-wins + dedup).
        let pass2: Vec<(Value, Vec<Value>)> = (101..=200_i64)
            .map(|id| (Value::I64(id), vec![Value::I64(id * 100)]))
            .collect();
        assert_eq!(tx.bulk_update_by_pk("rels", &["resolved_id"], pass2)?, 100);

        // Point delta mutations on top of flat staged batch!
        tx.execute(
            "UPDATE rels WHERE id = 5 SET resolved_id = 9999;",
            &params! {},
        )?;
        tx.execute("DELETE rels WHERE id = 6;", &params! {})?;

        // Verify point read, covering index scan, and ASC/DESC streaming merge inside tx!
        assert_eq!(
            tx.query_scalar::<i64>("GET rels WHERE id = 5 SELECT resolved_id;", &params! {})?,
            Some(9999)
        );
        assert_eq!(
            tx.query_scalar::<i64>("GET rels WHERE id = 6 SELECT resolved_id;", &params! {})?,
            None
        );
        assert_eq!(
            tx.query_scalar::<i64>("GET rels WHERE id = 150 SELECT resolved_id;", &params! {})?,
            Some(15_000)
        );
        assert_eq!(
            tx.query_scalar::<String>("GET rels WHERE id = 150 SELECT payload;", &params! {})?,
            Some("untouched_payload_0150_wide_string".to_owned())
        );

        let mut cov_5 = None;
        let mut cov_count = 0usize;
        tx.query_each_1(&q_cov, "s", &Value::I64(5), |row| {
            if row.i64_col(0) == Some(5) {
                cov_5 = row.i64_col(2);
            }
            cov_count += 1;
            Ok(ControlFlow::Continue(()))
        })?;
        assert_eq!(cov_5, Some(9999));
        assert_eq!(cov_count, 30);

        let mut asc_ids = Vec::new();
        tx.query_each(&q_scan_asc, &params! {}, |row| {
            let id = row.i64_col(0).unwrap();
            let payload = row.str_col(1).unwrap();
            assert_eq!(payload, format!("untouched_payload_{id:04}_wide_string"));
            asc_ids.push((id, row.i64_col(2)));
            Ok(ControlFlow::Continue(()))
        })?;
        assert_eq!(asc_ids.len(), 299);
        assert!(!asc_ids.iter().any(|(id, _)| *id == 6));
        assert!(asc_ids.iter().any(|&(id, r)| id == 5 && r == Some(9999)));
        assert!(asc_ids.iter().any(|&(id, r)| id == 50 && r == Some(500)));
        assert!(
            asc_ids
                .iter()
                .any(|&(id, r)| id == 150 && r == Some(15_000))
        );
        assert!(asc_ids.iter().any(|&(id, r)| id == 250 && r.is_none()));

        let mut desc_ids = Vec::new();
        tx.query_each(&q_scan_desc, &params! {}, |row| {
            desc_ids.push((row.i64_col(0).unwrap(), row.i64_col(2)));
            Ok(ControlFlow::Continue(()))
        })?;
        desc_ids.reverse();
        assert_eq!(desc_ids, asc_ids);

        // Partial index count inside tx: 1..=200 minus deleted id=6 => 199 non-null resolved_id!
        assert_eq!(
            tx.query_scalar::<i64>(
                "GET rels WHERE resolved_id IS NOT NULL SELECT COUNT(*);",
                &params! {},
            )?,
            Some(199)
        );
        Ok(())
    })?;

    // Reopen from disk and verify full durability + index consistency.
    drop(db);
    let reopened = OpenOptions::new().unencrypted().open(&db_path)?;
    assert_eq!(
        reopened.query_scalar::<i64>("GET rels SCAN SELECT COUNT(*);", &params! {})?,
        Some(299)
    );
    assert_eq!(
        reopened.query_scalar::<i64>(
            "GET rels WHERE resolved_id IS NOT NULL SELECT COUNT(*);",
            &params! {},
        )?,
        Some(199)
    );
    assert_eq!(
        reopened.query_scalar::<i64>("GET rels WHERE id = 5 SELECT resolved_id;", &params! {})?,
        Some(9999)
    );
    assert_eq!(
        reopened.query_scalar::<i64>("GET rels WHERE id = 150 SELECT resolved_id;", &params! {})?,
        Some(15_000)
    );
    assert_eq!(
        reopened.query_scalar::<String>("GET rels WHERE id = 150 SELECT payload;", &params! {})?,
        Some("untouched_payload_0150_wide_string".to_owned())
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn fr19_index_only_count_prefix_compiled_and_adhoc() -> Result<(), Box<dyn std::error::Error>> {
    use std::ops::ControlFlow;

    let dir = tempfile::tempdir()?;
    let db = OpenOptions::new()
        .unencrypted()
        .durability(StorageDurability::None)
        .open(dir.path().join("fr19_count.hpqldb"))?;

    db.execute(
        "TABLE edges {
            id i64 PRIMARY KEY,
            src i64,
            dst i64,
            kind str,
            weight i64,
            opt_target i64?,
            INDEX idx_src (src),
            INDEX idx_src_cov (src) INCLUDE (dst, kind, weight),
            INDEX idx_src_kind (src, kind),
            INDEX idx_opt (opt_target) WHERE opt_target IS NOT NULL
        };",
        &params! {},
    )?;

    let seed: Vec<Vec<Value>> = (1..=500_i64)
        .map(|i| {
            let src = i % 20;
            let kind = if i % 2 == 0 { "calls" } else { "imports" };
            let opt = if i % 5 == 0 {
                Value::I64(i % 10)
            } else {
                Value::Null
            };
            vec![
                Value::I64(i),
                Value::I64(src),
                Value::I64(i * 3),
                Value::Str(kind.into()),
                Value::I64(i % 100),
                opt,
            ]
        })
        .collect();
    db.bulk_insert_positional("edges", seed)?;
    let _ = db.compact()?;

    let q_total = db.prepare("GET edges SCAN SELECT COUNT(*);")?;
    let q_src = db.prepare("GET edges WHERE src = $s SELECT COUNT(*);")?;
    let q_src_kind =
        db.prepare("GET edges WHERE src = $s AND kind = $k SELECT COUNT(*) AS total;")?;
    let q_partial_all = db.prepare("GET edges WHERE opt_target IS NOT NULL SELECT COUNT(*);")?;
    let q_partial_eq =
        db.prepare("GET edges WHERE opt_target = $t AND opt_target IS NOT NULL SELECT COUNT(*);")?;
    let q_residual = db.prepare("GET edges WHERE src = $s AND weight > 50 SELECT COUNT(*);")?;
    let q_dup_eq = db.prepare("GET edges WHERE src = $a AND src = $b SELECT COUNT(*);")?;

    assert!(q_total.uses_index_count());
    assert!(q_src.uses_index_count());
    assert!(q_src_kind.uses_index_count());
    assert!(q_partial_all.uses_index_count());
    assert!(q_partial_eq.uses_index_count());
    assert!(!q_residual.uses_index_count());
    assert!(!q_dup_eq.uses_index_count());

    // 1. Clean single-segment block-header COUNT(*) fast path (compiled + streaming + ad-hoc).
    assert_eq!(
        db.query_prepared_scalar::<i64>(&q_total, &params! {})?,
        Some(500)
    );
    let r_src = db.query_prepared_1(&q_src, "s", &Value::I64(4))?;
    assert_eq!(r_src.first().unwrap().i64_col(0), Some(25));
    let mut streamed_count = None;
    db.query_each_1(&q_src, "s", &Value::I64(4), |row| {
        streamed_count = row.i64_col(0);
        Ok(ControlFlow::Continue(()))
    })?;
    assert_eq!(streamed_count, Some(25));

    // Composite prefix (src = 4 has only even i => all 25 are "calls", 0 are "imports").
    let r_calls = db.query_prepared_args(
        &q_src_kind,
        &[("s", Value::I64(4)), ("k", Value::Str("calls".into()))],
    )?;
    assert_eq!(r_calls.columns(), &["total".to_owned()]);
    assert_eq!(r_calls.first().unwrap().i64_col(0), Some(25));
    let r_imports = db.query_prepared_args(
        &q_src_kind,
        &[("s", Value::I64(4)), ("k", Value::Str("imports".into()))],
    )?;
    assert_eq!(r_imports.first().unwrap().i64_col(0), Some(0));

    // Partial index counts: 100 rows have i % 5 == 0 (50 with i % 10 == 0, 50 with i % 10 == 5).
    assert_eq!(
        db.query_prepared_scalar::<i64>(&q_partial_all, &params! {})?,
        Some(100)
    );
    assert_eq!(
        db.query_prepared_1(&q_partial_eq, "t", &Value::I64(5))?
            .first()
            .unwrap()
            .i64_col(0),
        Some(50)
    );

    // NULL param returns 0, missing key returns 0, cross-type param falls back accurately.
    assert_eq!(
        db.query_prepared_1(&q_src, "s", &Value::Null)?
            .first()
            .unwrap()
            .i64_col(0),
        Some(0)
    );
    assert_eq!(
        db.query_prepared_1(&q_src, "s", &Value::I64(999))?
            .first()
            .unwrap()
            .i64_col(0),
        Some(0)
    );
    // Cross-type params fall back cleanly to the general executor with exact parity.
    assert_eq!(
        db.query_prepared_1(&q_src, "s", &Value::I32(4))?
            .first()
            .unwrap()
            .i64_col(0),
        Some(25)
    );
    let adhoc_f64 = db.query_scalar::<i64>(
        "GET edges WHERE src = $s SELECT COUNT(*);",
        &params! { "s" => 4.0_f64 },
    )?;
    assert_eq!(
        db.query_prepared_1(&q_src, "s", &Value::F64(4.0))?
            .first()
            .unwrap()
            .i64_col(0),
        adhoc_f64
    );

    // Residual filter and duplicate equality fall back accurately.
    assert_eq!(
        db.query_prepared_1(&q_residual, "s", &Value::I64(4))?
            .first()
            .unwrap()
            .i64_col(0),
        Some(10)
    );
    assert_eq!(
        db.query_prepared_args(&q_dup_eq, &[("a", Value::I64(4)), ("b", Value::I64(5))])?
            .first()
            .unwrap()
            .i64_col(0),
        Some(0)
    );

    // Ad-hoc index-only COUNT(*) parity.
    assert_eq!(
        db.query_scalar::<i64>(
            "GET edges WHERE src = $s SELECT COUNT(*);",
            &params! { "s" => 4_i64 },
        )?,
        Some(25)
    );

    // 2. Dirty transaction & multi-segment COUNT(*) parity!
    db.transaction(|tx| {
        tx.execute(
            "PUT edges { id: 501, src: 4, dst: 1, kind: 'calls', weight: 1, opt_target: 5 };",
            &params! {},
        )?;
        tx.execute("DELETE edges WHERE id = 4;", &params! {})?;
        // src=4: +1 (id=501) -1 (id=4) => still 25; opt_target=5: +1 => 51!
        assert_eq!(
            tx.query_prepared_1(&q_src, "s", &Value::I64(4))?
                .first()
                .unwrap()
                .i64_col(0),
            Some(25)
        );
        assert_eq!(
            tx.query_prepared_1(&q_partial_eq, "t", &Value::I64(5))?
                .first()
                .unwrap()
                .i64_col(0),
            Some(51)
        );
        tx.execute(
            "PUT edges { id: 502, src: 4, dst: 2, kind: 'imports', weight: 1, opt_target: 5 };",
            &params! {},
        )?;
        assert_eq!(
            tx.query_prepared_1(&q_src, "s", &Value::I64(4))?
                .first()
                .unwrap()
                .i64_col(0),
            Some(26)
        );
        assert_eq!(
            tx.query_scalar::<i64>(
                "GET edges WHERE src = 4 AND kind = 'imports' SELECT COUNT(*);",
                &params! {},
            )?,
            Some(1)
        );
        Ok(())
    })?;

    // Flush to create a second segment (multi-segment merge path) and verify counts remain exact!
    db.flush()?;
    assert!(db.segment_count()? >= 2);
    assert_eq!(
        db.query_prepared_1(&q_src, "s", &Value::I64(4))?
            .first()
            .unwrap()
            .i64_col(0),
        Some(26)
    );
    assert_eq!(
        db.query_prepared_1(&q_partial_eq, "t", &Value::I64(5))?
            .first()
            .unwrap()
            .i64_col(0),
        Some(52)
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn bug7_and_bug8_delta_after_flat_and_rowref_copy() -> Result<(), Box<dyn std::error::Error>> {
    use std::ops::ControlFlow;
    use std::time::Instant;

    // BUG-8 compile-time guarantee: RowRef<'_> must remain Copy + Clone + Send + Sync
    // with 'a-scoped values()/value() lifetimes (full 0.6.x semver compatibility).
    fn assert_rowref_traits<T: Copy + Clone + Send + Sync>() {}
    fn by_value_id(row: hpql_embedded::RowRef<'_>) -> Option<i64> {
        row.i64_col(0)
    }
    fn by_value_str(row: hpql_embedded::RowRef<'_>) -> Option<&str> {
        row.str_col(1)
    }
    fn by_value_slice(row: hpql_embedded::RowRef<'_>) -> &[Value] {
        row.values()
    }
    assert_rowref_traits::<hpql_embedded::RowRef<'_>>();

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("bug7_bug8.hpqldb");
    let db = OpenOptions::new()
        .unencrypted()
        .cache_bytes(2 * 1024 * 1024)
        .durability(StorageDurability::None)
        .open(&db_path)?;

    db.execute(
        "TABLE rels {
            id i64 PRIMARY KEY,
            src i64,
            kind str,
            resolved_id i64?,
            INDEX idx_src (src),
            INDEX idx_resolved (resolved_id) WHERE resolved_id IS NOT NULL
        };",
        &params! {},
    )?;

    let total_rows = 10_000_i64;
    let seed: Vec<Vec<Value>> = (1..=total_rows)
        .map(|i| {
            vec![
                Value::I64(i),
                Value::I64(i % 100),
                Value::Str("calls".into()),
                Value::Null,
            ]
        })
        .collect();
    db.bulk_insert_positional("rels", seed)?;
    let _ = db.compact()?;

    let q_upd = db.prepare("UPDATE rels WHERE id = $id SET resolved_id = $r;")?;
    let q_scan = db.prepare("GET rels WHERE src = $s SELECT id, kind, resolved_id;")?;

    let t0 = Instant::now();
    db.write_transaction(|tx| {
        // 1. Large bulk pass populates `staged.flat` across data + secondary indexes.
        let bulk_pass: Vec<(Value, Vec<Value>)> = (1..=total_rows)
            .map(|id| (Value::I64(id), vec![Value::I64(id * 2)]))
            .collect();
        assert_eq!(
            tx.bulk_update_by_pk("rels", &["resolved_id"], bulk_pass)?,
            10_000
        );

        // 2. 500 single-row UPDATEs after a 10k-row flat batch MUST stay O(K log D) in `staged.delta`
        // (never re-sorting `staged.flat` on every 1-row mutation!).
        for id in 1..=500_i64 {
            tx.execute_prepared(&q_upd, &params! { "id" => id, "r" => id * 100 })?;
        }

        // 3. Small follow-up bulk_update_by_pk (< 64 rows) also stays in `staged.delta`.
        let small_pass: Vec<(Value, Vec<Value>)> = (501..=520_i64)
            .map(|id| (Value::I64(id), vec![Value::I64(id * 1_000)]))
            .collect();
        assert_eq!(
            tx.bulk_update_by_pk("rels", &["resolved_id"], small_pass)?,
            20
        );

        // 4. Substantial overlapping bulk pass exercises linear O(N + M) `FlatChangeBatch::merge_sorted`.
        let second_large: Vec<(Value, Vec<Value>)> = (1_001..=3_000_i64)
            .map(|id| (Value::I64(id), vec![Value::I64(id * 3)]))
            .collect();
        assert_eq!(
            tx.bulk_update_by_pk("rels", &["resolved_id"], second_large)?,
            2_000
        );

        // Verify BUG-8: pass `row` by value multiple times inside `query_each_1`!
        let mut matched_rows = 0usize;
        tx.query_each_1(&q_scan, "s", &Value::I64(1), |row| {
            let id = by_value_id(row).unwrap();
            let kind = by_value_str(row).unwrap();
            assert_eq!(kind, "calls");
            if id == 1 {
                let vals = by_value_slice(row);
                assert_eq!(vals[2], Value::I64(100));
            }
            matched_rows += 1;
            Ok(ControlFlow::Continue(()))
        })?;
        assert_eq!(matched_rows, 100);
        Ok(())
    })?;
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_secs() < 15,
        "BUG-7 regression: 500 single-row UPDATEs after 10k flat batch took {elapsed:?}"
    );

    // Verify all 4 update tiers persisted accurately across reopen.
    drop(db);
    let reopened = OpenOptions::new().unencrypted().open(&db_path)?;
    assert_eq!(
        reopened.query_scalar::<i64>("GET rels WHERE id = 1 SELECT resolved_id;", &params! {})?,
        Some(100)
    );
    assert_eq!(
        reopened.query_scalar::<i64>("GET rels WHERE id = 500 SELECT resolved_id;", &params! {})?,
        Some(50_000)
    );
    assert_eq!(
        reopened.query_scalar::<i64>("GET rels WHERE id = 510 SELECT resolved_id;", &params! {})?,
        Some(510_000)
    );
    assert_eq!(
        reopened
            .query_scalar::<i64>("GET rels WHERE id = 2000 SELECT resolved_id;", &params! {})?,
        Some(6_000)
    );
    assert_eq!(
        reopened
            .query_scalar::<i64>("GET rels WHERE id = 9000 SELECT resolved_id;", &params! {})?,
        Some(18_000)
    );
    assert_eq!(
        reopened.query_scalar::<i64>(
            "GET rels WHERE resolved_id IS NOT NULL SELECT COUNT(*);",
            &params! {},
        )?,
        Some(10_000)
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn bug9_pointer_manifest_size_and_minor_compaction_preserves_base_and_tombstones()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("bug9_firefox.hpqldb");

    // 1. 80 consecutive BulkLoader::finish() batches with default auto_compact_segments(None):
    //    - MANIFEST_V3 pointer manifest stays tiny (< 1 KiB, 20 B/segment).
    //    - Built-in 32-segment size-tiered L0->L1 minor compaction bounds segment_count <= 32.
    let db = OpenOptions::new()
        .unencrypted()
        .cache_bytes(2 * 1024 * 1024)
        .durability(StorageDurability::None)
        .open(&db_path)?;
    db.execute(
        "TABLE syms {
            id i64 PRIMARY KEY,
            file_id i64,
            name str,
            body str,
            INDEX idx_file (file_id),
            INDEX idx_name (name)
        };",
        &params! {},
    )?;

    let reader = OpenOptions::new()
        .unencrypted()
        .read_only(true)
        .open(&db_path)?;

    let mut next_id = 1_i64;
    for batch in 0..80_i64 {
        let mut loader = db.bulk_loader();
        for j in 0..25_i64 {
            let id = next_id;
            next_id += 1;
            loader.push(
                "syms",
                vec![
                    Value::I64(id),
                    Value::I64(batch),
                    Value::Str(format!("sym_{batch}_{j}")),
                    Value::Str(format!("body_payload_{id:06}_abcdef0123456789")),
                ],
            );
        }
        loader.finish()?;
        assert!(
            db.segment_count()? <= 32,
            "default minor compaction ceiling must bound segments <= 32, got {}",
            db.segment_count()?
        );
        assert!(
            db.manifest_len()? < 1024,
            "MANIFEST_V3 pointer manifest must stay tiny (< 1 KiB), got {} bytes",
            db.manifest_len()?
        );
    }

    assert!(reader.refresh_snapshot()?);
    assert_eq!(
        reader.query_scalar::<i64>("GET syms SCAN SELECT COUNT(*);", &params! {})?,
        Some(2_000)
    );
    assert_eq!(
        reader.query_scalar::<i64>("GET syms WHERE file_id = 79 SELECT COUNT(*);", &params! {},)?,
        Some(25)
    );

    // 2. Build a large base segment (S0), then apply 10 small L0 batches including DELETEs and
    //    UPDATEs shadowing keys in S0 with `auto_compact_segments(Some(6))`.
    //    Minor compaction must merge ONLY the small L0 batches (keeping S0 untouched, so
    //    segment_count stays in 2..=6) AND preserve tombstones shadowing S0!
    let wide_payload = "Z".repeat(512);
    let base_rows: Vec<Vec<Value>> = (10_000..13_000_i64)
        .map(|id| {
            vec![
                Value::I64(id),
                Value::I64(id % 100),
                Value::Str(format!("base_{id}")),
                Value::Str(format!("{wide_payload}_{id}")),
            ]
        })
        .collect();
    db.bulk_insert_positional("syms", base_rows)?;
    let _ = db.compact()?;
    assert_eq!(db.segment_count()?, 1);
    assert!(db.manifest_len()? < 128);

    db.set_auto_compact_segments(Some(6))?;
    // 10 small transactions creating 10 small flushed L0 segments (shadowing & deleting S0 keys).
    for step in 0..10_i64 {
        let del_id = 10_000 + step;
        let upd_id = 11_000 + step;
        let ins_id = 20_000 + step;
        db.transaction(|tx| {
            tx.execute("DELETE syms WHERE id = $id;", &params! { "id" => del_id })?;
            tx.execute(
                "UPDATE syms WHERE id = $id SET name = $n;",
                &params! { "id" => upd_id, "n" => format!("updated_{step}") },
            )?;
            tx.execute(
                "PUT syms { id: $id, file_id: 999, name: $n, body: 'small' };",
                &params! { "id" => ins_id, "n" => format!("ins_{step}") },
            )?;
            Ok(())
        })?;
        db.flush()?;
        let segs = db.segment_count()?;
        assert!(
            segs <= 6,
            "auto_compact_segments(6) should bound segments <= 6, got {segs}"
        );
    }
    // Base S0 was large enough that minor compaction merged only the small L0 tier!
    assert!(
        db.segment_count()? >= 2,
        "minor compaction should preserve large S0 base without rewriting it, got {} segs",
        db.segment_count()?
    );
    assert!(db.manifest_len()? < 512);

    // Verify tombstones and updates shadowing S0 across live handle, read-only refresh, and reopen!
    assert!(reader.refresh_snapshot()?);
    for handle in [&db, &reader] {
        // 2,000 + 3,000 - 10 deleted + 10 inserted = 5,000 rows!
        assert_eq!(
            handle.query_scalar::<i64>("GET syms SCAN SELECT COUNT(*);", &params! {})?,
            Some(5_000)
        );
        for step in 0..10_i64 {
            assert_eq!(
                handle.query_scalar::<String>(
                    "GET syms WHERE id = $id SELECT name;",
                    &params! { "id" => 10_000 + step },
                )?,
                None,
                "deleted base key {} must stay deleted after minor compaction",
                10_000 + step
            );
            assert_eq!(
                handle.query_scalar::<String>(
                    "GET syms WHERE id = $id SELECT name;",
                    &params! { "id" => 11_000 + step },
                )?,
                Some(format!("updated_{step}"))
            );
            assert_eq!(
                handle.query_scalar::<String>(
                    "GET syms WHERE id = $id SELECT name;",
                    &params! { "id" => 20_000 + step },
                )?,
                Some(format!("ins_{step}"))
            );
        }
    }

    drop(reader);
    drop(db);

    // Reopen from disk (loading SEG_FOOTER_V1 via MANIFEST_V3 pointers) and verify!
    let reopened = OpenOptions::new().unencrypted().open(&db_path)?;
    assert_eq!(
        reopened.query_scalar::<i64>("GET syms SCAN SELECT COUNT(*);", &params! {})?,
        Some(5_000)
    );
    assert_eq!(
        reopened.query_scalar::<String>("GET syms WHERE id = 10000 SELECT name;", &params! {},)?,
        None
    );
    assert_eq!(
        reopened.query_scalar::<String>("GET syms WHERE id = 11005 SELECT name;", &params! {},)?,
        Some("updated_5".to_owned())
    );
    let _ = reopened.compact()?;
    assert_eq!(reopened.segment_count()?, 1);
    assert_eq!(
        reopened.query_scalar::<i64>("GET syms SCAN SELECT COUNT(*);", &params! {})?,
        Some(5_000)
    );
    drop(reopened);

    // 3. Encrypted HPQLPKE1 round-trip with SEG_FOOTER_V1 + MANIFEST_V3 + minor compaction!
    let enc_path = dir.path().join("bug9_enc.hpqldb");
    let key = EncryptionKey::generate();
    let enc_db = Database::open_encrypted(&enc_path, &key)?;
    enc_db.set_durability(StorageDurability::None)?;
    enc_db.execute(
        "TABLE kv { id i64 PRIMARY KEY, tag str, INDEX idx_tag (tag) };",
        &params! {},
    )?;
    for b in 0..40_i64 {
        let mut loader = enc_db.bulk_loader();
        for j in 0..10_i64 {
            let id = b * 10 + j;
            loader.push(
                "kv",
                vec![Value::I64(id), Value::Str(format!("t_{}", id % 5))],
            );
        }
        loader.finish()?;
    }
    assert!(enc_db.segment_count()? <= 32);
    assert!(enc_db.manifest_len()? < 1024);
    drop(enc_db);

    let enc_reopened = Database::open_encrypted(&enc_path, &key)?;
    assert_eq!(
        enc_reopened.query_scalar::<i64>("GET kv SCAN SELECT COUNT(*);", &params! {})?,
        Some(400)
    );
    assert_eq!(
        enc_reopened
            .query_scalar::<i64>("GET kv WHERE tag = 't_3' SELECT COUNT(*);", &params! {},)?,
        Some(80)
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn bug10_scalable_bloom_unique_monotonic_and_non_monotonic_bulk_loads()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;

    // 1. Non-monotonic UNIQUE index exceeding initial 128 KiB Bloom capacity (> 90,000 rows)
    //    across 30 deferred chunks: ScalableBloom must scale slices without saturating!
    let db_path = dir.path().join("bug10_nonmono.hpqldb");
    let db = OpenOptions::new()
        .unencrypted()
        .cache_bytes(2 * 1024 * 1024)
        .durability(StorageDurability::None)
        .open(&db_path)?;
    db.execute(
        "TABLE syms {
            rowid i64 PRIMARY KEY,
            id str UNIQUE,
            file_id i64,
            INDEX idx_file (file_id)
        };",
        &params! {},
    )?;

    let total: usize = 95_000;
    let chunk_size: usize = 3_167;
    // Coprime stride (7919 is prime and coprime to 95_000) produces a permutation of 0..95_000
    // so `id` strings are thoroughly non-monotonic across chunks while `rowid` is strictly monotonic.
    {
        let mut loader = db.bulk_loader();
        for idx in 0..total {
            let perm = (idx * 7919) % total;
            loader.push(
                "syms",
                vec![
                    Value::I64(i64::try_from(idx + 1).unwrap()),
                    Value::Str(format!("sym_{perm:06}")),
                    Value::I64(i64::try_from(idx % 500).unwrap()),
                ],
            );
            if (idx + 1) % chunk_size == 0 {
                loader.flush_chunk()?;
            }
        }
        loader.finish()?;
    }
    assert_eq!(
        db.query_scalar::<i64>("GET syms SCAN SELECT COUNT(*);", &params! {})?,
        Some(i64::try_from(total).unwrap())
    );
    assert!(
        db.query_scalar::<i64>(
            "GET syms WHERE id = 'sym_042000' SELECT rowid;",
            &params! {},
        )?
        .is_some()
    );

    // Incremental monotonic unique append above max existing key succeeds; duplicate fails closed.
    {
        let mut loader = db.bulk_loader();
        loader.push(
            "syms",
            vec![
                Value::I64(200_001),
                Value::Str("zzz_above_max".into()),
                Value::I64(1),
            ],
        );
        loader.finish()?;
    }
    let dup_inc = {
        let mut loader = db.bulk_loader();
        loader.push(
            "syms",
            vec![
                Value::I64(200_002),
                Value::Str("sym_042000".into()),
                Value::I64(1),
            ],
        );
        loader.finish()
    };
    assert!(
        dup_inc.is_err(),
        "duplicate UNIQUE key on incremental load must fail"
    );

    // 2. Monotonic chunks 1..3 followed by a non-monotonic duplicate in chunk 4 (tests
    //    `untracked_up_to` exact verification on BOTH PK and UNIQUE index!).
    let db2 = Database::in_memory()?;
    db2.execute(
        "TABLE uniq_t { pk i64 PRIMARY KEY, code str UNIQUE };",
        &params! {},
    )?;
    {
        let mut loader = db2.bulk_loader();
        // Chunk 1: monotonic (in Bloom)
        loader.push("uniq_t", vec![Value::I64(1), Value::Str("a_01".into())]);
        loader.push("uniq_t", vec![Value::I64(2), Value::Str("a_02".into())]);
        loader.flush_chunk()?;
        // Chunk 2: strictly monotonic (skips Bloom -> sets untracked_up_to = "b_02")
        loader.push("uniq_t", vec![Value::I64(3), Value::Str("b_01".into())]);
        loader.push("uniq_t", vec![Value::I64(4), Value::Str("b_02".into())]);
        loader.flush_chunk()?;
        // Chunk 3: strictly monotonic (untracked_up_to = "c_02")
        loader.push("uniq_t", vec![Value::I64(5), Value::Str("c_01".into())]);
        loader.push("uniq_t", vec![Value::I64(6), Value::Str("c_02".into())]);
        loader.flush_chunk()?;
        // Chunk 4: non-monotonic duplicate of chunk 2's UNIQUE key ("b_01") -> MUST fail!
        loader.push("uniq_t", vec![Value::I64(7), Value::Str("b_01".into())]);
        assert!(
            loader.finish().is_err(),
            "duplicate UNIQUE key from monotonic chunk 2 must be caught by untracked_up_to"
        );
    }

    // Also test PK duplicate from monotonic chunk 2 caught by untracked_up_to!
    let db3 = Database::in_memory()?;
    db3.execute("TABLE pk_t { pk i64 PRIMARY KEY, v str };", &params! {})?;
    {
        let mut loader = db3.bulk_loader();
        loader.push("pk_t", vec![Value::I64(1), Value::Str("x".into())]);
        loader.flush_chunk()?;
        loader.push("pk_t", vec![Value::I64(2), Value::Str("x".into())]);
        loader.flush_chunk()?;
        loader.push("pk_t", vec![Value::I64(3), Value::Str("x".into())]);
        loader.flush_chunk()?;
        loader.push("pk_t", vec![Value::I64(2), Value::Str("dup".into())]);
        assert!(
            loader.finish().is_err(),
            "duplicate PK from monotonic chunk 2 must be caught by untracked_up_to"
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn bug11_fr20_fr21_boundary_recovery_streaming_commit_and_parallel_bulk()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("bug11_fr20_fr21.hpqldb");
    let db = OpenOptions::new()
        .unencrypted()
        .cache_bytes(2 * 1024 * 1024)
        .durability(StorageDurability::None)
        .open(&db_path)?;

    db.execute(
        "TABLE syms {
            rowid i64 PRIMARY KEY,
            id str UNIQUE,
            file_path str,
            kind str,
            name str,
            body str,
            INDEX idx_file (file_path),
            INDEX idx_kind_cov (kind) INCLUDE (file_path, name),
            INDEX idx_name (name),
            FULLTEXT INDEX idx_fts (name WEIGHT 8, body WEIGHT 2)
        };",
        &params! {},
    )?;

    // 1. BUG-11 + FR-21: Multi-chunk bulk load with a `foo.h` -> `foo.h.in` boundary inversion
    //    followed by monotonic chunks, exercising parallel sort + parallel direct-flat compression!
    let mut next_rowid = 1_i64;
    let wide = "payload_segment_text_".repeat(40);
    {
        let mut loader = db.bulk_loader();
        // Chunk 1: foo.h::... (500 rows)
        for i in 0..500_i64 {
            let rid = next_rowid;
            next_rowid += 1;
            loader.push(
                "syms",
                vec![
                    Value::I64(rid),
                    Value::Str(format!("foo.h::sym_{i:04}#fn")),
                    Value::Str("foo.h".into()),
                    Value::Str("fn".into()),
                    Value::Str(format!("parseFooHeader_{i}")),
                    Value::Str(format!("{wide}_{rid}")),
                ],
            );
        }
        loader.flush_chunk()?;

        // Chunk 2: boundary inversion (`foo.h.in::...` < `foo.h::...` because '.' < ':'), then `foo.z::...`
        for i in 0..50_i64 {
            let rid = next_rowid;
            next_rowid += 1;
            loader.push(
                "syms",
                vec![
                    Value::I64(rid),
                    Value::Str(format!("foo.h.in::sym_{i:04}#fn")),
                    Value::Str("foo.h.in".into()),
                    Value::Str("macro".into()),
                    Value::Str(format!("templateMacro_{i}")),
                    Value::Str(format!("{wide}_{rid}")),
                ],
            );
        }
        for i in 0..1_500_i64 {
            let rid = next_rowid;
            next_rowid += 1;
            loader.push(
                "syms",
                vec![
                    Value::I64(rid),
                    Value::Str(format!("foo.z::sym_{i:04}#fn")),
                    Value::Str("foo.z".into()),
                    Value::Str("fn".into()),
                    Value::Str(format!("compileUnit_{i}")),
                    Value::Str(format!("{wide}_{rid}")),
                ],
            );
        }
        loader.flush_chunk()?;

        // Chunks 3..=6: strictly monotonic after recovery (2,000 rows each = 8,000 rows;
        // total > 10,000 rows across 5 tables/indexes + FTS -> triggers parallel sort & compress!).
        for chunk in 0..4_i64 {
            let prefix = char::from_u32(u32::try_from(i64::from(b'g') + chunk).unwrap()).unwrap();
            for i in 0..2_000_i64 {
                let rid = next_rowid;
                next_rowid += 1;
                loader.push(
                    "syms",
                    vec![
                        Value::I64(rid),
                        Value::Str(format!("{prefix}_mod.rs::item_{i:04}#struct")),
                        Value::Str(format!("{prefix}_mod.rs")),
                        Value::Str("struct".into()),
                        Value::Str(format!("WidgetBuilder_{prefix}_{i}")),
                        Value::Str(format!("{wide}_{rid}")),
                    ],
                );
            }
            loader.flush_chunk()?;
        }
        loader.finish()?;
    }
    let expected_rows = next_rowid - 1;
    assert_eq!(expected_rows, 10_050);
    assert_eq!(
        db.query_scalar::<i64>("GET syms SCAN SELECT COUNT(*);", &params! {})?,
        Some(expected_rows)
    );
    assert_eq!(
        db.query_scalar::<i64>(
            "GET syms WHERE kind = 'macro' SELECT COUNT(*);",
            &params! {},
        )?,
        Some(50)
    );
    let fts_hits = db.fts_search("syms", "idx_fts", "template macro", 10)?;
    assert_eq!(fts_hits.len(), 10);

    // Exact duplicate rejection across ALL 3 regimes (pre-inversion, inverted, post-recovery)!
    for dup_id in [
        "foo.h::sym_0250#fn",
        "foo.h.in::sym_0025#fn",
        "i_mod.rs::item_1000#struct",
    ] {
        let mut loader = db.bulk_loader();
        loader.push(
            "syms",
            vec![
                Value::I64(999_999),
                Value::Str(dup_id.into()),
                Value::Str("dup.rs".into()),
                Value::Str("fn".into()),
                Value::Str("dup".into()),
                Value::Str("dup".into()),
            ],
        );
        assert!(
            loader.finish().is_err(),
            "duplicate `{dup_id}` must be rejected"
        );
    }

    // 2. FR-20: Large > 8 MiB transactional commit streamed table-by-table via build_segment_streaming!
    let updated_body = "Y".repeat(900);
    let updates: Vec<(Value, Vec<Value>)> = (1..=expected_rows)
        .map(|rid| {
            (
                Value::I64(rid),
                vec![
                    Value::Str(if rid % 2 == 0 {
                        "resolved_fn".into()
                    } else {
                        "resolved_other".into()
                    }),
                    Value::Str(format!("{updated_body}_{rid}")),
                ],
            )
        })
        .collect();
    db.write_transaction(|tx| {
        let affected = tx.bulk_update_by_pk("syms", &["kind", "body"], updates)?;
        assert_eq!(affected, usize::try_from(expected_rows).unwrap());
        Ok(())
    })?;

    assert_eq!(
        db.query_scalar::<i64>(
            "GET syms WHERE kind = 'resolved_fn' SELECT COUNT(*);",
            &params! {},
        )?,
        Some(expected_rows / 2)
    );
    drop(db);

    // Reopen from disk and verify full durability of both FR-21 parallel bulk & FR-20 streaming commit!
    let reopened = OpenOptions::new().unencrypted().open(&db_path)?;
    assert_eq!(
        reopened.query_scalar::<i64>("GET syms SCAN SELECT COUNT(*);", &params! {})?,
        Some(expected_rows)
    );
    assert_eq!(
        reopened.query_scalar::<i64>(
            "GET syms WHERE kind = 'resolved_fn' SELECT COUNT(*);",
            &params! {},
        )?,
        Some(expected_rows / 2)
    );
    assert_eq!(
        reopened.query_scalar::<String>(
            "GET syms WHERE id = 'foo.h.in::sym_0025#fn' SELECT kind;",
            &params! {},
        )?,
        Some("resolved_fn".to_owned())
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue1_fts_non_int_pks_trigram_and_unicode_cjk() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("fts_issue1.hpqldb");

    let u1 = uuid::Uuid::now_v7();
    let u2 = uuid::Uuid::now_v7();
    let u3 = uuid::Uuid::now_v7();

    {
        let db = OpenOptions::new().unencrypted().open(&db_path)?;

        // 1. uuid7 PK + trigram substring tokenizer (case- & diacritic-folded)
        db.execute_batch(
            "
            TABLE messages {
                id uuid7 PRIMARY KEY,
                channel str,
                body str,
                FULLTEXT INDEX idx_msg_tri (body WEIGHT 1) TOKENIZER trigram
            };
            TABLE docs {
                slug str PRIMARY KEY,
                title str,
                body str,
                FULLTEXT INDEX idx_doc_cjk (title WEIGHT 4, body WEIGHT 1) TOKENIZER unicode_cjk
            };
            ",
        )?;

        // BulkLoader + PUT + UPDATE + DELETE on uuid7 PK trigram index
        let mut loader = db.bulk_loader();
        loader.push(
            "messages",
            vec![
                Value::Uuid(u1),
                Value::Str("dev".into()),
                Value::Str(
                    "Deploy https://api.example.com/v2/auth_token to Café naïve Über".into(),
                ),
            ],
        );
        loader.push(
            "messages",
            vec![
                Value::Uuid(u2),
                Value::Str("ops".into()),
                Value::Str("Check Kubernetes pod logs for connection_reset errors".into()),
            ],
        );
        loader.finish()?;

        db.execute(
            "PUT messages { id: $id, channel: 'dev', body: 'Temporary draft message' };",
            &params! { "id" => u3 },
        )?;

        // Substring with slashes/punctuation + case/diacritic folding
        let url_hits = db.fts_search("messages", "idx_msg_tri", "v2/auth_tok", 10)?;
        assert_eq!(url_hits.len(), 1);
        assert_eq!(url_hits[0].pk, Value::Uuid(u1));

        let accent_hits = db.fts_search("messages", "idx_msg_tri", "cafe naive uber", 10)?;
        assert_eq!(accent_hits.len(), 1);
        assert_eq!(accent_hits[0].pk, Value::Uuid(u1));

        let mid_hits = db.fts_search("messages", "idx_msg_tri", "bernet", 10)?;
        assert_eq!(mid_hits.len(), 1);
        assert_eq!(mid_hits[0].pk, Value::Uuid(u2));

        // fts_search_rows with filter pushdown on uuid7 PK
        let (row_hits, rows) = db.fts_search_rows(
            "messages",
            "idx_msg_tri",
            "auth_token",
            FtsSearchOptions::new(5),
            Some("channel = $c"),
            &params! { "c" => "dev" },
            &["id", "channel"],
        )?;
        assert_eq!(row_hits.len(), 1);
        assert_eq!(row_hits[0].pk, Value::Uuid(u1));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.first().unwrap().get::<String>("channel")?, "dev");

        // Update + delete keep trigram postings in sync
        db.execute(
            "UPDATE messages WHERE id = $id SET body = 'Replaced final_payload_xyz';",
            &params! { "id" => u3 },
        )?;
        assert!(
            db.fts_search("messages", "idx_msg_tri", "Temporary", 5)?
                .is_empty()
        );
        assert_eq!(
            db.fts_search("messages", "idx_msg_tri", "payload_xyz", 5)?[0].pk,
            Value::Uuid(u3)
        );
        db.execute("DELETE messages WHERE id = $id;", &params! { "id" => u3 })?;
        assert!(
            db.fts_search("messages", "idx_msg_tri", "payload_xyz", 5)?
                .is_empty()
        );

        // 2. str PK + unicode_cjk tokenizer (Chinese, Japanese, Korean, and hybrid Latin+CJK)
        db.execute(
            "PUT docs { slug: 'zh-db', title: '高性能数据库引擎', body: '支持全文检索与压缩存储' };",
            &params! {},
        )?;
        db.execute(
            "PUT docs { slug: 'ja-rust', title: 'Rustでデータベース構築', body: '東京大学での分散システム研究' };",
            &params! {},
        )?;
        db.execute(
            "PUT docs { slug: 'ko-search', title: '데이터베이스 검색', body: '한국어 바이그램 토크나이저' };",
            &params! {},
        )?;

        // Chinese query without whitespace delimiters
        let zh = db.fts_search("docs", "idx_doc_cjk", "数据库", 5)?;
        assert_eq!(zh.len(), 1);
        assert_eq!(zh[0].pk, Value::Str("zh-db".into()));

        // Japanese + hybrid Latin query
        let ja = db.fts_search("docs", "idx_doc_cjk", "rust データベース", 5)?;
        assert_eq!(ja.len(), 1);
        assert_eq!(ja[0].pk, Value::Str("ja-rust".into()));

        let ja_uni = db.fts_search("docs", "idx_doc_cjk", "東京大学", 5)?;
        assert_eq!(ja_uni.len(), 1);
        assert_eq!(ja_uni[0].pk, Value::Str("ja-rust".into()));

        // Korean query
        let ko = db.fts_search("docs", "idx_doc_cjk", "바이그램", 5)?;
        assert_eq!(ko.len(), 1);
        assert_eq!(ko[0].pk, Value::Str("ko-search".into()));

        // fts_search_rows on str PK
        let (ko_hits, ko_rows) = db.fts_search_rows(
            "docs",
            "idx_doc_cjk",
            "데이터베이스",
            FtsSearchOptions::new(5),
            None,
            &params! {},
            &["slug", "title"],
        )?;
        assert_eq!(ko_hits.len(), 1);
        assert_eq!(ko_hits[0].pk, Value::Str("ko-search".into()));
        assert_eq!(ko_rows.first().unwrap().get::<String>("slug")?, "ko-search");

        db.checkpoint()?;
        let _ = db.compact()?;
    }

    // Reopen from disk and verify catalog tokenizer persistence + postings integrity!
    let reopened = OpenOptions::new().unencrypted().open(&db_path)?;
    let tri_after = reopened.fts_search("messages", "idx_msg_tri", "cafe", 5)?;
    assert_eq!(tri_after.len(), 1);
    assert_eq!(tri_after[0].pk, Value::Uuid(u1));

    let cjk_after = reopened.fts_search("docs", "idx_doc_cjk", "全文检索", 5)?;
    assert_eq!(cjk_after.len(), 1);
    assert_eq!(cjk_after[0].pk, Value::Str("zh-db".into()));

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue3_composite_primary_keys_ddl_queries_dml_explain_and_bulk()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("composite_pk.hpqldb");

    {
        let db = OpenOptions::new().unencrypted().open(&db_path)?;

        // Validation: nullable column in composite PK rejected
        assert!(
            db.execute(
                "TABLE bad_null { a str?, b i64, PRIMARY KEY (a, b) };",
                &params! {},
            )
            .is_err()
        );
        // Validation: AUTO_INCREMENT on composite PK rejected
        assert!(
            db.execute(
                "TABLE bad_ai { a i64 AUTO_INCREMENT, b str, PRIMARY KEY (a, b) };",
                &params! {},
            )
            .is_err()
        );
        // Validation: duplicate PK column rejected
        assert!(
            db.execute(
                "TABLE bad_dup { a str, b i64, PRIMARY KEY (a, a) };",
                &params! {},
            )
            .is_err()
        );

        db.execute_batch(
            "
            TABLE user_roles {
                user_id str,
                role_id str,
                priority i64,
                granted_at i64,
                PRIMARY KEY (user_id, role_id),
                INDEX idx_role (role_id)
            };
            ",
        )?;

        // BulkLoader + PUT + ON CONFLICT (user_id, role_id)
        let mut loader = db.bulk_loader();
        loader.push(
            "user_roles",
            vec![
                Value::Str("u1".into()),
                Value::Str("admin".into()),
                Value::I64(10),
                Value::I64(100),
            ],
        );
        loader.push(
            "user_roles",
            vec![
                Value::Str("u1".into()),
                Value::Str("editor".into()),
                Value::I64(5),
                Value::I64(101),
            ],
        );
        loader.push(
            "user_roles",
            vec![
                Value::Str("u2".into()),
                Value::Str("viewer".into()),
                Value::I64(1),
                Value::I64(102),
            ],
        );
        assert_eq!(loader.finish()?, 3);

        // Duplicate composite PK rejected without ON CONFLICT
        assert!(
            db.execute(
                "PUT user_roles { user_id: 'u1', role_id: 'admin', priority: 99, granted_at: 200 };",
                &params! {},
            )
            .is_err()
        );

        // ON CONFLICT (user_id, role_id) DO UPDATE + DO NOTHING
        db.execute(
            "PUT user_roles { user_id: 'u1', role_id: 'admin', priority: 20, granted_at: 250 }
             ON CONFLICT (user_id, role_id) UPDATE { priority: 20, granted_at: 250 };",
            &params! {},
        )?;
        db.execute(
            "PUT user_roles { user_id: 'u2', role_id: 'viewer', priority: 999, granted_at: 999 }
             ON CONFLICT (user_id, role_id) NOTHING;",
            &params! {},
        )?;

        // EXPLAIN distinguishes PK_LOOKUP vs PK_PREFIX_SCAN vs PK_RANGE_SCAN
        let plan_point = db.explain(
            "GET user_roles WHERE user_id = 'u1' AND role_id = 'admin' SELECT priority;",
            &params! {},
        )?;
        assert!(
            plan_point.contains("PK_LOOKUP"),
            "expected PK_LOOKUP, got: {plan_point}"
        );

        let plan_prefix = db.explain(
            "GET user_roles WHERE user_id = 'u1' SELECT role_id;",
            &params! {},
        )?;
        assert!(
            plan_prefix.contains("PK_PREFIX_SCAN"),
            "expected PK_PREFIX_SCAN, got: {plan_prefix}"
        );

        let plan_range = db.explain(
            "GET user_roles WHERE user_id = 'u1' AND role_id >= 'b' SELECT role_id;",
            &params! {},
        )?;
        assert!(
            plan_range.contains("PK_RANGE_SCAN"),
            "expected PK_RANGE_SCAN, got: {plan_range}"
        );

        // Exact point lookup
        let prio: Option<i64> = db.query_scalar(
            "GET user_roles WHERE user_id = 'u1' AND role_id = 'admin' SELECT priority;",
            &params! {},
        )?;
        assert_eq!(prio, Some(20));

        // Leading prefix scan (zero secondary index on user_id!)
        let u1_roles = db.query(
            "GET user_roles WHERE user_id = 'u1' ORDER BY role_id ASC SELECT role_id, priority;",
            &params! {},
        )?;
        assert_eq!(u1_roles.len(), 2);
        assert_eq!(
            u1_roles.iter().next().unwrap().get::<String>("role_id")?,
            "admin"
        );
        assert_eq!(
            u1_roles.iter().nth(1).unwrap().get::<String>("role_id")?,
            "editor"
        );

        // Prefix + trailing range scan
        let u1_after_b = db.query(
            "GET user_roles WHERE user_id = 'u1' AND role_id >= 'c' SELECT role_id;",
            &params! {},
        )?;
        assert_eq!(u1_after_b.len(), 1);
        assert_eq!(
            u1_after_b.first().unwrap().get::<String>("role_id")?,
            "editor"
        );

        // UPDATE + DELETE on composite PK
        db.execute(
            "UPDATE user_roles WHERE user_id = 'u1' AND role_id = 'editor' SET priority = 7;",
            &params! {},
        )?;
        assert_eq!(
            db.query_scalar::<i64>(
                "GET user_roles WHERE user_id = 'u1' AND role_id = 'editor' SELECT priority;",
                &params! {},
            )?,
            Some(7)
        );
        db.execute(
            "DELETE user_roles WHERE user_id = 'u1' AND role_id = 'admin';",
            &params! {},
        )?;
        assert_eq!(
            db.query_scalar::<i64>(
                "GET user_roles WHERE user_id = 'u1' SELECT COUNT(*);",
                &params! {},
            )?,
            Some(1)
        );
        db.checkpoint()?;
    }

    // Reopen from disk and verify composite PK catalog + rows persist
    let reopened = OpenOptions::new().unencrypted().open(&db_path)?;
    let rows = reopened.query(
        "GET user_roles WHERE user_id = 'u1' SELECT role_id, priority;",
        &params! {},
    )?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.first().unwrap().get::<String>("role_id")?, "editor");
    assert_eq!(rows.first().unwrap().get::<i64>("priority")?, 7);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue2_savepoints_nested_shadowing_recovery_indexes_fts_and_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = OpenOptions::new()
        .unencrypted()
        .open(dir.path().join("savepoints.hpql"))?;

    db.execute(
        "TABLE docs {
            id i64 PRIMARY KEY,
            slug str UNIQUE,
            tag str,
            body str,
            INDEX idx_tag (tag),
            FULLTEXT INDEX fts_body (body)
        };",
        &params! {},
    )?;

    // Savepoint commands outside a transaction must fail with TransactionState.
    assert!(matches!(
        db.execute("SAVEPOINT sp_outside;", &params! {}),
        Err(Error::TransactionState(_))
    ));
    assert!(matches!(
        db.execute("RELEASE SAVEPOINT sp_outside;", &params! {}),
        Err(Error::TransactionState(_))
    ));
    assert!(matches!(
        db.execute("ROLLBACK TO SAVEPOINT sp_outside;", &params! {}),
        Err(Error::TransactionState(_))
    ));

    // Nested savepoints via SQL + Rust API, secondary index + FTS rollback visibility,
    // shadowing duplicate savepoint names, recovery from constraint error, and with_savepoint.
    db.transaction(|tx| {
        tx.execute(
            "PUT docs {id: 1, slug: 'alpha', tag: 'base', body: 'outer committed document'};",
            &params! {},
        )?;

        tx.execute("SAVEPOINT sp1;", &params! {})?;
        tx.execute(
            "PUT docs {id: 2, slug: 'beta', tag: 'inner', body: 'inner alpha candidate'};",
            &params! {},
        )?;
        tx.execute(
            "UPDATE docs WHERE id = 1 SET tag = 'modified';",
            &params! {},
        )?;

        // Inner nested savepoint sp2
        tx.savepoint("sp2")?;
        tx.execute(
            "PUT docs {id: 3, slug: 'gamma', tag: 'deep', body: 'deep transient document'};",
            &params! {},
        )?;
        assert_eq!(
            tx.query_scalar::<i64>("GET docs WHERE tag = 'deep' SELECT COUNT(*);", &params! {})?,
            Some(1)
        );

        // Rollback to sp2 removes row 3 (and its secondary index + FTS entries), keeps row 2 & sp2 active.
        tx.rollback_to_savepoint("sp2")?;
        assert_eq!(
            tx.query_scalar::<i64>("GET docs WHERE id = 3 SELECT COUNT(*);", &params! {})?,
            Some(0)
        );
        assert_eq!(
            tx.query_scalar::<i64>("GET docs WHERE tag = 'deep' SELECT COUNT(*);", &params! {})?,
            Some(0)
        );
        assert_eq!(
            tx.query_scalar::<i64>("GET docs WHERE id = 2 SELECT COUNT(*);", &params! {})?,
            Some(1)
        );

        // sp2 stays active after rollback -> can reuse and rollback to it again.
        tx.execute(
            "PUT docs {id: 4, slug: 'delta', tag: 'deep', body: 'second transient'};",
            &params! {},
        )?;
        tx.execute("ROLLBACK WORK TO sp2;", &params! {})?;
        assert_eq!(
            tx.query_scalar::<i64>("GET docs WHERE id = 4 SELECT COUNT(*);", &params! {})?,
            Some(0)
        );

        // Rollback to outer sp1 removes row 2, restores row 1 tag -> 'base', and destroys sp2.
        tx.execute("ROLLBACK TO SAVEPOINT sp1;", &params! {})?;
        assert!(matches!(
            tx.rollback_to_savepoint("sp2"),
            Err(Error::TransactionState(_))
        ));
        assert_eq!(
            tx.query_scalar::<String>("GET docs WHERE id = 1 SELECT tag;", &params! {})?,
            Some("base".to_owned())
        );
        assert_eq!(
            tx.query_scalar::<i64>(
                "GET docs WHERE tag = 'modified' SELECT COUNT(*);",
                &params! {}
            )?,
            Some(0)
        );
        assert_eq!(
            tx.query_scalar::<i64>("GET docs WHERE id = 2 SELECT COUNT(*);", &params! {})?,
            Some(0)
        );

        // Name shadowing: inner sp1 shadows outer sp1.
        tx.execute(
            "PUT docs {id: 2, slug: 'beta', tag: 'kept', body: 'kept after inner rollback'};",
            &params! {},
        )?;
        tx.savepoint("sp1")?;
        tx.execute(
            "PUT docs {id: 5, slug: 'epsilon', tag: 'shadow', body: 'shadowed write'};",
            &params! {},
        )?;
        tx.rollback_to_savepoint("sp1")?;
        assert_eq!(
            tx.query_scalar::<i64>("GET docs WHERE id = 5 SELECT COUNT(*);", &params! {})?,
            Some(0)
        );
        assert_eq!(
            tx.query_scalar::<i64>("GET docs WHERE id = 2 SELECT COUNT(*);", &params! {})?,
            Some(1)
        );
        // Release shadowed inner sp1, then release outer sp1 -> commits row 2 into outer tx.
        tx.release_savepoint("sp1")?;
        tx.execute("RELEASE sp1;", &params! {})?;
        assert!(matches!(
            tx.release_savepoint("sp1"),
            Err(Error::TransactionState(_))
        ));

        // Recovering from a unique constraint violation inside a savepoint via with_savepoint!
        let inner_res: Result<(), Error> = tx.with_savepoint("try_dup", |tx| {
            tx.execute(
                "PUT docs {id: 99, slug: 'alpha', tag: 'bad', body: 'duplicate slug fails'};",
                &params! {},
            )?;
            Ok(())
        });
        assert!(inner_res.is_err());

        // Outer transaction is healthy and can still write & commit!
        tx.with_savepoint("good_sub", |tx| {
            tx.execute(
                "PUT docs {id: 3, slug: 'gamma', tag: 'ok', body: 'clean sub transaction'};",
                &params! {},
            )?;
            Ok(())
        })?;
        Ok(())
    })?;

    // Verify committed rows, secondary index, and FTS index match exact post-savepoint state.
    let ids: Vec<i64> = db
        .query("GET docs SCAN ORDER BY id ASC SELECT id;", &params! {})?
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(ids, vec![1, 2, 3]);
    assert_eq!(
        db.query_scalar::<String>("GET docs WHERE id = 1 SELECT tag;", &params! {})?,
        Some("base".to_owned())
    );
    assert_eq!(
        db.query_scalar::<i64>("GET docs WHERE tag = 'kept' SELECT id;", &params! {})?,
        Some(2)
    );
    assert!(
        db.fts_search("docs", "fts_body", "transient", 10)?
            .is_empty()
    );
    assert!(
        db.fts_search("docs", "fts_body", "shadowed", 10)?
            .is_empty()
    );
    assert_eq!(db.fts_search("docs", "fts_body", "kept", 10)?.len(), 1);
    assert_eq!(db.fts_search("docs", "fts_body", "clean", 10)?.len(), 1);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue5_general_partial_index_predicates_planner_unique_dml_bulk_and_alter()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = OpenOptions::new()
        .unencrypted()
        .strict_indexes(true)
        .open(dir.path().join("partial_predicates.hpql"))?;

    // 1. Create tables with soft-delete, job-queue, compound, OR/IN/NOT, and partial UNIQUE indexes.
    db.execute(
        "TABLE jobs {
            id i64 PRIMARY KEY,
            org_id i64,
            status str,
            priority i64,
            scheduled_at i64,
            archived_at timestamp?,
            payload str,
            INDEX idx_pending (scheduled_at ASC) INCLUDE (payload) WHERE status = 'pending',
            INDEX idx_open (org_id, priority DESC) WHERE status != 'completed' AND archived_at IS NULL,
            INDEX idx_retryable (org_id, scheduled_at) WHERE (status = 'pending' OR status = 'retry') AND priority >= 5
        };",
        &params! {},
    )?;
    db.execute(
        "TABLE users {
            id i64 PRIMARY KEY,
            email str,
            deleted_at i64?,
            UNIQUE INDEX idx_active_email (email) WHERE deleted_at IS NULL
        };",
        &params! {},
    )?;

    // Invalid partial index predicates (unknown column / param) must be rejected at DDL time.
    assert!(
        db.execute(
            "TABLE bad_partial { id i64 PRIMARY KEY, x i64, INDEX i (x) WHERE nonexistent = 1 };",
            &params! {},
        )
        .is_err()
    );
    assert!(
        db.execute(
            "TABLE bad_param { id i64 PRIMARY KEY, x i64, INDEX i (x) WHERE x = $p };",
            &params! {},
        )
        .is_err()
    );

    // 2. Bulk-load jobs (mix of pending, retry, completed, archived) via BulkLoader.
    let mut loader = db.bulk_loader();
    loader.push(
        "jobs",
        vec![
            Value::I64(1),
            Value::I64(10),
            Value::Str("pending".into()),
            Value::I64(8),
            Value::I64(100),
            Value::Null,
            Value::Str("job-1".into()),
        ],
    );
    loader.push(
        "jobs",
        vec![
            Value::I64(2),
            Value::I64(10),
            Value::Str("completed".into()),
            Value::I64(9),
            Value::I64(200),
            Value::Null,
            Value::Str("job-2".into()),
        ],
    );
    loader.push(
        "jobs",
        vec![
            Value::I64(3),
            Value::I64(10),
            Value::Str("retry".into()),
            Value::I64(6),
            Value::I64(150),
            Value::Null,
            Value::Str("job-3".into()),
        ],
    );
    loader.push(
        "jobs",
        vec![
            Value::I64(4),
            Value::I64(10),
            Value::Str("pending".into()),
            Value::I64(2),
            Value::I64(50),
            Value::Timestamp(999),
            Value::Str("job-4".into()),
        ],
    );
    loader.finish()?;

    // 3. Planner selects partial indexes iff query WHERE logically implies them (strict_indexes=true!).
    let plan_pending = db.explain(
        "GET jobs WHERE status = 'pending' ORDER BY scheduled_at ASC SELECT id, scheduled_at, payload;",
        &params! {},
    )?;
    assert!(plan_pending.contains("idx_pending"), "plan: {plan_pending}");

    // Flipped operand `'pending' = status` and parameterized `$s = 'pending'` also select `idx_pending`!
    let plan_flipped = db.explain("GET jobs WHERE 'pending' = status SELECT id;", &params! {})?;
    assert!(plan_flipped.contains("idx_pending"), "plan: {plan_flipped}");
    let plan_param = db.explain(
        "GET jobs WHERE status = $s SELECT id;",
        &params! { "s" => "pending" },
    )?;
    assert!(plan_param.contains("idx_pending"), "plan: {plan_param}");

    // Non-implying query (`status = 'completed'` or `$s = 'completed'`) MUST NOT select `idx_pending`
    // (in strict_indexes=true mode without a matching index, it must fail with UnindexedQuery!).
    assert!(
        db.query(
            "GET jobs WHERE status = 'completed' SELECT id;",
            &params! {},
        )
        .is_err()
    );
    assert!(
        db.query(
            "GET jobs WHERE status = $s SELECT id;",
            &params! { "s" => "completed" },
        )
        .is_err()
    );

    // Stronger predicate (`status = 'retry' AND archived_at IS NULL`) implies `status != 'completed' AND archived_at IS NULL`!
    let plan_open = db.explain(
        "GET jobs WHERE org_id = 10 AND status = 'retry' AND archived_at IS NULL SELECT id;",
        &params! {},
    )?;
    assert!(plan_open.contains("idx_open"), "plan: {plan_open}");
    let open_retry = db.query(
        "GET jobs WHERE org_id = 10 AND status = 'retry' AND archived_at IS NULL SELECT id;",
        &params! {},
    )?;
    assert_eq!(open_retry.len(), 1);
    assert_eq!(open_retry.first().unwrap().get::<i64>("id")?, 3);

    // IN-list + range strengthening implies OR + >= partial index (`idx_retryable`)!
    let plan_retryable = db.explain(
        "GET jobs WHERE org_id = 10 AND status IN ('pending', 'retry') AND priority > 5 SELECT id;",
        &params! {},
    )?;
    assert!(
        plan_retryable.contains("idx_retryable"),
        "plan: {plan_retryable}"
    );
    let retryable = db.query(
        "GET jobs WHERE org_id = 10 AND status IN ('pending', 'retry') AND priority > 5 SELECT id;",
        &params! {},
    )?;
    assert_eq!(retryable.len(), 2);

    // 4. PreparedStatement covering scan & index-only COUNT(*) work with general partial indexes!
    let prep_cov = db.prepare(
        "GET jobs WHERE status = 'pending' ORDER BY scheduled_at ASC SELECT id, scheduled_at, payload;",
    )?;
    assert!(
        prep_cov.uses_covering_index(),
        "expected covering scan on partial index idx_pending"
    );
    let cov_rows = db.query_prepared(&prep_cov, &params! {})?;
    let cov_ids: Vec<i64> = cov_rows
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(cov_ids, vec![4, 1]);

    let prep_cnt_pending = db.prepare("GET jobs WHERE status = 'pending' SELECT COUNT(*);")?;
    assert!(
        prep_cnt_pending.uses_index_count(),
        "expected index-only count on partial index idx_pending"
    );
    assert_eq!(
        db.query_prepared(&prep_cnt_pending, &params! {})?
            .first()
            .unwrap()
            .get_at::<i64>(0)?,
        2
    );

    let prep_cnt_open = db.prepare(
        "GET jobs WHERE org_id = $org AND status != 'completed' AND archived_at IS NULL SELECT COUNT(*);",
    )?;
    assert!(
        prep_cnt_open.uses_index_count(),
        "expected index-only count on compound partial index idx_open"
    );
    assert_eq!(
        db.query_prepared(&prep_cnt_open, &params! { "org" => 10_i64 })?
            .first()
            .unwrap()
            .get_at::<i64>(0)?,
        2
    );

    // 5. UPDATE transitioning rows out of and into partial predicates cleanly maintains indexes!
    // Job 1 transitions pending -> completed (leaves idx_pending, idx_open, idx_retryable)
    db.execute(
        "UPDATE jobs WHERE id = 1 SET status = 'completed';",
        &params! {},
    )?;
    assert_eq!(
        db.query_prepared(&prep_cnt_pending, &params! {})?
            .first()
            .unwrap()
            .get_at::<i64>(0)?,
        1
    );
    assert_eq!(
        db.query_prepared(&prep_cnt_open, &params! { "org" => 10_i64 })?
            .first()
            .unwrap()
            .get_at::<i64>(0)?,
        1
    );

    // Job 2 transitions completed -> pending via bulk_update_by_pk (enters idx_pending, idx_open, idx_retryable)
    db.transaction(|tx| {
        tx.bulk_update_by_pk(
            "jobs",
            &["status"],
            vec![(Value::I64(2), vec![Value::Str("pending".into())])],
        )?;
        Ok(())
    })?;
    let cov_after = db.query_prepared(&prep_cov, &params! {})?;
    let cov_after_ids: Vec<i64> = cov_after
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(cov_after_ids, vec![4, 2]);

    // 6. Partial UNIQUE index allows duplicates among soft-deleted rows, rejects active duplicates,
    //    and rejects un-deleting a duplicate row (on both fast-path UPDATE and RETURN slow-path!).
    db.execute(
        "PUT users {id: 1, email: 'alice@example.com', deleted_at: NULL},
                   {id: 2, email: 'alice@example.com', deleted_at: 100},
                   {id: 3, email: 'alice@example.com', deleted_at: 200};",
        &params! {},
    )?;
    // Inserting another active row with same email fails:
    assert!(
        db.execute(
            "PUT users {id: 4, email: 'alice@example.com', deleted_at: NULL};",
            &params! {},
        )
        .is_err()
    );
    // Un-deleting row 2 while row 1 is active fails (fast-path UPDATE AND slow-path UPDATE ... RETURN):
    assert!(
        db.execute(
            "UPDATE users WHERE id = 2 SET deleted_at = NULL;",
            &params! {},
        )
        .is_err()
    );
    assert!(
        db.execute(
            "UPDATE users WHERE id = 2 SET deleted_at = NULL RETURN id;",
            &params! {},
        )
        .is_err()
    );
    // Soft-deleting row 1 frees the active email -> un-deleting row 2 now succeeds!
    db.execute(
        "UPDATE users WHERE id = 1 SET deleted_at = 300;",
        &params! {},
    )?;
    db.execute(
        "UPDATE users WHERE id = 2 SET deleted_at = NULL;",
        &params! {},
    )?;
    assert_eq!(
        db.query_scalar::<i64>(
            "GET users WHERE email = 'alice@example.com' AND deleted_at IS NULL SELECT id;",
            &params! {},
        )?,
        Some(2)
    );

    // 7. ALTER TABLE ... ADD INDEX ... WHERE ... backfills ONLY matching rows & enforces partial UNIQUE!
    db.execute(
        "ALTER TABLE jobs ADD INDEX idx_hi_prio (scheduled_at) WHERE priority >= 8;",
        &params! {},
    )?;
    let plan_hi = db.explain("GET jobs WHERE priority >= 8 SELECT id;", &params! {})?;
    assert!(plan_hi.contains("idx_hi_prio"), "plan: {plan_hi}");
    let hi_rows = db.query(
        "GET jobs WHERE priority >= 8 ORDER BY id ASC SELECT id;",
        &params! {},
    )?;
    let hi_ids: Vec<i64> = hi_rows
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(hi_ids, vec![1, 2]);
    // Verify index-only COUNT(*) on the backfilled partial index returns exactly 2 (not 4)!
    let prep_hi_cnt = db.prepare("GET jobs WHERE priority >= 8 SELECT COUNT(*);")?;
    assert!(prep_hi_cnt.uses_index_count());
    assert_eq!(
        db.query_prepared(&prep_hi_cnt, &params! {})?
            .first()
            .unwrap()
            .get_at::<i64>(0)?,
        2
    );

    // Adding a partial UNIQUE index over a column with duplicates outside the WHERE predicate succeeds!
    db.execute(
        "ALTER TABLE users ADD UNIQUE INDEX idx_deleted_at_late (email) WHERE deleted_at >= 300;",
        &params! {},
    )?;
    // Adding a partial UNIQUE index where matching rows DO collide fails!
    assert!(
        db.execute(
            "ALTER TABLE users ADD UNIQUE INDEX idx_deleted_all (email) WHERE deleted_at IS NOT NULL;",
            &params! {},
        )
        .is_err()
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue8_union_ctes_recursive_and_window_functions() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = OpenOptions::new()
        .unencrypted()
        .strict_indexes(true)
        .open(dir.path().join("composability.hpql"))?;

    db.execute(
        "TABLE items {
            id i64 PRIMARY KEY,
            org_id i64,
            kind str,
            score i64,
            pinned bool,
            INDEX idx_org (org_id, score DESC),
            INDEX idx_pinned (pinned)
        };",
        &params! {},
    )?;
    db.execute(
        "TABLE nodes {
            id i64 PRIMARY KEY,
            parent_id i64?,
            label str,
            INDEX idx_parent (parent_id)
        };",
        &params! {},
    )?;

    db.execute(
        "PUT items
            {id: 1, org_id: 1, kind: 'a', score: 100, pinned: true},
            {id: 2, org_id: 1, kind: 'b', score: 90,  pinned: false},
            {id: 3, org_id: 1, kind: 'c', score: 90,  pinned: false},
            {id: 4, org_id: 1, kind: 'd', score: 70,  pinned: false},
            {id: 5, org_id: 2, kind: 'e', score: 80,  pinned: true},
            {id: 6, org_id: 2, kind: 'f', score: 60,  pinned: false},
            {id: 7, org_id: 2, kind: 'g', score: 40,  pinned: false};",
        &params! {},
    )?;

    // 1. UNION & UNION ALL with outer ORDER BY / LIMIT / OFFSET and strict-index checks on each branch!
    let union_all = db.query(
        "GET items WHERE org_id = 1 SELECT id, score
         UNION ALL
         GET items WHERE pinned = true SELECT id, score
         ORDER BY score DESC, id ASC LIMIT 4 OFFSET 1;",
        &params! {},
    )?;
    // Branch 1: (1,100), (2,90), (3,90), (4,70); Branch 2: (1,100), (5,80)
    // Combined sorted: (1,100), (1,100), (2,90), (3,90), (5,80), (4,70) -> OFFSET 1 LIMIT 4 -> ids [1, 2, 3, 5]
    let ua_ids: Vec<i64> = union_all
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(ua_ids, vec![1, 2, 3, 5]);

    let union_dedup = db.query(
        "GET items WHERE org_id = 1 SELECT id, score
         UNION
         GET items WHERE pinned = true SELECT id, score
         ORDER BY score DESC, id ASC;",
        &params! {},
    )?;
    let dedup_ids: Vec<i64> = union_dedup
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(dedup_ids, vec![1, 2, 3, 5, 4]);

    // Strict-index check applies to EVERY UNION branch (unindexed `kind` must fail!).
    assert!(matches!(
        db.query(
            "GET items WHERE org_id = 1 SELECT id UNION ALL GET items WHERE kind = 'a' SELECT id;",
            &params! {},
        ),
        Err(Error::UnindexedQuery { .. })
    ));
    // Mismatched column counts across UNION branches must fail!
    assert!(
        db.query(
            "GET items WHERE org_id = 1 SELECT id, score UNION ALL GET items WHERE pinned = true SELECT id;",
            &params! {},
        )
        .is_err()
    );

    // 2. Non-recursive WITH CTEs referenced multiple times and in JOINs!
    let cte_rows = db.query(
        "WITH org1 AS (
            GET items WHERE org_id = 1 SELECT id, score
        ),
        high_org1 AS (
            GET org1 WHERE score >= 90 SELECT id, score
        )
        GET high_org1 a INNER JOIN org1 b ON a.score = b.score
        WHERE a.id <= b.id
        ORDER BY a.id ASC, b.id ASC
        SELECT a.id AS left_id, b.id AS right_id, a.score;",
        &params! {},
    )?;
    let pairs: Vec<(i64, i64)> = cte_rows
        .iter()
        .map(|r| {
            (
                r.get::<i64>("left_id").unwrap(),
                r.get::<i64>("right_id").unwrap(),
            )
        })
        .collect();
    // score 100: (1,1); score 90: (2,2), (2,3), (3,3)
    assert_eq!(pairs, vec![(1, 1), (2, 2), (2, 3), (3, 3)]);

    // 3. WITH RECURSIVE tree & DAG traversal (using indexed JOIN on `nodes.parent_id` under strict_indexes=true!)
    db.execute(
        "PUT nodes
            {id: 1, parent_id: NULL, label: 'root'},
            {id: 2, parent_id: 1,    label: 'child_a'},
            {id: 3, parent_id: 1,    label: 'child_b'},
            {id: 4, parent_id: 2,    label: 'grandchild_a1'},
            {id: 5, parent_id: 4,    label: 'leaf'};",
        &params! {},
    )?;
    let tree = db.query(
        "WITH RECURSIVE tree(id, label, depth) AS (
            GET nodes WHERE id = 1 SELECT id, label, 0 AS depth
            UNION ALL
            GET tree t INNER JOIN nodes n ON n.parent_id = t.id
            SELECT n.id, n.label, t.depth + 1
        )
        GET tree ORDER BY depth ASC, id ASC SELECT id, label, depth;",
        &params! {},
    )?;
    let tree_res: Vec<(i64, i64)> = tree
        .iter()
        .map(|r| (r.get::<i64>("id").unwrap(), r.get::<i64>("depth").unwrap()))
        .collect();
    assert_eq!(tree_res, vec![(1, 0), (2, 1), (3, 1), (4, 2), (5, 3)]);

    // Cycle handling: add a cycle `1 -> 2 -> 4 -> 1` (update node 1's parent_id = 4):
    // - `UNION` deduplicates and terminates cleanly!
    // - `UNION ALL` fails closed with ResourceLimit (exceeds max depth)!
    db.execute("UPDATE nodes WHERE id = 1 SET parent_id = 4;", &params! {})?;
    let cyclic_union = db.query(
        "WITH RECURSIVE reach(id) AS (
            GET nodes WHERE id = 1 SELECT id
            UNION
            GET reach r INNER JOIN nodes n ON n.parent_id = r.id SELECT n.id
        )
        GET reach ORDER BY id ASC SELECT id;",
        &params! {},
    )?;
    let reach_ids: Vec<i64> = cyclic_union
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(reach_ids, vec![1, 2, 3, 4, 5]);

    let cyclic_err = db.query(
        "WITH RECURSIVE loop_all(id) AS (
            GET nodes WHERE id = 1 SELECT id
            UNION ALL
            GET loop_all r INNER JOIN nodes n ON n.parent_id = r.id SELECT n.id
        )
        GET loop_all SELECT id;",
        &params! {},
    );
    assert!(
        matches!(cyclic_err, Err(Error::ResourceLimit(_))),
        "expected ResourceLimit on cyclic UNION ALL recursive CTE, got: {cyclic_err:?}"
    );

    // 4. Window functions: ROW_NUMBER, RANK, DENSE_RANK, COUNT, SUM (both whole-partition and running)
    let win = db.query(
        "GET items WHERE org_id = 1
         ORDER BY score DESC, id ASC
         SELECT
            id,
            score,
            ROW_NUMBER() OVER (PARTITION BY org_id ORDER BY score DESC, id ASC) AS rn,
            RANK() OVER (PARTITION BY org_id ORDER BY score DESC) AS rnk,
            DENSE_RANK() OVER (PARTITION BY org_id ORDER BY score DESC) AS drnk,
            COUNT(*) OVER (PARTITION BY org_id) AS org_cnt,
            SUM(score) OVER (PARTITION BY org_id ORDER BY score DESC, id ASC) AS running_sum;",
        &params! {},
    )?;
    assert_eq!(win.len(), 4);
    let win_tuples: Vec<(i64, i64, i64, i64, i64, i64)> = win
        .iter()
        .map(|r| {
            (
                r.get::<i64>("id").unwrap(),
                r.get::<i64>("rn").unwrap(),
                r.get::<i64>("rnk").unwrap(),
                r.get::<i64>("drnk").unwrap(),
                r.get::<i64>("org_cnt").unwrap(),
                r.get::<i64>("running_sum").unwrap(),
            )
        })
        .collect();
    assert_eq!(
        win_tuples,
        vec![
            (1, 1, 1, 1, 4, 100),
            (2, 2, 2, 2, 4, 190),
            (3, 3, 2, 2, 4, 280),
            (4, 4, 4, 3, 4, 350),
        ]
    );

    // 5. Top-N-per-partition derived-table filtering (`WHERE rn <= 2`) across multiple partitions!
    let top2 = db.query(
        "GET (
            GET items SCAN
            SELECT org_id, id, score,
                   ROW_NUMBER() OVER (PARTITION BY org_id ORDER BY score DESC, id ASC) AS rn
         ) ranked
         WHERE rn <= 2
         ORDER BY org_id ASC, rn ASC
         SELECT org_id, id, score, rn;",
        &params! {},
    )?;
    let top2_tuples: Vec<(i64, i64, i64)> = top2
        .iter()
        .map(|r| {
            (
                r.get::<i64>("org_id").unwrap(),
                r.get::<i64>("id").unwrap(),
                r.get::<i64>("rn").unwrap(),
            )
        })
        .collect();
    // org 1 top-2: id 1 (100), id 2 (90); org 2 top-2: id 5 (80), id 6 (60)
    assert_eq!(
        top2_tuples,
        vec![(1, 1, 1), (1, 2, 2), (2, 5, 1), (2, 6, 2)]
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue11_and_issue15_sql_funcs_ops_datetime_and_lag_lead()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = OpenOptions::new()
        .unencrypted()
        .open(dir.path().join("sql_funcs.hpql"))?;

    db.execute(
        "TABLE samples {
            id i64 PRIMARY KEY,
            grp i64,
            name str?,
            raw bytes?,
            bits i64,
            ts str?
        };",
        &params! {},
    )?;
    db.execute(
        "PUT samples
            {id: 1, grp: 1, name: NULL,            raw: NULL, bits: 1025, ts: '2026-01-15T12:30:45Z'},
            {id: 2, grp: 1, name: '  Café  ',      raw: $b1,  bits: 2048, ts: '2026-01-16 00:00:00'},
            {id: 3, grp: 1, name: 'apple',         raw: $b2,  bits: 3072, ts: '2026-01-17T06:15:00+02:00'},
            {id: 4, grp: 2, name: 'BANANA',        raw: NULL, bits: 15,   ts: NULL};",
        &params! {
            "b1" => Value::Bytes(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            "b2" => Value::Bytes(b"hello".to_vec()),
        },
    )?;

    // Issue #11: lower(NULL) and upper(NULL) return NULL instead of TypeMismatch!
    assert_eq!(
        db.query_scalar::<Option<String>>(
            "GET samples WHERE id = 1 SELECT lower(name);",
            &params! {},
        )?,
        Some(None)
    );
    assert_eq!(
        db.query_scalar::<Option<String>>(
            "GET samples WHERE id = 1 SELECT upper(name);",
            &params! {},
        )?,
        Some(None)
    );
    // Filter with lower(nullable_col) on rows containing NULL must not error!
    let low_rows = db.query(
        "GET samples SCAN WHERE lower(name) = 'banana' SELECT id;",
        &params! {},
    )?;
    assert_eq!(low_rows.len(), 1);
    assert_eq!(low_rows.first().unwrap().get::<i64>("id")?, 4);

    // Issue #15.1: String & binary functions
    let r2 = db.query(
        "GET samples WHERE id = 2 SELECT
            trim(name) AS t,
            ltrim(name) AS lt,
            rtrim(name) AS rt,
            trim('xxhelloxx', 'x') AS tc,
            replace('foo-bar-foo', 'foo', 'baz') AS rep,
            instr('héllo world', 'world') AS pos,
            instr('hello', 'zzz') AS pos0,
            octet_length(trim(name)) AS olen,
            char_length(trim(name)) AS clen,
            hex(raw) AS h,
            printf('%s=%04d (%.2f%%)', 'n', 7, 12.5) AS p,
            octet_length(randomblob(16)) AS rlen;",
        &params! {},
    )?;
    let row2 = r2.first().unwrap();
    assert_eq!(row2.get::<String>("t")?, "Café");
    assert_eq!(row2.get::<String>("lt")?, "Café  ");
    assert_eq!(row2.get::<String>("rt")?, "  Café");
    assert_eq!(row2.get::<String>("tc")?, "hello");
    assert_eq!(row2.get::<String>("rep")?, "baz-bar-baz");
    assert_eq!(row2.get::<i64>("pos")?, 7);
    assert_eq!(row2.get::<i64>("pos0")?, 0);
    assert_eq!(row2.get::<i64>("olen")?, 5);
    assert_eq!(row2.get::<i64>("clen")?, 4);
    assert_eq!(row2.get::<String>("h")?, "DEADBEEF");
    assert_eq!(row2.get::<String>("p")?, "n=0007 (12.50%)");
    assert_eq!(row2.get::<i64>("rlen")?, 16);

    // Issue #15.2 & #15.3: CAST, IIF, NULLIF, GLOB, COLLATE NOCASE, IS/IS NOT, bitwise, ||
    let exprs = db.query(
        "GET samples WHERE id = 1 SELECT
            CAST('42abc' AS INTEGER) AS ci,
            CAST('3.5x' AS REAL) AS cr,
            CAST(99 AS TEXT) AS ct,
            hex(CAST('AB' AS BLOB)) AS cb,
            CAST('123' AS NUMERIC) AS cn,
            IIF(bits > 500, 'big', 'small') AS iif_v,
            NULLIF(10, 10) AS nf_eq,
            NULLIF(10, 20) AS nf_ne,
            (name IS NULL) AS is_n,
            (name IS 'foo') AS is_f,
            (name IS NOT 'foo') AS isn_f,
            (bits >> 10) AS shr_v,
            (1 << 4) AS shl_v,
            (bits & 1) AS band_v,
            (8 | 3) AS bor_v,
            ('ab' || '_' || 'cd') AS cat_v,
            ('foo123.rs' GLOB 'foo[0-9]*.*') AS glob_t,
            ('FOO123.rs' GLOB 'foo*') AS glob_f,
            ('abc' NOT GLOB '[^a]*') AS nglob_t,
            ('Alpha' COLLATE NOCASE = 'alpha') AS nc_eq;",
        &params! {},
    )?;
    let er = exprs.first().unwrap();
    assert_eq!(er.get::<i64>("ci")?, 42);
    assert!((er.get::<f64>("cr")? - 3.5).abs() < 1e-9);
    assert_eq!(er.get::<String>("ct")?, "99");
    assert_eq!(er.get::<String>("cb")?, "4142");
    assert_eq!(er.get::<i64>("cn")?, 123);
    assert_eq!(er.get::<String>("iif_v")?, "big");
    assert_eq!(er.get::<Option<i64>>("nf_eq")?, None);
    assert_eq!(er.get::<i64>("nf_ne")?, 10);
    assert!(er.get::<bool>("is_n")?);
    assert!(!er.get::<bool>("is_f")?);
    assert!(er.get::<bool>("isn_f")?);
    assert_eq!(er.get::<i64>("shr_v")?, 1);
    assert_eq!(er.get::<i64>("shl_v")?, 16);
    assert_eq!(er.get::<i64>("band_v")?, 1);
    assert_eq!(er.get::<i64>("bor_v")?, 11);
    assert_eq!(er.get::<String>("cat_v")?, "ab_cd");
    assert!(er.get::<bool>("glob_t")?);
    assert!(!er.get::<bool>("glob_f")?);
    assert!(er.get::<bool>("nglob_t")?);
    assert!(er.get::<bool>("nc_eq")?);

    // ORDER BY COLLATE NOCASE: 'apple' < 'BANANA'
    let nc_order = db.query(
        "GET samples SCAN WHERE id IN (3, 4) ORDER BY name COLLATE NOCASE ASC SELECT name;",
        &params! {},
    )?;
    assert_eq!(nc_order.first().unwrap().get::<String>("name")?, "apple");

    // Issue #15.4: Date / Time functions
    let dt = db.query(
        "GET samples WHERE id = 1 SELECT
            unixepoch('1970-01-01 00:00:00') AS ep0,
            unixepoch(ts) AS ep1,
            unixepoch(ts, '+1 day') - unixepoch(ts) AS one_day,
            julianday('2000-01-01 12:00:00') AS j2k,
            strftime('%Y-%m-%d %H:%M:%S %w', ts) AS fmt1,
            strftime('%Y-%m-%d', ts, 'start of month', '+1 month', '-1 day') AS eom,
            strftime('%Y-%m-%d', 0, 'unixepoch') AS ep_str;",
        &params! {},
    )?;
    let dr = dt.first().unwrap();
    assert_eq!(dr.get::<i64>("ep0")?, 0);
    assert_eq!(dr.get::<i64>("ep1")?, 1_768_480_245);
    assert_eq!(dr.get::<i64>("one_day")?, 86_400);
    assert!((dr.get::<f64>("j2k")? - 2_451_545.0).abs() < 1e-6);
    assert_eq!(dr.get::<String>("fmt1")?, "2026-01-15 12:30:45 4");
    assert_eq!(dr.get::<String>("eom")?, "2026-01-31");
    assert_eq!(dr.get::<String>("ep_str")?, "1970-01-01");

    // Issue #15.5: LAG / LEAD window functions
    let win = db.query(
        "GET samples SCAN WHERE grp = 1 ORDER BY id ASC SELECT
            id,
            LAG(bits) OVER (PARTITION BY grp ORDER BY id ASC) AS prev_bits,
            LAG(bits, 2, -1) OVER (PARTITION BY grp ORDER BY id ASC) AS prev2_bits,
            LEAD(bits, 1, 9999) OVER (PARTITION BY grp ORDER BY id ASC) AS next_bits;",
        &params! {},
    )?;
    let wrows: Vec<(i64, Option<i64>, i64, i64)> = win
        .iter()
        .map(|r| {
            (
                r.get::<i64>("id").unwrap(),
                r.get::<Option<i64>>("prev_bits").unwrap(),
                r.get::<i64>("prev2_bits").unwrap(),
                r.get::<i64>("next_bits").unwrap(),
            )
        })
        .collect();
    assert_eq!(
        wrows,
        vec![
            (1, None, -1, 2048),
            (2, Some(1025), -1, 3072),
            (3, Some(2048), 1025, 9999),
        ]
    );
    assert!(
        db.query(
            "GET samples SCAN SELECT LAG(bits, -1) OVER (ORDER BY id ASC);",
            &params! {},
        )
        .is_err()
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue10_json1_scalars_and_json_each_tvf() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = Database::open_unencrypted(dir.path().join("issue10.hpqldb"))?;
    db.execute(
        "CREATE TABLE docs {
            id i64 PRIMARY KEY,
            raw_str str?,
            payload json?
        };",
        &params! {},
    )?;
    db.execute(
        r#"PUT docs
            { id: 1, raw_str: '{"user":{"name":"Ada","age":36,"active":true},"tags":["rust","db"],"nums":[10,20,30]}',
                     payload: '{"user":{"name":"Ada","age":36,"active":true},"tags":["rust","db"],"nums":[10,20,30]}' },
            { id: 2, raw_str: '{"user":{"name":"Linus","age":55,"active":false},"tags":[],"nums":[]}',
                     payload: '{"user":{"name":"Linus","age":55,"active":false},"tags":[],"nums":[]}' },
            { id: 3, raw_str: '{not valid json', payload: NULL },
            { id: 4, raw_str: NULL, payload: NULL };"#,
        &params! {},
    )?;

    // Scalar JSON1 functions on both str and json columns, plus NULL & malformed handling
    let res = db.query(
        r#"GET docs WHERE id = 1 SELECT
            json_valid(raw_str) AS v_str,
            json_valid(payload) AS v_json,
            json_extract(raw_str, '$.user.name') AS name_s,
            json_extract(payload, '$.user.age') AS age_j,
            json_extract(payload, '$.user.active') AS active_j,
            json_extract(payload, '$.nums[1]') AS second_num,
            json_extract(payload, '$.nums[#-1]') AS last_num,
            json_extract(payload, '$.missing') AS missing_val,
            json_extract(payload, '$.user.name', '$.nums[0]') AS multi_ext,
            json_type(payload, '$.user') AS t_obj,
            json_type(payload, '$.tags') AS t_arr,
            json_type(payload, '$.user.age') AS t_int,
            json_type(payload, '$.user.active') AS t_bool,
            json_type(payload, '$.user.name') AS t_text,
            json_array_length(payload, '$.tags') AS tags_len,
            json_array_length(payload, '$.user') AS obj_len,
            json_array_length(payload, '$.missing') AS missing_len,
            json_object('k', 'v', 'arr', json_array(1, true, NULL)) AS built_obj,
            json_set(payload, '$.user.age', 37, '$.tags[#]', 'fts') AS set_doc,
            json_insert(payload, '$.user.age', 99, '$.role', 'admin') AS ins_doc,
            json_replace(payload, '$.user.age', 40, '$.role', 'ignored') AS rep_doc,
            json_remove(payload, '$.tags[0]', '$.user.active') AS rem_doc,
            json_patch('{"a":1,"b":{"c":2,"d":3}}', '{"b":{"c":null,"e":4},"f":5}') AS patched,
            json_quote(NULL) AS q_null,
            json_quote('hi') AS q_str;"#,
        &params! {},
    )?;
    let r = res.first().unwrap();
    assert_eq!(r.get::<i64>("v_str")?, 1);
    assert_eq!(r.get::<i64>("v_json")?, 1);
    assert_eq!(r.get::<String>("name_s")?, "Ada");
    assert_eq!(r.get::<i64>("age_j")?, 36);
    assert!(r.get::<bool>("active_j")?);
    assert_eq!(r.get::<i64>("second_num")?, 20);
    assert_eq!(r.get::<i64>("last_num")?, 30);
    assert_eq!(r.get::<Option<String>>("missing_val")?, None);
    assert_eq!(r.get::<String>("multi_ext")?, r#"["Ada",10]"#);
    assert_eq!(r.get::<String>("t_obj")?, "object");
    assert_eq!(r.get::<String>("t_arr")?, "array");
    assert_eq!(r.get::<String>("t_int")?, "integer");
    assert_eq!(r.get::<String>("t_bool")?, "true");
    assert_eq!(r.get::<String>("t_text")?, "text");
    assert_eq!(r.get::<i64>("tags_len")?, 2);
    assert_eq!(r.get::<i64>("obj_len")?, 0);
    assert_eq!(r.get::<Option<i64>>("missing_len")?, None);
    assert_eq!(
        r.get::<String>("built_obj")?,
        r#"{"arr":[1,true,null],"k":"v"}"#
    );
    let set_doc = r.get::<String>("set_doc")?;
    assert!(set_doc.contains(r#""age":37"#) && set_doc.contains(r#"["rust","db","fts"]"#));
    let ins_doc = r.get::<String>("ins_doc")?;
    assert!(ins_doc.contains(r#""age":36"#) && ins_doc.contains(r#""role":"admin""#));
    let rep_doc = r.get::<String>("rep_doc")?;
    assert!(rep_doc.contains(r#""age":40"#) && !rep_doc.contains("ignored"));
    let removed_doc = r.get::<String>("rem_doc")?;
    assert!(removed_doc.contains(r#"["db"]"#) && !removed_doc.contains("active"));
    assert_eq!(
        r.get::<String>("patched")?,
        r#"{"a":1,"b":{"d":3,"e":4},"f":5}"#
    );
    assert_eq!(r.get::<String>("q_null")?, "null");
    assert_eq!(r.get::<String>("q_str")?, r#""hi""#);

    // Malformed JSON fails on direct json_extract, but CASE WHEN json_valid(x) is lazy!
    assert!(
        db.query(
            "GET docs WHERE id = 3 SELECT json_extract(raw_str, '$.user.name');",
            &params! {},
        )
        .is_err()
    );
    let lazy = db.query(
        "GET docs SCAN ORDER BY id ASC SELECT
            id,
            json_valid(raw_str) AS valid,
            CASE WHEN json_valid(raw_str) = 1 THEN json_extract(raw_str, '$.user.name') ELSE NULL END AS safe_name;",
        &params! {},
    )?;
    let lazy_rows: Vec<(i64, Option<i64>, Option<String>)> = lazy
        .iter()
        .map(|row| {
            (
                row.get::<i64>("id").unwrap(),
                row.get::<Option<i64>>("valid").unwrap(),
                row.get::<Option<String>>("safe_name").unwrap(),
            )
        })
        .collect();
    assert_eq!(
        lazy_rows,
        vec![
            (1, Some(1), Some("Ada".to_owned())),
            (2, Some(1), Some("Linus".to_owned())),
            (3, Some(0), None),
            (4, None, None),
        ]
    );

    // Standalone json_each($param)
    let standalone = db.query(
        "GET json_each($arr) ORDER BY key ASC SELECT key, value, type, fullkey, path;",
        &params! { "arr" => r#"["alpha", 42, true]"# },
    )?;
    assert_eq!(standalone.len(), 3);
    assert_eq!(standalone.first().unwrap().get::<i64>("key")?, 0);
    assert_eq!(standalone.first().unwrap().get::<String>("value")?, "alpha");
    assert_eq!(standalone.first().unwrap().get::<String>("type")?, "text");
    assert_eq!(
        standalone.first().unwrap().get::<String>("fullkey")?,
        "$[0]"
    );
    assert_eq!(standalone.first().unwrap().get::<String>("path")?, "$");

    // IN (GET json_each($ids) SELECT value) dynamic parameter list (uncorrelated cached!)
    let in_res = db.query(
        "GET docs SCAN WHERE id IN (GET json_each($ids) SELECT value) ORDER BY id ASC SELECT id;",
        &params! { "ids" => "[1, 3]" },
    )?;
    let ids: Vec<i64> = in_res
        .iter()
        .map(|row| row.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(ids, vec![1, 3]);

    // Correlated INNER JOIN and LEFT JOIN json_each(d.payload, '$.tags') AS tag
    let joined = db.query(
        "GET docs AS d SCAN
         INNER JOIN json_each(d.payload, '$.tags') AS tag
         ORDER BY d.id ASC, tag.key ASC
         SELECT d.id, tag.key, tag.value, tag.fullkey;",
        &params! {},
    )?;
    assert_eq!(joined.len(), 2);
    assert_eq!(joined.first().unwrap().get::<i64>("id")?, 1);
    assert_eq!(joined.first().unwrap().get::<String>("value")?, "rust");
    assert_eq!(
        joined.first().unwrap().get::<String>("fullkey")?,
        "$.tags[0]"
    );

    let left_joined = db.query(
        "GET docs AS d SCAN
         LEFT JOIN json_each(d.payload, '$.tags') AS tag
         ORDER BY d.id ASC, tag.key ASC
         SELECT d.id, tag.value;",
        &params! {},
    )?;
    // id=1 has 2 tags, id=2 has 0 tags (1 NULL row), id=3 has NULL payload (1 NULL row), id=4 NULL (1 NULL row)
    assert_eq!(left_joined.len(), 5);

    // Correlated EXISTS (GET json_each(d.payload, '$.tags') WHERE value = 'db' SELECT 1)
    let exists_res = db.query(
        "GET docs AS d SCAN
         WHERE EXISTS (GET json_each(d.payload, '$.tags') WHERE value = 'db' SELECT 1)
         SELECT d.id;",
        &params! {},
    )?;
    assert_eq!(exists_res.len(), 1);
    assert_eq!(exists_res.first().unwrap().get::<i64>("id")?, 1);
    Ok(())
}

#[test]
fn issue16_fts_multi_trigram_str_pk_and_early_stop() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = Database::open_unencrypted(dir.path().join("issue16.hpqldb"))?;
    db.execute(
        "CREATE TABLE messages {
            id str PRIMARY KEY,
            thread_id str,
            body str,
            FULLTEXT INDEX idx_tri (body) TOKENIZER trigram,
            FULLTEXT INDEX idx_cjk (body) TOKENIZER unicode_cjk
        };",
        &params! {},
    )?;

    // Bulk load 2,000 realistic 1 KiB messages with str PKs + known needles + near-miss decoy
    {
        let filler = "The quick brown fox jumps over the lazy dog while processing requests in orchestration pipelines. ".repeat(10);
        let mut rows = Vec::with_capacity(2_000);
        for i in 0..2_000_i64 {
            let id = format!("msg-{i:06}");
            let thread = format!("thr-{}", i % 20);
            let body = if i % 200 == 7 {
                format!("{filler} verify authentication_token and checkpoint_rollback handling.")
            } else if i % 200 == 8 {
                // Near-miss decoy containing disconnected pieces: must NOT match exact substring!
                format!("{filler} authentication_extra_middle_token decoy without exact phrase.")
            } else if i % 250 == 13 {
                format!("{filler} 日本語のデータベース全文検索エンジンテスト")
            } else {
                format!("{filler} regular message number {i} with status ok.")
            };
            rows.push(vec![Value::Str(id), Value::Str(thread), Value::Str(body)]);
        }
        db.bulk_load_sorted(vec![("messages".to_owned(), rows)])?;
    }

    // 1. Long 20-char trigram query ("authentication_token"): 10 true hits, 0 false negatives,
    //    and decoy rows must be rejected!
    let hits = db.fts_search("messages", "idx_tri", "authentication_token", 50)?;
    assert_eq!(hits.len(), 10);
    for h in &hits {
        let Value::Str(pk) = &h.pk else {
            panic!("expected str pk");
        };
        let num: i64 = pk.strip_prefix("msg-").unwrap().parse()?;
        assert_eq!(num % 200, 7);
    }

    // 2. fts_search_rows with exact substring verification + filter pushdown
    let (row_hits, rows) = db.fts_search_rows(
        "messages",
        "idx_tri",
        "checkpoint_rollback",
        FtsSearchOptions::new(5),
        Some("thread_id = $tid"),
        &params! { "tid" => "thr-7" },
        &["id", "thread_id"],
    )?;
    assert_eq!(row_hits.len(), 5);
    assert_eq!(rows.len(), 5);
    for r in rows.iter() {
        assert_eq!(r.get::<String>("thread_id")?, "thr-7");
    }

    // 3. Sorted-order early_stop mode stops after exactly `limit` matches
    let early = db.fts_search_with_options(
        "messages",
        "idx_tri",
        "orchestration_pipelines",
        FtsSearchOptions::new(3).early_stop(true),
    )?;
    assert!(early.is_empty()); // underscore isn't in "orchestration pipelines"
    let early_ok = db.fts_search_with_options(
        "messages",
        "idx_tri",
        "\"orchestration pipelines\"",
        FtsSearchOptions::new(5).early_stop(true),
    )?;
    assert_eq!(early_ok.len(), 5);

    // 4. Unicode CJK str-PK query
    let cjk = db.fts_search("messages", "idx_cjk", "データベース全文検索", 25)?;
    assert_eq!(cjk.len(), 8);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue9_functional_expression_indexes_dml_bulk_alter_and_planner()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = OpenOptions::new()
        .strict_indexes(true)
        .unencrypted()
        .open(dir.path().join("issue9.hpqldb"))?;

    // 1. Non-deterministic expressions must be rejected at DDL time (both keys and WHERE)
    for bad_ddl in [
        "CREATE TABLE bad1 { id i64 PRIMARY KEY, x str, INDEX idx_bad (now()) };",
        "CREATE TABLE bad2 { id i64 PRIMARY KEY, x str, INDEX idx_bad (uuid()) };",
        "CREATE TABLE bad3 { id i64 PRIMARY KEY, x str, INDEX idx_bad (randomblob(8)) };",
        "CREATE TABLE bad4 { id i64 PRIMARY KEY, x str, INDEX idx_bad (x) WHERE unixepoch('now') > 0 };",
        "CREATE TABLE bad5 { id i64 PRIMARY KEY, x str, INDEX idx_bad (lower(missing_col)) };",
    ] {
        assert!(
            db.execute(bad_ddl, &params! {}).is_err(),
            "expected error for {bad_ddl}"
        );
    }

    // 2. Case-insensitive UNIQUE functional index: UNIQUE INDEX idx_email_lower (lower(email))
    db.execute(
        "CREATE TABLE users {
            id i64 PRIMARY KEY,
            email str?,
            UNIQUE INDEX idx_email_lower (lower(email))
        };",
        &params! {},
    )?;
    db.execute(
        "PUT users { id: 1, email: 'Alice@Example.com' }, { id: 2, email: NULL }, { id: 3, email: NULL };",
        &params! {},
    )?;
    // Case-insensitive duplicate rejected on PUT
    assert!(
        db.execute(
            "PUT users { id: 4, email: 'alice@example.com' };",
            &params! {},
        )
        .is_err()
    );
    db.execute(
        "PUT users { id: 4, email: 'Bob@Example.com' };",
        &params! {},
    )?;
    // Case-insensitive duplicate rejected on UPDATE
    assert!(
        db.execute(
            "UPDATE users WHERE id = 4 SET email = 'ALICE@example.com';",
            &params! {},
        )
        .is_err()
    );

    // Planner uses idx_email_lower under strict_indexes=true (EXPLAIN + query + IN list)
    let exp_eq = db.execute(
        "EXPLAIN GET users WHERE lower(email) = 'alice@example.com' SELECT id;",
        &params! {},
    )?;
    let hpql_embedded::ExecOutcome::Explain(plan_eq) = exp_eq else {
        panic!("expected Explain");
    };
    assert!(
        plan_eq.contains("INDEX_SCAN USING idx_email_lower"),
        "unexpected plan: {plan_eq}"
    );
    let found = db.query(
        "GET users WHERE lower(email) = 'alice@example.com' SELECT id, email;",
        &params! {},
    )?;
    assert_eq!(found.len(), 1);
    assert_eq!(found.first().unwrap().get::<i64>("id")?, 1);

    let in_found = db.query(
        "GET users WHERE lower(email) IN ('alice@example.com', 'bob@example.com') ORDER BY id ASC SELECT id;",
        &params! {},
    )?;
    assert_eq!(in_found.len(), 2);

    // Update email changes computed index key cleanly; old key stops matching, new key matches
    db.execute(
        "UPDATE users WHERE id = 1 SET email = 'Ada@Example.com';",
        &params! {},
    )?;
    assert_eq!(
        db.query(
            "GET users WHERE lower(email) = 'alice@example.com' SELECT id;",
            &params! {},
        )?
        .len(),
        0
    );
    assert_eq!(
        db.query(
            "GET users WHERE lower(email) = 'ada@example.com' SELECT id;",
            &params! {},
        )?
        .len(),
        1
    );
    // Delete removes index entry cleanly
    db.execute("DELETE users WHERE id = 1;", &params! {})?;
    assert_eq!(
        db.query(
            "GET users WHERE lower(email) = 'ada@example.com' SELECT id;",
            &params! {},
        )?
        .len(),
        0
    );

    // 3. Partial + JSON expression index AND NULL-first composite ordering expression index
    db.execute(
        "CREATE TABLE runs {
            id i64 PRIMARY KEY,
            thread_id str,
            status str,
            completed_at i64?,
            ordinal i64,
            payload_json str?,
            INDEX idx_runs_started (thread_id, json_extract(payload_json, '$.startedAt'), ordinal)
                WHERE status = 'completed' AND json_valid(payload_json),
            INDEX idx_last_executed (thread_id, (completed_at IS NULL) DESC, completed_at DESC, ordinal DESC)
        };",
        &params! {},
    )?;
    // Bulk load rows including valid JSON, invalid JSON (safely skipped by json_valid), active (NULL completed_at), completed
    db.bulk_load_sorted(vec![(
        "runs".to_owned(),
        vec![
            vec![
                Value::I64(1),
                Value::Str("t1".into()),
                Value::Str("completed".into()),
                Value::I64(100),
                Value::I64(1),
                Value::Str(r#"{"startedAt":1000}"#.into()),
            ],
            vec![
                Value::I64(2),
                Value::Str("t1".into()),
                Value::Str("completed".into()),
                Value::I64(200),
                Value::I64(2),
                Value::Str(r#"{"startedAt":2500}"#.into()),
            ],
            vec![
                Value::I64(3),
                Value::Str("t1".into()),
                Value::Str("completed".into()),
                Value::I64(300),
                Value::I64(3),
                Value::Str("{bad json".into()),
            ],
            vec![
                Value::I64(4),
                Value::Str("t1".into()),
                Value::Str("running".into()),
                Value::Null,
                Value::I64(4),
                Value::Str(r#"{"startedAt":5000}"#.into()),
            ],
        ],
    )])?;

    // Partial + JSON expression range scan under strict_indexes=true
    let exp_range = db.execute(
        "EXPLAIN GET runs WHERE thread_id = 't1' AND status = 'completed' AND json_valid(payload_json) AND json_extract(payload_json, '$.startedAt') >= 2000 SELECT id;",
        &params! {},
    )?;
    let hpql_embedded::ExecOutcome::Explain(plan_range) = exp_range else {
        panic!("expected Explain");
    };
    assert!(
        plan_range.contains("INDEX_RANGE_SCAN USING idx_runs_started"),
        "unexpected range plan: {plan_range}"
    );
    let range_rows = db.query(
        "GET runs WHERE thread_id = 't1' AND status = 'completed' AND json_valid(payload_json) AND json_extract(payload_json, '$.startedAt') >= 2000 SELECT id;",
        &params! {},
    )?;
    assert_eq!(range_rows.len(), 1);
    assert_eq!(range_rows.first().unwrap().get::<i64>("id")?, 2);

    // Ordering expression index: NULL completed_at FIRST, then highest completed_at DESC
    let exp_ord = db.execute(
        "EXPLAIN GET runs WHERE thread_id = 't1' ORDER BY (completed_at IS NULL) DESC, completed_at DESC, ordinal DESC LIMIT 2 SELECT id;",
        &params! {},
    )?;
    let hpql_embedded::ExecOutcome::Explain(plan_ord) = exp_ord else {
        panic!("expected Explain");
    };
    assert!(
        plan_ord.contains("idx_last_executed"),
        "expected idx_last_executed in plan: {plan_ord}"
    );
    let ordered_rows = db.query(
        "GET runs WHERE thread_id = 't1' ORDER BY (completed_at IS NULL) DESC, completed_at DESC, ordinal DESC LIMIT 3 SELECT id;",
        &params! {},
    )?;
    let ord_ids: Vec<i64> = ordered_rows
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(ord_ids, vec![4, 3, 2]);

    // 4. ALTER TABLE ADD UNIQUE INDEX with expression key on existing rows
    db.execute(
        "CREATE TABLE tags { id i64 PRIMARY KEY, name str };",
        &params! {},
    )?;
    db.execute(
        "PUT tags { id: 1, name: 'Rust' }, { id: 2, name: 'DB' };",
        &params! {},
    )?;
    db.execute(
        "ALTER TABLE tags ADD UNIQUE INDEX idx_tag_lower (lower(name));",
        &params! {},
    )?;
    assert_eq!(
        db.query(
            "GET tags WHERE lower(name) = 'rust' SELECT id;",
            &params! {}
        )?
        .first()
        .unwrap()
        .get::<i64>("id")?,
        1
    );
    assert!(
        db.execute("PUT tags { id: 3, name: 'RUST' };", &params! {})
            .is_err()
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue13_triggers_insert_update_of_delete_cascade_savepoint_and_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("issue13.hpqldb");

    {
        let db = OpenOptions::new()
            .strict_indexes(true)
            .unencrypted()
            .open(&db_path)?;

        db.execute_batch(
            "CREATE TABLE parents { id i64 PRIMARY KEY, total i64 DEFAULT 0, cnt i64 DEFAULT 0 };
             CREATE TABLE items { id i64 PRIMARY KEY, parent_id i64, amount i64, note str? };
             CREATE TABLE audit { id i64 PRIMARY KEY AUTO_INCREMENT, msg str };

             PUT parents { id: 1, total: 0, cnt: 0 }, { id: 2, total: 0, cnt: 0 };

             CREATE TRIGGER trg_items_ins AFTER INSERT ON items FOR EACH ROW
             WHEN NEW.amount > 0
             BEGIN
                 UPDATE parents WHERE id = NEW.parent_id SET total = total + NEW.amount, cnt = cnt + 1;
                 PUT audit { msg: 'ins:' || CAST(NEW.id AS TEXT) };
             END;

             CREATE TRIGGER trg_items_upd_amt AFTER UPDATE OF amount ON items FOR EACH ROW
             WHEN NEW.amount != OLD.amount
             BEGIN
                 UPDATE parents WHERE id = NEW.parent_id SET total = total + (NEW.amount - OLD.amount);
                 PUT audit { msg: 'upd:' || CAST(NEW.id AS TEXT) };
             END;

             CREATE TRIGGER trg_items_del AFTER DELETE ON items FOR EACH ROW
             BEGIN
                 UPDATE parents WHERE id = OLD.parent_id SET total = total - OLD.amount, cnt = cnt - 1;
                 PUT audit { msg: 'del:' || CAST(OLD.id AS TEXT) };
             END;

             CREATE TRIGGER trg_parents_cascade AFTER UPDATE OF total ON parents FOR EACH ROW
             WHEN NEW.total >= 100
             BEGIN
                 PUT audit { msg: 'high:' || CAST(NEW.id AS TEXT) || ':' || CAST(NEW.total AS TEXT) };
             END;",
        )?;

        // Invalid trigger references rejected at DDL time
        assert!(
            db.execute(
                "CREATE TRIGGER bad_old AFTER INSERT ON items BEGIN PUT audit { msg: CAST(OLD.id AS TEXT) }; END;",
                &params! {},
            )
            .is_err()
        );
        assert!(
            db.execute(
                "CREATE TRIGGER bad_new AFTER DELETE ON items BEGIN PUT audit { msg: CAST(NEW.id AS TEXT) }; END;",
                &params! {},
            )
            .is_err()
        );

        // 1. AFTER INSERT with WHEN guard (amount=0 skipped, amount=40 fires)
        db.execute(
            "PUT items { id: 10, parent_id: 1, amount: 0, note: 'zero' },
                       { id: 11, parent_id: 1, amount: 40, note: 'a' };",
            &params! {},
        )?;
        let p1 = db.query("GET parents WHERE id = 1 SELECT total, cnt;", &params! {})?;
        assert_eq!(p1.first().unwrap().get::<i64>("total")?, 40);
        assert_eq!(p1.first().unwrap().get::<i64>("cnt")?, 1);

        // 2. UPDATE OF note must NOT fire trg_items_upd_amt; UPDATE OF amount MUST fire + cascade!
        db.execute(
            "UPDATE items WHERE id = 11 SET note = 'renamed';",
            &params! {},
        )?;
        assert_eq!(
            db.query_scalar::<i64>("GET audit SCAN SELECT count(*);", &params! {})?,
            Some(1)
        );
        db.execute("UPDATE items WHERE id = 11 SET amount = 120;", &params! {})?;
        let p1_after = db.query("GET parents WHERE id = 1 SELECT total, cnt;", &params! {})?;
        assert_eq!(p1_after.first().unwrap().get::<i64>("total")?, 120);
        // Audit should have: ins:11, upd:11, AND cascaded high:1:120!
        let audit_msgs: Vec<String> = db
            .query("GET audit SCAN ORDER BY id ASC SELECT msg;", &params! {})?
            .iter()
            .map(|r| r.get::<String>("msg").unwrap())
            .collect();
        // Statement 1 (`UPDATE parents`) cascades `high:1:120` before Statement 2 (`upd:11`).
        assert_eq!(audit_msgs, vec!["ins:11", "high:1:120", "upd:11"]);

        // 3. ON CONFLICT UPDATE fires UPDATE trigger on conflict, INSERT trigger on fresh row
        db.execute(
            "PUT items { id: 11, parent_id: 1, amount: 150, note: 'upserted' }
             ON CONFLICT (id) UPDATE { amount: 150 };",
            &params! {},
        )?;
        assert_eq!(
            db.query_scalar::<i64>("GET parents WHERE id = 1 SELECT total;", &params! {})?,
            Some(150)
        );

        // 4. AFTER DELETE reverts rollup atomically
        db.execute("DELETE items WHERE id = 11;", &params! {})?;
        let p1_del = db.query("GET parents WHERE id = 1 SELECT total, cnt;", &params! {})?;
        assert_eq!(p1_del.first().unwrap().get::<i64>("total")?, 0);
        assert_eq!(p1_del.first().unwrap().get::<i64>("cnt")?, 0);

        // 5. SAVEPOINT + ROLLBACK TO SAVEPOINT reverts BOTH DML and trigger side effects!
        db.transaction(|tx| {
            tx.execute(
                "PUT items { id: 20, parent_id: 2, amount: 50, note: 'kept' };",
                &params! {},
            )?;
            tx.savepoint("sp1")?;
            tx.execute(
                "PUT items { id: 21, parent_id: 2, amount: 75, note: 'reverted' };",
                &params! {},
            )?;
            assert_eq!(
                tx.query_scalar::<i64>("GET parents WHERE id = 2 SELECT total;", &params! {})?,
                Some(125)
            );
            tx.rollback_to_savepoint("sp1")?;
            assert_eq!(
                tx.query_scalar::<i64>("GET parents WHERE id = 2 SELECT total;", &params! {})?,
                Some(50)
            );
            Ok(())
        })?;
        assert_eq!(
            db.query_scalar::<i64>("GET parents WHERE id = 2 SELECT total;", &params! {})?,
            Some(50)
        );

        // 6. Infinite trigger recursion hits MAX_TRIGGER_DEPTH (16) and rolls back cleanly!
        db.execute_batch(
            "CREATE TABLE ping { id i64 PRIMARY KEY, n i64 };
             PUT ping { id: 1, n: 0 };
             CREATE TRIGGER trg_loop AFTER UPDATE ON ping FOR EACH ROW
             BEGIN
                 UPDATE ping WHERE id = NEW.id SET n = NEW.n + 1;
             END;",
        )?;
        let loop_err = db.execute("UPDATE ping WHERE id = 1 SET n = 1;", &params! {});
        assert!(loop_err.is_err());
        assert_eq!(
            db.query_scalar::<i64>("GET ping WHERE id = 1 SELECT n;", &params! {})?,
            Some(0)
        );

        // 7. DROP TRIGGER IF EXISTS works cleanly
        db.execute("DROP TRIGGER trg_loop;", &params! {})?;
        db.execute("DROP TRIGGER IF EXISTS trg_loop;", &params! {})?;
        db.execute("UPDATE ping WHERE id = 1 SET n = 7;", &params! {})?;
        assert_eq!(
            db.query_scalar::<i64>("GET ping WHERE id = 1 SELECT n;", &params! {})?,
            Some(7)
        );
    }

    // 8. Reopen database from disk: persisted triggers still fire!
    {
        let db = OpenOptions::new()
            .strict_indexes(true)
            .unencrypted()
            .open(&db_path)?;
        db.execute(
            "PUT items { id: 30, parent_id: 2, amount: 25, note: 'after_reopen' };",
            &params! {},
        )?;
        assert_eq!(
            db.query_scalar::<i64>("GET parents WHERE id = 2 SELECT total;", &params! {})?,
            Some(75)
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue14_sqlite_compat_mode_fts5_pragmas_and_catalog() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = Database::open_unencrypted(dir.path().join("issue14.hpqldb"))?;

    // 1. Multi-statement SQLite DDL migration: tables, composite PK, expression index, partial index,
    //    trigger with SQLite DML body, and FTS5 virtual table!
    db.execute_sql_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 3000;

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            meta TEXT,
            active INTEGER NOT NULL DEFAULT 1
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (lower(email));
        CREATE INDEX IF NOT EXISTS idx_users_active ON users (active, id) WHERE active = 1;

        CREATE TABLE user_log (
            msg TEXT NOT NULL
        );

        CREATE TRIGGER IF NOT EXISTS trg_user_ins AFTER INSERT ON users FOR EACH ROW
        BEGIN
            INSERT INTO user_log (msg) VALUES ('added:' || NEW.email);
        END;

        CREATE VIRTUAL TABLE docs_fts USING fts5(title, body, tokenize='trigram');
        ",
    )?;

    // 2. PRAGMA verification (table_info, database_list, journal_mode, synchronous, busy_timeout, wal_checkpoint, VACUUM)
    let info = db.query_sql("PRAGMA table_info('users')", &params! {})?;
    let col_names: Vec<String> = info
        .iter()
        .map(|r| r.get::<String>("name").unwrap())
        .collect();
    assert_eq!(col_names, vec!["id", "email", "meta", "active"]);

    assert_eq!(
        db.query_sql("PRAGMA journal_mode", &params! {})?
            .first()
            .unwrap()
            .get::<String>("journal_mode")?,
        "wal"
    );
    assert_eq!(
        db.query_sql("PRAGMA synchronous", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("synchronous")?,
        1
    );
    assert_eq!(
        db.query_sql("PRAGMA busy_timeout", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("busy_timeout")?,
        3000
    );
    assert_eq!(
        db.query_sql("PRAGMA database_list", &params! {})?
            .first()
            .unwrap()
            .get::<String>("name")?,
        "main"
    );

    // 3. INSERT with positional `?`, RETURNING, ON CONFLICT DO UPDATE (with excluded.col),
    //    changes(), last_insert_rowid(), and implicit rowid table!
    let ins =
        db.prepare_sql("INSERT INTO users (email, meta) VALUES (?, ?) RETURNING id, email;")?;
    let r1 = db
        .execute_prepared_sql(
            &ins,
            &params! { "1" => "Alice@Example.com", "2" => r#"{"role":"admin","tags":["rust","sql"]}"# },
        )?
        .into_rows()?;
    assert_eq!(r1.first().unwrap().get::<i64>("id")?, 1);
    assert_eq!(
        db.query_sql("SELECT last_insert_rowid() AS lid", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("lid")?,
        1
    );
    assert_eq!(
        db.query_sql("SELECT changes() AS ch", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("ch")?,
        1
    );

    // Trigger fired on SQLite INSERT into implicit-rowid table `user_log`!
    let logs = db.query_sql(
        "SELECT rowid, msg FROM user_log ORDER BY rowid ASC",
        &params! {},
    )?;
    assert_eq!(logs.len(), 1);
    assert_eq!(
        logs.first().unwrap().get::<String>("msg")?,
        "added:Alice@Example.com"
    );

    // ON CONFLICT DO UPDATE with excluded.*
    db.execute_sql(
        "INSERT INTO users (id, email, meta) VALUES (?, ?, ?)
         ON CONFLICT (id) DO UPDATE SET meta = excluded.meta;",
        &params! { "1" => 1_i64, "2" => "Alice@Example.com", "3" => r#"{"role":"owner","tags":["rust","hpql"]}"# },
    )?;

    // 4. prepare_sql reuses CompiledGet fast path + JSON arrow operators (`->>`) + comma-join json_each
    let by_id = db.prepare_sql("SELECT id, email FROM users WHERE id = ?")?;
    let got = db.query_prepared_sql_1(&by_id, "1", &Value::I64(1))?;
    assert_eq!(
        got.first().unwrap().get::<String>("email")?,
        "Alice@Example.com"
    );

    let role = db.query_sql(
        "SELECT meta ->> '$.role' AS role FROM users WHERE id = :id",
        &params! { "id" => 1_i64 },
    )?;
    assert_eq!(role.first().unwrap().get::<String>("role")?, "owner");

    let tags = db.query_sql(
        "SELECT u.id, tag.value AS tag FROM users AS u, json_each(u.meta, '$.tags') AS tag ORDER BY tag.key ASC",
        &params! {},
    )?;
    let tag_vals: Vec<String> = tags
        .iter()
        .map(|r| r.get::<String>("tag").unwrap())
        .collect();
    assert_eq!(tag_vals, vec!["rust", "hpql"]);

    // 5. Virtual sqlite_master / sqlite_schema reflects live tables, indexes, triggers, FTS5
    let schema_rows = db.query_sql(
        "SELECT type, name, tbl_name FROM sqlite_master ORDER BY type ASC, name ASC",
        &params! {},
    )?;
    let kinds_names: Vec<(String, String)> = schema_rows
        .iter()
        .map(|r| {
            (
                r.get::<String>("type").unwrap(),
                r.get::<String>("name").unwrap(),
            )
        })
        .collect();
    assert!(kinds_names.contains(&("table".into(), "users".into())));
    assert!(kinds_names.contains(&("table".into(), "docs_fts".into())));
    assert!(kinds_names.contains(&("index".into(), "idx_users_email_lower".into())));
    assert!(kinds_names.contains(&("trigger".into(), "trg_user_ins".into())));

    // 6. FTS5 virtual table INSERT + MATCH + bm25() ranking
    db.execute_sql(
        "INSERT INTO docs_fts (title, body) VALUES (?, ?), (?, ?)",
        &params! {
            "1" => "Auth Guide",
            "2" => "Verify authentication_token before issuing session",
            "3" => "Storage Notes",
            "4" => "Compressed segments with LZ4 blocks"
        },
    )?;
    let fts_stmt = db.prepare_sql(
        "SELECT rowid, title, bm25(docs_fts) AS score FROM docs_fts WHERE docs_fts MATCH ? LIMIT 5",
    )?;
    let fts_res = db.query_prepared_sql(&fts_stmt, &params! { "1" => "authentication_token" })?;
    assert_eq!(fts_res.len(), 1);
    assert_eq!(
        fts_res.first().unwrap().get::<String>("title")?,
        "Auth Guide"
    );
    assert!(fts_res.first().unwrap().get::<f64>("score")? < 0.0);

    // 7. Maintenance PRAGMAs & VACUUM
    db.execute_sql("PRAGMA wal_checkpoint(TRUNCATE)", &params! {})?;
    db.execute_sql("PRAGMA incremental_vacuum", &params! {})?;
    db.execute_sql("VACUUM", &params! {})?;
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issues_17_18_19_20_21_sqlite_parity_and_engine_features()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("issues_17_21.hpqldb");
    let db = std::sync::Arc::new(OpenOptions::new().unencrypted().open(&db_path)?);

    // --- Issue #18: backslash literals ('\'), inline -- and /* */ comments in DDL, unary +col ---
    db.execute_sql_batch(
        r"
        CREATE TABLE paths (
          id INTEGER PRIMARY KEY,
          -- inline line comment inside CREATE TABLE
          a INTEGER NOT NULL,
          /* block comment inside CREATE TABLE */
          b TEXT NOT NULL DEFAULT '\'
        );
        CREATE INDEX idx_paths_a_id ON paths (
          -- comment inside CREATE INDEX
          a ASC,
          id ASC
        );
        ",
    )?;
    db.execute_sql(
        r"INSERT INTO paths (id, a, b) VALUES (1, 10, 'C:\Users\alice\repo'), (2, 10, 'C:\temp\file');",
        &params! {},
    )?;
    db.execute_sql("INSERT INTO paths (id, a) VALUES (3, 20);", &params! {})?;

    // Backslash literal `'\'` replaces Windows path separators cleanly without unterminated string error
    let norm = db.query_sql(
        r"SELECT id, replace(b, '\', '/') AS p FROM paths WHERE id = 1",
        &params! {},
    )?;
    assert_eq!(
        norm.first().unwrap().get::<String>("p")?,
        "C:/Users/alice/repo"
    );
    // Default `'\'` stored literally as a single backslash
    let def_b = db.query_sql("SELECT b FROM paths WHERE id = 3", &params! {})?;
    assert_eq!(def_b.first().unwrap().get::<String>("b")?, "\\");

    // Unary `+col` parses cleanly as a no-op identity expression in WHERE and ORDER BY
    let plus_rows = db.query_sql(
        "SELECT id FROM paths WHERE +a = ? ORDER BY +id ASC",
        &params! { "1" => 10_i64 },
    )?;
    let plus_ids: Vec<i64> = plus_rows
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(plus_ids, vec![1, 2]);

    // --- Issue #17: Row-value tuple comparisons (a, id) > (?, ?) + composite index range plan ---
    db.execute_sql(
        "INSERT INTO paths (id, a, b) VALUES (4, 20, 'd'), (5, 30, 'e'), (6, 30, 'f');",
        &params! {},
    )?;
    let explain_tuple = db.explain(
        "GET paths WHERE (a, id) > ($1, $2) ORDER BY a ASC, id ASC LIMIT 3 SELECT id;",
        &params! { "1" => 10_i64, "2" => 1_i64 },
    )?;
    assert!(
        explain_tuple.contains("INDEX_RANGE_SCAN") && explain_tuple.contains("idx_paths_a_id"),
        "expected composite index range scan for tuple keyset pagination, got: {explain_tuple}"
    );
    let keyset = db.query_sql(
        "SELECT id FROM paths WHERE (a, id) > (?, ?) ORDER BY a ASC, id ASC LIMIT ?",
        &params! { "1" => 10_i64, "2" => 1_i64, "3" => 3_i64 },
    )?;
    let keyset_ids: Vec<i64> = keyset.iter().map(|r| r.get::<i64>("id").unwrap()).collect();
    assert_eq!(keyset_ids, vec![2, 3, 4]);

    let keyset_le = db.query_sql(
        "SELECT id FROM paths WHERE (a, id) <= (?, ?) ORDER BY a ASC, id ASC",
        &params! { "1" => 20_i64, "2" => 3_i64 },
    )?;
    let le_ids: Vec<i64> = keyset_le
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(le_ids, vec![1, 2, 3]);

    // Expressions inside tuples + = / != / 3-arity tuple
    let eq_tup = db.query_sql(
        "SELECT id FROM paths WHERE (COALESCE(a, 0), id, b) = (?, ?, ?)",
        &params! { "1" => 30_i64, "2" => 5_i64, "3" => "e" },
    )?;
    assert_eq!(eq_tup.len(), 1);
    assert_eq!(eq_tup.first().unwrap().get::<i64>("id")?, 5);
    let neq_tup = db.query_sql(
        "SELECT COUNT(*) AS c FROM paths WHERE (a, id) <> (?, ?)",
        &params! { "1" => 30_i64, "2" => 5_i64 },
    )?;
    assert_eq!(neq_tup.first().unwrap().get::<i64>("c")?, 5);

    // --- Issue #21: Parameterized LIMIT/OFFSET, INSERT INTO ... SELECT, writable CTEs ---
    let paged_stmt = db.prepare_sql("SELECT id FROM paths ORDER BY id ASC LIMIT ? OFFSET ?")?;
    let p1 = db.query_prepared_sql(&paged_stmt, &params! { "1" => 2_i64, "2" => 1_i64 })?;
    let p1_ids: Vec<i64> = p1.iter().map(|r| r.get::<i64>("id").unwrap()).collect();
    assert_eq!(p1_ids, vec![2, 3]);
    let p2 = db.query_prepared_sql(&paged_stmt, &params! { "1" => 2_i64, "2" => 4_i64 })?;
    let p2_ids: Vec<i64> = p2.iter().map(|r| r.get::<i64>("id").unwrap()).collect();
    assert_eq!(p2_ids, vec![5, 6]);
    // Native HPQL parameterized LIMIT/OFFSET
    let hpql_lim =
        db.prepare("GET paths SCAN ORDER BY id ASC LIMIT $lim OFFSET $off SELECT id;")?;
    let p3 = db.query_prepared(&hpql_lim, &params! { "lim" => 2_i64, "off" => 2_i64 })?;
    let p3_ids: Vec<i64> = p3.iter().map(|r| r.get::<i64>("id").unwrap()).collect();
    assert_eq!(p3_ids, vec![3, 4]);

    // INSERT [OR IGNORE] INTO ... SELECT ... [ON CONFLICT DO UPDATE]
    db.execute_sql(
        "CREATE TABLE paths_copy (id INTEGER PRIMARY KEY, a INTEGER NOT NULL, b TEXT NOT NULL);",
        &params! {},
    )?;
    db.execute_sql(
        "INSERT INTO paths_copy (id, a, b) SELECT id, a, b FROM paths WHERE a >= 20;",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql("SELECT COUNT(*) AS c FROM paths_copy", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("c")?,
        4
    );
    // INSERT OR IGNORE skips existing PKs and inserts new ones
    db.execute_sql(
        "INSERT OR IGNORE INTO paths_copy (id, a, b) SELECT id, a, b FROM paths;",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql("SELECT COUNT(*) AS c FROM paths_copy", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("c")?,
        6
    );
    // INSERT INTO ... SELECT ... ON CONFLICT DO UPDATE
    db.execute_sql(
        "INSERT INTO paths_copy (id, a, b) SELECT id, a + 100, b FROM paths WHERE id = 1
         ON CONFLICT (id) DO UPDATE SET a = excluded.a;",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql("SELECT a FROM paths_copy WHERE id = 1", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("a")?,
        110
    );

    // Writable CTEs: WITH cte AS (...) UPDATE / INSERT / DELETE
    db.execute_sql(
        "WITH targets AS (SELECT id FROM paths_copy WHERE a >= 30)
         UPDATE paths_copy SET b = 'bumped' WHERE id IN (SELECT id FROM targets);",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql(
            "SELECT COUNT(*) AS c FROM paths_copy WHERE b = 'bumped'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<i64>("c")?,
        3 // id=1 (a=110), id=5 (a=30), id=6 (a=30)
    );
    db.execute_sql(
        "WITH src AS (SELECT id + 100 AS id, a, b FROM paths_copy WHERE id <= 2)
         INSERT INTO paths_copy (id, a, b) SELECT id, a, b FROM src;",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql("SELECT COUNT(*) AS c FROM paths_copy", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("c")?,
        8
    );
    db.execute_sql(
        "WITH doomed AS (SELECT id FROM paths_copy WHERE id > 100)
         DELETE FROM paths_copy WHERE id IN (SELECT id FROM doomed);",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql("SELECT COUNT(*) AS c FROM paths_copy", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("c")?,
        6
    );

    // --- Issue #19: Transactional DDL + rollback + savepoint + DEFAULT CURRENT_TIMESTAMP + ALTER TABLE RENAME TO ---
    // 1. Rollback discards DDL cleanly
    {
        let mut tx = db.begin_write_transaction_owned()?;
        tx.execute_sql(
            "CREATE TABLE rolled_back (id INTEGER PRIMARY KEY, v TEXT);",
            &params! {},
        )?;
        tx.execute_sql(
            "INSERT INTO rolled_back VALUES (1, 'ephemeral');",
            &params! {},
        )?;
        assert_eq!(
            tx.query_sql("SELECT v FROM rolled_back WHERE id = 1", &params! {})?
                .first()
                .unwrap()
                .get::<String>("v")?,
            "ephemeral"
        );
        tx.rollback()?;
    }
    assert!(
        db.query_sql("SELECT * FROM rolled_back", &params! {})
            .is_err()
    );

    // 2. Effect Migrator pattern inside a transaction: DEFAULT CURRENT_TIMESTAMP, DEFAULT (datetime('now')),
    //    table rebuild + DROP old + ALTER TABLE new RENAME TO old + CREATE INDEX + savepoint rollback!
    {
        let mut tx = db.begin_write_transaction_owned()?;
        tx.execute_sql(
            "CREATE TABLE IF NOT EXISTS effect_sql_migrations (
                migration_id INTEGER PRIMARY KEY NOT NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                name VARCHAR(255) NOT NULL
            );",
            &params! {},
        )?;
        tx.execute_sql(
            "INSERT INTO effect_sql_migrations (migration_id, name) VALUES (?, ?);",
            &params! { "1" => 1_i64, "2" => "001_init" },
        )?;
        // Savepoint rollback of DDL inside transaction
        tx.savepoint("sp_ddl")?;
        tx.execute_sql(
            "CREATE TABLE temp_sp (id INTEGER PRIMARY KEY);",
            &params! {},
        )?;
        tx.rollback_to_savepoint("sp_ddl")?;
        tx.release_savepoint("sp_ddl")?;

        // Table rebuild + RENAME TO inside transaction
        tx.execute_sql(
            "CREATE TABLE outbox_next (id TEXT PRIMARY KEY, payload TEXT NOT NULL);",
            &params! {},
        )?;
        tx.execute_sql(
            "INSERT INTO outbox_next (id, payload) VALUES ('e1', 'hello'), ('e2', 'world');",
            &params! {},
        )?;
        tx.execute_sql("ALTER TABLE outbox_next RENAME TO outbox;", &params! {})?;
        tx.execute_sql(
            "CREATE INDEX idx_outbox_payload ON outbox (payload);",
            &params! {},
        )?;

        // pragma_table_info inside tx sees uncommitted renamed table!
        let cols_in_tx = tx.query_sql(
            "SELECT name FROM pragma_table_info('outbox') ORDER BY cid",
            &params! {},
        )?;
        let col_names: Vec<String> = cols_in_tx
            .iter()
            .map(|r| r.get::<String>("name").unwrap())
            .collect();
        assert_eq!(col_names, vec!["id", "payload"]);

        tx.commit()?;
    }

    assert!(db.query_sql("SELECT * FROM temp_sp", &params! {}).is_err());
    let mig = db.query_sql(
        "SELECT migration_id, created_at, updated_at, name FROM effect_sql_migrations WHERE migration_id = 1",
        &params! {},
    )?;
    assert_eq!(mig.first().unwrap().get::<String>("name")?, "001_init");
    assert_eq!(mig.first().unwrap().get::<String>("created_at")?.len(), 19);
    assert_eq!(mig.first().unwrap().get::<String>("updated_at")?.len(), 19);
    assert_eq!(
        db.query_sql("SELECT id FROM outbox WHERE payload = 'world'", &params! {})?
            .first()
            .unwrap()
            .get::<String>("id")?,
        "e2"
    );

    // --- Issue #20: pragma_* TVFs, trigger OLD.rowid/NEW.rowid, FTS5 'delete-all' & 'rebuild' ---
    let p_cols = db.query_sql(
        "SELECT name FROM pragma_table_info('effect_sql_migrations') WHERE pk > 0",
        &params! {},
    )?;
    assert_eq!(
        p_cols.first().unwrap().get::<String>("name")?,
        "migration_id"
    );
    let p_param_cols = db.query_sql(
        "SELECT COUNT(*) AS c FROM pragma_table_info(?)",
        &params! { "1" => "effect_sql_migrations" },
    )?;
    assert_eq!(p_param_cols.first().unwrap().get::<i64>("c")?, 4);

    let p_dblist = db.query_sql("SELECT name FROM pragma_database_list", &params! {})?;
    assert_eq!(p_dblist.first().unwrap().get::<String>("name")?, "main");

    let p_size = db.query_sql(
        "SELECT (SELECT page_count FROM pragma_page_count) * (SELECT page_size FROM pragma_page_size) AS db_bytes,
                (SELECT freelist_count FROM pragma_freelist_count) AS fl",
        &params! {},
    )?;
    assert!(p_size.first().unwrap().get::<i64>("db_bytes")? >= 4096);
    assert_eq!(p_size.first().unwrap().get::<i64>("fl")?, 0);

    // Trigger OLD.rowid / NEW.rowid on TEXT PRIMARY KEY table syncing FTS5
    db.execute_sql_batch(
        "
        CREATE TABLE messages (
          message_id TEXT PRIMARY KEY,
          body TEXT NOT NULL,
          streaming INTEGER NOT NULL DEFAULT 0
        );
        CREATE VIRTUAL TABLE messages_fts USING fts5(body, tokenize='trigram');
        CREATE TRIGGER tr_msg_ins AFTER INSERT ON messages WHEN NEW.streaming = 0 BEGIN
          INSERT INTO messages_fts (rowid, body) VALUES (NEW.rowid, NEW.body);
        END;
        CREATE TRIGGER tr_msg_del AFTER DELETE ON messages WHEN OLD.streaming = 0 BEGIN
          DELETE FROM messages_fts WHERE rowid = OLD.rowid;
        END;
        CREATE TRIGGER tr_msg_upd AFTER UPDATE OF body ON messages WHEN NEW.streaming = 0 BEGIN
          INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', OLD.rowid, OLD.body);
          INSERT INTO messages_fts (rowid, body) VALUES (NEW.rowid, NEW.body);
        END;
        ",
    )?;
    db.execute_sql(
        "INSERT INTO messages (message_id, body, streaming) VALUES ('m1', 'alpha_keyset_token', 0), ('m2', 'beta_streaming_draft', 1);",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql(
            "SELECT body FROM messages_fts WHERE messages_fts MATCH ? LIMIT ?",
            &params! { "1" => "keyset_tok", "2" => 5_i64 },
        )?
        .len(),
        1
    );
    // Update fires OLD.rowid 'delete' + NEW.rowid insert
    db.execute_sql(
        "UPDATE messages SET body = 'gamma_reindexed_token' WHERE message_id = 'm1';",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql(
            "SELECT body FROM messages_fts WHERE messages_fts MATCH ?",
            &params! { "1" => "keyset_tok" },
        )?
        .len(),
        0
    );
    assert_eq!(
        db.query_sql(
            "SELECT body FROM messages_fts WHERE messages_fts MATCH ?",
            &params! { "1" => "reindexed_tok" },
        )?
        .len(),
        1
    );
    // Delete fires tr_msg_del using OLD.rowid
    db.execute_sql("DELETE FROM messages WHERE message_id = 'm1';", &params! {})?;
    assert_eq!(
        db.query_sql(
            "SELECT body FROM messages_fts WHERE messages_fts MATCH ?",
            &params! { "1" => "reindexed_tok" },
        )?
        .len(),
        0
    );

    // FTS5 'rebuild' and 'delete-all' special maintenance commands
    db.execute_sql(
        "INSERT INTO messages_fts (rowid, body) VALUES (101, 'first_rebuild_doc'), (102, 'second_rebuild_doc');",
        &params! {},
    )?;
    db.execute_sql(
        "INSERT INTO messages_fts(messages_fts) VALUES ('rebuild');",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql(
            "SELECT body FROM messages_fts WHERE messages_fts MATCH ?",
            &params! { "1" => "rebuild_doc" },
        )?
        .len(),
        2
    );
    db.execute_sql(
        "INSERT INTO messages_fts(messages_fts) VALUES ('delete-all');",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql(
            "SELECT body FROM messages_fts WHERE messages_fts MATCH ?",
            &params! { "1" => "rebuild_doc" },
        )?
        .len(),
        0
    );
    assert_eq!(
        db.query_sql("SELECT COUNT(*) AS c FROM messages_fts", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("c")?,
        0
    );

    // Persistence across close & reopen (transactional DDL + rename + defaults survived!)
    drop(db);
    let reopened = OpenOptions::new().unencrypted().open(&db_path)?;
    assert_eq!(
        reopened
            .query_sql("SELECT id FROM outbox WHERE payload = 'hello'", &params! {})?
            .first()
            .unwrap()
            .get::<String>("id")?,
        "e1"
    );
    assert_eq!(
        reopened
            .query_sql(
                "SELECT COUNT(*) AS c FROM effect_sql_migrations",
                &params! {}
            )?
            .first()
            .unwrap()
            .get::<i64>("c")?,
        1
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issues_22_23_24_triggers_cross_join_window_frames_and_sequence_batching()
-> Result<(), Box<dyn std::error::Error>> {
    use std::fmt::Write as _;

    type FramedRow = (
        i64,
        Option<i64>,
        i64,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        i64,
    );

    // --- Issue #22: trigger WHEN subqueries, tableless INSERT SELECT WHERE ON CONFLICT, nested WITH ---
    {
        let db = Database::in_memory()?;

        // 1. Trigger WHEN subqueries (EXISTS, NOT EXISTS, and scalar subquery)
        db.execute_sql_batch(
            "
            CREATE TABLE items (id INTEGER PRIMARY KEY, grp INTEGER NOT NULL);
            CREATE TABLE counts (id INTEGER PRIMARY KEY, cnt INTEGER NOT NULL);
            CREATE TABLE high_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, item_grp INTEGER NOT NULL);

            CREATE TRIGGER trg_count_inc AFTER INSERT ON items
            WHEN EXISTS (SELECT 1 FROM counts WHERE id = new.grp)
            BEGIN
              UPDATE counts SET cnt = cnt + 1 WHERE id = new.grp;
            END;

            CREATE TRIGGER trg_count_init AFTER INSERT ON items
            WHEN NOT EXISTS (SELECT 1 FROM counts WHERE id = new.grp)
            BEGIN
              INSERT INTO counts (id, cnt) VALUES (new.grp, 1);
            END;

            CREATE TRIGGER trg_high_audit AFTER INSERT ON items
            WHEN (SELECT cnt FROM counts WHERE id = new.grp) >= 2
            BEGIN
              INSERT INTO high_audit (item_grp) VALUES (new.grp);
            END;
            ",
        )?;

        db.execute_sql("INSERT INTO items (id, grp) VALUES (1, 10);", &params! {})?;
        assert_eq!(
            db.query_sql("SELECT cnt FROM counts WHERE id = 10", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("cnt")?,
            1
        );
        assert_eq!(
            db.query_sql("SELECT COUNT(*) AS c FROM high_audit", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            0
        );

        db.execute_sql("INSERT INTO items (id, grp) VALUES (2, 10);", &params! {})?;
        assert_eq!(
            db.query_sql("SELECT cnt FROM counts WHERE id = 10", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("cnt")?,
            2
        );
        assert_eq!(
            db.query_sql("SELECT COUNT(*) AS c FROM high_audit", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            1
        );

        // 2. Tableless INSERT INTO ... SELECT <exprs> [WHERE ...] ON CONFLICT (...) DO UPDATE
        // Standalone conditional insert (WHERE NOT EXISTS true -> inserts)
        db.execute_sql(
            "INSERT INTO counts (id, cnt)
             SELECT 20, 1
             WHERE NOT EXISTS (SELECT 1 FROM counts WHERE id = 20)
             ON CONFLICT (id) DO UPDATE SET cnt = cnt + 1;",
            &params! {},
        )?;
        assert_eq!(
            db.query_sql("SELECT cnt FROM counts WHERE id = 20", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("cnt")?,
            1
        );
        // Standalone conditional insert (WHERE NOT EXISTS false -> 0 rows, untouched)
        db.execute_sql(
            "INSERT INTO counts (id, cnt)
             SELECT 20, 99
             WHERE NOT EXISTS (SELECT 1 FROM counts WHERE id = 20)
             ON CONFLICT (id) DO UPDATE SET cnt = cnt + 1;",
            &params! {},
        )?;
        assert_eq!(
            db.query_sql("SELECT cnt FROM counts WHERE id = 20", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("cnt")?,
            1
        );
        // Standalone tableless upsert hitting ON CONFLICT DO UPDATE with excluded.*
        db.execute_sql(
            "INSERT INTO counts (id, cnt)
             SELECT 20, 5
             WHERE 1 = 1
             ON CONFLICT (id) DO UPDATE SET cnt = cnt + excluded.cnt;",
            &params! {},
        )?;
        assert_eq!(
            db.query_sql("SELECT cnt FROM counts WHERE id = 20", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("cnt")?,
            6
        );

        // Inside trigger body
        db.execute_sql_batch(
            "
            CREATE TABLE events (id INTEGER PRIMARY KEY, key_id INTEGER NOT NULL, active INTEGER NOT NULL);
            CREATE TABLE event_counts (id INTEGER PRIMARY KEY, cnt INTEGER NOT NULL);
            CREATE TRIGGER trg_event_upsert AFTER INSERT ON events
            BEGIN
              INSERT INTO event_counts (id, cnt)
              SELECT new.key_id, 1
              WHERE new.active = 1
              ON CONFLICT (id) DO UPDATE SET cnt = cnt + 1;
            END;
            ",
        )?;
        db.execute_sql(
            "INSERT INTO events (id, key_id, active) VALUES (1, 7, 0), (2, 7, 1), (3, 7, 1);",
            &params! {},
        )?;
        assert_eq!(
            db.query_sql("SELECT cnt FROM event_counts WHERE id = 7", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("cnt")?,
            2
        );

        // INSERT ... SELECT ... FROM a JOIN b ON ... ON CONFLICT (...) DO UPDATE (ON before ON CONFLICT)
        db.execute_sql_batch(
            "
            CREATE TABLE src_a (id INTEGER PRIMARY KEY);
            CREATE TABLE src_b (id INTEGER PRIMARY KEY, delta INTEGER NOT NULL);
            INSERT INTO src_a (id) VALUES (20);
            INSERT INTO src_b (id, delta) VALUES (20, 4);
            INSERT INTO counts (id, cnt)
            SELECT src_a.id, src_b.delta FROM src_a INNER JOIN src_b ON src_a.id = src_b.id
            ON CONFLICT (id) DO UPDATE SET cnt = cnt + excluded.cnt;
            ",
        )?;
        assert_eq!(
            db.query_sql("SELECT cnt FROM counts WHERE id = 20", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("cnt")?,
            10
        );

        // 3. Nested WITH CTE inside scalar, IN, and EXISTS subqueries (including correlated CTE)
        db.execute_sql_batch(
            "
            CREATE TABLE t (id INTEGER PRIMARY KEY, val INTEGER NOT NULL DEFAULT 0);
            INSERT INTO t (id, val) VALUES (1, 0), (2, 0), (3, 0);
            UPDATE t SET val = COALESCE((WITH c AS (SELECT id FROM t) SELECT COUNT(*) FROM c), 0);
            ",
        )?;
        let vals: Vec<i64> = db
            .query_sql("SELECT val FROM t ORDER BY id ASC", &params! {})?
            .iter()
            .map(|r| r.get::<i64>("val"))
            .collect::<Result<_, _>>()?;
        assert_eq!(vals, vec![3, 3, 3]);

        // Correlated nested WITH CTE inside UPDATE + IN (WITH ...) + EXISTS (WITH ...) + multi-CTE scalar
        db.execute_sql_batch(
            "
            CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL, amount INTEGER NOT NULL);
            INSERT INTO child (id, parent_id, amount) VALUES (1, 1, 10), (2, 1, 15), (3, 2, 7);
            UPDATE t SET val = COALESCE((
              WITH c AS (SELECT amount FROM child WHERE child.parent_id = t.id)
              SELECT SUM(amount) FROM c
            ), 0);
            ",
        )?;
        let corr_vals: Vec<i64> = db
            .query_sql("SELECT val FROM t ORDER BY id ASC", &params! {})?
            .iter()
            .map(|r| r.get::<i64>("val"))
            .collect::<Result<_, _>>()?;
        assert_eq!(corr_vals, vec![25, 7, 0]);

        let in_with_ids: Vec<i64> = db
            .query_sql(
                "SELECT id FROM t
                 WHERE id IN (WITH picked AS (SELECT parent_id FROM child) SELECT parent_id FROM picked)
                   AND EXISTS (WITH ok AS (SELECT id FROM child WHERE child.parent_id = t.id) SELECT 1 FROM ok)
                 ORDER BY id ASC",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<i64>("id"))
            .collect::<Result<_, _>>()?;
        assert_eq!(in_with_ids, vec![1, 2]);

        let multi_cte_scalar = db
            .query_sql(
                "SELECT (WITH a AS (SELECT 10 AS x), b AS (SELECT 32 AS y) SELECT a.x + b.y FROM a CROSS JOIN b) AS total",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("total")?;
        assert_eq!(multi_cte_scalar, 42);
    }

    // --- Issue #23: CROSS JOIN without ON + Window ROWS frame clauses ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE a (id INTEGER PRIMARY KEY);
            CREATE TABLE b (y TEXT PRIMARY KEY);
            INSERT INTO a (id) VALUES (1), (2);
            INSERT INTO b (y) VALUES ('x'), ('y');
            ",
        )?;

        // SQLite CROSS JOIN (tables, aliases, subquery, CTE)
        let cross_rows: Vec<(i64, String)> = db
            .query_sql(
                "SELECT a.id, b.y FROM a CROSS JOIN b ORDER BY a.id ASC, b.y ASC",
                &params! {},
            )?
            .iter()
            .map(|r| Ok((r.get::<i64>("id")?, r.get::<String>("y")?)))
            .collect::<Result<_, hpql_embedded::Error>>()?;
        assert_eq!(
            cross_rows,
            vec![
                (1, "x".into()),
                (1, "y".into()),
                (2, "x".into()),
                (2, "y".into()),
            ]
        );

        let cross_sub: Vec<(i64, i64)> = db
            .query_sql(
                "WITH cte AS (SELECT 10 AS k)
                 SELECT a.id, cte.k + s.z AS total
                 FROM a CROSS JOIN cte CROSS JOIN (SELECT 5 AS z) AS s
                 ORDER BY a.id ASC",
                &params! {},
            )?
            .iter()
            .map(|r| Ok((r.get::<i64>("id")?, r.get::<i64>("total")?)))
            .collect::<Result<_, hpql_embedded::Error>>()?;
        assert_eq!(cross_sub, vec![(1, 15), (2, 15)]);

        // Native HPQL CROSS JOIN without ON
        let native_cross: Vec<(i64, String)> = db
            .query(
                "GET a SCAN CROSS JOIN b AS bx ORDER BY a.id ASC, bx.y ASC SELECT a.id, bx.y;",
                &params! {},
            )?
            .iter()
            .map(|r| Ok((r.get_at::<i64>(0)?, r.get_at::<String>(1)?)))
            .collect::<Result<_, hpql_embedded::Error>>()?;
        assert_eq!(native_cross, cross_rows);

        // Window ROWS frame clauses
        db.execute_sql_batch(
            "
            CREATE TABLE sales (
              id INTEGER PRIMARY KEY,
              grp TEXT NOT NULL,
              ord INTEGER NOT NULL,
              val INTEGER
            );
            INSERT INTO sales (id, grp, ord, val) VALUES
              (1, 'g1', 1, 10),
              (2, 'g1', 1, 20),
              (3, 'g1', 2, NULL),
              (4, 'g1', 3, 5),
              (5, 'g2', 1, 100),
              (6, 'g2', 2, 50);
            ",
        )?;

        // 1. ROWS UNBOUNDED PRECEDING (physical row-by-row running sum even on tied ORDER BY keys!)
        let running_rows: Vec<(i64, Option<i64>, i64)> = db
            .query_sql(
                "SELECT id,
                        SUM(val) OVER (PARTITION BY grp ORDER BY ord ASC, id ASC ROWS UNBOUNDED PRECEDING) AS run_sum,
                        COUNT(val) OVER (PARTITION BY grp ORDER BY ord ASC, id ASC ROWS UNBOUNDED PRECEDING) AS run_cnt
                 FROM sales
                 ORDER BY id ASC",
                &params! {},
            )?
            .iter()
            .map(|r| {
                Ok((
                    r.get::<i64>("id")?,
                    r.get::<Option<i64>>("run_sum")?,
                    r.get::<i64>("run_cnt")?,
                ))
            })
            .collect::<Result<_, hpql_embedded::Error>>()?;
        assert_eq!(
            running_rows,
            vec![
                (1, Some(10), 1),
                (2, Some(30), 2),
                (3, Some(30), 2), // NULL skipped
                (4, Some(35), 3),
                (5, Some(100), 1),
                (6, Some(150), 2),
            ]
        );

        // 2. ROWS UNBOUNDED PRECEDING without ORDER BY
        let no_order_run: Vec<Option<i64>> = db
            .query_sql(
                "SELECT SUM(val) OVER (ROWS UNBOUNDED PRECEDING) AS rs
                 FROM (SELECT id, val FROM sales WHERE grp = 'g2' ORDER BY id ASC) AS sub",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<Option<i64>>("rs"))
            .collect::<Result<_, _>>()?;
        assert_eq!(no_order_run, vec![Some(100), Some(150)]);

        // 3. Sliding window: ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING + suffix + full + empty leading frame
        let framed: Vec<FramedRow> = db
            .query_sql(
                "SELECT id,
                        SUM(val) OVER (PARTITION BY grp ORDER BY id ASC ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING) AS slide_sum,
                        COUNT(*) OVER (PARTITION BY grp ORDER BY id ASC ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING) AS slide_cnt,
                        SUM(val) OVER (PARTITION BY grp ORDER BY id ASC ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) AS suffix_sum,
                        SUM(val) OVER (PARTITION BY grp ORDER BY id ASC ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) AS part_sum,
                        SUM(val) OVER (PARTITION BY grp ORDER BY id ASC ROWS BETWEEN 2 PRECEDING AND 1 PRECEDING) AS prev2_sum,
                        COUNT(*) OVER (PARTITION BY grp ORDER BY id ASC ROWS BETWEEN 2 PRECEDING AND 1 PRECEDING) AS prev2_cnt
                 FROM sales
                 WHERE grp = 'g1'
                 ORDER BY id ASC",
                &params! {},
            )?
            .iter()
            .map(|r| {
                Ok((
                    r.get::<i64>("id")?,
                    r.get::<Option<i64>>("slide_sum")?,
                    r.get::<i64>("slide_cnt")?,
                    r.get::<Option<i64>>("suffix_sum")?,
                    r.get::<Option<i64>>("part_sum")?,
                    r.get::<Option<i64>>("prev2_sum")?,
                    r.get::<i64>("prev2_cnt")?,
                ))
            })
            .collect::<Result<_, hpql_embedded::Error>>()?;
        assert_eq!(
            framed,
            vec![
                // id=1 (val=10): slide=[10,20]=30 (cnt 2), suffix=35, part=35, prev2=empty (NULL, 0)
                (1, Some(30), 2, Some(35), Some(35), None, 0),
                // id=2 (val=20): slide=[10,20,NULL]=30 (cnt 3), suffix=25, part=35, prev2=[10]=10 (cnt 1)
                (2, Some(30), 3, Some(25), Some(35), Some(10), 1),
                // id=3 (val=NULL): slide=[20,NULL,5]=25 (cnt 3), suffix=5, part=35, prev2=[10,20]=30 (cnt 2)
                (3, Some(25), 3, Some(5), Some(35), Some(30), 2),
                // id=4 (val=5): slide=[NULL,5]=5 (cnt 2), suffix=5, part=35, prev2=[20,NULL]=20 (cnt 2)
                (4, Some(5), 2, Some(5), Some(35), Some(20), 2),
            ]
        );

        // 4. Invalid window frame clauses fail cleanly
        assert!(
            db.query_sql(
                "SELECT SUM(val) OVER (ORDER BY id ROWS 1 FOLLOWING) FROM sales",
                &params! {},
            )
            .is_err()
        );
        assert!(
            db.query_sql(
                "SELECT SUM(val) OVER (ORDER BY id ROWS BETWEEN UNBOUNDED FOLLOWING AND CURRENT ROW) FROM sales",
                &params! {},
            )
            .is_err()
        );
    }

    // --- Issue #24: Explicit-ID AUTO_INCREMENT sequence headroom batching ---
    {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("issue24_seq_batch.hpqldb");
        let db = OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::None)
            .open(&db_path)?;

        // Create 20 tables so catalog size is realistic (~multi-KB) and per-commit catalog writes would bloat the file.
        let mut ddl = String::from(
            "CREATE TABLE seq_events (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);\n",
        );
        for i in 0..20 {
            let _ = writeln!(
                ddl,
                "CREATE TABLE pad_{i} (id TEXT PRIMARY KEY, col_a TEXT NOT NULL, col_b TEXT NOT NULL, col_c INTEGER NOT NULL DEFAULT 0);"
            );
        }
        db.execute_sql_batch(&ddl)?;

        // 200 sequential explicit-ID commits -> only ~4 catalog writes instead of 200!
        for id in 1_i64..=200 {
            db.execute_sql(
                "INSERT INTO seq_events (id, body) VALUES (?, ?);",
                &params! { "1" => id, "2" => format!("evt_{id}") },
            )?;
        }

        // Subsequent implicit AUTO_INCREMENT insert must allocate 201 seamlessly!
        db.execute_sql(
            "INSERT INTO seq_events (body) VALUES ('implicit_201');",
            &params! {},
        )?;
        assert_eq!(
            db.query_sql(
                "SELECT id FROM seq_events WHERE body = 'implicit_201'",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("id")?,
            201
        );

        // Explicit insert below high-water mark must NOT regress the sequence!
        db.execute_sql("DELETE FROM seq_events WHERE id = 50;", &params! {})?;
        db.execute_sql(
            "INSERT INTO seq_events (id, body) VALUES (50, 'restored_50');",
            &params! {},
        )?;
        db.execute_sql(
            "INSERT INTO seq_events (body) VALUES ('implicit_202');",
            &params! {},
        )?;
        assert_eq!(
            db.query_sql(
                "SELECT id FROM seq_events WHERE body = 'implicit_202'",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("id")?,
            202
        );

        // Clean close trims leased headroom back to exact issued=202; reopen allocates 203!
        drop(db);
        let reopened = OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::None)
            .open(&db_path)?;

        // Cold reopen + explicit insert below persisted high-water mark (id=5) must NOT regress sequence!
        reopened.execute_sql("DELETE FROM seq_events WHERE id = 5;", &params! {})?;
        reopened.execute_sql(
            "INSERT INTO seq_events (id, body) VALUES (5, 'restored_5');",
            &params! {},
        )?;
        reopened.execute_sql(
            "INSERT INTO seq_events (body) VALUES ('implicit_203');",
            &params! {},
        )?;
        assert_eq!(
            reopened
                .query_sql(
                    "SELECT id FROM seq_events WHERE body = 'implicit_203'",
                    &params! {},
                )?
                .first()
                .unwrap()
                .get::<i64>("id")?,
            203
        );
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issues_25_26_27_sqlite_builtins_projection_subqueries_fts_cte_explain_and_before_triggers()
-> Result<(), Box<dyn std::error::Error>> {
    // --- Issue #27: char(), multi-arg scalar MAX/MIN, changes(), 0/1 bools, JSON1-to-TEXT ---
    {
        let db = Database::in_memory()?;

        // 1. char(...) scalar function + trigger normalization
        let r = db.query_sql(
            "SELECT char() AS c0, char(65, 66) AS ab, char(10) AS lf, char(13) AS cr, char(NULL) AS nul, char(-1) AS rep",
            &params! {},
        )?;
        let row = r.first().unwrap();
        assert_eq!(row.get::<String>("c0")?, "");
        assert_eq!(row.get::<String>("ab")?, "AB");
        assert_eq!(row.get::<String>("lf")?, "\n");
        assert_eq!(row.get::<String>("cr")?, "\r");
        assert_eq!(row.get::<String>("nul")?, "\0");
        assert_eq!(row.get::<String>("rep")?, "\u{FFFD}");

        db.execute_sql_batch(
            "
            CREATE TABLE docs (id INTEGER PRIMARY KEY, raw TEXT NOT NULL);
            CREATE TABLE norm (id INTEGER PRIMARY KEY, clean TEXT NOT NULL);
            CREATE TRIGGER trg_norm AFTER INSERT ON docs BEGIN
              INSERT INTO norm (id, clean) VALUES (new.id, replace(replace(new.raw, char(13), ''), char(10), ' '));
            END;
            ",
        )?;
        db.execute_sql(
            "INSERT INTO docs (id, raw) VALUES (1, ?);",
            &params! { "1" => "line1\r\nline2" },
        )?;
        assert_eq!(
            db.query_sql("SELECT clean FROM norm WHERE id = 1", &params! {})?
                .first()
                .unwrap()
                .get::<String>("clean")?,
            "line1 line2"
        );

        // 2. Multi-argument scalar MAX / MIN (and scalar MAX wrapping aggregate COUNT)
        let mm = db.query_sql(
            "SELECT max(1, 5) AS m1, max(1, NULL) AS m2, max('a', 'b') AS m3, min(1, 5) AS n1, min(1, NULL) AS n2, min('z', 'a', 'm') AS n3",
            &params! {},
        )?;
        let mmr = mm.first().unwrap();
        assert_eq!(mmr.get::<i64>("m1")?, 5);
        assert_eq!(mmr.get::<Option<i64>>("m2")?, None);
        assert_eq!(mmr.get::<String>("m3")?, "b");
        assert_eq!(mmr.get::<i64>("n1")?, 1);
        assert_eq!(mmr.get::<Option<i64>>("n2")?, None);
        assert_eq!(mmr.get::<String>("n3")?, "a");

        assert_eq!(
            db.query_sql("SELECT MAX(COUNT(*), 10) AS capped FROM docs", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("capped")?,
            10
        );

        // 3. changes() inside WHERE expressions (autocommit AND inside transactions)
        db.execute_sql(
            "CREATE TABLE proj (id TEXT PRIMARY KEY, val INTEGER NOT NULL);",
            &params! {},
        )?;
        // UPDATE 0 rows -> changes() == 0 -> conditional INSERT runs!
        db.execute_sql(
            "UPDATE proj SET val = val + 1 WHERE id = 'k1';",
            &params! {},
        )?;
        db.execute_sql(
            "INSERT INTO proj (id, val) SELECT 'k1', 100 WHERE changes() = 0;",
            &params! {},
        )?;
        assert_eq!(
            db.query_sql("SELECT val FROM proj WHERE id = 'k1'", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("val")?,
            100
        );
        // UPDATE 1 row -> changes() == 1 -> WHERE changes() = 0 skips insert!
        db.execute_sql(
            "UPDATE proj SET val = val + 1 WHERE id = 'k1';",
            &params! {},
        )?;
        db.execute_sql(
            "INSERT INTO proj (id, val) SELECT 'k2', 999 WHERE changes() = 0;",
            &params! {},
        )?;
        assert!(
            db.query_sql("SELECT val FROM proj WHERE id = 'k2'", &params! {})?
                .is_empty()
        );
        // Inside transaction: UPDATE 0 rows resets changes() to 0, then INSERT ... WHERE changes() = 0 runs!
        db.transaction(|tx| {
            tx.execute_sql("UPDATE proj SET val = 5 WHERE id = 'missing';", &params! {})?;
            tx.execute_sql(
                "INSERT INTO proj (id, val) SELECT 'k3', 7 WHERE changes() = 0;",
                &params! {},
            )?;
            let c: i64 = tx
                .query_sql("SELECT changes() AS c", &params! {})?
                .first()
                .unwrap()
                .get("c")?;
            assert_eq!(c, 1);
            Ok(())
        })?;
        assert_eq!(
            db.query_sql("SELECT val FROM proj WHERE id = 'k3'", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("val")?,
            7
        );

        // 4. SQLite boolean expressions return integer 0 / 1 (never Value::Bool)
        db.execute_sql_batch(
            "
            CREATE TABLE ev (id TEXT PRIMARY KEY, v TEXT);
            INSERT INTO ev (id, v) VALUES ('a', 'hello');
            ",
        )?;
        let bres = db.query_sql(
            "SELECT (v = 'nope') AS eq0, (v = 'hello') AS eq1, (v IS NOT NULL) AS nn,
                    MAX(v = 'nope') AS max_eq0, MAX(v = 'hello') AS max_eq1,
                    (v = 'hello') + (v IS NOT NULL) AS sum_b
             FROM ev",
            &params! {},
        )?;
        let brow = bres.first().unwrap();
        assert_eq!(
            brow.values(),
            &[
                Value::I64(0),
                Value::I64(1),
                Value::I64(1),
                Value::I64(0),
                Value::I64(1),
                Value::I64(2),
            ]
        );
        // Coerce boolean expressions into INTEGER columns
        db.execute_sql(
            "CREATE TABLE flags (id INTEGER PRIMARY KEY, flag INTEGER NOT NULL);",
            &params! {},
        )?;
        db.execute_sql(
            "INSERT INTO flags (id, flag) VALUES (1, 1 = 1), (2, 1 = 2);",
            &params! {},
        )?;
        let flag_vals: Vec<i64> = db
            .query_sql("SELECT flag FROM flags ORDER BY id ASC", &params! {})?
            .iter()
            .map(|r| r.get::<i64>("flag"))
            .collect::<Result<_, _>>()?;
        assert_eq!(flag_vals, vec![1, 0]);

        // 5. JSON1 mutator results coerced to TEXT (Str) columns and returned as Str in SQLite mode
        db.execute_sql(
            "CREATE TABLE jtbl (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);",
            &params! {},
        )?;
        db.execute_sql(
            "INSERT INTO jtbl (id, payload) SELECT 1, json_set('{\"a\":1}', '$.b', 2);",
            &params! {},
        )?;
        db.execute_sql(
            "UPDATE jtbl SET payload = json_patch(payload, '{\"c\":3}') WHERE id = 1;",
            &params! {},
        )?;
        let jval = db
            .query_sql("SELECT payload FROM jtbl WHERE id = 1", &params! {})?
            .first()
            .unwrap()
            .values()[0]
            .clone();
        assert!(matches!(jval, Value::Str(_)));
        let parsed_j: serde_json::Value = match jval {
            Value::Str(s) => serde_json::from_str(&s)?,
            other => panic!("expected Value::Str, got {other:?}"),
        };
        assert_eq!(parsed_j, serde_json::json!({"a": 1, "b": 2, "c": 3}));
    }

    // --- Issue #26: projection subqueries, FTS5 MATCH inside CTEs/subqueries, EXPLAIN QUERY PLAN rows ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE t (id TEXT PRIMARY KEY, v TEXT);
            INSERT INTO t (id, v) VALUES ('a', 'hello');
            CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id TEXT NOT NULL);
            INSERT INTO child (id, parent_id) VALUES (1, 'a');
            ",
        )?;

        // 1. Subqueries in SELECT and RETURNING projections (uncorrelated & correlated)
        let proj_rows = db.query_sql(
            "SELECT id,
                    EXISTS (SELECT 1 FROM t WHERE v = 'nope') AS ex0,
                    EXISTS (SELECT 1 FROM t WHERE v = 'hello') AS ex1,
                    EXISTS (SELECT 1 FROM child WHERE child.parent_id = t.id) AS has_child,
                    (SELECT COUNT(*) FROM t) AS cnt
             FROM t
             ORDER BY id ASC
             LIMIT 5",
            &params! {},
        )?;
        let pr = proj_rows.first().unwrap();
        assert_eq!(pr.get::<String>("id")?, "a");
        assert_eq!(pr.get::<i64>("ex0")?, 0);
        assert_eq!(pr.get::<i64>("ex1")?, 1);
        assert_eq!(pr.get::<i64>("has_child")?, 1);
        assert_eq!(pr.get::<i64>("cnt")?, 1);

        let ret_upd = db.query_sql(
            "UPDATE t SET v = 'x' WHERE id = 'a'
             RETURNING id, EXISTS (SELECT 1 FROM t) AS has_any, EXISTS (SELECT 1 FROM child WHERE child.parent_id = t.id) AS linked;",
            &params! {},
        )?;
        assert_eq!(ret_upd.first().unwrap().get::<i64>("has_any")?, 1);
        assert_eq!(ret_upd.first().unwrap().get::<i64>("linked")?, 1);

        let ret_ins = db.query_sql(
            "INSERT INTO t (id, v) VALUES ('b', 'y') RETURNING id, (SELECT COUNT(*) FROM t) AS total;",
            &params! {},
        )?;
        assert_eq!(ret_ins.first().unwrap().get::<i64>("total")?, 2);

        let ret_del = db.query_sql(
            "DELETE FROM t WHERE id = 'b' RETURNING id, EXISTS (SELECT 1 FROM t WHERE id = 'b') AS still_there;",
            &params! {},
        )?;
        assert_eq!(ret_del.first().unwrap().get::<i64>("still_there")?, 0);

        // 2. FTS5 MATCH inside CTEs (MATERIALIZED and ordinary), subqueries, JOINs, and open transactions
        db.execute_sql_batch(
            "
            CREATE TABLE m (id INTEGER PRIMARY KEY, body TEXT);
            CREATE VIRTUAL TABLE ms USING fts5(body, content='m', content_rowid='rowid', tokenize='trigram');
            INSERT INTO m (id, body) VALUES (1, 'hello trigram search'), (2, 'other document');
            INSERT INTO ms (rowid, body) VALUES (1, 'hello trigram search'), (2, 'other document');
            ",
        )?;

        let cte_hits = db.query_sql(
            "WITH few_hits AS MATERIALIZED (
               SELECT ms.rowid AS rowid FROM ms WHERE ms MATCH ? LIMIT ?
             )
             SELECT * FROM few_hits;",
            &params! { "1" => "trigram", "2" => 5_i64 },
        )?;
        assert_eq!(cte_hits.len(), 1);
        assert_eq!(cte_hits.first().unwrap().get::<i64>("rowid")?, 1);

        let joined_hits = db.query_sql(
            "WITH hits AS (
               SELECT ms.rowid AS rid, bm25(ms) AS score FROM ms WHERE ms MATCH ? ORDER BY rank LIMIT ?
             )
             SELECT m.id, m.body, hits.score FROM hits INNER JOIN m ON m.id = hits.rid;",
            &params! { "1" => "trigram", "2" => 5_i64 },
        )?;
        assert_eq!(joined_hits.len(), 1);
        assert_eq!(joined_hits.first().unwrap().get::<i64>("id")?, 1);
        assert!(joined_hits.first().unwrap().get::<f64>("score")? < 0.0);

        let in_sub_hits = db.query_sql(
            "SELECT id FROM m WHERE id IN (SELECT rowid FROM ms WHERE ms MATCH ?);",
            &params! { "1" => "trigram" },
        )?;
        assert_eq!(in_sub_hits.len(), 1);
        assert_eq!(in_sub_hits.first().unwrap().get::<i64>("id")?, 1);

        // Transactional uncommitted FTS5 write visible via MATCH inside the same transaction
        db.transaction(|tx| {
            tx.execute_sql(
                "INSERT INTO ms (rowid, body) VALUES (3, 'uncommitted_tx_needle');",
                &params! {},
            )?;
            let tx_hits = tx.query_sql(
                "WITH tx_cte AS (SELECT ms.rowid AS rowid FROM ms WHERE ms MATCH ? LIMIT 5)
                 SELECT rowid FROM tx_cte;",
                &params! { "1" => "tx_needle" },
            )?;
            assert_eq!(tx_hits.len(), 1);
            assert_eq!(tx_hits.first().unwrap().get::<i64>("rowid")?, 3);
            Ok(())
        })?;

        // 3. EXPLAIN QUERY PLAN returns SQLite-shaped { id, parent, notused, detail } rows
        let eqp = db.query_sql(
            "EXPLAIN QUERY PLAN SELECT * FROM t WHERE id = ?",
            &params! { "1" => "a" },
        )?;
        assert_eq!(eqp.columns(), &["id", "parent", "notused", "detail"]);
        assert!(!eqp.is_empty());
        assert_eq!(eqp.first().unwrap().get::<i64>("id")?, 1);
        assert_eq!(eqp.first().unwrap().get::<i64>("parent")?, 0);
        assert_eq!(eqp.first().unwrap().get::<i64>("notused")?, 0);
        assert!(!eqp.first().unwrap().get::<String>("detail")?.is_empty());

        let prep_eqp = db.prepare_sql("EXPLAIN QUERY PLAN SELECT * FROM t WHERE id = ?")?;
        let eqp2 = db.query_prepared_sql(&prep_eqp, &params! { "1" => "a" })?;
        assert_eq!(eqp2.columns(), &["id", "parent", "notused", "detail"]);
    }

    // --- Issue #25: BEFORE triggers + RAISE(...) + large multi-row INSERT token limit ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE items (id TEXT PRIMARY KEY, val INTEGER NOT NULL);

            CREATE TEMP TRIGGER reject_insert
            BEFORE INSERT ON items
            WHEN EXISTS (SELECT 1 FROM items WHERE id = NEW.id)
            BEGIN
              SELECT RAISE(ABORT, 'Existing item must be reused');
            END;

            CREATE TRIGGER skip_negative
            BEFORE INSERT ON items
            WHEN NEW.val < 0
            BEGIN
              SELECT RAISE(IGNORE);
            END;

            CREATE TRIGGER reject_bad_update
            BEFORE UPDATE ON items
            BEGIN
              SELECT CASE WHEN NEW.val < 0 THEN RAISE(ABORT, 'negative value forbidden') END;
            END;

            CREATE TRIGGER reject_delete
            BEFORE DELETE ON items
            BEGIN
              SELECT RAISE(ABORT, 'delete failed');
            END;
            ",
        )?;

        db.execute_sql(
            "INSERT INTO items (id, val) VALUES ('i1', 10);",
            &params! {},
        )?;
        // Duplicate id hits BEFORE INSERT trigger with custom RAISE(ABORT, ...) message (before PK conflict)
        let dup_err = db
            .execute_sql(
                "INSERT INTO items (id, val) VALUES ('i1', 20);",
                &params! {},
            )
            .unwrap_err();
        assert!(
            dup_err.to_string().contains("Existing item must be reused"),
            "unexpected error: {dup_err}"
        );

        // RAISE(IGNORE) silently skips inserting negative val
        db.execute_sql(
            "INSERT INTO items (id, val) VALUES ('i_neg', -5);",
            &params! {},
        )?;
        assert!(
            db.query_sql("SELECT id FROM items WHERE id = 'i_neg'", &params! {})?
                .is_empty()
        );

        // BEFORE UPDATE with CASE WHEN ... THEN RAISE(ABORT, ...)
        let upd_err = db
            .execute_sql("UPDATE items SET val = -1 WHERE id = 'i1';", &params! {})
            .unwrap_err();
        assert!(
            upd_err.to_string().contains("negative value forbidden"),
            "unexpected error: {upd_err}"
        );
        db.execute_sql("UPDATE items SET val = 42 WHERE id = 'i1';", &params! {})?;
        assert_eq!(
            db.query_sql("SELECT val FROM items WHERE id = 'i1'", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("val")?,
            42
        );

        // BEFORE DELETE aborts and keeps row intact
        let del_err = db
            .execute_sql("DELETE FROM items WHERE id = 'i1';", &params! {})
            .unwrap_err();
        assert!(
            del_err.to_string().contains("delete failed"),
            "unexpected error: {del_err}"
        );
        assert_eq!(
            db.query_sql("SELECT COUNT(*) AS c FROM items", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            1
        );

        // sqlite_master exposes BEFORE timing accurately
        let trg_sql = db
            .query_sql(
                "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'reject_delete'",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<String>("sql")?;
        assert!(trg_sql.contains("BEFORE DELETE"), "got: {trg_sql}");

        // Large single-statement multi-row INSERT: 1,560 rows x 14 cols = 21,840 bound params (~100k+ tokens)
        db.execute_sql(
            "CREATE TABLE big_events (
               c1 INTEGER PRIMARY KEY, c2 INTEGER, c3 INTEGER, c4 INTEGER, c5 INTEGER,
               c6 INTEGER, c7 INTEGER, c8 INTEGER, c9 INTEGER, c10 INTEGER,
               c11 INTEGER, c12 INTEGER, c13 INTEGER, c14 TEXT
             );",
            &params! {},
        )?;
        let rows_n = 1_560_i64;
        let mut sql = String::from(
            "INSERT INTO big_events (c1,c2,c3,c4,c5,c6,c7,c8,c9,c10,c11,c12,c13,c14) VALUES ",
        );
        let mut p = hpql_embedded::QueryParams::with_capacity(usize::try_from(rows_n)? * 14);
        let mut pidx = 1usize;
        for r in 1..=rows_n {
            if r > 1 {
                sql.push(',');
            }
            sql.push_str("(?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
            for col in 0..13_i64 {
                p.insert(pidx.to_string(), Value::I64(if col == 0 { r } else { col }));
                pidx += 1;
            }
            p.insert(pidx.to_string(), Value::Str(format!("ev_{r}")));
            pidx += 1;
        }
        db.execute_sql(&sql, &p)?;
        assert_eq!(
            db.query_sql("SELECT COUNT(*) AS c FROM big_events", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            rows_n
        );
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issues_29_30_31_32_writeonly_not_recursive_json_agg_correlated_derived_and_rowid()
-> Result<(), Box<dyn std::error::Error>> {
    // --- Issue #29: writeOnly tx AUTOINCREMENT lease self-conflict + unary NOT on 0/1 ---
    {
        let db = Arc::new(Database::in_memory()?);
        db.execute_sql(
            "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT);",
            &params! {},
        )?;

        // First insert in a write-only transaction triggers the initial sequence lease; must NOT self-conflict!
        let mut wtx = db.begin_write_transaction_owned()?;
        wtx.execute_sql("INSERT INTO t (body) VALUES ('a');", &params! {})?;
        wtx.commit()?;

        // Spanning multiple sequence leases (>64 rows) in a single write-only transaction also commits cleanly.
        db.write_transaction(|tx| {
            for i in 0..70 {
                tx.execute_sql(
                    "INSERT INTO t (body) VALUES (?);",
                    &params! { "1" => format!("row_{i}") },
                )?;
            }
            Ok(())
        })?;
        assert_eq!(
            db.query_sql("SELECT COUNT(*) AS c FROM t", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            71
        );

        // External concurrent commit while a write-only tx is open MUST still conflict.
        let mut wtx1 = db.begin_write_transaction_owned()?;
        db.execute_sql("INSERT INTO t (body) VALUES ('concurrent');", &params! {})?;
        wtx1.execute_sql("INSERT INTO t (body) VALUES ('stale');", &params! {})?;
        let conflict = wtx1.commit().unwrap_err();
        assert!(
            matches!(conflict, Error::TransactionConflict),
            "expected TransactionConflict, got: {conflict:?}"
        );

        // Unary NOT on SQLite integer 0/1 (and NULL) results from json_valid() etc.
        db.execute_sql_batch(
            "
            CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT);
            INSERT INTO docs VALUES (1, '{\"ok\":true}'), (2, 'not-json'), (3, NULL);
            ",
        )?;
        let rows = db.query_sql(
            "SELECT id,
                    NOT json_valid(body) AS bad,
                    CASE WHEN NOT json_valid(body) THEN 1 ELSE 0 END AS bad_case,
                    NOT 0 AS n0,
                    NOT 1 AS n1,
                    NOT NULL AS nn
             FROM docs
             ORDER BY id ASC",
            &params! {},
        )?;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows.get(0).unwrap().get::<i64>("bad")?, 0);
        assert_eq!(rows.get(0).unwrap().get::<i64>("bad_case")?, 0);
        assert_eq!(rows.get(0).unwrap().get::<i64>("n0")?, 1);
        assert_eq!(rows.get(0).unwrap().get::<i64>("n1")?, 0);
        assert_eq!(rows.get(0).unwrap().get::<Option<i64>>("nn")?, None);

        assert_eq!(rows.get(1).unwrap().get::<i64>("bad")?, 1);
        assert_eq!(rows.get(1).unwrap().get::<i64>("bad_case")?, 1);

        assert_eq!(rows.get(2).unwrap().get::<Option<i64>>("bad")?, None);
        assert_eq!(rows.get(2).unwrap().get::<i64>("bad_case")?, 0);

        // NOT inside aggregate expression
        let bad_cnt = db
            .query_sql(
                "SELECT SUM(CASE WHEN NOT json_valid(body) THEN 1 ELSE 0 END) AS s FROM docs",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("s")?;
        assert_eq!(bad_cnt, 1);
    }

    // --- Issue #30: multi-anchor recursive CTEs, >1,000 depth, json_group_array/object ---
    {
        let db = Database::in_memory()?;

        // 1. Multi-anchor recursive CTE (UNION)
        let multi: Vec<i64> = db
            .query_sql(
                "WITH RECURSIVE r(x) AS (
                   SELECT 1
                   UNION
                   SELECT 2
                   UNION
                   SELECT x + 2 FROM r WHERE x < 5
                 )
                 SELECT x FROM r ORDER BY x",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<i64>("x").unwrap())
            .collect();
        assert_eq!(multi, vec![1, 2, 3, 4, 5, 6]);

        // Multi-anchor with UNION ALL
        let multi_all: Vec<i64> = db
            .query_sql(
                "WITH RECURSIVE r(x) AS (
                   SELECT 1
                   UNION ALL
                   SELECT 10
                   UNION ALL
                   SELECT x + 1 FROM r WHERE x < 3 OR (x >= 10 AND x < 12)
                 )
                 SELECT x FROM r ORDER BY x",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<i64>("x").unwrap())
            .collect();
        assert_eq!(multi_all, vec![1, 2, 3, 10, 11, 12]);

        // 2. Recursive CTE > 1,000 iterations
        let cnt = db
            .query_sql(
                "WITH RECURSIVE n(x) AS (
                   SELECT 1
                   UNION ALL
                   SELECT x + 1 FROM n WHERE x < 1200
                 )
                 SELECT COUNT(*) AS c FROM n",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("c")?;
        assert_eq!(cnt, 1200);

        // 3. json_group_array & json_group_object
        db.execute_sql(
            "CREATE TABLE j (grp TEXT, k TEXT, v INTEGER, obj TEXT);",
            &params! {},
        )?;
        // Empty table returns "[]" and "{}"
        let empty_agg = db.query_sql(
            "SELECT json_group_array(v) AS arr, json_group_object(k, v) AS obj FROM j",
            &params! {},
        )?;
        assert_eq!(empty_agg.first().unwrap().get::<String>("arr")?, "[]");
        assert_eq!(empty_agg.first().unwrap().get::<String>("obj")?, "{}");

        db.execute_sql_batch(
            "
            INSERT INTO j VALUES ('g1', 'a', 1, '{\"x\":1}');
            INSERT INTO j VALUES ('g1', 'b', 2, '{\"x\":2}');
            INSERT INTO j VALUES ('g1', NULL, NULL, NULL);
            INSERT INTO j VALUES ('g1', 'c', 2, NULL);
            INSERT INTO j VALUES ('g2', 'k', 9, NULL);
            ",
        )?;
        let grouped = db.query_sql(
            "SELECT grp,
                    json_group_array(v) AS arr,
                    json_group_array(DISTINCT v) AS darr,
                    json_group_object(k, v) AS obj
             FROM j
             GROUP BY grp
             ORDER BY grp ASC",
            &params! {},
        )?;
        assert_eq!(grouped.len(), 2);
        let g1_arr: serde_json::Value =
            serde_json::from_str(&grouped.get(0).unwrap().get::<String>("arr")?)?;
        assert_eq!(g1_arr, serde_json::json!([1, 2, null, 2]));
        let g1_distinct_arr: serde_json::Value =
            serde_json::from_str(&grouped.get(0).unwrap().get::<String>("darr")?)?;
        assert_eq!(g1_distinct_arr, serde_json::json!([1, 2, null]));
        let g1_obj: serde_json::Value =
            serde_json::from_str(&grouped.get(0).unwrap().get::<String>("obj")?)?;
        assert_eq!(g1_obj, serde_json::json!({"a": 1, "b": 2, "c": 2}));
        assert_eq!(grouped.get(1).unwrap().get::<String>("obj")?, "{\"k\":9}");

        // json(...) values embed as JSON rather than double-encoded strings
        let nested_arr = db
            .query_sql(
                "SELECT json_group_array(json(obj)) AS arr FROM j WHERE obj IS NOT NULL",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<String>("arr")?;
        let parsed: serde_json::Value = serde_json::from_str(&nested_arr)?;
        assert_eq!(parsed, serde_json::json!([{"x": 1}, {"x": 2}]));
    }

    // --- Issue #31: correlated json_each in UPDATE/DELETE, aggregate subqueries, derived JOINs ---
    {
        let db = Database::in_memory()?;

        // 1. Correlated json_each(outer_table.col) inside nested subquery in UPDATE / DELETE
        db.execute_sql_batch(
            "
            CREATE TABLE links (id TEXT PRIMARY KEY, scopes TEXT, consumed_at TEXT);
            INSERT INTO links VALUES ('l1', '[\"read\",\"write\"]', NULL);
            INSERT INTO links VALUES ('l2', '[\"admin\"]', NULL);
            ",
        )?;
        let upd = db.query_sql(
            "UPDATE links SET consumed_at = 'now'
             WHERE id = 'l1' AND (0 OR EXISTS (
               SELECT 1 FROM json_each('[\"read\"]') AS req
               WHERE req.value IN (SELECT value FROM json_each(links.scopes))
             ))
             RETURNING id, consumed_at",
            &params! {},
        )?;
        assert_eq!(upd.len(), 1);
        assert_eq!(upd.first().unwrap().get::<String>("id")?, "l1");
        assert_eq!(upd.first().unwrap().get::<String>("consumed_at")?, "now");

        // Non-matching scope does NOT update
        let no_upd = db.query_sql(
            "UPDATE links SET consumed_at = 'wrong'
             WHERE id = 'l2' AND EXISTS (
               SELECT 1 FROM json_each('[\"read\"]') AS req
               WHERE req.value IN (SELECT value FROM json_each(links.scopes))
             )
             RETURNING id",
            &params! {},
        )?;
        assert!(no_upd.is_empty());

        // Correlated json_each in DELETE WHERE
        db.execute_sql(
            "DELETE FROM links
             WHERE EXISTS (
               SELECT 1 FROM json_each('[\"admin\"]') AS req
               WHERE req.value IN (SELECT value FROM json_each(links.scopes))
             )",
            &params! {},
        )?;
        assert_eq!(
            db.query_sql("SELECT COUNT(*) AS c FROM links", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            1
        );

        // 2. Subquery inside aggregate function argument (scalar & correlated)
        db.execute_sql_batch(
            "
            CREATE TABLE t (id INTEGER PRIMARY KEY, weight INTEGER);
            INSERT INTO t VALUES (1, 10), (2, 20);
            CREATE TABLE bonus (k INTEGER PRIMARY KEY, val INTEGER);
            INSERT INTO bonus VALUES (1, 5), (2, 15);
            ",
        )?;
        let agg_s = db
            .query_sql(
                "SELECT SUM(CASE WHEN id = 1 THEN (SELECT id FROM t WHERE id = 1) ELSE 0 END) AS s FROM t",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("s")?;
        assert_eq!(agg_s, 1);

        let corr_agg = db
            .query_sql(
                "SELECT SUM((SELECT b.val FROM bonus b WHERE b.k = t.id)) AS total FROM t",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("total")?;
        assert_eq!(corr_agg, 20);

        // 3. Derived table CROSS JOIN / INNER JOIN / LEFT JOIN
        db.execute_sql_batch(
            "
            CREATE TABLE few_hits (id INTEGER PRIMARY KEY);
            INSERT INTO few_hits VALUES (1);
            ",
        )?;
        let cross_ids: Vec<i64> = db
            .query_sql(
                "SELECT visible.*
                 FROM (SELECT 1 WHERE (SELECT count(*) FROM few_hits) > 0)
                 CROSS JOIN (SELECT id FROM t ORDER BY id) AS visible",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<i64>("id").unwrap())
            .collect();
        assert_eq!(cross_ids, vec![1, 2]);

        // Empty gate produces 0 rows
        let empty_cross = db.query_sql(
            "SELECT visible.*
             FROM (SELECT 1 WHERE (SELECT count(*) FROM few_hits) > 99)
             CROSS JOIN (SELECT id FROM t) AS visible",
            &params! {},
        )?;
        assert!(empty_cross.is_empty());

        // Derived table INNER JOIN base table + LEFT JOIN base table
        let inner_join = db.query_sql(
            "SELECT sub.id, t.weight
             FROM (SELECT id FROM t WHERE id > 1) AS sub
             INNER JOIN t ON t.id = sub.id",
            &params! {},
        )?;
        assert_eq!(inner_join.len(), 1);
        assert_eq!(inner_join.first().unwrap().get::<i64>("weight")?, 20);

        let left_join = db.query_sql(
            "SELECT sub.id, t.weight
             FROM (SELECT 1 AS id UNION ALL SELECT 99 AS id) AS sub
             LEFT JOIN t ON t.id = sub.id
             ORDER BY sub.id ASC",
            &params! {},
        )?;
        assert_eq!(left_join.len(), 2);
        assert_eq!(
            left_join.get(0).unwrap().get::<Option<i64>>("weight")?,
            Some(10)
        );
        assert_eq!(
            left_join.get(1).unwrap().get::<Option<i64>>("weight")?,
            None
        );
    }

    // --- Issue #32: hidden monotonic 64-bit rowid on non-integer PK tables ---
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("issue32_rowid.hpqldb");
        {
            let db = OpenOptions::new().unencrypted().open(&path)?;
            db.execute_sql(
                "CREATE TABLE m (name TEXT PRIMARY KEY, seq INTEGER);",
                &params! {},
            )?;
            // Insert inside a write-only tx to also verify #29 + #32 together!
            db.write_transaction(|tx| {
                tx.execute_sql("INSERT INTO m VALUES ('zzz', 1);", &params! {})?;
                tx.execute_sql("INSERT INTO m VALUES ('aaa', 2);", &params! {})?;
                Ok(())
            })?;

            // rowid / _rowid_ / oid return monotonic 1, 2 in insertion order (NOT PK lexicographical order)
            let rows = db.query_sql(
                "SELECT rowid, _rowid_, oid, name, seq FROM m ORDER BY rowid ASC",
                &params! {},
            )?;
            assert_eq!(rows.len(), 2);
            assert_eq!(rows.get(0).unwrap().get::<i64>("rowid")?, 1);
            assert_eq!(rows.get(0).unwrap().get::<i64>("_rowid_")?, 1);
            assert_eq!(rows.get(0).unwrap().get::<i64>("oid")?, 1);
            assert_eq!(rows.get(0).unwrap().get::<String>("name")?, "zzz");
            assert_eq!(rows.get(1).unwrap().get::<i64>("rowid")?, 2);
            assert_eq!(rows.get(1).unwrap().get::<String>("name")?, "aaa");

            // SELECT * and PRAGMA table_info must NOT expose __hpql_rowid
            let star = db.query_sql("SELECT * FROM m ORDER BY name ASC", &params! {})?;
            assert_eq!(star.columns(), &["name", "seq"]);
            let pragma_cols: Vec<String> = db
                .query_sql("PRAGMA table_info(m)", &params! {})?
                .iter()
                .map(|r| r.get::<String>("name").unwrap())
                .collect();
            assert_eq!(pragma_cols, vec!["name", "seq"]);

            // Positional VALUES + RETURNING rowid + last_insert_rowid()
            let ret = db.query_sql(
                "INSERT INTO m VALUES ('mmm', 3) RETURNING rowid, name",
                &params! {},
            )?;
            assert_eq!(ret.first().unwrap().get::<i64>("rowid")?, 3);
            assert_eq!(ret.first().unwrap().get::<String>("name")?, "mmm");
            assert_eq!(
                db.query_sql("SELECT last_insert_rowid() AS id", &params! {})?
                    .first()
                    .unwrap()
                    .get::<i64>("id")?,
                3
            );

            // ON CONFLICT DO UPDATE preserves existing rowid!
            db.execute_sql(
                "INSERT INTO m (name, seq) VALUES ('zzz', 99) ON CONFLICT (name) DO UPDATE SET seq = excluded.seq",
                &params! {},
            )?;
            let zzz = db.query_sql("SELECT rowid, seq FROM m WHERE name = 'zzz'", &params! {})?;
            assert_eq!(zzz.first().unwrap().get::<i64>("rowid")?, 1);
            assert_eq!(zzz.first().unwrap().get::<i64>("seq")?, 99);

            // DELETE WHERE rowid IN (...) (StepRetention pattern)
            db.execute_sql("DELETE FROM m WHERE rowid IN (2);", &params! {})?;
            let rem: Vec<i64> = db
                .query_sql("SELECT rowid FROM m ORDER BY rowid ASC", &params! {})?
                .iter()
                .map(|r| r.get::<i64>("rowid").unwrap())
                .collect();
            assert_eq!(rem, vec![1, 3]);

            // Composite PK table also gets monotonic rowid
            db.execute_sql_batch(
                "
                CREATE TABLE cp (a TEXT, b TEXT, v INTEGER, PRIMARY KEY (a, b));
                INSERT INTO cp VALUES ('z', '1', 10), ('a', '2', 20);
                ",
            )?;
            let cp_rows =
                db.query_sql("SELECT rowid, a, b FROM cp ORDER BY rowid ASC", &params! {})?;
            assert_eq!(cp_rows.get(0).unwrap().get::<i64>("rowid")?, 1);
            assert_eq!(cp_rows.get(0).unwrap().get::<String>("a")?, "z");
            assert_eq!(cp_rows.get(1).unwrap().get::<i64>("rowid")?, 2);
            assert_eq!(cp_rows.get(1).unwrap().get::<String>("a")?, "a");

            // Self-join FIFO (EffectOutbox pattern: active.rowid < candidate.rowid)
            db.execute_sql_batch(
                "
                CREATE TABLE outbox (id TEXT PRIMARY KEY, grp TEXT);
                INSERT INTO outbox VALUES ('z_first', 'g1'), ('a_second', 'g1');
                ",
            )?;
            let fifo = db.query_sql(
                "SELECT a.id AS first_id, b.id AS second_id
                 FROM outbox a
                 JOIN outbox b ON a.grp = b.grp
                 WHERE a.rowid < b.rowid",
                &params! {},
            )?;
            assert_eq!(fifo.len(), 1);
            assert_eq!(fifo.first().unwrap().get::<String>("first_id")?, "z_first");
            assert_eq!(
                fifo.first().unwrap().get::<String>("second_id")?,
                "a_second"
            );

            // External-content FTS5 sync via AFTER INSERT trigger using NEW.rowid (ThreadSearch pattern)
            db.execute_sql_batch(
                "
                CREATE TABLE msgs (id TEXT PRIMARY KEY, body TEXT NOT NULL);
                CREATE VIRTUAL TABLE msgs_fts USING fts5(body, content='msgs', content_rowid='rowid', tokenize='trigram');
                CREATE TRIGGER msgs_ai AFTER INSERT ON msgs BEGIN
                  INSERT INTO msgs_fts(rowid, body) VALUES (NEW.rowid, NEW.body);
                END;
                INSERT INTO msgs VALUES ('m_z', 'alpha trigram match');
                INSERT INTO msgs VALUES ('m_a', 'beta trigram match');
                ",
            )?;
            let hits: Vec<String> = db
                .query_sql(
                    "SELECT m.id
                     FROM msgs m
                     INNER JOIN (SELECT rowid FROM msgs_fts WHERE msgs_fts MATCH ?) hits
                       ON m.rowid = hits.rowid
                     ORDER BY m.rowid DESC",
                    &params! { "1" => "trigram" },
                )?
                .iter()
                .map(|r| r.get::<String>("id").unwrap())
                .collect();
            assert_eq!(hits, vec!["m_a", "m_z"]);

            // WITHOUT ROWID table has no hidden rowid and rejects `SELECT rowid` like SQLite
            db.execute_sql_batch(
                "
                CREATE TABLE no_rid (k TEXT PRIMARY KEY, v INTEGER) WITHOUT ROWID;
                INSERT INTO no_rid VALUES ('x', 1);
                ",
            )?;
            assert!(
                db.query_sql("SELECT rowid FROM no_rid", &params! {})
                    .is_err(),
                "WITHOUT ROWID table must reject `SELECT rowid` with no such column"
            );
        }

        // Reopen from disk: hidden rowids and sequence continue monotonically!
        let db = OpenOptions::new().unencrypted().open(&path)?;
        db.execute_sql("INSERT INTO m VALUES ('after_reopen', 4);", &params! {})?;
        let after: Vec<(i64, String)> = db
            .query_sql("SELECT rowid, name FROM m ORDER BY rowid ASC", &params! {})?
            .iter()
            .map(|r| {
                (
                    r.get::<i64>("rowid").unwrap(),
                    r.get::<String>("name").unwrap(),
                )
            })
            .collect();
        assert_eq!(after.len(), 3);
        assert_eq!(after[0], (1, "zzz".to_owned()));
        assert_eq!(after[1], (3, "mmm".to_owned()));
        assert!(
            after[2].0 > 3,
            "expected rowid > 3 after reopen, got {:?}",
            after[2]
        );
        assert_eq!(after[2].1, "after_reopen");
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issues_33_34_35_tx_rowid_join_subqueries_left_join_pragma_and_upsert_where()
-> Result<(), Box<dyn std::error::Error>> {
    // --- Issue #33: Transactional CREATE TABLE + INSERT hidden rowid + JOIN ON tbl.rowid ---
    {
        let db = Arc::new(Database::in_memory()?);

        // Bug 1: Transactional CREATE TABLE + INSERT + COMMIT must not reset hidden _rowid sequence
        let mut tx = db.begin_transaction_owned()?;
        tx.execute_sql(
            "CREATE TABLE m (name TEXT PRIMARY KEY, seq INTEGER);",
            &params! {},
        )?;
        tx.execute_sql(
            "INSERT INTO m (name, seq) VALUES ('first', 1);",
            &params! {},
        )?;
        tx.commit()?;

        db.execute_sql(
            "INSERT INTO m (name, seq) VALUES ('second', 2);",
            &params! {},
        )?;
        let rows = db.query_sql("SELECT rowid, name, seq FROM m ORDER BY rowid", &params! {})?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.get(0).unwrap().get::<i64>("rowid")?, 1);
        assert_eq!(rows.get(0).unwrap().get::<String>("name")?, "first");
        assert_eq!(rows.get(1).unwrap().get::<i64>("rowid")?, 2);
        assert_eq!(rows.get(1).unwrap().get::<String>("name")?, "second");

        // Transactional CREATE TABLE + INSERT + SAVEPOINT rollback + COMMIT
        db.transaction(|tx| {
            tx.execute_sql("CREATE TABLE sp_t (k TEXT PRIMARY KEY);", &params! {})?;
            tx.execute_sql("INSERT INTO sp_t VALUES ('a');", &params! {})?;
            tx.savepoint("s1")?;
            tx.execute_sql("INSERT INTO sp_t VALUES ('b');", &params! {})?;
            tx.rollback_to_savepoint("s1")?;
            Ok(())
        })?;
        db.execute_sql("INSERT INTO sp_t VALUES ('c');", &params! {})?;
        let sp_rows: Vec<(i64, String)> = db
            .query_sql("SELECT rowid, k FROM sp_t ORDER BY rowid", &params! {})?
            .iter()
            .map(|r| {
                (
                    r.get::<i64>("rowid").unwrap(),
                    r.get::<String>("k").unwrap(),
                )
            })
            .collect();
        assert_eq!(sp_rows, vec![(1, "a".to_owned()), (2, "c".to_owned())]);

        // Transactional DROP TABLE + CREATE TABLE + INSERT + COMMIT
        db.transaction(|tx| {
            tx.execute_sql("DROP TABLE sp_t;", &params! {})?;
            tx.execute_sql("CREATE TABLE sp_t (k TEXT PRIMARY KEY);", &params! {})?;
            tx.execute_sql("INSERT INTO sp_t VALUES ('fresh1');", &params! {})?;
            Ok(())
        })?;
        db.execute_sql("INSERT INTO sp_t VALUES ('fresh2');", &params! {})?;
        let fresh_rows: Vec<(i64, String)> = db
            .query_sql("SELECT rowid, k FROM sp_t ORDER BY rowid", &params! {})?
            .iter()
            .map(|r| {
                (
                    r.get::<i64>("rowid").unwrap(),
                    r.get::<String>("k").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            fresh_rows,
            vec![(1, "fresh1".to_owned()), (2, "fresh2".to_owned())]
        );

        // Bug 2: JOIN m ON m.rowid = hits.rowid (with hidden-rowid table on the RIGHT side!)
        db.execute_sql_batch(
            "
            CREATE TABLE msgs (id TEXT PRIMARY KEY, body TEXT);
            INSERT INTO msgs VALUES ('msg1', 'hello world'), ('msg2', 'other text');
            CREATE VIRTUAL TABLE msgs_fts USING fts5(body, content='msgs', content_rowid='rowid', tokenize='trigram');
            INSERT INTO msgs_fts (rowid, body) SELECT rowid, body FROM msgs;
            ",
        )?;
        let cte_join = db.query_sql(
            "WITH hits(rowid) AS (SELECT 1)
             SELECT hits.rowid, m.id FROM hits JOIN msgs m ON m.rowid = hits.rowid",
            &params! {},
        )?;
        assert_eq!(cte_join.len(), 1);
        assert_eq!(cte_join.first().unwrap().get::<i64>("rowid")?, 1);
        assert_eq!(cte_join.first().unwrap().get::<String>("id")?, "msg1");

        // CROSS JOIN with ON (FTS5 external-content pattern)
        let fts_join = db.query_sql(
            "WITH fts_hits AS MATERIALIZED (
               SELECT rowid FROM msgs_fts WHERE msgs_fts MATCH 'hello'
             )
             SELECT fts_hits.rowid, msgs.id
             FROM fts_hits
             CROSS JOIN msgs ON msgs.rowid = fts_hits.rowid",
            &params! {},
        )?;
        assert_eq!(fts_join.len(), 1);
        assert_eq!(fts_join.first().unwrap().get::<String>("id")?, "msg1");
    }

    // --- Issue #34: JOIN ON / ORDER BY / OFFSET subqueries, LEFT JOIN without ON, pragma_data_version ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE t (id TEXT PRIMARY KEY, grp TEXT, ord INTEGER);
            INSERT INTO t VALUES ('a', 'g1', 1), ('b', 'g1', 2), ('c', 'g2', 5);
            ",
        )?;

        // 1a. Correlated scalar subquery inside JOIN ... ON
        let tail_rows: Vec<(String, Option<String>)> = db
            .query_sql(
                "SELECT l.id, r.id AS tail_id
                 FROM t l
                 LEFT JOIN t r ON r.id = (
                   SELECT id FROM t WHERE grp = l.grp ORDER BY ord DESC LIMIT 1
                 )
                 ORDER BY l.id ASC",
                &params! {},
            )?
            .iter()
            .map(|r| {
                (
                    r.get::<String>("id").unwrap(),
                    r.get::<Option<String>>("tail_id").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            tail_rows,
            vec![
                ("a".to_owned(), Some("b".to_owned())),
                ("b".to_owned(), Some("b".to_owned())),
                ("c".to_owned(), Some("c".to_owned())),
            ]
        );

        // 1b. Correlated scalar subquery inside ORDER BY
        let ordered_ids: Vec<String> = db
            .query_sql(
                "SELECT id FROM t ORDER BY (SELECT ord FROM t x WHERE x.id = t.id) DESC",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<String>("id").unwrap())
            .collect();
        assert_eq!(ordered_ids, vec!["c", "b", "a"]);

        // 2. Scalar subquery in OFFSET (...) and LIMIT (...)
        let off_val = db
            .query_sql(
                "SELECT ord FROM t ORDER BY ord DESC LIMIT 1 OFFSET (SELECT 1)",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("ord")?;
        assert_eq!(off_val, 2);

        let lim_off_val = db
            .query_sql(
                "WITH cfg AS (SELECT 1 AS lim, 1 AS off)
                 SELECT ord FROM t ORDER BY ord ASC LIMIT (SELECT lim FROM cfg) OFFSET (SELECT off FROM cfg)",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("ord")?;
        assert_eq!(lim_off_val, 2);

        // 3. LEFT JOIN without ON clause (empty & non-empty RHS)
        let lj_empty = db.query_sql(
            "WITH a AS (SELECT 1 AS x), b AS (SELECT 2 AS y WHERE 0)
             SELECT a.x, b.y FROM a LEFT JOIN b",
            &params! {},
        )?;
        assert_eq!(lj_empty.len(), 1);
        assert_eq!(lj_empty.first().unwrap().get::<i64>("x")?, 1);
        assert_eq!(lj_empty.first().unwrap().get::<Option<i64>>("y")?, None);

        let lj_nonempty = db.query_sql(
            "WITH a AS (SELECT 1 AS x), b AS (SELECT 2 AS y)
             SELECT a.x, b.y FROM a LEFT JOIN b",
            &params! {},
        )?;
        assert_eq!(lj_nonempty.len(), 1);
        assert_eq!(lj_nonempty.first().unwrap().get::<i64>("x")?, 1);
        assert_eq!(lj_nonempty.first().unwrap().get::<i64>("y")?, 2);

        // 4. pragma_data_version TVF (and PRAGMA data_version) increments on writes
        let dv1 = db
            .query_sql("SELECT data_version FROM pragma_data_version", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("data_version")?;
        assert!(dv1 >= 1, "expected data_version >= 1, got {dv1}");
        db.execute_sql("INSERT INTO t VALUES ('d', 'g2', 6);", &params! {})?;
        let dv2 = db
            .query_sql("SELECT data_version FROM pragma_data_version", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("data_version")?;
        assert!(
            dv2 > dv1,
            "expected data_version to advance: {dv1} -> {dv2}"
        );
        let dv_pragma = db
            .query_sql("PRAGMA data_version", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("data_version")?;
        assert_eq!(dv_pragma, dv2);
    }

    // --- Issue #35: ON CONFLICT DO UPDATE ... WHERE <guard> ---
    {
        let db = Arc::new(Database::in_memory()?);
        db.execute_sql_batch(
            "
            CREATE TABLE items (
              id TEXT PRIMARY KEY,
              provider_turn_id TEXT,
              status TEXT,
              payload TEXT
            );
            CREATE TABLE upd_log (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id TEXT);
            CREATE TRIGGER items_au AFTER UPDATE ON items BEGIN
              INSERT INTO upd_log (item_id) VALUES (NEW.id);
            END;
            INSERT INTO items VALUES ('i1', NULL, 'running', 'old');
            ",
        )?;

        // Guard MUST fail: existing provider_turn_id (NULL) IS NOT excluded.provider_turn_id ('pt1')
        let mut tx = db.begin_transaction_owned()?;
        let r1 = tx.execute_sql(
            "INSERT INTO items (id, provider_turn_id, status, payload)
             VALUES ('i1', 'pt1', 'running', 'new')
             ON CONFLICT(id) DO UPDATE SET
               status = excluded.status,
               payload = excluded.payload
             WHERE provider_turn_id IS excluded.provider_turn_id",
            &params! {},
        )?;
        assert_eq!(r1.affected(), 0);
        assert_eq!(
            tx.query_sql("SELECT changes() AS c", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            0
        );
        // Existing row untouched and AFTER UPDATE trigger did NOT fire
        let unchanged = tx.query_sql(
            "SELECT provider_turn_id, payload FROM items WHERE id = 'i1'",
            &params! {},
        )?;
        assert_eq!(
            unchanged
                .first()
                .unwrap()
                .get::<Option<String>>("provider_turn_id")?,
            None
        );
        assert_eq!(unchanged.first().unwrap().get::<String>("payload")?, "old");
        assert_eq!(
            tx.query_sql("SELECT COUNT(*) AS c FROM upd_log", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            0
        );

        // ProjectionStore fallback using WHERE changes() = 0
        let r2 = tx.execute_sql(
            "INSERT INTO items (id, provider_turn_id, status, payload)
             SELECT 'i1', 'pt1', 'running', 'new' WHERE changes() = 0
             ON CONFLICT(id) DO UPDATE SET
               provider_turn_id = excluded.provider_turn_id,
               status = excluded.status,
               payload = excluded.payload",
            &params! {},
        )?;
        assert_eq!(r2.affected(), 1);
        assert_eq!(
            tx.query_sql("SELECT changes() AS c", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            1
        );

        // Fast-path guard now SUCCEEDS because provider_turn_id ('pt1') IS 'pt1'
        let r3 = tx.query_sql(
            "INSERT INTO items (id, provider_turn_id, status, payload)
             VALUES ('i1', 'pt1', 'done', 'v2')
             ON CONFLICT(id) DO UPDATE SET
               status = excluded.status,
               payload = excluded.payload
             WHERE items.provider_turn_id IS excluded.provider_turn_id
             RETURNING id, status, payload",
            &params! {},
        )?;
        assert_eq!(r3.len(), 1);
        assert_eq!(r3.first().unwrap().get::<String>("status")?, "done");
        assert_eq!(r3.first().unwrap().get::<String>("payload")?, "v2");
        assert_eq!(
            tx.query_sql("SELECT changes() AS c", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            1
        );

        // Guard returning false with RETURNING returns 0 rows
        let r4 = tx.query_sql(
            "INSERT INTO items (id, provider_turn_id, status, payload)
             VALUES ('i1', 'pt2', 'bad', 'nope')
             ON CONFLICT(id) DO UPDATE SET
               status = excluded.status
             WHERE provider_turn_id IS excluded.provider_turn_id
             RETURNING id",
            &params! {},
        )?;
        assert!(r4.is_empty());
        assert_eq!(
            tx.query_sql("SELECT changes() AS c", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            0
        );
        tx.commit()?;

        // Final check: 2 real updates fired the trigger (r2 + r3)
        assert_eq!(
            db.query_sql("SELECT COUNT(*) AS c FROM upd_log", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("c")?,
            2
        );
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issues_36_37_38_39_halloween_partial_bool_idx_probe_join_and_sqlite_parity()
-> Result<(), Box<dyn std::error::Error>> {
    // --- Issue #36: UPDATE / DELETE Halloween problem ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE outbox (
              effect_id TEXT PRIMARY KEY,
              thread_id TEXT NOT NULL,
              status TEXT NOT NULL,
              ord INTEGER NOT NULL
            );
            INSERT INTO outbox VALUES ('a1', 't1', 'pending', 1), ('b1', 't2', 'pending', 2);
            ",
        )?;

        let claim_sql = "
            UPDATE outbox SET status = 'running'
            WHERE effect_id = COALESCE((
              SELECT c.effect_id FROM outbox AS c
              WHERE c.status = 'pending'
              ORDER BY c.ord ASC LIMIT 1
            ), NULL)
            RETURNING effect_id, thread_id
        ";
        let claimed1 = db.query_sql(claim_sql, &params! {})?;
        assert_eq!(claimed1.len(), 1);
        assert_eq!(claimed1.first().unwrap().get::<String>("effect_id")?, "a1");

        let after1: Vec<(String, String)> = db
            .query_sql(
                "SELECT effect_id, status FROM outbox ORDER BY ord",
                &params! {},
            )?
            .iter()
            .map(|r| {
                (
                    r.get::<String>("effect_id").unwrap(),
                    r.get::<String>("status").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            after1,
            vec![
                ("a1".to_owned(), "running".to_owned()),
                ("b1".to_owned(), "pending".to_owned()),
            ]
        );

        let claimed2 = db.query_sql(claim_sql, &params! {})?;
        assert_eq!(claimed2.len(), 1);
        assert_eq!(claimed2.first().unwrap().get::<String>("effect_id")?, "b1");

        // Self-referencing DELETE with scalar LIMIT 1 subquery deletes only 1 row
        let del1 = db.query_sql(
            "DELETE FROM outbox
             WHERE effect_id = (SELECT effect_id FROM outbox ORDER BY ord ASC LIMIT 1)
             RETURNING effect_id",
            &params! {},
        )?;
        assert_eq!(del1.len(), 1);
        assert_eq!(del1.first().unwrap().get::<String>("effect_id")?, "a1");
    }

    // --- Issue #37: JOIN partial index bug & boolean expression index = 0 / = 1 bug ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE parents (provider_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL);
            CREATE TABLE runs (run_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, flag INTEGER, completed_at TEXT);
            CREATE INDEX runs_partial_idx ON runs (thread_id) WHERE flag IS NOT NULL;
            CREATE INDEX runs_open_idx ON runs (thread_id, (completed_at IS NULL));
            INSERT INTO parents VALUES ('p1', 't1');
            INSERT INTO runs VALUES ('r1', 't1', NULL, NULL), ('r2', 't1', NULL, '2026-01-01');
            ",
        )?;

        // Bug 1: JOIN must NOT use runs_partial_idx when flag IS NOT NULL is not implied
        let j1 = db.query_sql(
            "SELECT r.run_id, p.thread_id
             FROM parents p
             JOIN runs r ON r.run_id = 'r1' AND r.thread_id = p.thread_id
             WHERE p.provider_id = 'p1'
             LIMIT 1",
            &params! {},
        )?;
        assert_eq!(j1.len(), 1);
        assert_eq!(j1.first().unwrap().get::<String>("run_id")?, "r1");
        let plan1 = db
            .query_sql(
                "EXPLAIN QUERY PLAN
                 SELECT r.run_id, p.thread_id
                 FROM parents p
                 JOIN runs r ON r.run_id = 'r1' AND r.thread_id = p.thread_id
                 WHERE p.provider_id = 'p1'
                 LIMIT 1",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<String>("detail").unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !plan1.contains("runs_partial_idx"),
            "JOIN must not pick partial index: {plan1}"
        );
        assert!(
            plan1.contains("PROBE PRIMARY"),
            "expected PROBE PRIMARY for r.run_id = 'r1': {plan1}"
        );

        // Also without r.run_id = 'r1' (pure equijoin on thread_id): still never uses runs_partial_idx
        let j2: Vec<String> = db
            .query_sql(
                "SELECT r.run_id FROM parents p JOIN runs r ON r.thread_id = p.thread_id WHERE p.provider_id = 'p1' ORDER BY r.run_id",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<String>("run_id").unwrap())
            .collect();
        assert_eq!(j2, vec!["r1", "r2"]);

        // Bug 2: Boolean expression index matches = 1, = 0, IN (0, 1), and rejects = 2
        let open_rows: Vec<String> = db
            .query_sql(
                "SELECT run_id FROM runs WHERE thread_id = 't1' AND (completed_at IS NULL) = 1",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<String>("run_id").unwrap())
            .collect();
        assert_eq!(open_rows, vec!["r1"]);

        let closed_rows: Vec<String> = db
            .query_sql(
                "SELECT run_id FROM runs WHERE thread_id = 't1' AND (completed_at IS NULL) = 0",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<String>("run_id").unwrap())
            .collect();
        assert_eq!(closed_rows, vec!["r2"]);

        let impossible = db.query_sql(
            "SELECT run_id FROM runs WHERE thread_id = 't1' AND (completed_at IS NULL) = 2",
            &params! {},
        )?;
        assert!(impossible.is_empty());

        let both: Vec<String> = db
            .query_sql(
                "SELECT run_id FROM runs WHERE thread_id = 't1' AND (completed_at IS NULL) IN (0, 1) ORDER BY run_id",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<String>("run_id").unwrap())
            .collect();
        assert_eq!(both, vec!["r1", "r2"]);
    }

    // --- Issue #38: O(log N) probe join for JOIN rhs ON rhs.pk = <left-dependent subquery> ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE ev (seq INTEGER PRIMARY KEY AUTOINCREMENT, stream TEXT NOT NULL, payload TEXT NOT NULL);
            CREATE INDEX ev_stream_seq ON ev (stream, seq DESC);
            ",
        )?;
        db.transaction(|tx| {
            for i in 1..=200_i64 {
                tx.execute_sql(
                    "INSERT INTO ev (stream, payload) VALUES (?, ?)",
                    &params! { "1" => format!("s{}", i % 60), "2" => format!("p{i}") },
                )?;
            }
            Ok(())
        })?;
        let t0 = std::time::Instant::now();
        let cnt = db
            .query_sql(
                "WITH RECURSIVE heads(stream, seq) AS (
                   SELECT e.stream, e.seq FROM ev e WHERE e.seq = (SELECT MAX(seq) FROM ev)
                   UNION ALL
                   SELECT e.stream, e.seq
                   FROM heads h
                   JOIN ev e ON e.seq = (
                     SELECT MAX(e2.seq) FROM ev e2 WHERE e2.seq < h.seq
                   )
                   WHERE h.seq > 150
                 )
                 SELECT COUNT(*) AS cnt FROM heads",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("cnt")?;
        let elapsed = t0.elapsed();
        assert_eq!(cnt, 51);
        assert!(
            elapsed.as_millis() < 500,
            "expected probe join + filtered MAX to run in <500ms (even in debug), took {elapsed:?}"
        );
    }

    // --- Issue #39: JOIN USING, total_changes(), json_set/insert intermediate paths, parser depth, SAVEPOINT/ROLLBACK AUTOINCREMENT ---
    {
        let db = Arc::new(Database::in_memory()?);

        // 1. JOIN ... USING (...)
        db.execute_sql_batch(
            "
            CREATE TABLE t (thread_id TEXT PRIMARY KEY, extra_t TEXT);
            CREATE TABLE s (thread_id TEXT PRIMARY KEY, extra_s TEXT);
            INSERT INTO t VALUES ('t1', 'a'), ('t2', 'b');
            INSERT INTO s VALUES ('t1', 'x');
            ",
        )?;
        let u_inner = db.query_sql(
            "SELECT t.thread_id, extra_s FROM t JOIN s USING (thread_id)",
            &params! {},
        )?;
        assert_eq!(u_inner.len(), 1);
        assert_eq!(u_inner.first().unwrap().get::<String>("thread_id")?, "t1");
        assert_eq!(u_inner.first().unwrap().get::<String>("extra_s")?, "x");

        let u_star = db.query_sql(
            "SELECT * FROM t LEFT JOIN s USING (thread_id) ORDER BY t.thread_id",
            &params! {},
        )?;
        assert_eq!(u_star.columns(), &["thread_id", "extra_t", "extra_s"]);
        assert_eq!(u_star.len(), 2);
        assert_eq!(
            u_star.get(1).unwrap().get::<Option<String>>("extra_s")?,
            None
        );

        // 2. total_changes() standalone AND alongside pragma_data_version
        let tc0 = db
            .query_sql(
                "SELECT data_version AS dv, total_changes() AS writes FROM pragma_data_version",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("writes")?;
        assert_eq!(tc0, 3); // 2 inserts into t + 1 into s
        db.execute_sql(
            "UPDATE t SET extra_t = 'z' WHERE thread_id = 't1'",
            &params! {},
        )?;
        let tc1 = db
            .query_sql(
                "SELECT data_version AS dv, total_changes() AS writes FROM pragma_data_version",
                &params! {},
            )?
            .first()
            .unwrap()
            .get::<i64>("writes")?;
        assert_eq!(tc1, 4);
        assert_eq!(
            db.query_sql("SELECT total_changes() AS tc", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("tc")?,
            4
        );

        // 3. json_set() and json_insert() create missing intermediate paths; json_replace() does not
        let jrow = db.query_sql(
            "SELECT json_set('{\"id\":\"x\"}', '$.a.b.c', 'new') AS s,
                    json_insert('{\"id\":\"x\"}', '$.a.b.c', 'new') AS i,
                    json_replace('{\"id\":\"x\"}', '$.a.b.c', 'new') AS r,
                    json_set('{\"a\":1}', '$.a.b', 'new') AS over_scalar,
                    json_set('{\"a\":{}}', '$.a.b[0]', 1) AS arr0,
                    json_set('{\"id\":\"x\"}', '$.a.b[5]', 1) AS arr5",
            &params! {},
        )?;
        let r0 = jrow.first().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&r0.get::<String>("s")?)?,
            serde_json::json!({"id": "x", "a": {"b": {"c": "new"}}})
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&r0.get::<String>("i")?)?,
            serde_json::json!({"id": "x", "a": {"b": {"c": "new"}}})
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&r0.get::<String>("r")?)?,
            serde_json::json!({"id": "x"})
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&r0.get::<String>("over_scalar")?)?,
            serde_json::json!({"a": 1})
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&r0.get::<String>("arr0")?)?,
            serde_json::json!({"a": {"b": [1]}})
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&r0.get::<String>("arr5")?)?,
            serde_json::json!({"id": "x"})
        );

        // 4. Parser nesting depth >= 35 (nested replace() calls)
        let mut expr = String::from("'abcdef'");
        for ch in 'a'..='z' {
            let up = ch.to_ascii_uppercase();
            expr = format!("replace({expr}, '{ch}', '{up}')");
        }
        let deep_res = db
            .query_sql(&format!("SELECT {expr} AS out"), &params! {})?
            .first()
            .unwrap()
            .get::<String>("out")?;
        assert_eq!(deep_res, "ABCDEF");

        // 5. SAVEPOINT / ROLLBACK restores AUTOINCREMENT sequence in SQLite mode
        db.execute_sql(
            "CREATE TABLE ev_rb (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL)",
            &params! {},
        )?;
        let mut tx = db.begin_transaction_owned()?;
        tx.execute_sql("INSERT INTO ev_rb (id) VALUES ('a')", &params! {})?;
        tx.savepoint("sp1")?;
        tx.execute_sql("INSERT INTO ev_rb (id) VALUES ('b')", &params! {})?;
        tx.execute_sql("INSERT INTO ev_rb (id) VALUES ('c')", &params! {})?;
        tx.rollback_to_savepoint("sp1")?;
        tx.release_savepoint("sp1")?;
        tx.execute_sql("INSERT INTO ev_rb (id) VALUES ('d')", &params! {})?;
        tx.commit()?;
        let ev_rows: Vec<(i64, String)> = db
            .query_sql("SELECT seq, id FROM ev_rb ORDER BY seq", &params! {})?
            .iter()
            .map(|r| (r.get::<i64>("seq").unwrap(), r.get::<String>("id").unwrap()))
            .collect();
        assert_eq!(ev_rows, vec![(1, "a".to_owned()), (2, "d".to_owned())]);

        // Full ROLLBACK also restores AUTOINCREMENT sequence
        let mut tx_rb = db.begin_transaction_owned()?;
        tx_rb.execute_sql("INSERT INTO ev_rb (id) VALUES ('aborted1')", &params! {})?;
        tx_rb.execute_sql("INSERT INTO ev_rb (id) VALUES ('aborted2')", &params! {})?;
        tx_rb.rollback()?;
        db.execute_sql("INSERT INTO ev_rb (id) VALUES ('e')", &params! {})?;
        let ev_rows2: Vec<(i64, String)> = db
            .query_sql("SELECT seq, id FROM ev_rb ORDER BY seq", &params! {})?
            .iter()
            .map(|r| (r.get::<i64>("seq").unwrap(), r.get::<String>("id").unwrap()))
            .collect();
        assert_eq!(
            ev_rows2,
            vec![
                (1, "a".to_owned()),
                (2, "d".to_owned()),
                (3, "e".to_owned()),
            ]
        );
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issues_40_41_utf8_set_snapshot_dml_alias_length_fts_and_derived_in_subquery()
-> Result<(), Box<dyn std::error::Error>> {
    // --- Issue #41 Bug 1: UTF-8 non-ASCII literal in strip_kw_prefix must never panic ---
    {
        let db = Database::in_memory()?;
        let rows = db.query_sql("SELECT 'RÉSUMÉ ÇA' GLOB '*[rR]*' AS m", &params! {})?;
        assert_eq!(rows.first().unwrap().get::<i64>("m")?, 1);
        let rows2 = db.query_sql("SELECT '日本語テスト' AS s", &params! {})?;
        assert_eq!(rows2.first().unwrap().get::<String>("s")?, "日本語テスト");
    }

    // --- Issue #41 Bug 2: UPDATE SET and ON CONFLICT DO UPDATE SET evaluate against pre-UPDATE row ---
    {
        let db = Database::in_memory()?;
        db.execute_sql(
            "CREATE TABLE t (id TEXT PRIMARY KEY, a INT, b INT)",
            &params! {},
        )?;
        db.execute_sql("INSERT INTO t VALUES ('1', 10, 20)", &params! {})?;
        let r = db.query_sql(
            "UPDATE t SET a = 99, b = a WHERE id = '1' RETURNING a, b",
            &params! {},
        )?;
        assert_eq!(r.first().unwrap().get::<i64>("a")?, 99);
        assert_eq!(r.first().unwrap().get::<i64>("b")?, 10);

        // Classic column swap: SET a = b, b = a
        let swapped = db.query_sql(
            "UPDATE t SET a = b, b = a WHERE id = '1' RETURNING a, b",
            &params! {},
        )?;
        assert_eq!(swapped.first().unwrap().get::<i64>("a")?, 10);
        assert_eq!(swapped.first().unwrap().get::<i64>("b")?, 99);

        // ON CONFLICT DO UPDATE evaluates all RHS against pre-UPDATE row
        db.execute_sql(
            "CREATE TABLE u (id TEXT PRIMARY KEY, proj TEXT, tid TEXT)",
            &params! {},
        )?;
        db.execute_sql("INSERT INTO u VALUES ('1', 'p1', 'th1')", &params! {})?;
        let upserted = db.query_sql(
            "INSERT INTO u VALUES ('1', 'p2', NULL)
             ON CONFLICT (id) DO UPDATE SET
               proj = excluded.proj,
               tid = CASE WHEN excluded.proj != u.proj THEN excluded.tid ELSE COALESCE(excluded.tid, u.tid) END
             RETURNING proj, tid",
            &params! {},
        )?;
        assert_eq!(upserted.first().unwrap().get::<String>("proj")?, "p2");
        assert_eq!(
            upserted.first().unwrap().get::<Option<String>>("tid")?,
            None
        );
    }

    // --- Issue #41 Bug 3: UPDATE tbl AS alias / DELETE FROM tbl AS alias correlated subqueries ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE n (node_id TEXT PRIMARY KEY, status TEXT);
            CREATE TABLE i (id TEXT PRIMARY KEY, node_id TEXT);
            INSERT INTO n VALUES ('n1', 'old');
            INSERT INTO i VALUES ('i1', 'n1');
            ",
        )?;
        let upd = db.query_sql(
            "UPDATE n AS item SET status = 'new'
             WHERE item.node_id = 'n1' AND EXISTS (SELECT 1 FROM i WHERE i.node_id = item.node_id)
             RETURNING item.node_id, item.status",
            &params! {},
        )?;
        assert_eq!(upd.len(), 1);
        assert_eq!(upd.first().unwrap().get::<String>("node_id")?, "n1");
        assert_eq!(upd.first().unwrap().get::<String>("status")?, "new");

        let del = db.query_sql(
            "DELETE FROM n AS node
             WHERE node.node_id IN ('n1') AND EXISTS (SELECT 1 FROM i WHERE i.node_id = node.node_id)
             RETURNING 1 AS ok",
            &params! {},
        )?;
        assert_eq!(del.len(), 1);
        assert_eq!(del.first().unwrap().get::<i64>("ok")?, 1);
        assert!(db.query_sql("SELECT * FROM n", &params! {})?.is_empty());
    }

    // --- Issue #40 Bug 1: length(TEXT) counts Unicode chars, length(BLOB) & octet_length count bytes ---
    {
        let db = Database::in_memory()?;
        let r = db.query_sql(
            "SELECT length($1) AS char_len, length(CAST($2 AS BLOB)) AS byte_len, octet_length($3) AS octets",
            &params! { "1" => "RÉSUMÉ", "2" => "RÉSUMÉ", "3" => "RÉSUMÉ" },
        )?;
        let row = r.first().unwrap();
        assert_eq!(row.get::<i64>("char_len")?, 6);
        assert_eq!(row.get::<i64>("byte_len")?, 8);
        assert_eq!(row.get::<i64>("octets")?, 8);
    }

    // --- Issue #40 Bug 2: FTS5 MATCH without LIMIT does not truncate at 10,000 rows ---
    {
        let db = std::sync::Arc::new(Database::in_memory()?);
        db.execute_sql(
            "CREATE VIRTUAL TABLE cjk USING fts5(text, content='', contentless_delete=1)",
            &params! {},
        )?;
        let mut tx = db.begin_transaction_owned()?;
        for k in 1..=12_000_i64 {
            let text = if k == 1 { "deploy 部署" } else { "部署" };
            tx.execute_sql(
                "INSERT INTO cjk (rowid, text) VALUES (?, ?)",
                &params! { "1" => k, "2" => text },
            )?;
        }
        tx.commit()?;

        let hits = db.query_sql(
            "SELECT rowid FROM cjk WHERE cjk MATCH '\"部署\"' ORDER BY rowid DESC",
            &params! {},
        )?;
        assert_eq!(hits.len(), 12_000);
        assert_eq!(hits.first().unwrap().get::<i64>("rowid")?, 12_000);
        assert_eq!(hits.iter().last().unwrap().get::<i64>("rowid")?, 1);

        let top5 = db.query_sql(
            "SELECT rowid FROM cjk WHERE cjk MATCH '\"部署\"' ORDER BY rowid DESC LIMIT 5",
            &params! {},
        )?;
        let top5_ids: Vec<i64> = top5
            .iter()
            .map(|r| r.get::<i64>("rowid").unwrap())
            .collect();
        assert_eq!(top5_ids, vec![12_000, 11_999, 11_998, 11_997, 11_996]);
    }

    // --- Issue #40 Bug 3: Correlated subquery inside COALESCE(...) NOT IN (...) on derived-table JOIN ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE sub (thread_id TEXT, child_thread_id TEXT);
            CREATE TABLE t (thread_id TEXT PRIMARY KEY);
            CREATE TABLE nodes (node_id TEXT PRIMARY KEY, thread_id TEXT);
            INSERT INTO sub VALUES ('p1', 'c1');
            INSERT INTO t VALUES ('c1');
            INSERT INTO nodes VALUES ('n1', 'c1');
            ",
        )?;
        let rows = db.query_sql(
            "SELECT t.thread_id
             FROM (SELECT DISTINCT child_thread_id FROM sub WHERE thread_id = 'p1') AS child
             CROSS JOIN t ON t.thread_id = child.child_thread_id
             WHERE COALESCE((SELECT nodes.node_id FROM nodes WHERE nodes.thread_id = t.thread_id LIMIT 1), '') NOT IN ('x')",
            &params! {},
        )?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.first().unwrap().get::<String>("thread_id")?, "c1");
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issues_42_43_fts5_near_proximity_and_cte_probe_join() -> Result<(), Box<dyn std::error::Error>> {
    // --- Issue #42: SQLite FTS5 NEAR(phrase1 phrase2 ..., N) proximity syntax ---
    {
        let db = Database::in_memory()?;
        db.execute_sql(
            "CREATE VIRTUAL TABLE fts USING fts5(text, content='', contentless_delete=1, tokenize='trigram')",
            &params! {},
        )?;
        db.execute_sql(
            "INSERT INTO fts (rowid, text) VALUES (1, ?)",
            &params! { "1" => "run** *************the** *************app" },
        )?;
        db.execute_sql(
            "INSERT INTO fts (rowid, text) VALUES (2, ?)",
            &params! { "1" => "hello world foo" },
        )?;

        let q = |m: &str| -> Result<Vec<i64>, Box<dyn std::error::Error>> {
            Ok(db
                .query_sql(
                    "SELECT rowid FROM fts WHERE fts MATCH ? ORDER BY rowid",
                    &params! { "1" => m },
                )?
                .iter()
                .map(|r| r.get::<i64>("rowid").unwrap())
                .collect())
        };
        assert_eq!(q(r#""run" "the" "app""#)?, vec![1]);
        assert_eq!(q(r#"NEAR("run" "the" "app", 51)"#)?, vec![1]);
        assert_eq!(q(r#"NEAR("run" "the" "app", 37)"#)?, vec![1]);
        assert_eq!(q(r#"NEAR("run" "the" "app", 36)"#)?, Vec::<i64>::new());
        // Order-independent NEAR
        assert_eq!(q(r#"NEAR("app" "run", 37)"#)?, vec![1]);
        assert_eq!(q(r#"NEAR("app" "run", 36)"#)?, Vec::<i64>::new());
        assert_eq!(q(r#"NEAR("run" "the", 18)"#)?, vec![1]);
        assert_eq!(q(r#"NEAR("run" "the", 17)"#)?, Vec::<i64>::new());
        // Multi-trigram phrase boundary: "hello" [0,3) .. "foo" [12,13) => 9 intervening trigrams
        assert_eq!(q(r#"NEAR("hello" "foo", 9)"#)?, vec![2]);
        assert_eq!(q(r#"NEAR("hello" "foo", 8)"#)?, Vec::<i64>::new());
        // Default distance N = 10 when omitted
        assert_eq!(q(r#"NEAR("hello" "foo")"#)?, vec![2]);
        assert_eq!(q(r#"NEAR("run" "the")"#)?, Vec::<i64>::new());

        // Word-tokenized (unicode61) NEAR with multi-word phrases & default distance
        db.execute_sql(
            "CREATE VIRTUAL TABLE docs USING fts5(body, tokenize='unicode61')",
            &params! {},
        )?;
        db.execute_sql(
            "INSERT INTO docs (rowid, body) VALUES (1, 'alpha one two three beta'), (2, 'near the river')",
            &params! {},
        )?;
        let qd = |m: &str| -> Result<Vec<i64>, Box<dyn std::error::Error>> {
            Ok(db
                .query_sql(
                    "SELECT rowid FROM docs WHERE docs MATCH ? ORDER BY rowid",
                    &params! { "1" => m },
                )?
                .iter()
                .map(|r| r.get::<i64>("rowid").unwrap())
                .collect())
        };
        assert_eq!(qd(r#"NEAR("alpha" "beta", 3)"#)?, vec![1]);
        assert_eq!(qd(r#"NEAR("alpha" "beta", 2)"#)?, Vec::<i64>::new());
        assert_eq!(qd(r#"NEAR("alpha" "beta")"#)?, vec![1]);
        assert_eq!(qd(r#"NEAR("alpha one" "three beta", 1)"#)?, vec![1]);
        assert_eq!(
            qd(r#"NEAR("alpha one" "three beta", 0)"#)?,
            Vec::<i64>::new()
        );
        // Lowercase "near" stays a literal word search
        assert_eq!(qd("near")?, vec![2]);
    }

    // --- Issue #43: O(L + R) hash-probe join on CTE/derived RHS + unused CTE pruning ---
    {
        let db = std::sync::Arc::new(Database::in_memory()?);
        db.execute_sql_batch(
            "
            CREATE TABLE items (turn_item_id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, ordinal INT, type TEXT);
            CREATE INDEX items_run_ord ON items (run_id, ordinal);
            CREATE TABLE runs (run_id TEXT PRIMARY KEY, thread_id TEXT, ordinal INT);
            ",
        )?;
        let mut tx = db.begin_transaction_owned()?;
        for r in 1..=20_i64 {
            tx.execute_sql(
                "INSERT INTO runs VALUES (?, ?, ?)",
                &params! { "1" => format!("r{r}"), "2" => "t1", "3" => r },
            )?;
        }
        for i in 1..=900_i64 {
            let run_id = format!("r{}", ((i - 1) % 20) + 1);
            let kind = if i <= 20 { "user_message" } else { "tool_call" };
            tx.execute_sql(
                "INSERT INTO items VALUES (?, ?, ?, ?, ?)",
                &params! {
                    "1" => format!("i{i}"),
                    "2" => "t1",
                    "3" => run_id,
                    "4" => i,
                    "5" => kind,
                },
            )?;
        }
        tx.commit()?;

        let t0 = std::time::Instant::now();
        let rows = db.query_sql(
            "WITH eligible AS (
               SELECT item.rowid AS item_rowid, item.ordinal, item.type
               FROM items AS item
               WHERE item.thread_id = 't1'
             )
             SELECT start.ordinal
             FROM runs AS recent_run
             CROSS JOIN eligible AS start ON start.item_rowid = (
               SELECT first_input.rowid FROM items AS first_input
               WHERE first_input.run_id = recent_run.run_id AND first_input.type = 'user_message'
               ORDER BY first_input.ordinal LIMIT 1
             )
             WHERE recent_run.thread_id = 't1'
             ORDER BY recent_run.ordinal DESC LIMIT 10",
            &params! {},
        )?;
        let elapsed = t0.elapsed();
        let ords: Vec<i64> = rows
            .iter()
            .map(|r| r.get::<i64>("ordinal").unwrap())
            .collect();
        assert_eq!(ords, vec![20, 19, 18, 17, 16, 15, 14, 13, 12, 11]);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "20 runs x 900 items CTE probe join took too long: {elapsed:?}"
        );

        // LEFT JOIN to CTE with correlated subquery preserves unmatched left rows as NULL
        db.execute_sql("INSERT INTO runs VALUES ('r_empty', 't1', 21)", &params! {})?;
        let left_rows = db.query_sql(
            "WITH eligible AS (
               SELECT item.rowid AS item_rowid, item.ordinal
               FROM items AS item
               WHERE item.thread_id = 't1'
             )
             SELECT recent_run.run_id, start.ordinal
             FROM runs AS recent_run
             LEFT JOIN eligible AS start ON start.item_rowid = (
               SELECT first_input.rowid FROM items AS first_input
               WHERE first_input.run_id = recent_run.run_id AND first_input.type = 'user_message'
               ORDER BY first_input.ordinal LIMIT 1
             )
             WHERE recent_run.run_id IN ('r20', 'r_empty')
             ORDER BY recent_run.ordinal DESC",
            &params! {},
        )?;
        assert_eq!(left_rows.len(), 2);
        let lr0 = left_rows.first().unwrap();
        assert_eq!(lr0.get::<String>("run_id")?, "r_empty");
        assert_eq!(lr0.get::<Option<i64>>("ordinal")?, None);

        // Unused CTE pruning: unreferenced runaway recursive CTE is skipped cleanly
        let pruned = db.query_sql(
            "WITH RECURSIVE
               unused_cte(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM unused_cte WHERE n < 200000),
               used_a(v) AS (SELECT 40),
               used_b(v) AS (SELECT v + 2 FROM used_a)
             SELECT v FROM used_b",
            &params! {},
        )?;
        assert_eq!(pruned.first().unwrap().get::<i64>("v")?, 42);
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_44_correlated_derived_exists_and_min_max_avg_windows()
-> Result<(), Box<dyn std::error::Error>> {
    // --- Issue #44 Bug 1: Correlated EXISTS over a derived table ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE counts (thread_id TEXT, run_key TEXT, item_count INT, PRIMARY KEY (thread_id, run_key)) WITHOUT ROWID;
            CREATE TABLE items (id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, ordinal INT);
            INSERT INTO counts VALUES ('t1', 'r1', 20), ('t1', 'r2', 5);
            INSERT INTO items VALUES ('i1', 't1', 'r1', 1), ('i2', 't1', 'r2', -1);
            ",
        )?;

        let rows = db.query_sql(
            "SELECT counts.run_key AS run_id
             FROM counts
             WHERE counts.thread_id = 't1'
               AND EXISTS (
                 SELECT 1
                 FROM (SELECT run_id, ordinal FROM items WHERE thread_id = 't1') AS item
                 WHERE item.run_id = counts.run_key AND item.ordinal >= 0
               )
             ORDER BY counts.run_key",
            &params! {},
        )?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.first().unwrap().get::<String>("run_id")?, "r1");

        // Also verify NOT EXISTS and correlated scalar subquery over derived table
        let not_ex = db.query_sql(
            "SELECT counts.run_key AS run_id,
                    (SELECT MAX(item.ordinal)
                     FROM (SELECT run_id, ordinal FROM items WHERE thread_id = 't1') AS item
                     WHERE item.run_id = counts.run_key) AS max_ord
             FROM counts
             WHERE counts.thread_id = 't1'
               AND NOT EXISTS (
                 SELECT 1
                 FROM (SELECT run_id, ordinal FROM items WHERE thread_id = 't1') AS item
                 WHERE item.run_id = counts.run_key AND item.ordinal >= 0
               )",
            &params! {},
        )?;
        assert_eq!(not_ex.len(), 1);
        assert_eq!(not_ex.first().unwrap().get::<String>("run_id")?, "r2");
        assert_eq!(not_ex.first().unwrap().get::<i64>("max_ord")?, -1);
    }

    // --- Issue #44 Feature 2: MIN, MAX, and AVG window functions ---
    {
        let db = Database::in_memory()?;
        db.execute_sql_batch(
            "
            CREATE TABLE t (id TEXT PRIMARY KEY, run_id TEXT, ord INT, val INT);
            INSERT INTO t VALUES
              ('1', 'r1', 10, 10),
              ('2', 'r1', 20, NULL),
              ('3', 'r1', 30, 30),
              ('4', 'r2', 10, 5),
              ('5', 'r2', 10, 15);
            ",
        )?;

        // Running MAX(CASE WHEN ...) OVER (PARTITION BY run_id ORDER BY ord)
        let segs: Vec<(String, i64)> = db
            .query_sql(
                "SELECT id,
                        MAX(CASE WHEN ord = 10 THEN ord ELSE 0 END) OVER (PARTITION BY run_id ORDER BY ord) AS seg
                 FROM t
                 WHERE run_id = 'r1'
                 ORDER BY ord",
                &params! {},
            )?
            .iter()
            .map(|r| (r.get::<String>("id").unwrap(), r.get::<i64>("seg").unwrap()))
            .collect();
        assert_eq!(
            segs,
            vec![
                ("1".to_owned(), 10),
                ("2".to_owned(), 10),
                ("3".to_owned(), 10),
            ]
        );

        // MIN, MAX, AVG across partition-wide, running ORDER BY (with peer ties), and ROWS frames
        let win = db.query_sql(
            "SELECT id,
                    MIN(val) OVER (PARTITION BY run_id) AS part_min,
                    MAX(val) OVER (PARTITION BY run_id) AS part_max,
                    AVG(val) OVER (PARTITION BY run_id) AS part_avg,
                    MIN(val) OVER (PARTITION BY run_id ORDER BY ord) AS run_min,
                    MAX(val) OVER (PARTITION BY run_id ORDER BY ord) AS run_max,
                    AVG(val) OVER (PARTITION BY run_id ORDER BY ord) AS run_avg,
                    MAX(val) OVER (PARTITION BY run_id ORDER BY ord ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) AS slide_max,
                    MIN(val) OVER (PARTITION BY run_id ORDER BY ord ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) AS suf_min
             FROM t
             ORDER BY run_id, ord, id",
            &params! {},
        )?;
        assert_eq!(win.len(), 5);
        let r1_1 = &win.iter().collect::<Vec<_>>()[0];
        assert_eq!(r1_1.get::<String>("id")?, "1");
        assert_eq!(r1_1.get::<i64>("part_min")?, 10);
        assert_eq!(r1_1.get::<i64>("part_max")?, 30);
        assert!((r1_1.get::<f64>("part_avg")? - 20.0).abs() < 1e-9);
        assert_eq!(r1_1.get::<i64>("run_min")?, 10);
        assert_eq!(r1_1.get::<i64>("run_max")?, 10);
        assert!((r1_1.get::<f64>("run_avg")? - 10.0).abs() < 1e-9);
        assert_eq!(r1_1.get::<i64>("slide_max")?, 10);
        assert_eq!(r1_1.get::<i64>("suf_min")?, 10);

        let r1_2 = &win.iter().collect::<Vec<_>>()[1];
        assert_eq!(r1_2.get::<String>("id")?, "2");
        assert_eq!(r1_2.get::<i64>("run_max")?, 10);
        assert!((r1_2.get::<f64>("run_avg")? - 10.0).abs() < 1e-9);
        assert_eq!(r1_2.get::<i64>("slide_max")?, 10);
        assert_eq!(r1_2.get::<i64>("suf_min")?, 30);

        let r1_3 = &win.iter().collect::<Vec<_>>()[2];
        assert_eq!(r1_3.get::<String>("id")?, "3");
        assert_eq!(r1_3.get::<i64>("run_max")?, 30);
        assert!((r1_3.get::<f64>("run_avg")? - 20.0).abs() < 1e-9);
        assert_eq!(r1_3.get::<i64>("slide_max")?, 30);
        assert_eq!(r1_3.get::<i64>("suf_min")?, 30);

        // Peer-tie check for r2 (both rows have ord = 10 -> default RANGE includes both peers)
        let r2_4 = &win.iter().collect::<Vec<_>>()[3];
        assert_eq!(r2_4.get::<String>("id")?, "4");
        assert_eq!(r2_4.get::<i64>("run_min")?, 5);
        assert_eq!(r2_4.get::<i64>("run_max")?, 15);
        assert!((r2_4.get::<f64>("run_avg")? - 10.0).abs() < 1e-9);
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_45_outer_expr_folding_exists_early_exit_and_reverse_stream_scan()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::in_memory()?;

    // --- Bottleneck 1: Constant-fold pure outer expressions before inner access planning ---
    db.execute_sql_batch(
        "CREATE TABLE msgs (message_id TEXT PRIMARY KEY, thread_id TEXT, payload_json TEXT);
         CREATE INDEX msgs_thread ON msgs (thread_id);
         CREATE TABLE items (turn_item_id TEXT PRIMARY KEY, thread_id TEXT, payload_json TEXT);
         CREATE INDEX items_thread ON items (thread_id);",
    )?;
    db.transaction(|tx| {
        for i in 1..=200 {
            tx.execute_sql(
                "INSERT INTO msgs VALUES (?, ?, ?)",
                &params! {
                    "1" => format!("m{i}"),
                    "2" => "t1",
                    "3" => format!(r#"{{"text":"hello {i}"}}"#)
                },
            )?;
            let payload = match i {
                // Missing key -> json_extract returns NULL (must NOT scan or match)
                199 => r#"{"other":"x"}"#.to_owned(),
                // Non-string JSON scalar against TEXT PK -> must return 0 matches, NOT TypeMismatch
                200 => r#"{"messageId":12345}"#.to_owned(),
                _ => format!(r#"{{"messageId":"m{i}"}}"#),
            };
            tx.execute_sql(
                "INSERT INTO items VALUES (?, ?, ?)",
                &params! {
                    "1" => format!("i{i}"),
                    "2" => "t1",
                    "3" => payload
                },
            )?;
        }
        Ok(())
    })?;

    let folded_rows = db.query_sql(
        "SELECT item.turn_item_id,
                CASE WHEN EXISTS (
                  SELECT 1 FROM msgs AS msg
                  WHERE msg.message_id = json_extract(item.payload_json, '$.messageId')
                    AND msg.thread_id = 't1'
                ) THEN 1 ELSE 0 END AS found
         FROM items AS item
         WHERE item.thread_id = 't1'",
        &params! {},
    )?;
    assert_eq!(folded_rows.len(), 200);
    let mut found_count = 0usize;
    for r in folded_rows.iter() {
        let id: String = r.get("turn_item_id")?;
        let found: i64 = r.get("found")?;
        if id == "i199" || id == "i200" {
            assert_eq!(found, 0, "expected 0 for {id}");
        } else {
            assert_eq!(found, 1, "expected 1 for {id}");
            found_count += 1;
        }
    }
    assert_eq!(found_count, 198);

    // Top-level constant json_extract($p, ...) also folds to PK_LOOKUP
    let eqp_const: String = db
        .query_sql(
            "EXPLAIN QUERY PLAN SELECT message_id FROM msgs WHERE message_id = json_extract(?, '$.id')",
            &params! { "1" => r#"{"id":"m42"}"# },
        )?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_const.contains("PK_LOOKUP"),
        "expected PK_LOOKUP for constant json_extract, got: {eqp_const}"
    );
    let single_msg: Vec<String> = db
        .query_sql(
            "SELECT message_id FROM msgs WHERE message_id = json_extract(?, '$.id')",
            &params! { "1" => r#"{"id":"m42"}"# },
        )?
        .iter()
        .map(|r| r.get::<String>("message_id").unwrap())
        .collect();
    assert_eq!(single_msg, vec!["m42".to_owned()]);

    // Shadowed inner JOIN alias safety: inner JOIN alias `j` must NOT be folded from outer `j`
    db.execute_sql_batch(
        "CREATE TABLE j_outer (id TEXT PRIMARY KEY, val TEXT);
         CREATE TABLE j_inner (id TEXT PRIMARY KEY, other_id TEXT);
         INSERT INTO j_outer VALUES ('o1', 'from_outer');
         INSERT INTO j_inner VALUES ('k1', 'from_inner');
         INSERT INTO msgs VALUES ('from_inner', 't_join', '{}');",
    )?;
    let shadow_found: i64 = db
        .query_sql(
            "SELECT EXISTS (
               SELECT 1 FROM msgs AS m
               JOIN j_inner AS j ON m.message_id = j.other_id
               WHERE m.message_id = j.other_id AND m.thread_id = 't_join'
             ) AS ok
             FROM j_outer AS j",
            &params! {},
        )?
        .first()
        .unwrap()
        .get("ok")?;
    assert_eq!(shadow_found, 1);

    // --- Bottlenecks 2 & 3: EXISTS early-exit + reverse index scan with subquery filters ---
    db.execute_sql_batch(
        "CREATE TABLE events (id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, ordinal INT, type TEXT, payload_json TEXT);
         CREATE INDEX events_thread_ord ON events (thread_id, ordinal);
         CREATE INDEX events_run_ord ON events (run_id, ordinal);",
    )?;
    db.transaction(|tx| {
        for i in 1..=600 {
            let kind = if i == 1 {
                "command_execution"
            } else {
                "assistant_message"
            };
            tx.execute_sql(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)",
                &params! {
                    "1" => format!("e{i}"),
                    "2" => "t1",
                    "3" => "r1",
                    "4" => i64::from(i),
                    "5" => kind,
                    "6" => format!(r#"{{"text":"hello {i}"}}"#)
                },
            )?;
        }
        Ok(())
    })?;

    let q_rev = "SELECT ordinal FROM events AS e
                 WHERE e.thread_id = 't1' AND e.type = 'assistant_message'
                   AND EXISTS (
                     SELECT 1 FROM events AS w
                     WHERE w.thread_id = 't1' AND w.run_id = e.run_id
                       AND w.type = 'command_execution' AND w.ordinal < e.ordinal
                   )
                 ORDER BY ordinal DESC LIMIT 75";
    let eqp_rev: String = db
        .query_sql(&format!("EXPLAIN QUERY PLAN {q_rev}"), &params! {})?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_rev.contains("events_thread_ord")
            && eqp_rev.contains("STREAM PAGE Desc")
            && !eqp_rev.contains("SORT"),
        "expected reverse streaming scan without SORT, got:\n{eqp_rev}"
    );
    let ords: Vec<i64> = db
        .query_sql(q_rev, &params! {})?
        .iter()
        .map(|r| r.get::<i64>("ordinal").unwrap())
        .collect();
    let expected_ords: Vec<i64> = (526..=600).rev().collect();
    assert_eq!(ords, expected_ords);

    // Subquery BEFORE local predicate in AND still evaluates accurately and short-circuits
    let q_swapped = "SELECT ordinal FROM events AS e
                     WHERE EXISTS (
                         SELECT 1 FROM events AS w
                         WHERE w.thread_id = 't1' AND w.run_id = e.run_id
                           AND w.type = 'command_execution' AND w.ordinal < e.ordinal - 0
                       )
                       AND e.thread_id = 't1' AND e.type = 'assistant_message'
                     ORDER BY ordinal DESC LIMIT 10";
    let swapped_ords: Vec<i64> = db
        .query_sql(q_swapped, &params! {})?
        .iter()
        .map(|r| r.get::<i64>("ordinal").unwrap())
        .collect();
    assert_eq!(swapped_ords, (591..=600).rev().collect::<Vec<i64>>());

    // EXISTS with OFFSET respects offset semantics while still streaming
    let off_exists: Vec<i64> = db
        .query_sql(
            "SELECT
               EXISTS (SELECT 1 FROM events WHERE thread_id = 't1' AND type = 'command_execution' OFFSET 0) AS ex0,
               EXISTS (SELECT 1 FROM events WHERE thread_id = 't1' AND type = 'command_execution' OFFSET 1) AS ex1",
            &params! {},
        )?
        .iter()
        .flat_map(|r| vec![r.get::<i64>("ex0").unwrap(), r.get::<i64>("ex1").unwrap()])
        .collect();
    assert_eq!(off_exists, vec![1, 0]);

    // CTE-backed EXISTS with ORDER BY trailing_col DESC LIMIT K streams cleanly
    let cte_ords: Vec<i64> = db
        .query_sql(
            "WITH cmds AS (SELECT run_id, ordinal FROM events WHERE thread_id = 't1' AND type = 'command_execution')
             SELECT e.ordinal FROM events AS e
             WHERE e.thread_id = 't1' AND e.type = 'assistant_message'
               AND EXISTS (SELECT 1 FROM cmds AS c WHERE c.run_id = e.run_id AND c.ordinal < e.ordinal)
             ORDER BY e.ordinal DESC LIMIT 5",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<i64>("ordinal").unwrap())
        .collect();
    assert_eq!(cte_ords, vec![600, 599, 598, 597, 596]);

    // Mixed-direction ORDER BY (ordinal DESC, id ASC) still uses SORT and preserves tie order
    db.execute_sql(
        "INSERT INTO events VALUES ('e0_tie', 't_tie', 'r1', 10, 'x', '{}'), ('e9_tie', 't_tie', 'r1', 10, 'x', '{}')",
        &params! {},
    )?;
    let q_mixed =
        "SELECT id FROM events WHERE thread_id = 't_tie' ORDER BY ordinal DESC, id ASC LIMIT 2";
    let eqp_mixed: String = db
        .query_sql(&format!("EXPLAIN QUERY PLAN {q_mixed}"), &params! {})?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_mixed.contains("SORT"),
        "expected SORT for mixed direction, got:\n{eqp_mixed}"
    );
    let tie_ids: Vec<String> = db
        .query_sql(q_mixed, &params! {})?
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(tie_ids, vec!["e0_tie".to_owned(), "e9_tie".to_owned()]);

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_46_sqlite_integer_rowid_affinity_coercion_with_numeric_strings()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER, f REAL);
         INSERT INTO t (id, n, f) VALUES ('a', 1, 1.5), ('b', 2, 2.5), ('c', 3, 3.5);
         CREATE TABLE t_int (id INTEGER PRIMARY KEY, label TEXT);
         INSERT INTO t_int (id, label) VALUES (1, 'one'), (2, 'two'), (9007199254740993, 'big');
         CREATE TABLE cursors (c TEXT PRIMARY KEY);
         INSERT INTO cursors VALUES ('1'), ('3');",
    )?;

    let ids = |rows: hpql_embedded::Rows| -> Vec<String> {
        rows.iter()
            .map(|r| r.get::<String>("id").unwrap())
            .collect()
    };

    // Exact Issue #46 repro (unindexed INTEGER column + hidden rowid on TEXT PK)
    assert_eq!(
        ids(db.query_sql(
            "SELECT id FROM t WHERE n > ? ORDER BY n",
            &params! { "1" => "1" }
        )?),
        vec!["b", "c"]
    );
    assert_eq!(
        ids(db.query_sql("SELECT id FROM t WHERE n = ?", &params! { "1" => "2" })?),
        vec!["b"]
    );
    assert_eq!(
        ids(db.query_sql(
            "SELECT id FROM t WHERE rowid > ? ORDER BY rowid",
            &params! { "1" => "1" }
        )?),
        vec!["b", "c"]
    );
    assert_eq!(
        ids(db.query_sql("SELECT id FROM t WHERE rowid = ?", &params! { "1" => "2" })?),
        vec!["b"]
    );

    // Secondary index on INTEGER column + edge cases (whitespace, leading zeros, 2.0, 2.5, non-numeric)
    db.execute_sql("CREATE INDEX idx_t_n ON t (n)", &params! {})?;
    for s in ["2", " 2 ", "2.0", "002", "+2"] {
        assert_eq!(
            ids(db.query_sql("SELECT id FROM t WHERE n = ?", &params! { "1" => s })?),
            vec!["b"],
            "n = {s:?}"
        );
    }
    for s in ["2abc", "", "NaN", "inf", "2.5"] {
        assert!(
            db.query_sql("SELECT id FROM t WHERE n = ?", &params! { "1" => s })?
                .is_empty(),
            "expected empty for n = {s:?}"
        );
    }
    assert_eq!(
        ids(db.query_sql("SELECT id FROM t WHERE n > ?", &params! { "1" => "2.5" })?),
        vec!["c"]
    );
    assert_eq!(
        ids(db.query_sql("SELECT id FROM t WHERE f = ?", &params! { "1" => "2.5" })?),
        vec!["b"]
    );

    // IN list, BETWEEN, and IN (subquery) with numeric strings
    assert_eq!(
        ids(db.query_sql(
            "SELECT id FROM t WHERE n IN (?, ?) ORDER BY n",
            &params! { "1" => "1", "2" => "3" }
        )?),
        vec!["a", "c"]
    );
    assert_eq!(
        ids(db.query_sql(
            "SELECT id FROM t WHERE n BETWEEN ? AND ? ORDER BY n",
            &params! { "1" => "1", "2" => "2" }
        )?),
        vec!["a", "b"]
    );
    assert_eq!(
        ids(db.query_sql(
            "SELECT id FROM t WHERE rowid IN (SELECT c FROM cursors) ORDER BY rowid",
            &params! {}
        )?),
        vec!["a", "c"]
    );

    // INTEGER PRIMARY KEY + 64-bit cursor string > 2^53 (both ad-hoc & PreparedSql + tx)
    let prep_eq = db.prepare_sql("SELECT label FROM t_int WHERE id = ?")?;
    let prep_gt = db.prepare_sql("SELECT label FROM t_int WHERE rowid > ? ORDER BY rowid")?;
    assert_eq!(
        db.query_prepared_sql_1(&prep_eq, "1", &Value::Str("9007199254740993".into()))?
            .first()
            .unwrap()
            .get::<String>("label")?,
        "big"
    );
    let gt_labels: Vec<String> = db
        .query_prepared_sql_1(&prep_gt, "1", &Value::Str("1".into()))?
        .iter()
        .map(|r| r.get::<String>("label").unwrap())
        .collect();
    assert_eq!(gt_labels, vec!["two", "big"]);
    assert!(
        db.query_prepared_sql_1(&prep_eq, "1", &Value::Str("not_a_number".into()))?
            .is_empty()
    );

    // SQLite spec fidelity: untyped literals `1 = '1'` remain false (0);
    // TEXT col vs no-affinity int param applies TEXT affinity (`10` -> `'10'`),
    // while `10.0` (`'10.0'`) and affinity-stripped `+id = 10` do not match `'10'`.
    assert_eq!(
        db.query_sql("SELECT 1 = '1' AS eq", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("eq")?,
        0
    );
    db.execute_sql(
        "INSERT INTO t (id, n, f) VALUES ('10', 10, 10.0)",
        &params! {},
    )?;
    assert_eq!(
        ids(db.query_sql("SELECT id FROM t WHERE id = ?", &params! { "1" => 10_i64 })?),
        vec!["10"]
    );
    assert!(
        db.query_sql("SELECT id FROM t WHERE id = ?", &params! { "1" => 10.0_f64 })?
            .is_empty()
    );
    assert!(
        db.query_sql("SELECT id FROM t WHERE +id = ?", &params! { "1" => 10_i64 })?
            .is_empty()
    );

    // UPDATE and DELETE with WHERE rowid = ? using numeric string parameter
    let upd = db.execute_sql(
        "UPDATE t SET n = 99 WHERE rowid = ?",
        &params! { "1" => "2" },
    )?;
    assert_eq!(upd.affected(), 1);
    assert_eq!(
        db.query_sql("SELECT n FROM t WHERE id = 'b'", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("n")?,
        99
    );
    let del = db.execute_sql("DELETE FROM t WHERE rowid = ?", &params! { "1" => "2" })?;
    assert_eq!(del.affected(), 1);
    assert!(
        db.query_sql("SELECT id FROM t WHERE rowid = ?", &params! { "1" => "2" })?
            .is_empty()
    );

    // Inside explicit transaction with PreparedSql
    {
        let db_arc = std::sync::Arc::new(db);
        let mut tx = db_arc.begin_write_transaction_owned()?;
        let r = tx.query_prepared_sql(&prep_eq, &params! { "1" => "2" })?;
        assert_eq!(r.first().unwrap().get::<String>("label")?, "two");
        tx.commit()?;
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue48_parallel_bulk_json_cache_compaction_and_bulk_fts5_insert_select()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("issue48.hpqldb");

    // 1. #48.1: Parallel StreamingBulkBatch::push_rows + RowJsonCache across multiple
    //    json_extract/lower/partial expression indexes + batched hidden __hpql_rowid reservation.
    {
        let db = Database::builder()
            .unencrypted()
            .strict_indexes(false)
            .durability(StorageDurability::None)
            .open(&db_path)?;

        db.execute_sql_batch(
            "CREATE TABLE events (
                id TEXT PRIMARY KEY,
                tag TEXT NOT NULL,
                deleted_at TEXT,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX idx_ev_kind ON events (json_extract(payload_json, '$.kind'));
            CREATE INDEX idx_ev_msg ON events (json_extract(payload_json, '$.meta.messageId'));
            CREATE INDEX idx_ev_active ON events (json_extract(payload_json, '$.kind'))
                WHERE deleted_at IS NULL AND json_extract(payload_json, '$.active') = 1;
            CREATE INDEX idx_ev_tag_lower ON events (lower(tag));
            CREATE INDEX idx_ev_not_deleted ON events (deleted_at IS NULL);
            CREATE TABLE side_a (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
            CREATE TABLE side_b (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
            CREATE VIRTUAL TABLE docs_fts USING fts5(
                title, body, content = '', contentless_delete = 1, tokenize = 'unicode61'
            );
            CREATE VIRTUAL TABLE docs_tri USING fts5(
                body, content = '', contentless_delete = 1, tokenize = 'trigram'
            );",
        )?;

        // Load 2,000 rows in one parallel extend (triggers multi-worker push_rows, RowJsonCache,
        // and single-shot reserve_sequence_batch for hidden __hpql_rowid).
        let mut rows = Vec::with_capacity(2_000);
        for i in 1_i64..=2_000 {
            let kind = if i % 4 == 0 { "tool_call" } else { "message" };
            let active = i32::from(i % 2 == 0);
            let deleted = if i % 10 == 0 {
                Value::Str("2026-01-01".to_owned())
            } else {
                Value::Null
            };
            let payload = format!(
                r#"{{"kind":"{kind}","active":{active},"meta":{{"messageId":"m-{i:04}","seq":{i}}}}}"#
            );
            rows.push(vec![
                // Reverse lexicographical PK order to prove hidden __hpql_rowid preserves input order!
                Value::Str(format!("ev-{:04}", 10_000 - i)),
                Value::Str(format!("Tag_{}", i % 5)),
                deleted,
                Value::Str(payload),
                Value::Null, // hidden __hpql_rowid assigned sequentially by reserve_sequence_batch
            ]);
        }
        let mut loader = db.bulk_loader();
        loader.extend("events", rows);
        // side_a only in chunk 1 (tests single-segment Bloom reuse during compact_in_place!)
        let side_a_rows: Vec<Vec<Value>> = (1_i64..=300)
            .map(|i| vec![Value::I64(i), Value::Str(format!("alpha-{i}"))])
            .collect();
        loader.extend("side_a", side_a_rows);
        // side_b split across 2 chunks (tests multi-segment merge alongside single-segment fast-copy!)
        let side_b_1: Vec<Vec<Value>> = (1_i64..=200)
            .map(|i| vec![Value::I64(i), Value::Str(format!("beta-{i}"))])
            .collect();
        loader.extend("side_b", side_b_1);
        loader.flush_chunk()?;

        let side_b_2: Vec<Vec<Value>> = (201_i64..=400)
            .map(|i| vec![Value::I64(i), Value::Str(format!("beta-{i}"))])
            .collect();
        loader.extend("side_b", side_b_2);
        loader.finish()?;

        // Verify exact rowid ordering across parallel workers: first row is ev-9999 (rowid 1),
        // last row is ev-8000 (rowid 2000).
        let first_id: String = db
            .query_sql(
                "SELECT id FROM events ORDER BY rowid ASC LIMIT 1",
                &params! {},
            )?
            .first()
            .unwrap()
            .get("id")?;
        let last_id: String = db
            .query_sql(
                "SELECT id FROM events ORDER BY rowid DESC LIMIT 1",
                &params! {},
            )?
            .first()
            .unwrap()
            .get("id")?;
        assert_eq!(first_id, "ev-9999");
        assert_eq!(last_id, "ev-8000");

        // Verify subsequent regular INSERT advances __hpql_rowid to 2001 cleanly.
        db.execute_sql(
            "INSERT INTO events (id, tag, deleted_at, payload_json) VALUES ('ev-extra', 'Tag_0', NULL, '{\"kind\":\"extra\",\"active\":1,\"meta\":{\"messageId\":\"m-extra\"}}')",
            &params! {},
        )?;
        let extra_rowid: i64 = db
            .query_sql(
                "SELECT rowid FROM events WHERE id = 'ev-extra'",
                &params! {},
            )?
            .first()
            .unwrap()
            .get("rowid")?;
        assert_eq!(extra_rowid, 2001);

        // Verify expression & partial indexes populated identically by parallel workers!
        let tool_cnt: i64 = db
            .query_sql(
                "SELECT COUNT(*) AS c FROM events WHERE json_extract(payload_json, '$.kind') = 'tool_call'",
                &params! {},
            )?
            .first()
            .unwrap()
            .get("c")?;
        assert_eq!(tool_cnt, 500);

        let msg_hit: String = db
            .query_sql(
                "SELECT id FROM events WHERE json_extract(payload_json, '$.meta.messageId') = 'm-1234'",
                &params! {},
            )?
            .first()
            .unwrap()
            .get("id")?;
        assert_eq!(msg_hit, format!("ev-{:04}", 10_000 - 1234));

        // active = 1 (even i: 1000 rows), deleted_at IS NULL (i % 10 != 0: 800 of those),
        // kind = 'tool_call' (i % 4 == 0 and i % 10 != 0: 500 - 100 = 400 rows)
        let active_tool_cnt: i64 = db
            .query_sql(
                "SELECT COUNT(*) AS c FROM events WHERE deleted_at IS NULL AND json_extract(payload_json, '$.active') = 1 AND json_extract(payload_json, '$.kind') = 'tool_call'",
                &params! {},
            )?
            .first()
            .unwrap()
            .get("c")?;
        assert_eq!(active_tool_cnt, 400);

        let lower_cnt: i64 = db
            .query_sql(
                "SELECT COUNT(*) AS c FROM events WHERE lower(tag) = 'tag_2'",
                &params! {},
            )?
            .first()
            .unwrap()
            .get("c")?;
        assert_eq!(lower_cnt, 400);

        // 2. #48.3: Compact multi-chunk DB (side_a & events single-segment Bloom fast-copy,
        //    side_b 2-segment merge) and verify 1 segment + identical query results.
        assert!(db.segment_count()? >= 2);
        assert!(db.compact()?);
        assert_eq!(db.segment_count()?, 1);

        let alpha_cnt: i64 = db
            .query_sql("SELECT COUNT(*) AS c FROM side_a", &params! {})?
            .first()
            .unwrap()
            .get("c")?;
        let beta_cnt: i64 = db
            .query_sql("SELECT COUNT(*) AS c FROM side_b", &params! {})?
            .first()
            .unwrap()
            .get("c")?;
        assert_eq!(alpha_cnt, 300);
        assert_eq!(beta_cnt, 400);

        // 3. #48.4: Bulk parallel INSERT INTO <fts5> SELECT ... (both autocommit & inside tx).
        db.execute_sql(
            "CREATE TABLE src_docs (id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL)",
            &params! {},
        )?;
        let mut doc_loader = db.bulk_loader();
        let src_rows: Vec<Vec<Value>> = (1_i64..=600)
            .map(|i| {
                let marker = if i == 420 {
                    "quantum_nebula_beacon"
                } else {
                    "standard_document_payload"
                };
                vec![
                    Value::I64(i),
                    Value::Str(format!("DocTitle_{i}")),
                    Value::Str(format!("Document number {i} containing {marker} tokens")),
                ]
            })
            .collect();
        doc_loader.extend("src_docs", src_rows);
        doc_loader.finish()?;

        // Autocommit INSERT INTO docs_fts SELECT -> bulk_load_sorted parallel FTS posting build!
        let fts_res = db.execute_sql(
            "INSERT INTO docs_fts (rowid, title, body) SELECT id, title, body FROM src_docs",
            &params! {},
        )?;
        assert_eq!(fts_res.affected(), 600);

        let fts_hits: Vec<i64> = db
            .query_sql(
                "SELECT rowid FROM docs_fts WHERE docs_fts MATCH 'quantum_nebula_beacon'",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<i64>("rowid").unwrap())
            .collect();
        assert_eq!(fts_hits, vec![420]);

        // Inside explicit write transaction -> insert_positional_fast_tx path!
        {
            let db_arc = std::sync::Arc::new(db);
            let mut tx = db_arc.begin_write_transaction_owned()?;
            let tri_res = tx.execute_sql(
                "INSERT INTO docs_tri (rowid, body) SELECT id, body FROM src_docs",
                &params! {},
            )?;
            assert_eq!(tri_res.affected(), 600);
            tx.commit()?;

            let tri_hits: Vec<i64> = db_arc
                .query_sql(
                    "SELECT rowid FROM docs_tri WHERE docs_tri MATCH 'nebula_bea'",
                    &params! {},
                )?
                .iter()
                .map(|r| r.get::<i64>("rowid").unwrap())
                .collect();
            assert_eq!(tri_hits, vec![420]);
            db_arc.checkpoint()?;
        }
    }

    // Reopen from disk and verify everything persisted cleanly!
    {
        let db = Database::builder()
            .unencrypted()
            .strict_indexes(false)
            .open(&db_path)?;
        let fts_hits: Vec<i64> = db
            .query_sql(
                "SELECT rowid FROM docs_fts WHERE docs_fts MATCH 'quantum_nebula_beacon'",
                &params! {},
            )?
            .iter()
            .map(|r| r.get::<i64>("rowid").unwrap())
            .collect();
        assert_eq!(fts_hits, vec![420]);
        let side_a_hit: String = db
            .query_sql("SELECT v FROM side_a WHERE id = 150", &params! {})?
            .first()
            .unwrap()
            .get("v")?;
        assert_eq!(side_a_hit, "alpha-150");
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue49_uncorrelated_cte_subquery_cache_and_indexed_by_minmax()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::builder().strict_indexes(false).open_in_memory()?;

    // --- #49.1: Uncorrelated IN / EXISTS / scalar subqueries with CTEs, derived tables, and UNION ALL ---
    db.execute_sql_batch(
        "CREATE TABLE threads (thread_id TEXT PRIMARY KEY, deleted_at TEXT);
         CREATE TABLE events_a (id INTEGER PRIMARY KEY, thread_id TEXT NOT NULL, status TEXT NOT NULL);
         CREATE TABLE events_b (id INTEGER PRIMARY KEY, thread_id TEXT NOT NULL, status TEXT NOT NULL);
         CREATE INDEX idx_ea_status ON events_a (status);
         CREATE INDEX idx_eb_status ON events_b (status);
         CREATE INDEX idx_ea_tid ON events_a (thread_id);
         CREATE INDEX idx_eb_tid ON events_b (thread_id);",
    )?;
    {
        let mut loader = db.bulk_loader();
        let threads: Vec<Vec<Value>> = (1_i64..=800)
            .map(|i| {
                vec![
                    Value::Str(format!("th-{i:04}")),
                    if i % 10 == 0 {
                        Value::Str("2026-01-01".to_owned())
                    } else {
                        Value::Null
                    },
                    Value::Null,
                ]
            })
            .collect();
        loader.extend("threads", threads);

        let ev_a: Vec<Vec<Value>> = (1_i64..=800)
            .map(|i| {
                vec![
                    Value::I64(i),
                    Value::Str(format!("th-{i:04}")),
                    Value::Str(if i == 7 || i == 42 { "pending" } else { "done" }.to_owned()),
                ]
            })
            .collect();
        loader.extend("events_a", ev_a);

        let ev_b: Vec<Vec<Value>> = (1_i64..=800)
            .map(|i| {
                vec![
                    Value::I64(i),
                    Value::Str(format!("th-{i:04}")),
                    Value::Str(
                        if i == 99 || i == 420 {
                            "pending"
                        } else {
                            "done"
                        }
                        .to_owned(),
                    ),
                ]
            })
            .collect();
        loader.extend("events_b", ev_b);
        loader.finish()?;
    }

    // Exact T3-Code pattern: IN (WITH ... SELECT ... UNION ALL SELECT ...)
    // th-0420 has deleted_at != NULL so expected live matches are th-0007, th-0042, th-0099.
    let cte_union_ids: Vec<String> = db
        .query_sql(
            "SELECT thread_id FROM threads
             WHERE deleted_at IS NULL
               AND thread_id IN (
                 WITH active_a AS (SELECT thread_id FROM events_a WHERE status = 'pending'),
                      active_b AS (SELECT thread_id FROM events_b WHERE status = 'pending')
                 SELECT thread_id FROM active_a
                 UNION ALL
                 SELECT thread_id FROM active_b
               )
             ORDER BY thread_id",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("thread_id").unwrap())
        .collect();
    assert_eq!(cte_union_ids, vec!["th-0007", "th-0042", "th-0099"]);

    // Uncorrelated derived table inside IN (...)
    let derived_ids: Vec<String> = db
        .query_sql(
            "SELECT thread_id FROM threads
             WHERE deleted_at IS NULL
               AND thread_id IN (
                 SELECT d.thread_id FROM (
                   SELECT thread_id FROM events_a WHERE status = 'pending'
                 ) AS d
               )
             ORDER BY thread_id",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("thread_id").unwrap())
        .collect();
    assert_eq!(derived_ids, vec!["th-0007", "th-0042"]);

    // Uncorrelated EXISTS (WITH ...) and scalar (WITH ...) + outer WITH CTE
    let outer_cte_rows = db.query_sql(
        "WITH live AS (SELECT thread_id FROM threads WHERE deleted_at IS NULL)
         SELECT thread_id,
                (WITH c AS (SELECT COUNT(*) AS n FROM events_a WHERE status = 'pending')
                 SELECT n FROM c) AS pending_a
         FROM live
         WHERE EXISTS (WITH b AS (SELECT 1 FROM events_b WHERE status = 'pending') SELECT 1 FROM b)
           AND thread_id IN (WITH a AS (SELECT thread_id FROM events_a WHERE status = 'pending') SELECT thread_id FROM a)
         ORDER BY thread_id",
        &params! {},
    )?;
    assert_eq!(outer_cte_rows.len(), 2);
    assert_eq!(
        outer_cte_rows.first().unwrap().get::<String>("thread_id")?,
        "th-0007"
    );
    assert_eq!(outer_cte_rows.first().unwrap().get::<i64>("pending_a")?, 2);

    // Uncorrelated WITH RECURSIVE inside IN (...)
    let rec_ids: Vec<String> = db
        .query_sql(
            "SELECT thread_id FROM threads
             WHERE thread_id IN (
               WITH RECURSIVE nums(n) AS (
                 SELECT 1
                 UNION ALL
                 SELECT n + 1 FROM nums WHERE n < 3
               )
               SELECT 'th-000' || CAST(n AS TEXT) FROM nums
             )
             ORDER BY thread_id",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("thread_id").unwrap())
        .collect();
    assert_eq!(rec_ids, vec!["th-0001", "th-0002", "th-0003"]);

    // Soundness: correlated UNION ALL branch must NOT be falsely cached across outer rows!
    let corr_union: Vec<String> = db
        .query_sql(
            "SELECT t.thread_id FROM threads AS t
             WHERE t.deleted_at IS NULL
               AND t.thread_id IN (
                 SELECT thread_id FROM events_a WHERE status = 'nonexistent'
                 UNION ALL
                 SELECT events_b.thread_id FROM events_b
                 WHERE events_b.thread_id = t.thread_id AND events_b.status = 'pending'
               )
             ORDER BY t.thread_id",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("thread_id").unwrap())
        .collect();
    assert_eq!(corr_union, vec!["th-0099"]);

    // Soundness: correlated WITH CTE & correlated derived table must NOT be falsely cached!
    let corr_cte: Vec<String> = db
        .query_sql(
            "SELECT t.thread_id FROM threads AS t
             WHERE t.deleted_at IS NULL
               AND EXISTS (
                 WITH matched AS (
                   SELECT events_a.thread_id FROM events_a
                   WHERE events_a.thread_id = t.thread_id AND events_a.status = 'pending'
                 )
                 SELECT 1 FROM matched
               )
             ORDER BY t.thread_id",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("thread_id").unwrap())
        .collect();
    assert_eq!(corr_cte, vec!["th-0007", "th-0042"]);

    let corr_derived: Vec<String> = db
        .query_sql(
            "SELECT t.thread_id FROM threads AS t
             WHERE t.deleted_at IS NULL
               AND EXISTS (
                 SELECT 1 FROM (
                   SELECT events_b.thread_id FROM events_b
                   WHERE events_b.thread_id = t.thread_id AND events_b.status = 'pending'
                 ) AS d
               )
             ORDER BY t.thread_id",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("thread_id").unwrap())
        .collect();
    assert_eq!(corr_derived, vec!["th-0099"]);

    // --- #49.2: INDEXED BY, NOT INDEXED, and streaming MIN/MAX index seek ---
    db.execute_sql_batch(
        "CREATE TABLE orchestration_events (
           event_id TEXT PRIMARY KEY,
           application_event_version INTEGER NOT NULL,
           aggregate_kind TEXT NOT NULL,
           stream_id TEXT NOT NULL,
           sequence INTEGER
         );
         CREATE INDEX idx_orch_events_stream_version
           ON orchestration_events (aggregate_kind, stream_id);
         CREATE INDEX idx_orchestration_events_application_sequence
           ON orchestration_events (application_event_version, sequence);
         CREATE INDEX idx_orch_seq_desc
           ON orchestration_events (application_event_version, sequence DESC);
         CREATE INDEX idx_orch_partial
           ON orchestration_events (application_event_version, sequence)
           WHERE aggregate_kind = 'thread';
         CREATE TABLE int_pk_items (id INTEGER PRIMARY KEY, tag TEXT NOT NULL);",
    )?;
    {
        let mut loader = db.bulk_loader();
        let mut rows = Vec::with_capacity(4_000);
        for i in 1_i64..=4_000 {
            let ver = if i % 2 == 0 { 2 } else { 1 };
            let kind = if i % 5 == 0 { "project" } else { "thread" };
            // Include NULL sequence values (must be ignored by both MIN and MAX!)
            let seq = if i <= 20 || i > 3_990 {
                Value::Null
            } else {
                Value::I64(i * 10)
            };
            rows.push(vec![
                Value::Str(format!("ev-{i:05}")),
                Value::I64(ver),
                Value::Str(kind.to_owned()),
                Value::Str(format!("stream-{}", i % 100)),
                seq,
                Value::Null,
            ]);
        }
        loader.extend("orchestration_events", rows);
        let pk_rows: Vec<Vec<Value>> = (1_i64..=500)
            .map(|i| {
                vec![
                    Value::I64(i),
                    Value::Str(if i % 7 == 0 { "hot" } else { "cold" }.to_owned()),
                ]
            })
            .collect();
        loader.extend("int_pk_items", pk_rows);
        loader.finish()?;
    }

    // Expected: ver=2 (even), kind='thread' (not divisible by 5), non-null (21..=3990).
    // Max even in 21..=3990 not divisible by 5: 3988 -> seq = 39880.
    // Min even in 21..=3990 not divisible by 5: 22 -> seq = 220.
    let q_max_hinted = "SELECT MAX(sequence) AS sequence
         FROM orchestration_events INDEXED BY idx_orchestration_events_application_sequence
         WHERE application_event_version = 2 AND aggregate_kind = 'thread'";
    let eqp_hinted: String = db
        .query_sql(&format!("EXPLAIN QUERY PLAN {q_max_hinted}"), &params! {})?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_hinted.contains("idx_orchestration_events_application_sequence"),
        "expected hinted index in EXPLAIN, got: {eqp_hinted}"
    );
    assert!(
        eqp_hinted.contains("STREAM MIN_MAX Desc"),
        "expected STREAM MIN_MAX Desc in EXPLAIN, got: {eqp_hinted}"
    );
    assert_eq!(
        db.query_sql(q_max_hinted, &params! {})?
            .first()
            .unwrap()
            .get::<i64>("sequence")?,
        39_880
    );

    // Same query via PreparedSql
    let ps_max = db.prepare_sql(
        "SELECT MAX(sequence) AS sequence
         FROM orchestration_events INDEXED BY idx_orchestration_events_application_sequence
         WHERE application_event_version = ? AND aggregate_kind = ?",
    )?;
    assert_eq!(
        db.query_prepared_sql(&ps_max, &params! { "1" => 2_i64, "2" => "thread" })?
            .first()
            .unwrap()
            .get::<i64>("sequence")?,
        39_880
    );

    // Without INDEXED BY: planner still picks an index ordered by `sequence` + STREAM MIN_MAX!
    let q_max_auto = "SELECT MAX(sequence) AS sequence
         FROM orchestration_events
         WHERE application_event_version = 2 AND aggregate_kind = 'thread'";
    let eqp_auto: String = db
        .query_sql(&format!("EXPLAIN QUERY PLAN {q_max_auto}"), &params! {})?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_auto.contains("STREAM MIN_MAX"),
        "expected automatic STREAM MIN_MAX without INDEXED BY, got: {eqp_auto}"
    );
    assert_eq!(
        db.query_sql(q_max_auto, &params! {})?
            .first()
            .unwrap()
            .get::<i64>("sequence")?,
        39_880
    );

    // MIN(sequence) with ASC index (skips NULLs at low end!) and DESC index
    assert_eq!(
        db.query_sql(
            "SELECT MIN(sequence) AS sequence
             FROM orchestration_events INDEXED BY idx_orchestration_events_application_sequence
             WHERE application_event_version = 2 AND aggregate_kind = 'thread'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<i64>("sequence")?,
        220
    );
    assert_eq!(
        db.query_sql(
            "SELECT MAX(sequence) AS sequence
             FROM orchestration_events INDEXED BY idx_orch_seq_desc
             WHERE application_event_version = 2 AND aggregate_kind = 'thread'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<i64>("sequence")?,
        39_880
    );
    assert_eq!(
        db.query_sql(
            "SELECT MIN(sequence) AS sequence
             FROM orchestration_events INDEXED BY idx_orch_seq_desc
             WHERE application_event_version = 2 AND aggregate_kind = 'thread'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<i64>("sequence")?,
        220
    );

    // Empty result returns single row with NULL
    let empty_row = db.query_sql(
        "SELECT MAX(sequence) AS sequence
         FROM orchestration_events INDEXED BY idx_orchestration_events_application_sequence
         WHERE application_event_version = 2 AND aggregate_kind = 'nonexistent'",
        &params! {},
    )?;
    assert_eq!(empty_row.len(), 1);
    assert!(matches!(
        empty_row.first().unwrap().value("sequence"),
        Some(Value::Null)
    ));

    // NOT INDEXED suppresses secondary indexes
    let eqp_not_indexed: String = db
        .query_sql(
            "EXPLAIN QUERY PLAN SELECT MAX(sequence) AS sequence
             FROM orchestration_events NOT INDEXED
             WHERE application_event_version = 2 AND aggregate_kind = 'thread'",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_not_indexed.contains("FULL_SCAN"),
        "expected FULL_SCAN with NOT INDEXED, got: {eqp_not_indexed}"
    );
    assert_eq!(
        db.query_sql(
            "SELECT MAX(sequence) AS sequence
             FROM orchestration_events NOT INDEXED
             WHERE application_event_version = 2 AND aggregate_kind = 'thread'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<i64>("sequence")?,
        39_880
    );

    // Invalid / incompatible INDEXED BY hints fail cleanly like SQLite
    let missing_err = db
        .query_sql(
            "SELECT MAX(sequence) FROM orchestration_events INDEXED BY idx_does_not_exist",
            &params! {},
        )
        .unwrap_err()
        .to_string();
    assert!(
        missing_err.contains("no such index"),
        "expected `no such index`, got: {missing_err}"
    );
    let partial_err = db
        .query_sql(
            "SELECT MAX(sequence) FROM orchestration_events INDEXED BY idx_orch_partial
             WHERE application_event_version = 2 AND aggregate_kind = 'project'",
            &params! {},
        )
        .unwrap_err()
        .to_string();
    assert!(
        partial_err.contains("cannot use index"),
        "expected `cannot use index`, got: {partial_err}"
    );

    // Reverse PK scan for filtered MAX(pk) on FullScan (max multiple of 7 <= 500 is 497)
    let eqp_pk_max: String = db
        .query_sql(
            "EXPLAIN QUERY PLAN SELECT MAX(id) AS m FROM int_pk_items WHERE tag = 'hot'",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_pk_max.contains("STREAM MIN_MAX Desc"),
        "expected STREAM MIN_MAX Desc on PK FullScan, got: {eqp_pk_max}"
    );
    assert_eq!(
        db.query_sql(
            "SELECT MAX(id) AS m FROM int_pk_items WHERE tag = 'hot'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<i64>("m")?,
        497
    );

    // UPDATE / DELETE / JOIN with INDEXED BY & NOT INDEXED continue to parse & execute cleanly
    db.execute_sql(
        "UPDATE int_pk_items INDEXED BY idx_missing_ignored SET tag = 'warm' WHERE id = 497",
        &params! {},
    )?;
    db.execute_sql(
        "DELETE FROM int_pk_items NOT INDEXED WHERE id = 497",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql(
            "SELECT MAX(id) AS m FROM int_pk_items WHERE tag = 'hot'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<i64>("m")?,
        490
    );

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue50_push_uncorrelated_in_subquery_and_cartesian_index_multi_scan()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::builder().strict_indexes(false).open_in_memory()?;

    // Exact Issue #50 T3 Code `unread-steers` schema & indexes
    db.execute_sql_batch(
        "CREATE TABLE orchestration_v2_projection_turn_items (
           turn_item_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           run_id TEXT NOT NULL,
           type TEXT NOT NULL,
           status TEXT NOT NULL
         );
         CREATE INDEX orchestration_v2_projection_turn_items_thread_type_idx
           ON orchestration_v2_projection_turn_items (thread_id, type);
         CREATE INDEX orchestration_v2_projection_turn_items_active_run_idx
           ON orchestration_v2_projection_turn_items (status, thread_id);
         CREATE INDEX idx_ti_lower_thread
           ON orchestration_v2_projection_turn_items (lower(thread_id));
         CREATE TABLE orchestration_v2_projection_runs (
           run_id TEXT PRIMARY KEY,
           status TEXT NOT NULL
         );
         CREATE TABLE nullable_keys (k TEXT);",
    )?;

    {
        let mut loader = db.bulk_loader();
        let mut run_rows = Vec::with_capacity(400);
        for r in 1_i64..=400 {
            let status = match r % 5 {
                0 => "completed",
                1 => "interrupted",
                2 => "failed",
                3 => "cancelled",
                _ => "running",
            };
            run_rows.push(vec![
                Value::Str(format!("run-{r:04}")),
                Value::Str(status.to_owned()),
                Value::Null,
            ]);
        }
        loader.extend("orchestration_v2_projection_runs", run_rows);

        // 2,000 items across 100 threads:
        // Only threads th-0001..th-0005 have active ('pending'/'running'/'waiting') items.
        // Specifically th-0001 (run-0005 completed), th-0002 (run-0006 interrupted),
        // and th-0003 (run-0004 running -> excluded by run.status) have pending user_message/notification.
        let mut item_rows = Vec::with_capacity(2_010);
        for i in 1_i64..=2_000 {
            let tid = format!("th-{:04}", (i % 100) + 1);
            let rid = format!("run-{:04}", (i % 400) + 1);
            let typ = if i % 4 == 0 {
                "assistant_message"
            } else if i % 4 == 1 {
                "tool_call"
            } else if i % 4 == 2 {
                "user_message"
            } else {
                "notification"
            };
            item_rows.push(vec![
                Value::Str(format!("ti-{i:05}")),
                Value::Str(tid),
                Value::Str(rid),
                Value::Str(typ.to_owned()),
                Value::Str("completed".to_owned()),
                Value::Null,
            ]);
        }
        // Targeted active rows (5 distinct active threads -> 5 * 2 = 10 composite (thread_id, type) prefixes!)
        let specials = [
            ("ti-s1", "th-0001", "run-0005", "user_message", "pending"), // match (run-0005 completed)
            ("ti-s2", "th-0002", "run-0006", "notification", "pending"), // match (run-0006 interrupted)
            ("ti-s3", "th-0003", "run-0004", "user_message", "pending"), // excluded (run-0004 running)
            ("ti-s4", "th-0004", "run-0005", "tool_call", "running"), // active thread, non-matching type
            (
                "ti-s5",
                "th-0005",
                "run-0005",
                "assistant_message",
                "waiting",
            ), // active thread, non-matching type
        ];
        for (id, tid, rid, typ, st) in specials {
            item_rows.push(vec![
                Value::Str(id.to_owned()),
                Value::Str(tid.to_owned()),
                Value::Str(rid.to_owned()),
                Value::Str(typ.to_owned()),
                Value::Str(st.to_owned()),
                Value::Null,
            ]);
        }
        loader.extend("orchestration_v2_projection_turn_items", item_rows);
        loader.extend(
            "nullable_keys",
            vec![
                vec![Value::I64(1), Value::Null],
                vec![Value::I64(2), Value::Str("th-0001".to_owned())],
                vec![Value::I64(3), Value::Null],
            ],
        );
        loader.finish()?;
    }

    let q_unread = "SELECT item.thread_id
        FROM orchestration_v2_projection_turn_items AS item
          INDEXED BY orchestration_v2_projection_turn_items_thread_type_idx
        JOIN orchestration_v2_projection_runs AS run ON run.run_id = item.run_id
        WHERE item.thread_id IN (
          SELECT DISTINCT thread_id FROM orchestration_v2_projection_turn_items
            INDEXED BY orchestration_v2_projection_turn_items_active_run_idx
          WHERE status IN ('pending', 'running', 'waiting')
        )
          AND item.type IN ('user_message', 'notification')
          AND item.status = 'pending'
          AND run.status IN ('completed', 'interrupted', 'failed', 'cancelled')
        ORDER BY item.thread_id";

    // 1. EXPLAIN must show INDEX_MULTI_SCAN with 5 * 2 = 10 composite (thread_id, type) prefixes!
    let eqp: String = db
        .query_sql(&format!("EXPLAIN QUERY PLAN {q_unread}"), &params! {})?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp.contains(
            "INDEX_MULTI_SCAN USING orchestration_v2_projection_turn_items_thread_type_idx (prefixes=10)"
        ),
        "expected 10-prefix composite INDEX_MULTI_SCAN, got: {eqp}"
    );
    let hits: Vec<String> = db
        .query_sql(q_unread, &params! {})?
        .iter()
        .map(|r| r.get::<String>("thread_id").unwrap())
        .collect();
    assert_eq!(hits, vec!["th-0001", "th-0002"]);

    // 2. PK_MULTI_LOOKUP pushdown on single-column PK
    let q_pk = "SELECT run_id FROM orchestration_v2_projection_runs
        WHERE run_id IN (
          SELECT DISTINCT run_id FROM orchestration_v2_projection_turn_items
          WHERE status = 'pending'
        )
        ORDER BY run_id";
    let eqp_pk: String = db
        .query_sql(&format!("EXPLAIN QUERY PLAN {q_pk}"), &params! {})?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_pk.contains("PK_MULTI_LOOKUP (keys=3)"),
        "expected PK_MULTI_LOOKUP (keys=3), got: {eqp_pk}"
    );
    let pk_hits: Vec<String> = db
        .query_sql(q_pk, &params! {})?
        .iter()
        .map(|r| r.get::<String>("run_id").unwrap())
        .collect();
    assert_eq!(pk_hits, vec!["run-0004", "run-0005", "run-0006"]);

    // 3. Empty subquery short-circuit (0 rows, COUNT(*)=0, MAX=NULL, invalid INDEXED BY still errors)
    let q_empty = "SELECT item.thread_id
        FROM orchestration_v2_projection_turn_items AS item
          INDEXED BY orchestration_v2_projection_turn_items_thread_type_idx
        WHERE item.thread_id IN (
          SELECT thread_id FROM orchestration_v2_projection_turn_items WHERE status = 'nonexistent'
        )";
    let eqp_empty: String = db
        .query_sql(&format!("EXPLAIN QUERY PLAN {q_empty}"), &params! {})?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_empty.contains("PK_MULTI_LOOKUP (keys=0)"),
        "expected empty short-circuit PK_MULTI_LOOKUP (keys=0), got: {eqp_empty}"
    );
    assert!(db.query_sql(q_empty, &params! {})?.is_empty());
    assert_eq!(
        db.query_sql(
            "SELECT COUNT(*) AS c FROM orchestration_v2_projection_turn_items
             WHERE thread_id IN (SELECT thread_id FROM orchestration_v2_projection_turn_items WHERE status = 'nonexistent')",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<i64>("c")?,
        0
    );
    let max_empty = db.query_sql(
        "SELECT MAX(turn_item_id) AS m FROM orchestration_v2_projection_turn_items
         WHERE thread_id IN (SELECT thread_id FROM orchestration_v2_projection_turn_items WHERE status = 'nonexistent')",
        &params! {},
    )?;
    assert_eq!(max_empty.len(), 1);
    assert!(matches!(
        max_empty.first().unwrap().value("m"),
        Some(Value::Null)
    ));
    let invalid_hint_err = db
        .query_sql(
            "SELECT thread_id FROM orchestration_v2_projection_turn_items INDEXED BY idx_no_such
             WHERE thread_id IN (SELECT thread_id FROM orchestration_v2_projection_turn_items WHERE status = 'nonexistent')",
            &params! {},
        )
        .unwrap_err()
        .to_string();
    assert!(invalid_hint_err.contains("no such index"));

    // 4. NULL-only subquery & mixed NULL/non-null subquery semantics
    assert!(
        db.query_sql(
            "SELECT thread_id FROM orchestration_v2_projection_turn_items
             WHERE thread_id IN (SELECT k FROM nullable_keys WHERE k IS NULL)",
            &params! {},
        )?
        .is_empty()
    );
    let mixed_null_cnt: i64 = db
        .query_sql(
            "SELECT COUNT(*) AS c FROM orchestration_v2_projection_turn_items
             WHERE thread_id IN (SELECT k FROM nullable_keys) AND status = 'pending'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get("c")?;
    assert_eq!(mixed_null_cnt, 1);

    // 5. Expression index IN (SELECT ...) pushdown
    let eqp_expr: String = db
        .query_sql(
            "EXPLAIN QUERY PLAN SELECT turn_item_id FROM orchestration_v2_projection_turn_items
             WHERE lower(thread_id) IN (SELECT lower(k) FROM nullable_keys WHERE k IS NOT NULL)",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_expr.contains("INDEX_MULTI_SCAN USING idx_ti_lower_thread (prefixes=1)"),
        "expected expression INDEX_MULTI_SCAN, got: {eqp_expr}"
    );

    // 6. UPDATE & DELETE WHERE pk IN (SELECT ...) pushdown + strict_indexes empty short-circuit
    let upd = db.execute_sql(
        "UPDATE orchestration_v2_projection_turn_items SET status = 'acked'
         WHERE turn_item_id IN (
           SELECT turn_item_id FROM orchestration_v2_projection_turn_items WHERE status = 'waiting'
         )",
        &params! {},
    )?;
    assert_eq!(upd.affected(), 1);
    let del = db.execute_sql(
        "DELETE FROM orchestration_v2_projection_turn_items
         WHERE turn_item_id IN (
           SELECT turn_item_id FROM orchestration_v2_projection_turn_items WHERE status = 'acked'
         )",
        &params! {},
    )?;
    assert_eq!(del.affected(), 1);

    // 7. Strict-indexes mode: empty IN (SELECT ...) on indexed PK must not fail with UnindexedQuery
    let strict_db = Database::builder().strict_indexes(true).open_in_memory()?;
    strict_db.execute_sql_batch(
        "CREATE TABLE s_items (id TEXT PRIMARY KEY, tag TEXT);
         CREATE TABLE s_filter (id TEXT PRIMARY KEY, active INTEGER);",
    )?;
    assert!(
        strict_db
            .query_sql(
                "SELECT id FROM s_items WHERE id IN (SELECT id FROM s_filter WHERE id = 'missing')",
                &params! {},
            )?
            .is_empty()
    );

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue51_sqlite_autoindex_indexed_by_pk_and_unique_constraints()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::builder().strict_indexes(false).open_in_memory()?;

    db.execute_sql_batch(
        "CREATE TABLE orchestration_v2_projection_nodes (
           node_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           payload_json TEXT NOT NULL
         );
         CREATE INDEX nodes_thread_idx ON orchestration_v2_projection_nodes (thread_id);

         CREATE TABLE orchestration_v2_projection_runs (
           run_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           payload_json TEXT NOT NULL
         );
         CREATE INDEX runs_thread_run_idx ON orchestration_v2_projection_runs (thread_id, run_id);

         CREATE TABLE edges (
           a TEXT NOT NULL,
           b TEXT NOT NULL,
           tag TEXT NOT NULL,
           PRIMARY KEY (a, b)
         );
         CREATE INDEX edges_tag_idx ON edges (tag);

         CREATE TABLE accounts (
           id TEXT PRIMARY KEY,
           email TEXT NOT NULL UNIQUE,
           tenant_id TEXT NOT NULL,
           slug TEXT NOT NULL,
           UNIQUE (tenant_id, slug)
         );
         CREATE INDEX accounts_tenant_idx ON accounts (tenant_id);

         CREATE TABLE int_accounts (
           id INTEGER PRIMARY KEY,
           email TEXT NOT NULL UNIQUE,
           tenant_id TEXT NOT NULL,
           slug TEXT NOT NULL,
           UNIQUE (tenant_id, slug)
         );
         CREATE TABLE int_only (
           id INTEGER PRIMARY KEY,
           val TEXT NOT NULL
         );

         INSERT INTO orchestration_v2_projection_nodes VALUES
           ('n1', 't1', '{\"kind\":\"root\"}'),
           ('n2', 't1', '{\"kind\":\"child\"}'),
           ('n3', 't2', '{\"kind\":\"other\"}');
         INSERT INTO orchestration_v2_projection_runs VALUES
           ('r1', 't1', '{\"rootNodeId\":\"n1\"}'),
           ('r2', 't1', '{\"rootNodeId\":\"n_missing\"}');
         INSERT INTO edges VALUES
           ('a1', 'b1', 'hot'),
           ('a1', 'b2', 'hot'),
           ('a2', 'b1', 'cold');
         INSERT INTO accounts VALUES
           ('acc1', 'a@example.com', 'ten1', 'slug1'),
           ('acc2', 'b@example.com', 'ten1', 'slug2');
         INSERT INTO int_accounts VALUES
           (1, 'a@example.com', 'ten1', 'slug1'),
           (2, 'b@example.com', 'ten1', 'slug2');
         INSERT INTO int_only VALUES (1, 'v1');",
    )?;

    let explain = |sql: &str,
                   p: &std::collections::HashMap<String, Value>|
     -> Result<String, Box<dyn std::error::Error>> {
        Ok(db
            .query_sql(&format!("EXPLAIN QUERY PLAN {sql}"), p)?
            .iter()
            .map(|r| r.get::<String>("detail").unwrap())
            .collect::<Vec<_>>()
            .join("\n"))
    };

    // 1. Exact T3 Code getTurnStartContext query with InSubquery pushdown + sqlite_autoindex_<table>_1
    let q_turn = "SELECT payload_json FROM orchestration_v2_projection_nodes
         INDEXED BY sqlite_autoindex_orchestration_v2_projection_nodes_1
         WHERE thread_id = ?
           AND node_id IN (
             SELECT json_extract(payload_json, '$.rootNodeId')
             FROM orchestration_v2_projection_runs
             WHERE thread_id = ? AND run_id = ?
           )
         ORDER BY node_id ASC";
    let turn_params = params! { "1" => "t1", "2" => "t1", "3" => "r1" };
    let eqp_turn = explain(q_turn, &turn_params)?;
    assert!(
        eqp_turn.contains("PK_MULTI_LOOKUP (keys=1)"),
        "expected PK_MULTI_LOOKUP (keys=1), got: {eqp_turn}"
    );
    let turn_rows = db.query_sql(q_turn, &turn_params)?;
    assert_eq!(turn_rows.len(), 1);
    assert_eq!(
        turn_rows.first().unwrap().get::<String>("payload_json")?,
        r#"{"kind":"root"}"#
    );

    // Same query via PreparedSql
    let ps_turn = db.prepare_sql(q_turn)?;
    let ps_rows = db.query_prepared_sql(&ps_turn, &turn_params)?;
    assert_eq!(ps_rows.len(), 1);
    assert_eq!(
        ps_rows.first().unwrap().get::<String>("payload_json")?,
        r#"{"kind":"root"}"#
    );

    // Empty subquery with sqlite_autoindex_<table>_1 returns 0 rows cleanly
    let empty_turn = db.query_sql(
        q_turn,
        &params! { "1" => "t1", "2" => "t1", "3" => "r_nonexistent" },
    )?;
    assert!(empty_turn.is_empty());

    // 2. PK_LOOKUP, PK_MULTI_LOOKUP, PK_RANGE_SCAN, PK FullScan suppression, case-insensitive, and MIN/MAX
    assert!(
        explain(
            "SELECT payload_json FROM orchestration_v2_projection_nodes
             INDEXED BY sqlite_autoindex_orchestration_v2_projection_nodes_1
             WHERE thread_id = 't1' AND node_id = 'n1'",
            &params! {},
        )?
        .contains("PK_LOOKUP")
    );
    assert!(
        explain(
            "SELECT payload_json FROM orchestration_v2_projection_nodes
             INDEXED BY SQLITE_AUTOINDEX_ORCHESTRATION_V2_PROJECTION_NODES_1
             WHERE thread_id = 't1' AND node_id > 'n1'",
            &params! {},
        )?
        .contains("PK_RANGE_SCAN")
    );
    assert!(
        explain(
            "SELECT payload_json FROM orchestration_v2_projection_nodes
             INDEXED BY sqlite_autoindex_orchestration_v2_projection_nodes_1
             WHERE thread_id = 't1'",
            &params! {},
        )?
        .contains("FULL_SCAN")
    );
    assert!(
        explain(
            "SELECT MAX(node_id) AS m FROM orchestration_v2_projection_nodes
             INDEXED BY sqlite_autoindex_orchestration_v2_projection_nodes_1",
            &params! {},
        )?
        .contains("TABLE_MIN_MAX")
    );
    assert_eq!(
        db.query_sql(
            "SELECT MAX(node_id) AS m FROM orchestration_v2_projection_nodes
             INDEXED BY sqlite_autoindex_orchestration_v2_projection_nodes_1",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<String>("m")?,
        "n3"
    );

    // 3. Composite PK: sqlite_autoindex_edges_1 forces composite PK lookup/prefix scan over edges_tag_idx
    assert!(
        explain(
            "SELECT b FROM edges INDEXED BY sqlite_autoindex_edges_1 WHERE tag = 'hot' AND a = 'a1'",
            &params! {},
        )?
        .contains("PK_PREFIX_SCAN")
    );
    assert_eq!(
        db.query_sql(
            "SELECT b FROM edges INDEXED BY sqlite_autoindex_edges_1 WHERE tag = 'hot' AND a = 'a1' ORDER BY b",
            &params! {},
        )?
        .iter()
        .map(|r| r.get::<String>("b").unwrap())
        .collect::<Vec<_>>(),
        vec!["b1", "b2"]
    );

    // 4. Non-rowid PK + anonymous UNIQUE constraints: _1 = PK, _2 = __uq_email, _3 = uq_accounts_1
    assert!(
        explain(
            "SELECT id FROM accounts INDEXED BY sqlite_autoindex_accounts_1 WHERE tenant_id = 'ten1' AND id = 'acc1'",
            &params! {},
        )?
        .contains("PK_LOOKUP")
    );
    assert!(
        explain(
            "SELECT id FROM accounts INDEXED BY sqlite_autoindex_accounts_2 WHERE email = 'b@example.com'",
            &params! {},
        )?
        .contains("INDEX_SCAN USING __uq_email")
    );
    assert_eq!(
        db.query_sql(
            "SELECT id FROM accounts INDEXED BY sqlite_autoindex_accounts_2 WHERE email = 'b@example.com'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<String>("id")?,
        "acc2"
    );
    assert!(
        explain(
            "SELECT id FROM accounts INDEXED BY sqlite_autoindex_accounts_3 WHERE tenant_id = 'ten1' AND slug = 'slug2'",
            &params! {},
        )?
        .contains("INDEX_SCAN USING uq_accounts_1")
    );
    assert_eq!(
        db.query_sql(
            "SELECT id FROM accounts INDEXED BY sqlite_autoindex_accounts_3 WHERE tenant_id = 'ten1' AND slug = 'slug2'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<String>("id")?,
        "acc2"
    );

    // 5. INTEGER PRIMARY KEY + anonymous UNIQUE constraints: _1 = __uq_email, _2 = uq_int_accounts_1
    assert!(
        explain(
            "SELECT id FROM int_accounts INDEXED BY sqlite_autoindex_int_accounts_1 WHERE email = 'a@example.com'",
            &params! {},
        )?
        .contains("INDEX_SCAN USING __uq_email")
    );
    assert!(
        explain(
            "SELECT id FROM int_accounts INDEXED BY sqlite_autoindex_int_accounts_2 WHERE tenant_id = 'ten1' AND slug = 'slug2'",
            &params! {},
        )?
        .contains("INDEX_SCAN USING uq_int_accounts_1")
    );

    // 6. Out-of-range, wrong-table, slot 0, or INTEGER-PK-only autoindex names fail with `no such index`
    for bad_sql in [
        "SELECT id FROM accounts INDEXED BY sqlite_autoindex_accounts_0",
        "SELECT id FROM accounts INDEXED BY sqlite_autoindex_accounts_4",
        "SELECT id FROM accounts INDEXED BY sqlite_autoindex_other_1",
        "SELECT id FROM int_accounts INDEXED BY sqlite_autoindex_int_accounts_3",
        "SELECT id FROM int_only INDEXED BY sqlite_autoindex_int_only_1",
    ] {
        let err = db.query_sql(bad_sql, &params! {}).unwrap_err().to_string();
        assert!(
            err.contains("no such index"),
            "expected `no such index` for `{bad_sql}`, got: {err}"
        );
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue53_aggregate_filter_where_and_total() -> Result<(), Box<dyn std::error::Error>> {
    let db = Database::builder().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE threads (
           thread_id TEXT PRIMARY KEY,
           workspace TEXT NOT NULL,
           updated_at TEXT NOT NULL,
           score INTEGER,
           deleted_at TEXT,
           archived_at TEXT
         );
         INSERT INTO threads VALUES
           ('t1', 'w1', '2026-01-05', 10, NULL, NULL),
           ('t2', 'w1', '2026-01-04', 20, NULL, NULL),
           ('t3', 'w1', '2026-01-03', 20, NULL, NULL),
           ('t4', 'w2', '2026-01-02', NULL, NULL, NULL),
           ('t5', 'w2', '2026-01-01', 5, NULL, NULL),
           ('t6', 'w1', '2026-01-06', 99, '2026-01-06', NULL);",
    )?;

    // 1. Exact ProjectionStore.listThreads pagination query (COUNT(*) FILTER (WHERE ... (SELECT ...)))
    let page_rows = db.query_sql(
        "WITH filtered AS (
           SELECT thread_id, updated_at
           FROM threads
           WHERE deleted_at IS NULL AND archived_at IS NULL
         ),
         page AS (
           SELECT thread_id, updated_at
           FROM filtered
           ORDER BY updated_at DESC, thread_id DESC
           LIMIT 2 OFFSET 1
         )
         SELECT
           (SELECT COUNT(*) FROM filtered) AS total_count,
           COUNT(*) FILTER (WHERE updated_at > (SELECT MAX(updated_at) FROM page)) AS has_prev_count,
           COUNT(*) FILTER (WHERE updated_at < (SELECT MIN(updated_at) FROM page)) AS has_next_count
         FROM filtered",
        &params! {},
    )?;
    assert_eq!(page_rows.len(), 1);
    let r = page_rows.first().unwrap();
    assert_eq!(r.get::<i64>("total_count")?, 5);
    assert_eq!(r.get::<i64>("has_prev_count")?, 1);
    assert_eq!(r.get::<i64>("has_next_count")?, 2);

    // 2. All aggregate families with FILTER (WHERE ...) + TOTAL() + GROUP BY + HAVING
    let agg_rows = db.query_sql(
        "SELECT
           workspace,
           COUNT(*) FILTER (WHERE deleted_at IS NULL) AS live_cnt,
           COUNT(score) FILTER (WHERE deleted_at IS NULL) AS scored_cnt,
           COUNT(DISTINCT score) FILTER (WHERE deleted_at IS NULL) AS distinct_scores,
           SUM(score) FILTER (WHERE score >= 15 AND deleted_at IS NULL) AS big_sum,
           TOTAL(score) FILTER (WHERE score > 1000) AS empty_total,
           AVG(score) FILTER (WHERE deleted_at IS NULL) AS avg_live,
           MIN(score) FILTER (WHERE deleted_at IS NULL) AS min_live,
           MAX(score) FILTER (WHERE deleted_at IS NULL) AS max_live,
           GROUP_CONCAT(thread_id ORDER BY thread_id ASC) FILTER (WHERE deleted_at IS NULL) AS ids,
           json_group_array(thread_id) FILTER (WHERE score = 20) AS twenties,
           json_group_object(thread_id, score) FILTER (WHERE score IS NOT NULL AND deleted_at IS NULL) AS obj
         FROM threads
         GROUP BY workspace
         HAVING COUNT(*) FILTER (WHERE deleted_at IS NULL) >= 2
         ORDER BY workspace ASC",
        &params! {},
    )?;
    assert_eq!(agg_rows.len(), 2);
    let w1 = agg_rows.get(0).unwrap();
    assert_eq!(w1.get::<String>("workspace")?, "w1");
    assert_eq!(w1.get::<i64>("live_cnt")?, 3);
    assert_eq!(w1.get::<i64>("scored_cnt")?, 3);
    assert_eq!(w1.get::<i64>("distinct_scores")?, 2);
    assert_eq!(w1.get::<i64>("big_sum")?, 40);
    assert!((w1.get::<f64>("empty_total")? - 0.0).abs() < 1e-9);
    assert_eq!(w1.get::<i64>("min_live")?, 10);
    assert_eq!(w1.get::<i64>("max_live")?, 20);
    assert_eq!(w1.get::<String>("ids")?, "t1,t2,t3");
    assert_eq!(w1.get::<String>("twenties")?, r#"["t2","t3"]"#);

    let w2 = agg_rows.get(1).unwrap();
    assert_eq!(w2.get::<String>("workspace")?, "w2");
    assert_eq!(w2.get::<i64>("live_cnt")?, 2);
    assert_eq!(w2.get::<i64>("scored_cnt")?, 1);
    assert_eq!(w2.get::<Option<i64>>("big_sum")?, None);
    assert!((w2.get::<f64>("empty_total")? - 0.0).abs() < 1e-9);
    assert_eq!(w2.get::<String>("twenties")?, "[]");
    assert_eq!(w2.get::<String>("obj")?, r#"{"t5":5}"#);

    // 3. FILTER on empty table produces exact SQLite defaults
    let empty_agg = db.query_sql(
        "SELECT
           COUNT(*) FILTER (WHERE score > 0) AS c,
           SUM(score) FILTER (WHERE score > 0) AS s,
           TOTAL(score) FILTER (WHERE score > 0) AS t,
           json_group_array(thread_id) FILTER (WHERE score > 0) AS a,
           json_group_object(thread_id, score) FILTER (WHERE score > 0) AS o
         FROM threads WHERE 0",
        &params! {},
    )?;
    let er = empty_agg.first().unwrap();
    assert_eq!(er.get::<i64>("c")?, 0);
    assert_eq!(er.get::<Option<i64>>("s")?, None);
    assert!((er.get::<f64>("t")? - 0.0).abs() < 1e-9);
    assert_eq!(er.get::<String>("a")?, "[]");
    assert_eq!(er.get::<String>("o")?, "{}");

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue54_minmax_wrappers_and_where_scalar_subquery_folding()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::builder().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE events (
           seq INTEGER PRIMARY KEY,
           stream_id TEXT NOT NULL,
           stream_version INTEGER NOT NULL
         );
         CREATE INDEX events_stream_ver_idx ON events (stream_id, stream_version DESC);
         CREATE TABLE turn_items (
           turn_item_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           ordinal INTEGER NOT NULL,
           payload TEXT NOT NULL
         );
         CREATE INDEX turn_items_thread_ord_idx ON turn_items (thread_id, ordinal);",
    )?;

    let explain = |sql: &str,
                   p: &std::collections::HashMap<String, Value>|
     -> Result<String, Box<dyn std::error::Error>> {
        Ok(db
            .query_sql(&format!("EXPLAIN QUERY PLAN {sql}"), p)?
            .iter()
            .map(|r| r.get::<String>("detail").unwrap())
            .collect::<Vec<_>>()
            .join("\n"))
    };

    // 1. Empty table wrapped MIN/MAX seek: COALESCE returns 0, bare MAX+1 returns NULL
    assert_eq!(
        db.query_sql(
            "SELECT COALESCE(MAX(seq), 0) AS next_seq FROM events",
            &params! {}
        )?
        .first()
        .unwrap()
        .get::<i64>("next_seq")?,
        0
    );
    assert_eq!(
        db.query_sql(
            "SELECT MAX(stream_version) + 1 AS next_ver FROM events WHERE stream_id = 's1'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<Option<i64>>("next_ver")?,
        None
    );

    // Seed 2,000 events and 2,500 turn_items across two threads & ordinal bands
    db.transaction(|tx| {
        for i in 1_i64..=2000 {
            tx.execute_sql(
                "INSERT INTO events VALUES (?, ?, ?)",
                &params! { "1" => i, "2" => format!("s{}", i % 5), "3" => i },
            )?;
        }
        for i in 0_i64..2500 {
            let ordinal = if i < 1500 {
                1000 + i
            } else {
                1_000_000 + (i - 1500)
            };
            tx.execute_sql(
                "INSERT INTO turn_items VALUES (?, ?, ?, ?)",
                &params! {
                    "1" => format!("ti-{i:04}"),
                    "2" => if i % 4 == 0 { "t2" } else { "t1" },
                    "3" => ordinal,
                    "4" => "x"
                },
            )?;
        }
        Ok(())
    })?;

    // 2. Unfiltered wrapped MIN/MAX uses TABLE_MIN_MAX
    let eqp_unfiltered = explain("SELECT COALESCE(MAX(seq), 0) AS v FROM events", &params! {})?;
    assert!(
        eqp_unfiltered.contains("TABLE_MIN_MAX"),
        "expected TABLE_MIN_MAX, got: {eqp_unfiltered}"
    );
    assert_eq!(
        db.query_sql("SELECT COALESCE(MAX(seq), 0) AS v FROM events", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("v")?,
        2000
    );
    assert_eq!(
        db.query_sql(
            "SELECT COALESCE(MIN(seq) + 10, 0) AS v FROM events",
            &params! {}
        )?
        .first()
        .unwrap()
        .get::<i64>("v")?,
        11
    );

    // 3. Filtered wrapped MAX(stream_version) + 1 uses INDEX_SCAN + STREAM MIN_MAX
    let q_ver = "SELECT MAX(stream_version) + 1 AS next_ver FROM events WHERE stream_id = ?";
    let eqp_ver = explain(q_ver, &params! { "1" => "s1" })?;
    assert!(
        eqp_ver.contains("INDEX_SCAN USING events_stream_ver_idx")
            && eqp_ver.contains("STREAM MIN_MAX"),
        "expected INDEX_SCAN + STREAM MIN_MAX, got: {eqp_ver}"
    );
    assert_eq!(
        db.query_sql(q_ver, &params! { "1" => "s1" })?
            .first()
            .unwrap()
            .get::<i64>("next_ver")?,
        1997
    );

    // 4. Uncorrelated scalar subqueries in WHERE BETWEEN fold before plan_access -> INDEX_RANGE_SCAN + STREAM MIN_MAX Desc
    let q_band = "WITH bounds AS (
           SELECT 1000000 AS base
         )
         SELECT MAX(ordinal) AS max_ord
         FROM turn_items
         WHERE thread_id = ?
           AND ordinal BETWEEN (SELECT COALESCE(base, 0) FROM bounds)
                           AND (SELECT COALESCE(base, 0) FROM bounds) + 999999";
    let eqp_band = explain(q_band, &params! { "1" => "t1" })?;
    assert!(
        eqp_band.contains("INDEX_RANGE_SCAN USING turn_items_thread_ord_idx")
            && eqp_band.contains("STREAM MIN_MAX Desc"),
        "expected INDEX_RANGE_SCAN + STREAM MIN_MAX Desc, got: {eqp_band}"
    );
    assert_eq!(
        db.query_sql(q_band, &params! { "1" => "t1" })?
            .first()
            .unwrap()
            .get::<i64>("max_ord")?,
        1_000_999
    );
    // Wrapped MAX + 1 with folded CTE scalar subqueries
    let q_band_wrap = "WITH bounds AS (
           SELECT 1000000 AS base
         )
         SELECT COALESCE(MAX(ordinal) + 1, 1000000) AS next_ord
         FROM turn_items
         WHERE thread_id = ?
           AND ordinal BETWEEN (SELECT COALESCE(base, 0) FROM bounds)
                           AND (SELECT COALESCE(base, 0) FROM bounds) + 999999";
    assert_eq!(
        db.query_sql(q_band_wrap, &params! { "1" => "t1" })?
            .first()
            .unwrap()
            .get::<i64>("next_ord")?,
        1_001_000
    );
    assert_eq!(
        db.query_sql(q_band_wrap, &params! { "1" => "t_missing" })?
            .first()
            .unwrap()
            .get::<i64>("next_ord")?,
        1_000_000
    );

    // 5. Soundness: scalar subquery returning >1 row in a dead OR branch does not error eagerly
    let dead_branch = db.query_sql(
        "SELECT COUNT(*) AS c FROM events WHERE seq = 1 OR seq = (SELECT seq FROM events)",
        &params! {},
    );
    // Row seq = 2 evaluates the OR right branch and raises multi-row error, while seq = 1 only
    // never evaluates it if scoped to seq = 1:
    assert!(dead_branch.is_err());
    let safe_dead = db.query_sql(
        "SELECT seq FROM events WHERE seq = 1 AND (1 = 1 OR seq = (SELECT seq FROM events))",
        &params! {},
    )?;
    assert_eq!(safe_dead.len(), 1);

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue55_join_empty_lhs_rhs_pushdown_and_unique_pk_reorder()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::builder().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE threads (
           thread_id TEXT PRIMARY KEY,
           deleted_at TEXT,
           archived_at TEXT
         );
         CREATE TABLE runs (
           run_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           status TEXT NOT NULL,
           payload_json TEXT NOT NULL
         );
         CREATE INDEX runs_thread_status_idx ON runs (thread_id, status);
         CREATE TABLE messages (
           message_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           payload_json TEXT NOT NULL
         );
         CREATE INDEX messages_thread_idx ON messages (thread_id);
         CREATE TABLE turn_items (
           turn_item_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           run_id TEXT NOT NULL,
           type TEXT NOT NULL,
           status TEXT NOT NULL,
           updated_at TEXT NOT NULL,
           payload_json TEXT NOT NULL
         );
         CREATE INDEX turn_items_active_run_idx
           ON turn_items (thread_id, run_id, status, updated_at, turn_item_id)
           WHERE status IN ('pending', 'running', 'waiting');",
    )?;

    db.transaction(|tx| {
        for t in 0..20 {
            tx.execute_sql(
                "INSERT INTO threads VALUES (?, NULL, NULL)",
                &params! { "1" => format!("t{t}") },
            )?;
        }
        for i in 0..500 {
            tx.execute_sql(
                "INSERT INTO messages VALUES (?, ?, ?)",
                &params! {
                    "1" => format!("m{i}"),
                    "2" => format!("t{}", i % 20),
                    "3" => format!(r#"{{"id":"m{i}","text":"hello {i}"}}"#)
                },
            )?;
            let status = if i == 42 { "running" } else { "completed" };
            let payload = if i == 77 {
                r#"{"userMessageId":null}"#.to_owned()
            } else {
                format!(r#"{{"userMessageId":"m{i}"}}"#)
            };
            tx.execute_sql(
                "INSERT INTO runs VALUES (?, ?, ?, ?)",
                &params! {
                    "1" => format!("r{i}"),
                    "2" => format!("t{}", i % 20),
                    "3" => status,
                    "4" => payload
                },
            )?;
            let item_status = if i == 42 { "waiting" } else { "completed" };
            let item_type = if i == 42 { "secret_request" } else { "message" };
            tx.execute_sql(
                "INSERT INTO turn_items VALUES (?, ?, ?, ?, ?, ?, ?)",
                &params! {
                    "1" => format!("ti{i}"),
                    "2" => format!("t{}", i % 20),
                    "3" => format!("r{i}"),
                    "4" => item_type,
                    "5" => item_status,
                    "6" => format!("2026-01-01T00:{:02}:00Z", i % 60),
                    "7" => format!(r#"{{"secret":"s{i}"}}"#)
                },
            )?;
        }
        Ok(())
    })?;

    let explain = |sql: &str,
                   p: &std::collections::HashMap<String, Value>|
     -> Result<String, Box<dyn std::error::Error>> {
        Ok(db
            .query_sql(&format!("EXPLAIN QUERY PLAN {sql}"), p)?
            .iter()
            .map(|r| r.get::<String>("detail").unwrap())
            .collect::<Vec<_>>()
            .join("\n"))
    };

    // 1. Bug 1 & Bug 2a: correlated CROSS JOIN with empty LHS (19 threads) and active LHS (1 thread)
    //    + partial index INDEXED BY on RHS
    let pending = db.query_sql(
        "SELECT t.thread_id, (
           SELECT secret.payload_json
           FROM runs r INDEXED BY runs_thread_status_idx
           CROSS JOIN turn_items secret INDEXED BY turn_items_active_run_idx
           WHERE r.thread_id = t.thread_id
             AND r.status IN ('preparing', 'starting', 'running', 'waiting')
             AND secret.thread_id = t.thread_id
             AND secret.run_id = r.run_id
             AND secret.status IN ('pending', 'running', 'waiting')
             AND secret.type = 'secret_request'
             AND secret.status = 'waiting'
           ORDER BY secret.updated_at DESC, secret.turn_item_id DESC
           LIMIT 1
         ) AS s
         FROM threads t
         WHERE t.deleted_at IS NULL AND t.archived_at IS NULL
         ORDER BY t.thread_id ASC",
        &params! {},
    )?;
    assert_eq!(pending.len(), 20);
    let active_row = pending
        .iter()
        .find(|r| r.get::<String>("thread_id").unwrap() == "t2")
        .unwrap();
    assert_eq!(
        active_row.get::<Option<String>>("s")?,
        Some(r#"{"secret":"s42"}"#.to_owned())
    );
    let idle_row = pending
        .iter()
        .find(|r| r.get::<String>("thread_id").unwrap() == "t0")
        .unwrap();
    assert_eq!(idle_row.get::<Option<String>>("s")?, None);

    // Invalid INDEXED BY on RHS still raises error even when LHS is empty
    assert!(
        db.query_sql(
            "SELECT secret.turn_item_id
             FROM runs r
             CROSS JOIN turn_items secret INDEXED BY does_not_exist
             WHERE r.run_id = 'no_such_run'",
            &params! {},
        )
        .is_err()
    );

    // 2. Bug 2b: getRunMessage unique RHS PK reorder -> REORDER INNER JOIN runs PK_LOOKUP -> messages
    let q_msg = "SELECT message.payload_json
         FROM messages AS message
         JOIN runs AS run
           ON message.message_id = json_extract(run.payload_json, '$.userMessageId')
         WHERE run.thread_id = ? AND run.run_id = ?
           AND message.thread_id = ?";
    let eqp_msg = explain(q_msg, &params! { "1" => "t5", "2" => "r25", "3" => "t5" })?;
    assert!(
        eqp_msg.contains("REORDER INNER JOIN runs PK_LOOKUP -> messages"),
        "expected unique RHS PK reorder, got: {eqp_msg}"
    );
    let matched = db.query_sql(q_msg, &params! { "1" => "t5", "2" => "r25", "3" => "t5" })?;
    assert_eq!(matched.len(), 1);
    assert_eq!(
        matched.first().unwrap().get::<String>("payload_json")?,
        r#"{"id":"m25","text":"hello 25"}"#
    );
    // Missing run_id -> 0 rows
    assert!(
        db.query_sql(
            q_msg,
            &params! { "1" => "t5", "2" => "r_missing", "3" => "t5" }
        )?
        .is_empty()
    );
    // Mismatched run.thread_id -> 0 rows
    assert!(
        db.query_sql(q_msg, &params! { "1" => "t0", "2" => "r25", "3" => "t5" })?
            .is_empty()
    );
    // NULL userMessageId -> 0 rows (no scan!)
    assert!(
        db.query_sql(q_msg, &params! { "1" => "t17", "2" => "r77", "3" => "t17" })?
            .is_empty()
    );
    // Aggregate COUNT(*) when reordered RHS is empty -> 0
    assert_eq!(
        db.query_sql(
            "SELECT COUNT(*) AS c
             FROM messages AS message
             JOIN runs AS run
               ON message.message_id = json_extract(run.payload_json, '$.userMessageId')
             WHERE run.run_id = 'r_missing'",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<i64>("c")?,
        0
    );

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue56_update_skips_untouched_indexes_fts_and_fks_while_staying_consistent()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::builder().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE workspaces (
           workspace_id TEXT PRIMARY KEY
         );
         CREATE TABLE threads (
           thread_id TEXT PRIMARY KEY,
           workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
           slug TEXT NOT NULL UNIQUE,
           title TEXT NOT NULL,
           updated_at TEXT NOT NULL,
           deleted_at TEXT,
           payload_json TEXT NOT NULL
         );
         CREATE INDEX threads_updated_idx ON threads (updated_at);
         CREATE INDEX threads_live_kind_idx
           ON threads ((json_extract(payload_json, '$.kind')), updated_at)
           WHERE deleted_at IS NULL;
         CREATE INDEX threads_tag_idx
           ON threads ((json_extract(payload_json, '$.tag')))
           WHERE json_extract(payload_json, '$.active') = 1;
         CREATE VIRTUAL TABLE threads_fts USING fts5(title, content='threads', content_rowid='rowid');
         CREATE TABLE runs (
           run_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL REFERENCES threads(thread_id)
         );
         INSERT INTO workspaces VALUES ('w1'), ('w2');
         INSERT INTO threads VALUES
           ('t1', 'w1', 'alpha', 'First Thread', '2026-01-01', NULL, '{\"kind\":\"chat\",\"tag\":\"core\",\"active\":1}'),
           ('t2', 'w1', 'beta', 'Second Thread', '2026-01-01', NULL, '{\"kind\":\"task\",\"tag\":\"ops\",\"active\":1}');
         INSERT INTO threads_fts(rowid, title) SELECT rowid, title FROM threads;
         INSERT INTO runs VALUES ('r1', 't1');",
    )?;

    // 1. Touching ONLY updated_at (fast path allowed despite incoming+outgoing FKs!) keeps all
    //    untouched expression/partial/unique/FTS indexes intact & queryable.
    db.execute_sql(
        "UPDATE threads SET updated_at = '2026-02-01' WHERE thread_id = 't1'",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql(
            "SELECT thread_id, updated_at FROM threads WHERE json_extract(payload_json, '$.tag') = 'core' AND json_extract(payload_json, '$.active') = 1",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<String>("updated_at")?,
        "2026-02-01"
    );
    assert_eq!(
        db.query_sql(
            "SELECT thread_id FROM threads WHERE json_extract(payload_json, '$.kind') = 'chat' AND deleted_at IS NULL ORDER BY updated_at DESC",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<String>("thread_id")?,
        "t1"
    );

    // 2. Updating payload_json DOES update the JSON expression & partial indexes
    db.execute_sql(
        "UPDATE threads SET payload_json = '{\"kind\":\"review\",\"tag\":\"newtag\",\"active\":1}' WHERE thread_id = 't1'",
        &params! {},
    )?;
    assert!(
        db.query_sql(
            "SELECT thread_id FROM threads WHERE json_extract(payload_json, '$.tag') = 'core' AND json_extract(payload_json, '$.active') = 1",
            &params! {},
        )?
        .is_empty()
    );
    assert_eq!(
        db.query_sql(
            "SELECT thread_id FROM threads WHERE json_extract(payload_json, '$.tag') = 'newtag' AND json_extract(payload_json, '$.active') = 1",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<String>("thread_id")?,
        "t1"
    );

    // 3. Updating UNIQUE / outgoing FK / incoming FK columns still strictly enforces constraints
    assert!(
        db.execute_sql(
            "UPDATE threads SET slug = 'beta' WHERE thread_id = 't1'",
            &params! {}
        )
        .is_err()
    );
    assert!(
        db.execute_sql(
            "UPDATE threads SET workspace_id = 'w_missing' WHERE thread_id = 't1'",
            &params! {},
        )
        .is_err()
    );
    assert!(
        db.execute_sql(
            "UPDATE threads SET thread_id = 't1_renamed' WHERE thread_id = 't1'",
            &params! {},
        )
        .is_err()
    );

    // 4. ON CONFLICT DO UPDATE touching only updated_at also preserves untouched indexes
    db.execute_sql(
        "INSERT INTO threads VALUES ('t1', 'w1', 'alpha', 'First Thread', '2026-03-01', NULL, '{\"kind\":\"ignored\"}')
         ON CONFLICT(thread_id) DO UPDATE SET updated_at = excluded.updated_at",
        &params! {},
    )?;
    assert_eq!(
        db.query_sql(
            "SELECT updated_at FROM threads WHERE json_extract(payload_json, '$.tag') = 'newtag' AND json_extract(payload_json, '$.active') = 1",
            &params! {},
        )?
        .first()
        .unwrap()
        .get::<String>("updated_at")?,
        "2026-03-01"
    );

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue52_not_materialized_cte_flattening_streaming_left_join_and_positional_tuples()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::builder().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE runs (
           run_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           status TEXT NOT NULL
         );
         CREATE TABLE items (
           turn_item_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           run_id TEXT,
           ordinal INTEGER NOT NULL,
           type TEXT NOT NULL,
           inline_work_output INTEGER NOT NULL DEFAULT 0,
           payload_json TEXT NOT NULL
         );
         CREATE INDEX items_window_ordinal_idx
           ON items (thread_id, ordinal, turn_item_id, run_id, type, inline_work_output);
         CREATE INDEX items_thread_type_idx
           ON items (thread_id, type, ordinal DESC);",
    )?;

    let big_payload = format!(r#"{{"body":"{}"}}"#, "x".repeat(2048));
    db.transaction(|tx| {
        for r in 0..20 {
            let status = if r == 19 { "rolled_back" } else { "completed" };
            tx.execute_sql(
                "INSERT INTO runs VALUES (?, 't1', ?)",
                &params! { "1" => format!("r{r}"), "2" => status },
            )?;
        }
        for i in 0_i64..1000 {
            let run_id: Value = if i == 999 {
                Value::Null
            } else {
                Value::Str(format!("r{}", i % 20))
            };
            let item_type = if i % 50 == 0 {
                "user_message"
            } else {
                "tool_call"
            };
            tx.execute_sql(
                "INSERT INTO items VALUES (?, 't1', ?, ?, ?, 1, ?)",
                &params! {
                    "1" => format!("ti-{i:04}"),
                    "2" => run_id,
                    "3" => i,
                    "4" => item_type,
                    "5" => big_payload.clone()
                },
            )?;
        }
        Ok(())
    })?;

    let explain = |sql: &str| -> Result<String, Box<dyn std::error::Error>> {
        Ok(db
            .query_sql(&format!("EXPLAIN QUERY PLAN {sql}"), &params! {})?
            .iter()
            .map(|r| r.get::<String>("detail").unwrap())
            .collect::<Vec<_>>()
            .join("\n"))
    };

    // 1. Case A: 2-CTE AS NOT MATERIALIZED chain + LEFT JOIN runs + INDEXED BY + ORDER BY DESC LIMIT 50
    let case_a = "WITH eligible_scan AS NOT MATERIALIZED (
           SELECT item.rowid AS item_rowid, item.ordinal, item.turn_item_id, item.run_id, item.type
           FROM items AS item INDEXED BY items_window_ordinal_idx
           LEFT JOIN runs AS run ON run.run_id = item.run_id
           WHERE item.thread_id = 't1'
             AND item.inline_work_output >= 0
             AND (run.status IS NULL OR run.status <> 'rolled_back')
         ), window_items AS NOT MATERIALIZED (
           SELECT item_rowid, ordinal, turn_item_id, run_id, type FROM eligible_scan
         )
         SELECT item_rowid, ordinal, turn_item_id, run_id, type
         FROM window_items
         WHERE ordinal >= 0
         ORDER BY ordinal DESC, turn_item_id DESC
         LIMIT 50";
    let eqp_a = explain(case_a)?;
    assert!(
        eqp_a.contains("INDEX_RANGE_SCAN USING items_window_ordinal_idx")
            && eqp_a.contains("STREAM PAGE LEFT_PK_JOIN Desc"),
        "expected flattened INDEX_RANGE_SCAN + STREAM PAGE LEFT_PK_JOIN Desc, got: {eqp_a}"
    );
    let res_a = db.query_sql(case_a, &params! {})?;
    assert_eq!(res_a.len(), 50);
    // First row is ordinal 999 (NULL run_id included!), ordinal 979/959 (r19 rolled_back) excluded!
    assert_eq!(res_a.first().unwrap().get::<i64>("ordinal")?, 999);
    assert!(res_a.first().unwrap().get::<i64>("item_rowid")? >= 1);
    assert!(
        res_a
            .iter()
            .all(|r| r.get::<Option<String>>("run_id").unwrap().as_deref() != Some("r19"))
    );

    // 2. Case B: NOT MATERIALIZED selecting payload_json, outer filters type='user_message' -> items_thread_type_idx
    let case_b = "WITH eligible AS NOT MATERIALIZED (
           SELECT item.rowid AS item_rowid, item.payload_json, item.ordinal, item.type
           FROM items AS item
           LEFT JOIN runs AS run ON run.run_id = item.run_id
           WHERE item.thread_id = 't1'
             AND (run.status IS NULL OR run.status <> 'rolled_back')
         )
         SELECT ordinal, payload_json
         FROM eligible
         WHERE type = 'user_message'
         ORDER BY ordinal DESC
         LIMIT 10";
    let eqp_b = explain(case_b)?;
    assert!(
        eqp_b.contains("INDEX_SCAN USING items_thread_type_idx")
            && eqp_b.contains("STREAM PAGE LEFT_PK_JOIN Asc"),
        "expected flattened INDEX_SCAN items_thread_type_idx + STREAM PAGE LEFT_PK_JOIN Asc, got: {eqp_b}"
    );
    let res_b = db.query_sql(case_b, &params! {})?;
    assert_eq!(res_b.len(), 10);
    assert_eq!(res_b.first().unwrap().get::<i64>("ordinal")?, 950);
    assert_eq!(
        res_b.first().unwrap().get::<String>("payload_json")?,
        big_payload
    );

    // 3. Explicit AS MATERIALIZED barrier is honored and executes via positional tuples with identical results
    let case_mat = "WITH eligible_scan AS MATERIALIZED (
           SELECT item.rowid AS item_rowid, item.ordinal, item.turn_item_id, item.run_id, item.type
           FROM items AS item
           LEFT JOIN runs AS run ON run.run_id = item.run_id
           WHERE item.thread_id = 't1'
             AND (run.status IS NULL OR run.status <> 'rolled_back')
         ), window_items AS MATERIALIZED (
           SELECT item_rowid, ordinal, turn_item_id, run_id, type FROM eligible_scan
         )
         SELECT item_rowid, ordinal, turn_item_id, run_id, type
         FROM window_items
         WHERE ordinal >= 0
         ORDER BY ordinal DESC, turn_item_id DESC
         LIMIT 50";
    let eqp_mat = explain(case_mat)?;
    assert!(
        eqp_mat.contains("CTE eligible_scan") && eqp_mat.contains("CTE_SCAN window_items"),
        "AS MATERIALIZED must keep materialization barrier, got: {eqp_mat}"
    );
    let res_mat = db.query_sql(case_mat, &params! {})?;
    assert_eq!(res_mat.len(), res_a.len());
    for i in 0..res_a.len() {
        assert_eq!(
            res_mat.get(i).unwrap().get::<i64>("ordinal")?,
            res_a.get(i).unwrap().get::<i64>("ordinal")?
        );
        assert_eq!(
            res_mat.get(i).unwrap().get::<String>("turn_item_id")?,
            res_a.get(i).unwrap().get::<String>("turn_item_id")?
        );
    }

    // 4. Case C: 4-CTE chain flattens completely
    let case_c = "WITH c1 AS NOT MATERIALIZED (
           SELECT turn_item_id, ordinal, type FROM items WHERE thread_id = 't1'
         ), c2 AS NOT MATERIALIZED (
           SELECT turn_item_id, ordinal, type FROM c1 WHERE ordinal >= 100
         ), c3 AS NOT MATERIALIZED (
           SELECT turn_item_id, ordinal FROM c2 WHERE type = 'user_message'
         ), c4 AS NOT MATERIALIZED (
           SELECT turn_item_id, ordinal FROM c3
         )
         SELECT turn_item_id, ordinal FROM c4 ORDER BY ordinal DESC LIMIT 5";
    let eqp_c = explain(case_c)?;
    assert!(
        eqp_c.contains("INDEX_RANGE_SCAN USING items_thread_type_idx")
            && eqp_c.contains("STREAM PAGE"),
        "expected 4-CTE chain to flatten to indexed streaming page, got: {eqp_c}"
    );
    let res_c = db.query_sql(case_c, &params! {})?;
    assert_eq!(
        res_c
            .iter()
            .map(|r| r.get::<i64>("ordinal").unwrap())
            .collect::<Vec<_>>(),
        vec![950, 900, 850, 800, 750]
    );

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue57_and_58_dead_left_join_derived_flatten_join_cte_expr_probe_and_need_cursor()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::builder().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE runs (
           run_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           ordinal INTEGER NOT NULL,
           status TEXT NOT NULL
         );
         CREATE INDEX runs_thread_ord_idx ON runs (thread_id, ordinal DESC);
         CREATE TABLE nodes (
           node_id TEXT PRIMARY KEY,
           root_node_id TEXT
         );
         CREATE TABLE run_attempts (
           attempt_id TEXT PRIMARY KEY,
           run_id TEXT NOT NULL,
           root_node_id TEXT NOT NULL,
           attempt_ordinal INTEGER NOT NULL,
           status TEXT NOT NULL
         );
         CREATE INDEX run_attempts_run_root_idx ON run_attempts (run_id, root_node_id, attempt_ordinal DESC);
         CREATE INDEX run_attempts_run_ord_idx ON run_attempts (run_id, attempt_ordinal DESC);
         CREATE TABLE turn_item_counts (
           thread_id TEXT NOT NULL,
           run_key TEXT NOT NULL,
           item_count INTEGER NOT NULL,
           PRIMARY KEY (thread_id, run_key)
         );
         CREATE TABLE turn_items (
           turn_item_id TEXT PRIMARY KEY,
           thread_id TEXT NOT NULL,
           run_id TEXT,
           node_id TEXT,
           ordinal INTEGER NOT NULL,
           type TEXT NOT NULL,
           inline_work_output INTEGER NOT NULL DEFAULT 0,
           payload_json TEXT NOT NULL
         );
         CREATE INDEX items_window_ordinal_idx
           ON turn_items (thread_id, ordinal, turn_item_id, run_id, type, inline_work_output);
         CREATE INDEX items_run_ordinal_idx
           ON turn_items (run_id, ordinal);
         CREATE TABLE non_unique_tags (
           tag_id TEXT PRIMARY KEY,
           item_id TEXT NOT NULL,
           label TEXT NOT NULL
         );",
    )?;

    let big_payload = format!(r#"{{"body":"{}"}}"#, "p".repeat(2048));
    db.transaction(|tx| {
        for r in 0_i64..20 {
            let status = if r == 19 { "rolled_back" } else { "completed" };
            tx.execute_sql(
                "INSERT INTO runs VALUES (?, 't1', ?, ?)",
                &params! { "1" => format!("r{r}"), "2" => r, "3" => status },
            )?;
            tx.execute_sql(
                "INSERT INTO nodes VALUES (?, ?)",
                &params! { "1" => format!("n{r}"), "2" => format!("root{r}") },
            )?;
            tx.execute_sql(
                "INSERT INTO run_attempts VALUES (?, ?, ?, 1, ?)",
                &params! {
                    "1" => format!("att-{r}-1"),
                    "2" => format!("r{r}"),
                    "3" => format!("root{r}"),
                    "4" => format!("ok-{r}")
                },
            )?;
            tx.execute_sql(
                "INSERT INTO turn_item_counts VALUES ('t1', ?, ?)",
                &params! { "1" => format!("r{r}"), "2" => if r % 2 == 0 { 200_i64 } else { 50_i64 } },
            )?;
        }
        for i in 0_i64..1000 {
            let r = i / 50;
            let local = i % 50;
            let item_type = if local == 0 { "user_message" } else { "tool_call" };
            tx.execute_sql(
                "INSERT INTO turn_items VALUES (?, 't1', ?, ?, ?, ?, 1, ?)",
                &params! {
                    "1" => format!("ti-{i:04}"),
                    "2" => format!("r{r}"),
                    "3" => format!("n{r}"),
                    "4" => i,
                    "5" => item_type,
                    "6" => big_payload.clone()
                },
            )?;
        }
        // 1-to-many rows for soundness check on dead LEFT JOIN elimination
        tx.execute_sql(
            "INSERT INTO non_unique_tags VALUES ('tag1', 'ti-0000', 'a'), ('tag2', 'ti-0000', 'b')",
            &params! {},
        )?;
        Ok(())
    })?;

    let explain = |sql: &str,
                   p: &std::collections::HashMap<String, Value>|
     -> Result<String, Box<dyn std::error::Error>> {
        Ok(db
            .query_sql(&format!("EXPLAIN QUERY PLAN {sql}"), p)?
            .iter()
            .map(|r| r.get::<String>("detail").unwrap())
            .collect::<Vec<_>>()
            .join("\n"))
    };

    // 1. Gap 1: Cascading dead 1-to-1 PK LEFT JOIN elimination (`attempt` -> `node` both eliminated!)
    let q_gap1 = "WITH eligible_scan AS NOT MATERIALIZED (
           SELECT item.rowid AS item_rowid, item.ordinal, item.turn_item_id, item.run_id, item.type,
                  run.status AS run_status, attempt.attempt_id, attempt.status AS attempt_status
           FROM turn_items AS item INDEXED BY items_window_ordinal_idx
           LEFT JOIN runs AS run ON run.run_id = item.run_id
           LEFT JOIN nodes AS node ON ? = 1 AND node.node_id = item.node_id
           LEFT JOIN run_attempts AS attempt ON ? = 1 AND attempt.attempt_id = (
             COALESCE(
               (SELECT attempt_id FROM run_attempts WHERE run_id = item.run_id AND root_node_id = COALESCE(node.root_node_id, item.node_id) ORDER BY attempt_ordinal DESC LIMIT 1),
               (SELECT attempt_id FROM run_attempts WHERE run_id = item.run_id ORDER BY attempt_ordinal DESC LIMIT 1)
             )
           )
           WHERE item.thread_id = ? AND (run.status IS NULL OR run.status <> 'rolled_back')
         )
         SELECT item_rowid, ordinal, turn_item_id, run_id, type
         FROM eligible_scan
         WHERE ordinal >= 0
         ORDER BY ordinal DESC, turn_item_id DESC
         LIMIT 20";
    let p_gap1 = params! { "1" => 1_i64, "2" => 1_i64, "3" => "t1" };
    let eqp_gap1 = explain(q_gap1, &p_gap1)?;
    assert!(
        eqp_gap1.contains("INDEX_RANGE_SCAN USING items_window_ordinal_idx")
            && eqp_gap1.contains("STREAM PAGE LEFT_PK_JOIN Desc")
            && !eqp_gap1.contains("JOIN Left nodes")
            && !eqp_gap1.contains("JOIN Left run_attempts"),
        "expected dead attempt+node LEFT JOINs eliminated, got:\n{eqp_gap1}"
    );
    let rows_gap1 = db.query_sql(q_gap1, &p_gap1)?;
    assert_eq!(rows_gap1.len(), 20);
    // Run 19 (ordinals 950..999) is rolled_back, so top item is ordinal 949 (r18)
    assert_eq!(rows_gap1.first().unwrap().get::<i64>("ordinal")?, 949);

    // Soundness: non-unique (1-to-many) LEFT JOIN MUST NOT be eliminated even when unreferenced!
    let dup_rows = db.query_sql(
        "SELECT item.turn_item_id
         FROM turn_items AS item
         LEFT JOIN non_unique_tags AS t ON t.item_id = item.turn_item_id
         WHERE item.turn_item_id = 'ti-0000'",
        &params! {},
    )?;
    assert_eq!(dup_rows.len(), 2);

    // 2. Gap 2: Expr/subquery PK probes in left_pk_join_stream_spec (`visible_tail` referencing attempt_status)
    let q_gap2 = "WITH eligible_scan AS NOT MATERIALIZED (
           SELECT item.rowid AS item_rowid, item.ordinal, item.turn_item_id, item.run_id,
                  attempt.attempt_id, attempt.status AS attempt_status
           FROM turn_items AS item INDEXED BY items_window_ordinal_idx
           LEFT JOIN runs AS run ON run.run_id = item.run_id
           LEFT JOIN nodes AS node ON ? = 1 AND node.node_id = item.node_id
           LEFT JOIN run_attempts AS attempt ON ? = 1 AND attempt.attempt_id = (
             COALESCE(
               (SELECT attempt_id FROM run_attempts WHERE run_id = item.run_id AND root_node_id = COALESCE(node.root_node_id, item.node_id) ORDER BY attempt_ordinal DESC LIMIT 1),
               (SELECT attempt_id FROM run_attempts WHERE run_id = item.run_id ORDER BY attempt_ordinal DESC LIMIT 1)
             )
           )
           WHERE item.thread_id = ? AND (run.status IS NULL OR run.status <> 'rolled_back')
         )
         SELECT ordinal, attempt_id, attempt_status
         FROM eligible_scan
         WHERE ordinal >= 0
         ORDER BY ordinal DESC, turn_item_id DESC
         LIMIT 10";
    let eqp_gap2 = explain(q_gap2, &p_gap1)?;
    assert!(
        eqp_gap2.contains("STREAM PAGE LEFT_PK_JOIN Desc")
            && eqp_gap2.contains("JOIN Left run_attempts"),
        "expected streaming LEFT_PK_JOIN with expr/subquery PK probe, got:\n{eqp_gap2}"
    );
    let rows_gap2_on = db.query_sql(q_gap2, &p_gap1)?;
    assert_eq!(rows_gap2_on.len(), 10);
    assert_eq!(
        rows_gap2_on
            .first()
            .unwrap()
            .get::<String>("attempt_status")?,
        "ok-18"
    );
    // When pre_probe_guard `? = 0`, attempt is NULL-padded without running probe
    let rows_gap2_off =
        db.query_sql(q_gap2, &params! { "1" => 1_i64, "2" => 0_i64, "3" => "t1" })?;
    assert_eq!(rows_gap2_off.len(), 10);
    assert_eq!(
        rows_gap2_off
            .first()
            .unwrap()
            .get::<Option<String>>("attempt_status")?,
        None
    );

    // 3. Gap 3: Flatten simple derived subqueries `FROM (SELECT ...) AS alias` (`candidate_runs`)
    let q_gap3_standalone = "SELECT item.run_id, item.ordinal
         FROM (
           SELECT item.run_id, item.ordinal, node.root_node_id
           FROM turn_items AS item INDEXED BY items_run_ordinal_idx
           LEFT JOIN runs AS run ON run.run_id = item.run_id
           LEFT JOIN nodes AS node ON node.node_id = item.node_id
           WHERE item.thread_id = 't1' AND (run.status IS NULL OR run.status <> 'rolled_back')
         ) AS item
         WHERE item.run_id = 'r4' AND item.ordinal >= 0
         ORDER BY item.ordinal ASC
         LIMIT 1";
    let eqp_gap3 = explain(q_gap3_standalone, &params! {})?;
    assert!(
        !eqp_gap3.contains("DERIVED_SCAN")
            && eqp_gap3.contains("INDEX_RANGE_SCAN USING items_run_ordinal_idx")
            && !eqp_gap3.contains("JOIN Left nodes"),
        "expected flattened derived subquery with dead node join eliminated, got:\n{eqp_gap3}"
    );
    let q_candidate_runs = "SELECT counts.run_key AS run_id
         FROM turn_item_counts AS counts
         WHERE counts.thread_id = ? AND counts.item_count > 150
           AND EXISTS (
             SELECT 1
             FROM (
               SELECT item.run_id, item.ordinal, attempt.status AS attempt_status
               FROM turn_items AS item INDEXED BY items_run_ordinal_idx
               LEFT JOIN runs AS run ON run.run_id = item.run_id
               LEFT JOIN nodes AS node ON node.node_id = item.node_id
               LEFT JOIN run_attempts AS attempt ON attempt.attempt_id = (
                 SELECT attempt_id FROM run_attempts WHERE run_id = item.run_id ORDER BY attempt_ordinal DESC LIMIT 1
               )
               WHERE item.thread_id = ? AND (run.status IS NULL OR run.status <> 'rolled_back')
             ) AS item
             WHERE item.run_id = counts.run_key AND item.ordinal >= 0
           )
         ORDER BY counts.run_key ASC";
    let cand_rows = db.query_sql(q_candidate_runs, &params! { "1" => "t1", "2" => "t1" })?;
    // Even runs 0,2,4,6,8,10,12,14,16,18 have item_count=200 and status='completed' (10 runs)
    assert_eq!(cand_rows.len(), 10);

    // 4. Gap 4: Inline AS NOT MATERIALIZED CTE on INNER / CROSS JOIN RHS (`run_starts`)
    let q_gap4 = "WITH eligible AS NOT MATERIALIZED (
           SELECT item.rowid AS item_rowid, item.ordinal, item.type, item.payload_json,
                  attempt.status AS attempt_status
           FROM turn_items AS item
           LEFT JOIN runs AS run ON run.run_id = item.run_id
           LEFT JOIN nodes AS node ON node.node_id = item.node_id
           LEFT JOIN run_attempts AS attempt ON attempt.attempt_id = (
             SELECT attempt_id FROM run_attempts WHERE run_id = item.run_id ORDER BY attempt_ordinal DESC LIMIT 1
           )
           WHERE item.thread_id = ? AND (run.status IS NULL OR run.status <> 'rolled_back')
         ),
         run_starts AS (
           SELECT start.ordinal, start.type
           FROM runs AS recent_run
           CROSS JOIN eligible AS start ON start.item_rowid = (
             SELECT first_input.rowid FROM turn_items AS first_input
             WHERE first_input.run_id = recent_run.run_id
               AND first_input.type IN ('user_message', 'notification')
             ORDER BY first_input.ordinal
             LIMIT 1
           )
           WHERE recent_run.thread_id = ?
           ORDER BY recent_run.ordinal DESC
           LIMIT 5
         )
         SELECT ordinal, type FROM run_starts";
    let p_gap4 = params! { "1" => "t1", "2" => "t1" };
    let eqp_gap4 = explain(q_gap4, &p_gap4)?;
    assert!(
        !eqp_gap4.contains("CTE eligible"),
        "expected eligible inlined into run_starts and pruned from CTE list, got:\n{eqp_gap4}"
    );
    let q_gap4_direct = "WITH eligible AS NOT MATERIALIZED (
           SELECT item.rowid AS item_rowid, item.ordinal, item.type, item.payload_json,
                  attempt.status AS attempt_status
           FROM turn_items AS item
           LEFT JOIN runs AS run ON run.run_id = item.run_id
           LEFT JOIN nodes AS node ON node.node_id = item.node_id
           LEFT JOIN run_attempts AS attempt ON attempt.attempt_id = (
             SELECT attempt_id FROM run_attempts WHERE run_id = item.run_id ORDER BY attempt_ordinal DESC LIMIT 1
           )
           WHERE item.thread_id = ? AND (run.status IS NULL OR run.status <> 'rolled_back')
         )
         SELECT start.ordinal, start.type
         FROM runs AS recent_run
         CROSS JOIN eligible AS start ON start.item_rowid = (
           SELECT first_input.rowid FROM turn_items AS first_input
           WHERE first_input.run_id = recent_run.run_id
             AND first_input.type IN ('user_message', 'notification')
           ORDER BY first_input.ordinal
           LIMIT 1
         )
         WHERE recent_run.thread_id = ?
         ORDER BY recent_run.ordinal DESC
         LIMIT 5";
    let eqp_gap4_direct = explain(q_gap4_direct, &p_gap4)?;
    assert!(
        !eqp_gap4_direct.contains("CTE eligible")
            && eqp_gap4_direct.contains("JOIN Inner turn_items PROBE __uq___hpql_rowid")
            && !eqp_gap4_direct.contains("JOIN Left nodes")
            && !eqp_gap4_direct.contains("JOIN Left run_attempts"),
        "expected eligible inlined into CROSS JOIN with __uq___hpql_rowid probe and dead joins pruned, got:\n{eqp_gap4_direct}"
    );
    let rows_gap4 = db.query_sql(q_gap4, &p_gap4)?;
    assert_eq!(rows_gap4.len(), 5);
    // Run 19 is rolled_back, so top 5 starts are runs 18,17,16,15,14 -> ordinals 900,850,800,750,700
    assert_eq!(
        rows_gap4
            .iter()
            .map(|r| r.get::<i64>("ordinal").unwrap())
            .collect::<Vec<_>>(),
        vec![900, 850, 800, 750, 700]
    );

    // 5. Issue #58: need_cursor = false on ScalarSubquery + SQLite-compat & selective decoding with EXISTS
    let q_subq_filter = "SELECT item.turn_item_id, item.ordinal
         FROM turn_items AS item INDEXED BY items_window_ordinal_idx
         WHERE item.thread_id = 't1'
           AND EXISTS (SELECT 1 FROM runs r WHERE r.run_id = item.run_id AND r.status = 'completed')
         ORDER BY item.ordinal DESC, item.turn_item_id DESC
         LIMIT 5";
    let subq_rows = db.query_sql(q_subq_filter, &params! {})?;
    assert_eq!(
        subq_rows
            .iter()
            .map(|r| r.get::<i64>("ordinal").unwrap())
            .collect::<Vec<_>>(),
        vec![949, 948, 947, 946, 945]
    );

    // Verify native HPQL GET ... LIMIT 1 STILL returns next_cursor (need_cursor = true when !sqlite_mode)
    let native = db.query(
        "GET runs SCAN ORDER BY run_id LIMIT 1 SELECT run_id;",
        &params! {},
    )?;
    assert_eq!(native.len(), 1);
    assert!(native.next_cursor().is_some());

    Ok(())
}

#[test]
fn stage1_sqlite_check_generated_pragmas_unicode_and_suggestions()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::in_memory()?;

    // SQLite CREATE TABLE with column CHECK, table CHECK, STORED & VIRTUAL generated columns,
    // plus NBSP/BOM Unicode whitespace pasted from docs/chat.
    db.execute_sql(
        "\u{FEFF}CREATE\u{00A0}TABLE invoices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            qty INTEGER NOT NULL CHECK (qty > 0),
            price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
            subtotal_cents INTEGER GENERATED ALWAYS AS (qty * price_cents) STORED,
            label TEXT GENERATED ALWAYS AS ('inv#' || id || ':' || subtotal_cents) VIRTUAL,
            CONSTRAINT min_order CHECK (subtotal_cents >= 100)
        );",
        &params! {},
    )?;

    // Column-list-free INSERT skips generated columns automatically.
    db.execute_sql("INSERT INTO invoices VALUES (1, 3, 250);", &params! {})?;
    let rows = db.query_sql(
        "SELECT id, subtotal_cents, label FROM invoices WHERE id = 1;",
        &params! {},
    )?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.get(0).unwrap().get::<i64>("subtotal_cents")?, 750);
    assert_eq!(rows.get(0).unwrap().get::<String>("label")?, "inv#1:750");

    // CHECK constraints fail closed on invalid inserts and updates.
    assert!(
        db.execute_sql(
            "INSERT INTO invoices (qty, price_cents) VALUES (0, 500);",
            &params! {}
        )
        .unwrap_err()
        .to_string()
        .contains("CHECK constraint failed")
    );
    assert!(
        db.execute_sql(
            "INSERT INTO invoices (qty, price_cents) VALUES (1, 50);",
            &params! {}
        )
        .unwrap_err()
        .to_string()
        .contains("min_order")
    );

    // PRAGMA table_info omits generated columns; PRAGMA table_xinfo exposes hidden = 2 (virtual), 3 (stored).
    let info = db.query_sql("PRAGMA table_info(invoices);", &params! {})?;
    let info_names: Vec<String> = info
        .iter()
        .map(|r| r.get::<String>("name").unwrap())
        .collect();
    assert_eq!(info_names, vec!["id", "qty", "price_cents"]);

    let xinfo = db.query_sql("PRAGMA table_xinfo(invoices);", &params! {})?;
    let xinfo_modes: Vec<(String, i64)> = xinfo
        .iter()
        .map(|r| {
            (
                r.get::<String>("name").unwrap(),
                r.get::<i64>("hidden").unwrap(),
            )
        })
        .collect();
    assert_eq!(
        xinfo_modes,
        vec![
            ("id".into(), 0),
            ("qty".into(), 0),
            ("price_cents".into(), 0),
            ("subtotal_cents".into(), 3),
            ("label".into(), 2),
        ]
    );

    // Jaro-Winkler "Did you mean?" hints on unknown table and unknown function.
    let tbl_err = db
        .query("GET invoces SCAN SELECT id;", &params! {})
        .unwrap_err()
        .to_string();
    assert!(tbl_err.contains("did you mean `invoices`"), "{tbl_err}");

    let fn_err = db
        .query("GET invoices SCAN SELECT lowr(label);", &params! {})
        .unwrap_err()
        .to_string();
    assert!(fn_err.contains("did you mean `lower`"), "{fn_err}");

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn prepared_param_query_uses_partial_not_null_index() -> Result<(), Box<dyn std::error::Error>> {
    let db = OpenOptions::new().open_in_memory()?;
    db.execute_batch(
        "TABLE items {
            id     str PRIMARY KEY,
            target str?,
            other  i64,
            INDEX idx_target (target) WHERE target IS NOT NULL,
            INDEX idx_other (other) INCLUDE (id, target)
        };",
    )?;

    db.execute(
        "PUT items { id: 'a', target: 'x', other: 1 },
                   { id: 'b', target: NULL, other: 2 },
                   { id: 'c', target: 'y', other: 1 },
                   { id: 'd', target: 'z', other: 2 };",
        &params! {},
    )?;

    // 1. Covering query, SELECT *, and index-only COUNT(*) with unbound `$t` all compile to CompiledGet!
    let covering = db.prepare("GET items WHERE target = $t SELECT id;")?;
    assert!(
        covering.is_compiled() && covering.uses_covering_index(),
        "parameterized equality on `WHERE target IS NOT NULL` must compile to covering IndexScan"
    );

    let full_row = db.prepare("GET items WHERE target = $t SELECT *;")?;
    assert!(
        full_row.is_compiled(),
        "parameterized `SELECT *` on `WHERE target IS NOT NULL` must stay on CompiledGet"
    );

    let rev_eq = db.prepare("GET items WHERE $t = target SELECT id;")?;
    assert!(rev_eq.is_compiled() && rev_eq.uses_covering_index());

    let qualified_eq = db.prepare("GET items WHERE items.target = $t SELECT id;")?;
    assert!(qualified_eq.is_compiled() && qualified_eq.uses_covering_index());

    let count = db.prepare("GET items WHERE target = $t SELECT COUNT(*) AS cnt;")?;
    assert!(
        count.is_compiled() && count.uses_index_count(),
        "parameterized COUNT(*) on `WHERE target IS NOT NULL` must compile to index-only count"
    );

    // 2. All strict comparisons, BETWEEN, and non-empty IN / NOT IN compile cleanly.
    for sql in [
        "GET items WHERE target != $t SELECT id;",
        "GET items WHERE target < $t SELECT id;",
        "GET items WHERE target <= $t SELECT id;",
        "GET items WHERE target > $t SELECT id;",
        "GET items WHERE target >= $t SELECT id;",
        "GET items WHERE BETWEEN(target, $lo, $hi) SELECT id;",
        "GET items WHERE target IN ($a, $b) SELECT id;",
        "GET items WHERE target NOT IN ($a, $b) SELECT id;",
    ] {
        let stmt = db.prepare(sql)?;
        assert!(
            stmt.is_compiled(),
            "expected `{sql}` to compile via partial `WHERE target IS NOT NULL` index"
        );
    }

    // 3. Residual safety & exact results for non-NULL and NULL bindings across all access paths.
    let hit_cov = db.query_prepared_1(&covering, "t", &hpql_core::Value::Str("x".into()))?;
    assert_eq!(hit_cov.len(), 1);
    assert_eq!(hit_cov.first().unwrap().get::<String>("id")?, "a");

    let hit_full = db.query_prepared_1(&full_row, "t", &hpql_core::Value::Str("y".into()))?;
    assert_eq!(hit_full.len(), 1);
    assert_eq!(hit_full.first().unwrap().get::<String>("id")?, "c");

    assert_eq!(
        db.query_prepared_1(&count, "t", &hpql_core::Value::Str("x".into()))?
            .first()
            .unwrap()
            .get::<i64>("cnt")?,
        1
    );

    // Binding `$t = Value::Null` must return 0 rows / 0 count cleanly (never error or return 'b').
    assert!(
        db.query_prepared_1(&covering, "t", &hpql_core::Value::Null)?
            .is_empty()
    );
    assert!(
        db.query_prepared_1(&full_row, "t", &hpql_core::Value::Null)?
            .is_empty()
    );
    assert_eq!(
        db.query_prepared_1(&count, "t", &hpql_core::Value::Null)?
            .first()
            .unwrap()
            .get::<i64>("cnt")?,
        0
    );

    let range_stmt = db.prepare("GET items WHERE target > $t SELECT id;")?;
    assert_eq!(
        db.query_prepared_1(&range_stmt, "t", &hpql_core::Value::Str("x".into()))?
            .len(),
        2
    );
    assert!(
        db.query_prepared_1(&range_stmt, "t", &hpql_core::Value::Null)?
            .is_empty()
    );

    let between_stmt = db.prepare("GET items WHERE BETWEEN(target, $lo, $hi) SELECT id;")?;
    assert_eq!(
        db.query_prepared(&between_stmt, &params! { "lo" => "x", "hi" => "y" })?
            .len(),
        2
    );
    assert!(
        db.query_prepared(
            &between_stmt,
            &params! { "lo" => hpql_core::Value::Null, "hi" => "z" }
        )?
        .is_empty()
    );

    let in_stmt = db.prepare("GET items WHERE target IN ($a, $b) SELECT id;")?;
    assert_eq!(
        db.query_prepared(&in_stmt, &params! { "a" => "x", "b" => "z" })?
            .len(),
        2
    );
    assert!(
        db.query_prepared(
            &in_stmt,
            &params! { "a" => hpql_core::Value::Null, "b" => hpql_core::Value::Null }
        )?
        .is_empty()
    );

    let not_in_stmt = db.prepare("GET items WHERE target NOT IN ($a, $b) SELECT id;")?;
    assert_eq!(
        db.query_prepared(&not_in_stmt, &params! { "a" => "x", "b" => "z" })?
            .len(),
        1
    );
    assert!(
        db.query_prepared(
            &not_in_stmt,
            &params! { "a" => hpql_core::Value::Null, "b" => "x" }
        )?
        .is_empty()
    );

    // Uncompiled strict-mode query with `$t = Value::Null` also uses `idx_target` and returns 0 rows.
    assert!(
        db.query(
            "GET items WHERE target = $t SELECT *;",
            &params! { "t" => hpql_core::Value::Null }
        )?
        .is_empty()
    );

    // 4. Negative soundness guards: negated conjunction and `IS` MUST NOT match `WHERE target IS NOT NULL`!
    // Row `b` has `target = NULL, other = 2`, so `NOT (target = 'x' AND other = 1)` is TRUE for `b`!
    let neg_rows = db.query(
        "GET items SCAN WHERE NOT (target = $t AND other = 1) ORDER BY id ASC SELECT id;",
        &params! { "t" => "x" },
    )?;
    let neg_ids: Vec<String> = neg_rows
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert!(
        neg_ids.contains(&"b".to_owned()),
        "NULL row `b` must be included by `NOT (target = $t AND other = 1)`, got {neg_ids:?}"
    );
    // In strict mode without SCAN, `NOT (target = $t AND other = 1)` must NOT falsely use `idx_target`!
    let strict_neg = db.query(
        "GET items WHERE NOT (target = $t AND other = 1) SELECT id;",
        &params! { "t" => "x" },
    );
    assert!(
        strict_neg.is_err(),
        "NOT (target = $t AND other = 1) must NOT match partial index `WHERE target IS NOT NULL`"
    );

    // `IS` / `IS NOT` match NULL rows and MUST NOT falsely match `WHERE target IS NOT NULL`!
    assert!(
        db.explain("GET items WHERE target IS $t SELECT id;", &params! {})
            .is_err()
    );
    assert!(
        db.explain("GET items WHERE target IS NOT $t SELECT id;", &params! {})
            .is_err()
    );

    // `EXPLAIN` without bound params must select `idx_target` (not fail or pick `idx_other`).
    let explain_unbound = db.explain("GET items WHERE target = $t SELECT *;", &params! {})?;
    assert!(
        explain_unbound.contains("idx_target"),
        "expected unbound EXPLAIN to select `idx_target`, got: {explain_unbound}"
    );
    let explain_cov = db.explain("GET items WHERE target = $t SELECT id;", &params! {})?;
    assert!(
        explain_cov.contains("idx_target"),
        "expected unbound EXPLAIN covering query to select `idx_target` (not `idx_other`), got: {explain_cov}"
    );

    // `EXPLAIN` with non-const expression `target = lower($t)` also selects `idx_target`.
    let explain_lower = db.explain("GET items WHERE target = lower($t) SELECT *;", &params! {})?;
    assert!(
        explain_lower.contains("idx_target"),
        "expected unbound EXPLAIN on `target = lower($t)` to select `idx_target`, got: {explain_lower}"
    );

    Ok(())
}

#[test]
fn open_options_zone_maps_toggle_and_lazy_pruning() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let zm_on_path = dir.path().join("zm_on.hpqldb");
    let zm_off_path = dir.path().join("zm_off.hpqldb");

    // 1. Default (`zone_maps(true)`): out-of-line lazy zone maps prune blocks on first SCAN.
    {
        let db = OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::Normal)
            .open(&zm_on_path)?;
        db.execute(
            "TABLE metrics { id i64 PRIMARY KEY, score i64, payload str };",
            &params! {},
        )?;
        let mut loader = db.bulk_loader();
        for i in 0..1_200_i64 {
            loader.push(
                "metrics",
                vec![
                    Value::I64(i),
                    Value::I64(i * 10),
                    Value::Str(format!(
                        "row_payload_{i:06}_0123456789abcdef0123456789abcdef"
                    )),
                ],
            );
        }
        loader.finish()?;
        db.compact()?;
    }
    {
        let db = OpenOptions::new().read_only(true).open(&zm_on_path)?;
        // Indexed point lookup works before any zone maps are loaded.
        let one = db.query("GET metrics WHERE id = 500 SELECT score;", &params! {})?;
        assert_eq!(one.first().unwrap().get::<i64>("score")?, 5_000);

        // Unindexed SCAN triggers lazy FlatTableZoneMaps load and prunes blocks.
        let rows = db.query(
            "GET metrics SCAN WHERE score >= 11950 ORDER BY id ASC SELECT id, score;",
            &params! {},
        )?;
        assert_eq!(rows.len(), 5);
        assert_eq!(rows.first().unwrap().get::<i64>("id")?, 1_195);
        let stats = db.query("GET _hpql_metrics SCAN SELECT *;", &params! {})?;
        let skipped = stats
            .iter()
            .find(|r| r.get::<String>("metric").ok().as_deref() == Some("zonemap_blocks_skipped"))
            .and_then(|r| r.get::<i64>("value").ok())
            .unwrap_or(0);
        assert!(
            skipped > 0,
            "expected lazy out-of-line zone maps to skip blocks on SCAN, got skipped={skipped}"
        );
    }

    // 2. Opt-out (`zone_maps(false)`): strict-index apps skip zone-map building cleanly.
    {
        let db = OpenOptions::new()
            .unencrypted()
            .durability(StorageDurability::Normal)
            .zone_maps(false)
            .open(&zm_off_path)?;
        db.execute(
            "TABLE metrics { id i64 PRIMARY KEY, score i64, payload str };",
            &params! {},
        )?;
        let mut loader = db.bulk_loader();
        for i in 0..800_i64 {
            loader.push(
                "metrics",
                vec![
                    Value::I64(i),
                    Value::I64(i * 10),
                    Value::Str(format!("row_payload_{i:06}_0123456789abcdef")),
                ],
            );
        }
        loader.finish()?;
        db.compact()?;
    }
    {
        let db = OpenOptions::new().read_only(true).open(&zm_off_path)?;
        let one = db.query("GET metrics WHERE id = 42 SELECT score;", &params! {})?;
        assert_eq!(one.first().unwrap().get::<i64>("score")?, 420);

        let rows = db.query(
            "GET metrics SCAN WHERE score >= 7950 ORDER BY id ASC SELECT id;",
            &params! {},
        )?;
        assert_eq!(rows.len(), 5);
        assert_eq!(rows.first().unwrap().get::<i64>("id")?, 795);
    }
    Ok(())
}

#[test]
fn issue_59_select_list_aliases_in_where_and_having() -> Result<(), Box<dyn std::error::Error>> {
    let db = OpenOptions::new().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE t (id TEXT PRIMARY KEY, status TEXT, score INTEGER);
         CREATE TABLE s (id TEXT PRIMARY KEY, t_id TEXT, flag INTEGER);
         INSERT INTO t VALUES ('a', 'failed', 1), ('b', 'completed', 2), ('c', 'running', 3);
         INSERT INTO s VALUES ('s1', 'a', 1), ('s2', 'b', 0);",
    )?;

    // Case 1: Correlated scalar subquery alias + column alias in WHERE.
    let q1 = "SELECT id,
                (SELECT flag FROM s WHERE s.t_id = t.id) AS f,
                status AS st
              FROM t
              WHERE f = 1 OR st = 'running'
              ORDER BY id ASC";
    let r1 = db.query_sql(q1, &params! {})?;
    assert_eq!(r1.len(), 2);
    assert_eq!(r1.get(0).unwrap().get::<String>("id")?, "a");
    assert_eq!(r1.get(0).unwrap().get::<i64>("f")?, 1);
    assert_eq!(r1.get(0).unwrap().get::<String>("st")?, "failed");
    assert_eq!(r1.get(1).unwrap().get::<String>("id")?, "c");
    assert!(matches!(r1.get(1).unwrap().value("f"), Some(Value::Null)));
    assert_eq!(r1.get(1).unwrap().get::<String>("st")?, "running");

    // Case 2: CASE alias + alias inside COALESCE(...) IN (SELECT value FROM json_each(?)).
    let q2 = "SELECT id,
                (CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS may_be_live,
                status AS presented_status
              FROM t
              WHERE may_be_live
                 OR COALESCE(presented_status, 'idle') IN (SELECT value FROM json_each(?))
              ORDER BY id ASC";
    let r2 = db.query_sql(q2, &params! { "1" => "[\"failed\"]" })?;
    assert_eq!(r2.len(), 2);
    assert_eq!(r2.get(0).unwrap().get::<String>("id")?, "a");
    assert_eq!(r2.get(0).unwrap().get::<i64>("may_be_live")?, 0);
    assert_eq!(
        r2.get(0).unwrap().get::<String>("presented_status")?,
        "failed"
    );
    assert_eq!(r2.get(1).unwrap().get::<String>("id")?, "c");
    assert_eq!(r2.get(1).unwrap().get::<i64>("may_be_live")?, 1);
    assert_eq!(
        r2.get(1).unwrap().get::<String>("presented_status")?,
        "running"
    );

    // Case 3: Chained aliases + ORDER BY alias + derived table WHERE alias + real column precedence.
    let q3 = "SELECT id,
                score * 10 AS scaled,
                scaled + 5 AS bumped
              FROM t
              WHERE bumped >= 25
              ORDER BY bumped DESC";
    let r3 = db.query_sql(q3, &params! {})?;
    let ids3: Vec<String> = r3.iter().map(|r| r.get::<String>("id").unwrap()).collect();
    assert_eq!(ids3, vec!["c", "b"]);

    // Real column shadows same-named output alias in WHERE (SQLite rule).
    let q_shadow = "SELECT id, score + 100 AS score FROM t WHERE score = 1";
    let r_shadow = db.query_sql(q_shadow, &params! {})?;
    assert_eq!(r_shadow.len(), 1);
    assert_eq!(r_shadow.first().unwrap().get::<String>("id")?, "a");
    assert_eq!(r_shadow.first().unwrap().get::<i64>("score")?, 101);

    // Derived table WHERE alias resolution.
    let q_derived = "SELECT id, (score * 2) AS dbl FROM (SELECT id, score FROM t) sub WHERE dbl >= 4 ORDER BY id ASC";
    let r_derived = db.query_sql(q_derived, &params! {})?;
    let ids_d: Vec<String> = r_derived
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(ids_d, vec!["b", "c"]);

    // HAVING alias resolution (aggregate alias).
    db.execute_sql("INSERT INTO t VALUES ('d', 'failed', 4);", &params! {})?;
    let r_having = db.query_sql(
        "SELECT status, COUNT(*) AS cnt FROM t GROUP BY status HAVING cnt > 1",
        &params! {},
    )?;
    assert_eq!(r_having.len(), 1);
    assert_eq!(r_having.first().unwrap().get::<String>("status")?, "failed");
    assert_eq!(r_having.first().unwrap().get::<i64>("cnt")?, 2);
    Ok(())
}

#[test]
fn issue_60_multi_index_or_across_disjoint_indexed_branches()
-> Result<(), Box<dyn std::error::Error>> {
    let db = OpenOptions::new().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE t (id TEXT PRIMARY KEY, status TEXT, score INTEGER);
         CREATE TABLE s (id TEXT PRIMARY KEY, t_id TEXT, flag INTEGER);
         CREATE INDEX idx_t_part ON t(score) WHERE status = 'failed';
         INSERT INTO t VALUES ('a', 'failed', 1), ('b', 'completed', 2), ('c', 'running', 3), ('d', 'failed', 1);
         INSERT INTO s VALUES ('s1', 'a', 1), ('s2', 'b', 0), ('s3', 'd', 0);",
    )?;

    let q = "SELECT id FROM t
             WHERE (score = ? AND status = 'failed')
                OR id IN (SELECT t_id FROM s WHERE flag = 0)
             ORDER BY id ASC";

    // Unbound EXPLAIN QUERY PLAN must pick MULTI_INDEX_OR (not FULL_SCAN).
    let plan_unbound = db.query_sql(&format!("EXPLAIN QUERY PLAN {q}"), &params! {})?;
    let detail_unbound = plan_unbound.first().unwrap().get::<String>("detail")?;
    assert!(
        detail_unbound.contains("MULTI_INDEX_OR")
            && detail_unbound.contains("idx_t_part")
            && detail_unbound.contains("PK_MULTI_LOOKUP"),
        "expected MULTI_INDEX_OR with idx_t_part and PK_MULTI_LOOKUP, got: {detail_unbound}"
    );

    // Runtime execution deduplicates `'d'` (which matches BOTH branches!).
    let rows = db.query_sql(q, &params! { "1" => 1_i64 })?;
    let ids: Vec<String> = rows
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(ids, vec!["a", "b", "d"]);

    // Empty IN-subquery branch still narrows cleanly via the partial index branch.
    let q_empty = "SELECT id FROM t
                   WHERE (score = ? AND status = 'failed')
                      OR id IN (SELECT t_id FROM s WHERE flag = 999)
                   ORDER BY id ASC";
    let plan_empty = db.query_sql(
        &format!("EXPLAIN QUERY PLAN {q_empty}"),
        &params! { "1" => 1_i64 },
    )?;
    let detail_empty = plan_empty.first().unwrap().get::<String>("detail")?;
    assert!(
        detail_empty.contains("idx_t_part"),
        "expected idx_t_part when second OR branch is empty, got: {detail_empty}"
    );
    let rows_empty = db.query_sql(q_empty, &params! { "1" => 1_i64 })?;
    let ids_empty: Vec<String> = rows_empty
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(ids_empty, vec!["a", "d"]);

    // Real-world T3 Code context transfers query with parameterized subquery in branch 2.
    db.execute_sql_batch(
        "CREATE TABLE transfers (
             context_transfer_id TEXT PRIMARY KEY,
             target_thread_id TEXT,
             type TEXT,
             payload_json TEXT
         );
         CREATE INDEX transfers_fork_idx ON transfers(target_thread_id) WHERE type = 'fork';
         CREATE TABLE handoffs (
             id TEXT PRIMARY KEY,
             thread_id TEXT,
             payload_json TEXT
         );
         CREATE INDEX handoffs_thread_idx ON handoffs(thread_id);
         INSERT INTO transfers VALUES
             ('tr1', 'th1', 'fork', '{\"k\":1}'),
             ('tr2', 'th2', 'delegate', '{\"k\":2}'),
             ('tr3', 'th3', 'delegate', '{\"k\":3}');
         INSERT INTO handoffs VALUES ('h1', 'th1', '{\"transferId\":\"tr2\"}');",
    )?;
    let t3_q = "SELECT payload_json FROM transfers
                WHERE (target_thread_id = ? AND type = 'fork')
                   OR context_transfer_id IN (
                        SELECT json_extract(payload_json, '$.transferId')
                        FROM handoffs WHERE thread_id = ?
                      )
                ORDER BY rowid ASC";
    let t3_plan = db.query_sql(&format!("EXPLAIN QUERY PLAN {t3_q}"), &params! {})?;
    let t3_detail = t3_plan.first().unwrap().get::<String>("detail")?;
    assert!(
        t3_detail.contains("MULTI_INDEX_OR")
            && t3_detail.contains("transfers_fork_idx")
            && t3_detail.contains("PK_MULTI_LOOKUP"),
        "expected MULTI_INDEX_OR on T3 query, got: {t3_detail}"
    );
    let t3_rows = db.query_sql(t3_q, &params! { "1" => "th1", "2" => "th1" })?;
    let payloads: Vec<String> = t3_rows
        .iter()
        .map(|r| r.get::<String>("payload_json").unwrap())
        .collect();
    assert_eq!(payloads, vec!["{\"k\":1}", "{\"k\":2}"]);
    Ok(())
}

#[test]
fn issue_61_general_expression_partial_not_null_implication()
-> Result<(), Box<dyn std::error::Error>> {
    let db = OpenOptions::new().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE runs (
             run_id TEXT PRIMARY KEY,
             thread_id TEXT NOT NULL,
             ordinal INTEGER NOT NULL,
             payload_json TEXT NOT NULL
         );
         CREATE INDEX runs_restart_idx
         ON runs(thread_id, json_extract(payload_json, '$.restartContinuationOfRunId'), ordinal)
         WHERE json_valid(payload_json)
           AND json_extract(payload_json, '$.restartContinuationOfRunId') IS NOT NULL;
         INSERT INTO runs VALUES
             ('r1', 't1', 1, '{}'),
             ('r2', 't1', 2, '{\"restartContinuationOfRunId\":\"r1\"}'),
             ('r3', 't1', 3, '{\"restartContinuationOfRunId\":\"r2\"}');",
    )?;

    // 1. Literal equality with INDEXED BY.
    let r1 = db.query_sql(
        "SELECT run_id FROM runs INDEXED BY runs_restart_idx
         WHERE thread_id = 't1'
           AND json_valid(payload_json)
           AND json_extract(payload_json, '$.restartContinuationOfRunId') = 'r1'",
        &params! {},
    )?;
    assert_eq!(r1.len(), 1);
    assert_eq!(r1.first().unwrap().get::<String>("run_id")?, "r2");

    // 2. Parameterized equality with INDEXED BY (non-null and null bindings).
    let q2 = "SELECT run_id FROM runs INDEXED BY runs_restart_idx
              WHERE thread_id = 't1'
                AND json_valid(payload_json)
                AND json_extract(payload_json, '$.restartContinuationOfRunId') = ?";
    let r2 = db.query_sql(q2, &params! { "1" => "r1" })?;
    assert_eq!(r2.len(), 1);
    assert_eq!(r2.first().unwrap().get::<String>("run_id")?, "r2");
    assert!(
        db.query_sql(q2, &params! { "1" => Value::Null })?
            .is_empty()
    );

    // 3a. Aliased + correlated equality inside WITH RECURSIVE JOIN using INDEXED BY.
    let r3_join = db.query_sql(
        "WITH RECURSIVE run_chain(run_id) AS (
             VALUES('r1')
             UNION ALL
             SELECT continuation.run_id
             FROM run_chain
             JOIN runs AS continuation INDEXED BY runs_restart_idx
               ON continuation.thread_id = 't1'
              AND json_valid(continuation.payload_json)
              AND json_extract(continuation.payload_json, '$.restartContinuationOfRunId') = +run_chain.run_id
         )
         SELECT run_id FROM run_chain",
        &params! {},
    )?;
    let chain_ids: Vec<String> = r3_join
        .iter()
        .map(|r| r.get::<String>("run_id").unwrap())
        .collect();
    assert_eq!(chain_ids, vec!["r1", "r2", "r3"]);

    // 3b. Aliased + correlated scalar subquery using INDEXED BY.
    let r3_sub = db.query_sql(
        "SELECT run_chain.run_id AS base_id,
                (SELECT continuation.run_id
                 FROM runs AS continuation INDEXED BY runs_restart_idx
                 WHERE continuation.thread_id = 't1'
                   AND json_valid(continuation.payload_json)
                   AND json_extract(continuation.payload_json, '$.restartContinuationOfRunId') = +run_chain.run_id) AS next_id
         FROM runs AS run_chain
         ORDER BY run_chain.ordinal ASC",
        &params! {},
    )?;
    assert_eq!(r3_sub.len(), 3);
    assert_eq!(r3_sub.get(0).unwrap().get::<String>("next_id")?, "r2");
    assert_eq!(r3_sub.get(1).unwrap().get::<String>("next_id")?, "r3");
    assert!(matches!(
        r3_sub.get(2).unwrap().value("next_id"),
        Some(Value::Null)
    ));

    // Negative guard: NOT (json_extract(...) = 'r1' AND ordinal = 1) must NOT match partial index!
    let bad = db.query_sql(
        "SELECT run_id FROM runs INDEXED BY runs_restart_idx
         WHERE json_valid(payload_json)
           AND NOT (json_extract(payload_json, '$.restartContinuationOfRunId') = 'r1' AND ordinal = 1)",
        &params! {},
    );
    assert!(
        bad.is_err(),
        "negated conjunction must NOT imply partial expression IS NOT NULL"
    );
    Ok(())
}

#[test]
fn issue_62_unbound_explain_with_json_each_in_subquery() -> Result<(), Box<dyn std::error::Error>> {
    let db = OpenOptions::new().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE t (id TEXT PRIMARY KEY, tid TEXT, status TEXT);
         CREATE INDEX idx_tid_status ON t(tid, status);
         INSERT INTO t VALUES ('a', 't1', 'failed'), ('b', 't1', 'done');",
    )?;

    let p1 = db.query_sql(
        "EXPLAIN QUERY PLAN SELECT * FROM t WHERE tid = ? AND status IN (SELECT value FROM json_each(?))",
        &params! {},
    )?;
    let d1 = p1.first().unwrap().get::<String>("detail")?;
    assert!(
        d1.contains("idx_tid_status") && d1.contains("INDEX_MULTI_SCAN"),
        "expected INDEX_MULTI_SCAN USING idx_tid_status on unbound EXPLAIN, got: {d1}"
    );

    let p2 = db.query_sql(
        "EXPLAIN QUERY PLAN SELECT * FROM t INDEXED BY idx_tid_status WHERE tid = ? AND status IN (SELECT value FROM json_each(?))",
        &params! {},
    )?;
    let d2 = p2.first().unwrap().get::<String>("detail")?;
    assert!(
        d2.contains("idx_tid_status") && d2.contains("INDEX_MULTI_SCAN"),
        "expected INDEX_MULTI_SCAN USING idx_tid_status with INDEXED BY, got: {d2}"
    );

    // Runtime query with bound parameters returns exact matching row.
    let rows = db.query_sql(
        "SELECT id FROM t WHERE tid = ? AND status IN (SELECT value FROM json_each(?))",
        &params! { "1" => "t1", "2" => "[\"failed\"]" },
    )?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.first().unwrap().get::<String>("id")?, "a");
    Ok(())
}

#[test]
fn issue_63_except_and_intersect_set_operations() -> Result<(), Box<dyn std::error::Error>> {
    let db = OpenOptions::new().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE t (id TEXT PRIMARY KEY, status TEXT, score INTEGER);
         INSERT INTO t VALUES ('a', 'failed', 1), ('b', 'completed', 2), ('c', 'running', 3);",
    )?;

    // Case 1: EXCEPT inside IN subquery.
    let r1 = db.query_sql(
        "SELECT id FROM t
         WHERE rowid IN (
           SELECT rowid FROM t WHERE score >= 1
           EXCEPT
           SELECT rowid FROM t WHERE id = ?
         )
         ORDER BY id ASC",
        &params! { "1" => "b" },
    )?;
    let ids1: Vec<String> = r1.iter().map(|r| r.get::<String>("id").unwrap()).collect();
    assert_eq!(ids1, vec!["a", "c"]);

    // Case 2: INTERSECT inside IN subquery.
    let r2 = db.query_sql(
        "SELECT id FROM t
         WHERE rowid IN (
           SELECT rowid FROM t WHERE score >= 1
           INTERSECT
           SELECT rowid FROM t WHERE score <= 2
         )
         ORDER BY id ASC",
        &params! {},
    )?;
    let ids2: Vec<String> = r2.iter().map(|r| r.get::<String>("id").unwrap()).collect();
    assert_eq!(ids2, vec!["a", "b"]);

    // Case 3: Compound ORDER BY / LIMIT / OFFSET applies to full EXCEPT result, not just RHS.
    let r3 = db.query_sql(
        "SELECT id FROM t WHERE score >= 1
         EXCEPT
         SELECT id FROM t WHERE id = 'b'
         ORDER BY id DESC
         LIMIT 1",
        &params! {},
    )?;
    assert_eq!(r3.len(), 1);
    assert_eq!(r3.first().unwrap().get::<String>("id")?, "c");

    // Case 4: SQLite IS (NULL == NULL) deduplication & set difference/intersection semantics.
    let r_null_except = db.query_sql(
        "VALUES(NULL), (NULL), (1), (1), (2) EXCEPT VALUES(NULL), (2)",
        &params! {},
    )?;
    assert_eq!(r_null_except.len(), 1);
    assert_eq!(r_null_except.first().unwrap().get::<i64>("column1")?, 1);

    let r_null_intersect = db.query_sql(
        "VALUES(NULL), (NULL), (1) INTERSECT VALUES(NULL), (2)",
        &params! {},
    )?;
    assert_eq!(r_null_intersect.len(), 1);
    assert!(matches!(
        r_null_intersect.first().unwrap().value("column1"),
        Some(Value::Null)
    ));

    // Case 5: CTE + left-to-right SQLite compound precedence.
    let r_cte = db.query_sql(
        "WITH s AS (
           SELECT id FROM t WHERE score <= 2
           UNION ALL
           SELECT id FROM t WHERE id = 'c'
           EXCEPT
           SELECT id FROM t WHERE id = 'b'
           INTERSECT
           SELECT id FROM t WHERE score >= 2
         )
         SELECT id FROM s",
        &params! {},
    )?;
    assert_eq!(r_cte.len(), 1);
    assert_eq!(r_cte.first().unwrap().get::<String>("id")?, "c");

    // Case 6: Native HPQL syntax (`GET ... EXCEPT GET ...` and `GET ... INTERSECT GET ...`).
    let r_native = db.query(
        "GET t SCAN WHERE score >= 1 SELECT id EXCEPT GET t WHERE id = 'b' SELECT id ORDER BY id ASC;",
        &params! {},
    )?;
    let native_ids: Vec<String> = r_native
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(native_ids, vec!["a", "c"]);
    Ok(())
}

#[test]
fn issue_64_values_query_arm_standalone_cte_recursive_and_derived()
-> Result<(), Box<dyn std::error::Error>> {
    let db = OpenOptions::new().strict_indexes(false).open_in_memory()?;

    // Case 1: Recursive CTE anchor using VALUES(...).
    let r1 = db.query_sql(
        "WITH RECURSIVE seq(n) AS (
           VALUES(1)
           UNION ALL
           SELECT n + 1 FROM seq WHERE n < 5
         )
         SELECT n FROM seq",
        &params! {},
    )?;
    let nums: Vec<i64> = r1.iter().map(|r| r.get::<i64>("n").unwrap()).collect();
    assert_eq!(nums, vec![1, 2, 3, 4, 5]);

    // Case 2: Standalone VALUES table-value constructor with SQLite column1..columnN naming.
    let r2 = db.query_sql("VALUES(1, 'x'), (2, 'y');", &params! {})?;
    assert_eq!(r2.columns(), &["column1", "column2"]);
    assert_eq!(r2.len(), 2);
    assert_eq!(r2.get(0).unwrap().get::<i64>("column1")?, 1);
    assert_eq!(r2.get(0).unwrap().get::<String>("column2")?, "x");
    assert_eq!(r2.get(1).unwrap().get::<i64>("column1")?, 2);
    assert_eq!(r2.get(1).unwrap().get::<String>("column2")?, "y");

    // Case 3: Derived table, IN (VALUES ...), compound precedence with multi-tuple VALUES, and ORDER BY 1.
    let r3 = db.query_sql(
        "SELECT column1, column2 FROM (VALUES(2, 'b'), (1, 'a')) AS v ORDER BY column1 ASC",
        &params! {},
    )?;
    assert_eq!(r3.len(), 2);
    assert_eq!(r3.get(0).unwrap().get::<i64>("column1")?, 1);
    assert_eq!(r3.get(0).unwrap().get::<String>("column2")?, "a");

    let r4 = db.query_sql(
        "VALUES(2, 'b'), (1, 'a') ORDER BY 1 ASC LIMIT 1",
        &params! {},
    )?;
    assert_eq!(r4.len(), 1);
    assert_eq!(r4.first().unwrap().get::<i64>("column1")?, 1);

    db.execute_sql_batch(
        "CREATE TABLE items (id TEXT PRIMARY KEY);
         INSERT INTO items VALUES ('a'), ('b'), ('c');",
    )?;
    let r5 = db.query_sql(
        "SELECT id FROM items WHERE id IN (VALUES('a'), ('c')) ORDER BY id ASC",
        &params! {},
    )?;
    let ids5: Vec<String> = r5.iter().map(|r| r.get::<String>("id").unwrap()).collect();
    assert_eq!(ids5, vec!["a", "c"]);

    // Precedence: `SELECT id FROM items EXCEPT VALUES('b'), ('c')` must exclude BOTH 'b' and 'c'!
    let r6 = db.query_sql(
        "SELECT id FROM items EXCEPT VALUES('b'), ('c')",
        &params! {},
    )?;
    let ids6: Vec<String> = r6.iter().map(|r| r.get::<String>("id").unwrap()).collect();
    assert_eq!(ids6, vec!["a"]);

    // Arity mismatch fails with syntax error.
    assert!(db.query_sql("VALUES(1, 2), (3);", &params! {}).is_err());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_65_ordered_derived_and_cte_preserve_order_before_window_and_aggregates()
-> Result<(), Box<dyn std::error::Error>> {
    let db = OpenOptions::new().strict_indexes(false).open_in_memory()?;
    db.execute_sql_batch(
        "CREATE TABLE runs (run_id TEXT PRIMARY KEY, thread_id TEXT, status TEXT);
         CREATE TABLE msgs (
             message_id TEXT PRIMARY KEY,
             thread_id TEXT,
             run_id TEXT,
             streaming INTEGER,
             created_at TEXT,
             payload_json TEXT
         );
         CREATE INDEX msgs_run_idx ON msgs(thread_id, run_id, created_at, message_id);
         INSERT INTO runs VALUES
             ('r0','t1','queued'),
             ('r1','t1','preparing'),
             ('r2','t1','starting'),
             ('r3','t1','running'),
             ('r4','t1','waiting');
         INSERT INTO msgs VALUES
             ('m0:b','t1','r0',1,'2026-09-01T00:00:10Z','0:b'), ('m0:a','t1','r0',1,'2026-09-01T00:00:10Z','0:a'),
             ('m1:b','t1','r1',1,'2026-09-01T00:00:09Z','1:b'), ('m1:a','t1','r1',1,'2026-09-01T00:00:09Z','1:a'),
             ('m2:b','t1','r2',1,'2026-09-01T00:00:08Z','2:b'), ('m2:a','t1','r2',1,'2026-09-01T00:00:08Z','2:a'),
             ('m3:b','t1','r3',1,'2026-09-01T00:00:07Z','3:b'), ('m3:a','t1','r3',1,'2026-09-01T00:00:07Z','3:a'),
             ('m4:b','t1','r4',1,'2026-09-01T00:00:06Z','4:b'), ('m4:a','t1','r4',1,'2026-09-01T00:00:06Z','4:a');",
    )?;

    let expected_pairs = vec![
        "4:a@1", "4:b@2", "3:a@3", "3:b@4", "2:a@5", "2:b@6", "1:a@7", "1:b@8", "0:a@9", "0:b@10",
    ];
    let expected_payloads = vec![
        "4:a", "4:b", "3:a", "3:b", "2:a", "2:b", "1:a", "1:b", "0:a", "0:b",
    ];

    // 1. Exact Issue #65 reproducer: ordered derived subquery feeding `row_number() OVER ()`.
    let q_derived = "SELECT payload_json, row_number() OVER () AS pos
                     FROM (
                       SELECT message.payload_json FROM runs AS message_run
                       CROSS JOIN msgs AS message INDEXED BY msgs_run_idx ON message.run_id = message_run.run_id
                       WHERE message_run.thread_id = 't1'
                         AND message_run.status IN ('queued', 'preparing', 'starting', 'running', 'waiting')
                         AND message.thread_id = 't1' AND message.streaming = 1
                       ORDER BY message.created_at ASC, message.message_id ASC
                     )";
    let r1 = db.query_sql(q_derived, &params! {})?;
    let pairs1: Vec<String> = r1
        .iter()
        .map(|r| {
            format!(
                "{}@{}",
                r.get::<String>("payload_json").unwrap(),
                r.get::<i64>("pos").unwrap()
            )
        })
        .collect();
    assert_eq!(pairs1, expected_pairs);

    // 2. Wrapped in `UNION ALL` section ordering + `ORDER BY section, pos`.
    let q_union = "SELECT 1 AS section, payload_json, row_number() OVER () AS pos
                   FROM (
                     SELECT message.payload_json FROM runs AS message_run
                     CROSS JOIN msgs AS message INDEXED BY msgs_run_idx ON message.run_id = message_run.run_id
                     WHERE message_run.thread_id = 't1'
                       AND message_run.status IN ('queued', 'preparing', 'starting', 'running', 'waiting')
                       AND message.thread_id = 't1' AND message.streaming = 1
                     ORDER BY message.created_at ASC, message.message_id ASC
                   )
                   UNION ALL
                   SELECT 2 AS section, 'tail' AS payload_json, 1 AS pos
                   ORDER BY section ASC, pos ASC";
    let r2 = db.query_sql(q_union, &params! {})?;
    let payloads2: Vec<String> = r2
        .iter()
        .map(|r| r.get::<String>("payload_json").unwrap())
        .collect();
    let mut expected_union: Vec<&str> = expected_payloads.clone();
    expected_union.push("tail");
    assert_eq!(payloads2, expected_union);

    // 3. `NOT MATERIALIZED` CTE with ORDER BY feeding window functions (`row_number` + `lag`).
    let q_cte = "WITH ordered AS NOT MATERIALIZED (
                   SELECT message.payload_json FROM runs AS message_run
                   CROSS JOIN msgs AS message INDEXED BY msgs_run_idx ON message.run_id = message_run.run_id
                   WHERE message_run.thread_id = 't1'
                     AND message_run.status IN ('queued', 'preparing', 'starting', 'running', 'waiting')
                     AND message.thread_id = 't1' AND message.streaming = 1
                   ORDER BY message.created_at ASC, message.message_id ASC
                 )
                 SELECT payload_json, row_number() OVER () AS pos, lag(payload_json) OVER () AS prev
                 FROM ordered";
    let r3 = db.query_sql(q_cte, &params! {})?;
    let pairs3: Vec<String> = r3
        .iter()
        .map(|r| {
            format!(
                "{}@{}",
                r.get::<String>("payload_json").unwrap(),
                r.get::<i64>("pos").unwrap()
            )
        })
        .collect();
    assert_eq!(pairs3, expected_pairs);
    assert!(matches!(
        r3.get(0).unwrap().value("prev"),
        Some(Value::Null)
    ));
    assert_eq!(r3.get(1).unwrap().get::<String>("prev")?, "4:a");

    // 4. Order-sensitive aggregates (`group_concat` & `json_group_array`) over ordered derived subquery.
    let q_agg = "SELECT group_concat(payload_json) AS joined,
                        json_group_array(payload_json) AS arr
                 FROM (
                   SELECT message.payload_json FROM runs AS message_run
                   CROSS JOIN msgs AS message INDEXED BY msgs_run_idx ON message.run_id = message_run.run_id
                   WHERE message_run.thread_id = 't1'
                     AND message_run.status IN ('queued', 'preparing', 'starting', 'running', 'waiting')
                     AND message.thread_id = 't1' AND message.streaming = 1
                   ORDER BY message.created_at ASC, message.message_id ASC
                 )";
    let r4 = db.query_sql(q_agg, &params! {})?;
    assert_eq!(
        r4.first().unwrap().get::<String>("joined")?,
        expected_payloads.join(",")
    );
    assert_eq!(
        r4.first().unwrap().get::<String>("arr")?,
        "[\"4:a\",\"4:b\",\"3:a\",\"3:b\",\"2:a\",\"2:b\",\"1:a\",\"1:b\",\"0:a\",\"0:b\"]"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn embedded_storage_stats_clean_compact_noop_and_compact_if_needed_policy()
-> Result<(), Box<dyn std::error::Error>> {
    use hpql_embedded::CompactPolicy;

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("stats_policy.hpqldb");

    // 1. In-memory DB: `file_bytes == 0`, `dead_bytes == 0`, `compact_if_needed` -> Ok(false).
    {
        let mem_db = Database::in_memory()?;
        mem_db.execute_batch("TABLE t { id i64 PRIMARY KEY, val str };")?;
        mem_db.execute("PUT t { id: 1, val: 'a' };", &params! {})?;
        let s = mem_db.storage_stats()?;
        assert_eq!(s.file_bytes, 0);
        assert_eq!(s.dead_bytes, 0);
        assert!(s.dead_ratio().abs() < f64::EPSILON);
        assert!(!mem_db.compact_if_needed(CompactPolicy {
            force: true,
            ..CompactPolicy::default()
        })?);
    }

    // 2. On-disk DB: clean `compact()` short-circuit, accurate `storage_stats()`, and
    //    `compact_if_needed()` threshold gating.
    let no_triggers = CompactPolicy {
        min_dead_bytes: None,
        min_dead_ratio: None,
        max_segments: None,
        min_wal_bytes: None,
        reclaim_tombstones: false,
        upgrade_format: false,
        force: false,
    };

    {
        let db = Database::builder().unencrypted().open(&db_path)?;
        db.execute_batch(
            "TABLE docs {
                id i64 PRIMARY KEY,
                grp i64,
                body str,
                INDEX idx_grp (grp)
            };",
        )?;
        let mut loader = db.bulk_loader();
        // ~480 KiB incompressible payloads so 64 KiB WAL prealloc stays < 15% dead_ratio.
        let mut st = 0x517C_C1B7_2722_0A95_u64;
        let mut pad = vec![0u8; 320];
        let rows: Vec<Vec<Value>> = (1_i64..=1_500)
            .map(|i| {
                for b in &mut pad {
                    st ^= st << 13;
                    st ^= st >> 7;
                    st ^= st << 17;
                    *b = b'a' + ((st % 26) as u8);
                }
                let body = std::str::from_utf8(&pad).expect("ascii").to_owned();
                vec![Value::I64(i), Value::I64(i % 25), Value::Str(body)]
            })
            .collect();
        loader.extend("docs", rows);
        loader.finish()?;

        // First compact merges schema + bulk segment into a single optimal file.
        let _ = db.compact()?;
        let clean = db.storage_stats()?;
        assert_eq!(clean.segment_count, 1);
        assert_eq!(clean.file_bytes, clean.live_bytes);
        assert!(clean.file_bytes >= 400 * 1024);
        assert_eq!(clean.dead_bytes, 0);
        assert!(clean.dead_ratio().abs() < f64::EPSILON);
        assert_eq!(clean.wal_bytes, 0);
        assert_eq!(clean.mem_bytes, 0);
        assert_eq!(clean.tombstone_tables, 0);
        assert!(clean.zonemap_bytes > 0);
        assert!(!clean.needs_format_upgrade);

        // Clean `compact()` must return Ok(false) without rewriting the file (same inode).
        #[cfg(unix)]
        let ino_clean = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&db_path)?.ino()
        };
        assert!(!db.compact()?);
        assert!(!db.compact_if_needed(CompactPolicy::default())?);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&db_path)?.ino(), ino_clean);
        }

        // Small incremental edit (2 rows -> tiny WAL, ~11% dead_ratio from 64 KiB WAL prealloc,
        // below all thresholds in Bit Lantern's conservative policy).
        db.execute(
            "UPDATE docs WHERE id = 1 SET body = 'updated_small_1';",
            &params! {},
        )?;
        db.execute(
            "UPDATE docs WHERE id = 2 SET body = 'updated_small_2';",
            &params! {},
        )?;
        let after_edit = db.storage_stats()?;
        assert!(after_edit.wal_bytes > 0);
        assert!(after_edit.mem_bytes > 0);
        assert!(after_edit.dead_ratio() < 0.20);

        let conservative_policy = CompactPolicy {
            min_dead_bytes: Some(8 * 1024 * 1024),
            min_dead_ratio: Some(0.20),
            max_segments: Some(4),
            min_wal_bytes: Some(4 * 1024 * 1024),
            reclaim_tombstones: false,
            upgrade_format: true,
            force: false,
        };
        assert!(
            !db.compact_if_needed(conservative_policy)?,
            "small incremental edit below all thresholds must skip compaction (stats={after_edit:?})"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&db_path)?.ino(), ino_clean);
        }

        // Lowering `min_wal_bytes` triggers compaction and resets WAL/dead bytes to 0.
        assert!(db.compact_if_needed(CompactPolicy {
            min_wal_bytes: Some(1),
            ..no_triggers
        })?);
        let post_wal = db.storage_stats()?;
        assert_eq!(post_wal.wal_bytes, 0);
        assert_eq!(post_wal.dead_bytes, 0);
        assert_eq!(post_wal.segment_count, 1);

        // Another small edit: lowering `min_dead_ratio` below current dead_ratio triggers too!
        db.execute(
            "UPDATE docs WHERE id = 4 SET body = 'updated_ratio_trigger';",
            &params! {},
        )?;
        assert!(db.compact_if_needed(CompactPolicy {
            min_dead_ratio: Some(0.05),
            ..no_triggers
        })?);
        assert_eq!(db.storage_stats()?.dead_bytes, 0);

        // Delete a row and flush to create a 2nd segment with tombstones.
        db.execute("DELETE docs WHERE id = 3;", &params! {})?;
        db.flush()?;
        let with_tomb = db.storage_stats()?;
        assert_eq!(with_tomb.segment_count, 2);
        assert!(with_tomb.tombstone_tables >= 1);
        assert!(with_tomb.dead_bytes > 0);

        // `max_segments: Some(4)` and `reclaim_tombstones: false` skips.
        assert!(!db.compact_if_needed(CompactPolicy {
            max_segments: Some(4),
            reclaim_tombstones: false,
            ..no_triggers
        })?);
        // `reclaim_tombstones: true` triggers compaction and reclaims tombstones.
        assert!(db.compact_if_needed(CompactPolicy {
            reclaim_tombstones: true,
            ..no_triggers
        })?);
        let post_tomb = db.storage_stats()?;
        assert_eq!(post_tomb.segment_count, 1);
        assert_eq!(post_tomb.tombstone_tables, 0);
        assert_eq!(post_tomb.dead_bytes, 0);

        // `force: true` rewrites even when completely clean.
        #[cfg(unix)]
        let ino_before_force = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&db_path)?.ino()
        };
        assert!(db.compact_if_needed(CompactPolicy {
            force: true,
            ..no_triggers
        })?);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_ne!(std::fs::metadata(&db_path)?.ino(), ino_before_force);
        }
    }

    // 3. Reopen with `zone_maps(false)` -> `needs_format_upgrade == true` -> `upgrade_format`
    //    strips zone maps and clears `needs_format_upgrade`.
    {
        let db = Database::builder()
            .unencrypted()
            .zone_maps(false)
            .open(&db_path)?;
        let st = db.storage_stats()?;
        assert!(st.needs_format_upgrade);
        assert!(st.zonemap_bytes > 0);
        assert!(db.compact_if_needed(CompactPolicy {
            upgrade_format: true,
            ..no_triggers
        })?);
        let after = db.storage_stats()?;
        assert!(!after.needs_format_upgrade);
        assert_eq!(after.zonemap_bytes, 0);
        assert_eq!(after.dead_bytes, 0);
        assert!(!db.compact()?);
        let count: i64 = db
            .query("GET docs SCAN SELECT COUNT(*) AS c;", &params! {})?
            .first()
            .unwrap()
            .get("c")?;
        assert_eq!(count, 1_499);
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn sqlite_quirks_rowid_without_rowid_autoincrement_and_sequences()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("sqlite_quirks_ddl.hpqldb");
    let db = Database::builder().unencrypted().open(&db_path)?;

    // 1. PK-less table hides synthetic `rowid` from SELECT * and PRAGMA table_info,
    //    exposes it in SELECT rowid and PRAGMA table_xinfo (hidden = 1).
    db.execute_sql("CREATE TABLE pkless (a TEXT, b INTEGER)", &params! {})?;
    db.execute_sql("INSERT INTO pkless VALUES ('x', 10), ('y', 20)", &params! {})?;
    let star_rows = db.query_sql("SELECT * FROM pkless ORDER BY rowid", &params! {})?;
    assert_eq!(star_rows.columns(), &["a", "b"]);
    assert_eq!(star_rows.len(), 2);
    let rid_rows = db.query_sql("SELECT rowid, a FROM pkless ORDER BY rowid", &params! {})?;
    assert_eq!(rid_rows.get(0).unwrap().get::<i64>("rowid")?, 1);
    assert_eq!(rid_rows.get(1).unwrap().get::<i64>("rowid")?, 2);
    let ti = db.query_sql("PRAGMA table_info(pkless)", &params! {})?;
    assert_eq!(ti.len(), 2);
    let txi = db.query_sql("PRAGMA table_xinfo(pkless)", &params! {})?;
    assert_eq!(txi.columns().len(), 7);
    assert_eq!(txi.len(), 2);
    let txi_tvf = db.query_sql(
        "SELECT name, hidden FROM pragma_table_xinfo('pkless') ORDER BY cid",
        &params! {},
    )?;
    assert_eq!(txi_tvf.len(), 2);

    // 2. FTS5 table hides synthetic `rowid` from SELECT * while allowing SELECT rowid.
    db.execute_sql("CREATE VIRTUAL TABLE docs USING fts5(title, body)", &params! {})?;
    db.execute_sql(
        "INSERT INTO docs (title, body) VALUES ('hello', 'world')",
        &params! {},
    )?;
    let fts_star = db.query_sql("SELECT * FROM docs", &params! {})?;
    assert_eq!(fts_star.columns(), &["title", "body"]);
    let fts_rid = db.query_sql("SELECT rowid, title FROM docs", &params! {})?;
    assert_eq!(fts_rid.get(0).unwrap().get::<i64>("rowid")?, 1);

    // 3. WITHOUT ROWID rejects AUTOINCREMENT, does not auto-generate PK,
    //    leaves last_insert_rowid() unchanged, and rejects OLD.rowid/NEW.rowid in triggers.
    assert!(
        db.execute_sql(
            "CREATE TABLE bad_wr (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT) WITHOUT ROWID",
            &params! {},
        )
        .is_err()
    );
    db.execute_sql(
        "CREATE TABLE wr (id INTEGER PRIMARY KEY, v TEXT) WITHOUT ROWID",
        &params! {},
    )?;
    assert!(
        db.execute_sql("INSERT INTO wr (v) VALUES ('missing_pk')", &params! {})
            .is_err()
    );
    let prev_rid = db.last_insert_rowid();
    db.execute_sql("INSERT INTO wr VALUES (77, 'ok')", &params! {})?;
    assert_eq!(db.last_insert_rowid(), prev_rid);
    db.execute_sql("CREATE TABLE wr_log (msg TEXT)", &params! {})?;
    assert!(
        db.execute_sql(
            "CREATE TRIGGER tr_wr AFTER INSERT ON wr BEGIN INSERT INTO wr_log VALUES (CAST(NEW.rowid AS TEXT)); END",
            &params! {},
        )
        .is_err()
    );

    // 4. Exact `INTEGER PRIMARY KEY` (inline or single table-level) aliases rowid and accepts NULL
    //    and `INSERT (rowid, ...)`, whereas `INT PRIMARY KEY` and `INTEGER PRIMARY KEY DESC` do not.
    db.execute_sql(
        "CREATE TABLE ipk (id INTEGER PRIMARY KEY, v TEXT)",
        &params! {},
    )?;
    db.execute_sql("INSERT INTO ipk VALUES (NULL, 'auto1')", &params! {})?;
    db.execute_sql("INSERT INTO ipk (rowid, v) VALUES (10, 'via_rowid')", &params! {})?;
    let ipk_rows = db.query_sql("SELECT id, rowid, v FROM ipk ORDER BY id", &params! {})?;
    assert_eq!(ipk_rows.get(0).unwrap().get::<i64>("id")?, 1);
    assert_eq!(ipk_rows.get(1).unwrap().get::<i64>("id")?, 10);
    assert_eq!(ipk_rows.get(1).unwrap().get::<i64>("rowid")?, 10);

    db.execute_sql(
        "CREATE TABLE tbl_ipk (id INTEGER, v TEXT, PRIMARY KEY (id))",
        &params! {},
    )?;
    db.execute_sql("INSERT INTO tbl_ipk (v) VALUES ('from_tbl_pk')", &params! {})?;
    assert_eq!(
        db.query_sql("SELECT id FROM tbl_ipk", &params! {})?
            .first()
            .unwrap()
            .get::<i64>("id")?,
        1
    );

    db.execute_sql(
        "CREATE TABLE non_ipk (id INT PRIMARY KEY, v TEXT)",
        &params! {},
    )?;
    db.execute_sql("INSERT INTO non_ipk VALUES (42, 'x')", &params! {})?;
    let non_ipk = db.query_sql("SELECT id, rowid FROM non_ipk", &params! {})?;
    assert_eq!(non_ipk.first().unwrap().get::<i64>("id")?, 42);
    assert_eq!(non_ipk.first().unwrap().get::<i64>("rowid")?, 1);

    db.execute_sql(
        "CREATE TABLE desc_ipk (id INTEGER PRIMARY KEY DESC, v TEXT)",
        &params! {},
    )?;
    db.execute_sql("INSERT INTO desc_ipk VALUES (99, 'd')", &params! {})?;
    let desc_ipk = db.query_sql("SELECT id, rowid FROM desc_ipk", &params! {})?;
    assert_eq!(desc_ipk.first().unwrap().get::<i64>("id")?, 99);
    assert_eq!(desc_ipk.first().unwrap().get::<i64>("rowid")?, 1);

    // 5. User column named `rowid` shadows `rowid`, while `_rowid_` and `oid` still alias `id`.
    db.execute_sql(
        "CREATE TABLE shadowed (id INTEGER PRIMARY KEY, rowid TEXT)",
        &params! {},
    )?;
    db.execute_sql("INSERT INTO shadowed VALUES (5, 'custom_txt')", &params! {})?;
    let sh = db.query_sql("SELECT rowid, _rowid_, oid FROM shadowed", &params! {})?;
    assert_eq!(sh.first().unwrap().get::<String>("rowid")?, "custom_txt");
    assert_eq!(sh.first().unwrap().get::<i64>("_rowid_")?, 5);
    assert_eq!(sh.first().unwrap().get::<i64>("oid")?, 5);

    // 6. Explicit negative / small PK insert does not rewind sequence floor below committed high-water mark.
    db.execute_sql(
        "CREATE TABLE seq_t (id INTEGER PRIMARY KEY, v TEXT)",
        &params! {},
    )?;
    db.execute_sql("INSERT INTO seq_t (v) VALUES ('one'), ('two')", &params! {})?;
    db.write_transaction(|tx| {
        tx.execute_sql("INSERT INTO seq_t VALUES (-5, 'neg')", &params! {})?;
        tx.execute_sql("INSERT INTO seq_t (v) VALUES ('three')", &params! {})?;
        Ok(())
    })?;
    db.execute_sql(
        "INSERT INTO seq_t VALUES (-10, 'neg2'), (NULL, 'four')",
        &params! {},
    )?;
    let seq_ids: Vec<i64> = db
        .query_sql("SELECT id FROM seq_t ORDER BY id", &params! {})?
        .iter()
        .map(|r| r.get::<i64>("id").unwrap())
        .collect();
    assert_eq!(seq_ids, vec![-10, -5, 1, 2, 3, 4]);

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn sqlite_quirks_pragmas_catalog_tx_counters_and_import()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("sqlite_quirks_pragmas.hpqldb");

    {
        let db = Database::builder().unencrypted().open(&db_path)?;

        // 1. PRAGMA foreign_keys = OFF / ON and paren syntax genuinely toggle FK checks.
        db.execute_sql("CREATE TABLE p (id INTEGER PRIMARY KEY)", &params! {})?;
        db.execute_sql(
            "CREATE TABLE c (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES p(id))",
            &params! {},
        )?;
        assert!(
            db.execute_sql("INSERT INTO c VALUES (1, 999)", &params! {})
                .is_err()
        );
        db.execute_sql("PRAGMA foreign_keys(0)", &params! {})?;
        assert_eq!(
            db.query_sql("PRAGMA foreign_keys", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("foreign_keys")?,
            0
        );
        assert_eq!(
            db.query_sql("SELECT foreign_keys FROM pragma_foreign_keys()", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("foreign_keys")?,
            0
        );
        db.execute_sql("INSERT INTO c VALUES (1, 999)", &params! {})?;
        db.execute_sql("PRAGMA main.foreign_keys = ON", &params! {})?;
        assert!(
            db.execute_sql("INSERT INTO c VALUES (2, 888)", &params! {})
                .is_err()
        );

        // 2. Persistent PRAGMA user_version / application_id (both `=` and paren forms + TVFs).
        db.execute_sql("PRAGMA user_version = 42", &params! {})?;
        db.execute_sql("PRAGMA application_id(1337)", &params! {})?;
        assert_eq!(
            db.query_sql("PRAGMA user_version", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("user_version")?,
            42
        );
        assert_eq!(
            db.query_sql("SELECT user_version FROM pragma_user_version()", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("user_version")?,
            42
        );
        assert_eq!(
            db.query_sql(
                "SELECT application_id FROM pragma_application_id()",
                &params! {}
            )?
            .first()
            .unwrap()
            .get::<i64>("application_id")?,
            1337
        );

        // 3. PRAGMA index_list / index_info / foreign_key_list / integrity_check + missing table_xinfo.
        db.execute_sql(
            "CREATE UNIQUE INDEX idx_c_pid ON c (pid)",
            &params! {},
        )?;
        let il = db.query_sql("PRAGMA index_list(c)", &params! {})?;
        assert_eq!(il.len(), 1);
        assert_eq!(il.first().unwrap().get::<String>("name")?, "idx_c_pid");
        assert_eq!(il.first().unwrap().get::<i64>("unique")?, 1);
        let il_tvf = db.query_sql(
            "SELECT name FROM pragma_index_list('c')",
            &params! {},
        )?;
        assert_eq!(il_tvf.first().unwrap().get::<String>("name")?, "idx_c_pid");

        let ii = db.query_sql("PRAGMA index_info(idx_c_pid)", &params! {})?;
        assert_eq!(ii.len(), 1);
        assert_eq!(ii.first().unwrap().get::<String>("name")?, "pid");
        let idx_info_tvf = db.query_sql(
            "SELECT name FROM pragma_index_info('idx_c_pid')",
            &params! {},
        )?;
        assert_eq!(idx_info_tvf.first().unwrap().get::<String>("name")?, "pid");

        let fkl = db.query_sql("PRAGMA foreign_key_list(c)", &params! {})?;
        assert_eq!(fkl.len(), 1);
        assert_eq!(fkl.first().unwrap().get::<String>("table")?, "p");
        assert_eq!(fkl.first().unwrap().get::<String>("from")?, "pid");
        assert_eq!(fkl.first().unwrap().get::<String>("to")?, "id");
        let fkl_tvf = db.query_sql(
            "SELECT \"table\", \"from\" FROM pragma_foreign_key_list('c')",
            &params! {},
        )?;
        assert_eq!(fkl_tvf.first().unwrap().get::<String>("table")?, "p");

        assert_eq!(
            db.query_sql("PRAGMA integrity_check", &params! {})?
                .first()
                .unwrap()
                .get::<String>("integrity_check")?,
            "ok"
        );
        assert_eq!(
            db.query_sql("PRAGMA quick_check", &params! {})?
                .first()
                .unwrap()
                .get::<String>("quick_check")?,
            "ok"
        );
        let missing_txi = db.query_sql("PRAGMA table_xinfo(no_such_table)", &params! {})?;
        assert!(missing_txi.is_empty());
        assert_eq!(missing_txi.columns().len(), 7);

        // 4. sqlite_master `m.*` hides internal synthetic `id`, and string literal `'sqlite_master'` works.
        let sm = db.query_sql(
            "SELECT m.* FROM sqlite_master m WHERE m.name = 'p'",
            &params! {},
        )?;
        assert_eq!(sm.columns(), &["type", "name", "tbl_name", "rootpage", "sql"]);
        assert_eq!(sm.len(), 1);
        let lit = db.query_sql("SELECT 'sqlite_master' AS tag FROM c", &params! {})?;
        assert_eq!(lit.first().unwrap().get::<String>("tag")?, "sqlite_master");

        // 5. CreateIndex inside EmbeddedTx preserves sqlite_mode for numeric-affinity partial predicates.
        db.execute_sql(
            "CREATE TABLE flags (id INTEGER PRIMARY KEY, flag INTEGER, val TEXT)",
            &params! {},
        )?;
        db.execute_sql(
            "INSERT INTO flags VALUES (1, 1, 'hit'), (2, 0, 'miss')",
            &params! {},
        )?;
        db.write_transaction(|tx| {
            tx.execute_sql(
                "CREATE INDEX idx_flags_one ON flags (val) WHERE flag = '1'",
                &params! {},
            )?;
            Ok(())
        })?;
        let flagged = db.query_sql(
            "SELECT id FROM flags WHERE flag = '1' AND val = 'hit'",
            &params! {},
        )?;
        assert_eq!(flagged.len(), 1);
        assert_eq!(flagged.first().unwrap().get::<i64>("id")?, 1);

        // 6. Rolled-back EmbeddedTx must not leak DML counters into Database.
        let changes_before = db.last_changes();
        let total_before = db.total_changes();
        let rid_before = db.last_insert_rowid();
        let _ = db.write_transaction(|tx| {
            tx.execute_sql("INSERT INTO p VALUES (100), (101)", &params! {})?;
            Err::<(), _>(hpql_core::HpqlError::Storage("force rollback".into()))
        });
        assert_eq!(db.last_changes(), changes_before);
        assert_eq!(db.total_changes(), total_before);
        assert_eq!(db.last_insert_rowid(), rid_before);
        db.write_transaction(|tx| {
            tx.execute_sql("INSERT INTO p VALUES (200)", &params! {})?;
            Ok(())
        })?;
        assert_eq!(db.last_changes(), 1);
        assert_eq!(db.total_changes(), total_before + 1);
        assert_eq!(db.last_insert_rowid(), 200);
    }

    // Reopen and verify persistent PRAGMA user_version & application_id survived restart.
    {
        let db = Database::builder().unencrypted().open(&db_path)?;
        assert_eq!(
            db.query_sql("PRAGMA user_version", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("user_version")?,
            42
        );
        assert_eq!(
            db.query_sql("PRAGMA application_id", &params! {})?
                .first()
                .unwrap()
                .get::<i64>("application_id")?,
            1337
        );
    }

    // 7. Native SQLite importer with VIRTUAL generated columns before regular columns
    //    (both rowid and WITHOUT ROWID tables) must not shift columns.
    let sqlite_src = dir.path().join("gen_virt.sqlite");
    let py_status = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            r#"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE t_gen (id INTEGER PRIMARY KEY, a INTEGER, v INTEGER GENERATED ALWAYS AS (a * 2) VIRTUAL, label TEXT)")
con.execute("INSERT INTO t_gen (id, a, label) VALUES (1, 10, 'first'), (2, 25, 'second')")
con.execute("CREATE TABLE wr_gen (k TEXT PRIMARY KEY, x INTEGER, vx INTEGER GENERATED ALWAYS AS (x + 1) VIRTUAL, tag TEXT) WITHOUT ROWID")
con.execute("INSERT INTO wr_gen (k, x, tag) VALUES ('k1', 7, 'alpha'), ('k2', 9, 'beta')")
con.commit()
con.close()
"#,
        )
        .arg(&sqlite_src)
        .status()?;
    assert!(py_status.success(), "python3 sqlite3 fixture generation failed");

    let imported_path = dir.path().join("imported.hpqldb");
    let imported = Database::builder().unencrypted().open(&imported_path)?;
    imported.import_sqlite_native(&sqlite_src, &hpql_embedded::SqliteImportOptions::default())?;
    let r1 = imported.query_sql("SELECT id, a, v, label FROM t_gen ORDER BY id", &params! {})?;
    assert_eq!(r1.len(), 2);
    assert_eq!(r1.get(0).unwrap().get::<i64>("a")?, 10);
    assert_eq!(r1.get(0).unwrap().get::<i64>("v")?, 20);
    assert_eq!(r1.get(0).unwrap().get::<String>("label")?, "first");
    assert_eq!(r1.get(1).unwrap().get::<i64>("a")?, 25);
    assert_eq!(r1.get(1).unwrap().get::<i64>("v")?, 50);
    assert_eq!(r1.get(1).unwrap().get::<String>("label")?, "second");

    let r2 = imported.query_sql("SELECT k, x, vx, tag FROM wr_gen ORDER BY k", &params! {})?;
    assert_eq!(r2.len(), 2);
    assert_eq!(r2.get(0).unwrap().get::<i64>("x")?, 7);
    assert_eq!(r2.get(0).unwrap().get::<i64>("vx")?, 8);
    assert_eq!(r2.get(0).unwrap().get::<String>("tag")?, "alpha");
    assert_eq!(r2.get(1).unwrap().get::<i64>("x")?, 9);
    assert_eq!(r2.get(1).unwrap().get::<i64>("vx")?, 10);
    assert_eq!(r2.get(1).unwrap().get::<String>("tag")?, "beta");

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn import_sqlite_native_large_json_deferred_sequences_and_compact_flag()
-> Result<(), Box<dyn std::error::Error>> {
    use hpql_embedded::{CompactPolicy, SqliteImportOptions};

    let dir = tempfile::tempdir()?;
    let sqlite_src = dir.path().join("large_json.sqlite");
    let py_status = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            r#"
import json, sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("""
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    payload JSON NOT NULL
)
""")
con.execute("CREATE INDEX idx_events_kind ON events (kind)")
con.execute("CREATE INDEX idx_events_tag ON events (json_extract(payload, '$.tag'))")
con.execute("""
CREATE TABLE notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    body TEXT NOT NULL
)
""")
con.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER)")
con.execute("""
CREATE TRIGGER trg_events_audit AFTER INSERT ON events
BEGIN
    INSERT INTO audit_log (event_id) VALUES (NEW.id);
END
""")
# 24 rows * ~300 KiB JSON (~7.2 MiB): exercises byte-budgeted batching (>256 KiB/row),
# zero-alloc JSON validation, multi-chunk flush_bytes=1 MiB, and deferred sequences.
pad = "0123456789abcdef" * 19_000  # ~304 KiB
for i in range(1, 25):
    doc = json.dumps({"seq": i, "tag": f"t{i % 4}", "blob": f"{i:04d}_" + pad})
    con.execute("INSERT INTO events (id, kind, payload) VALUES (?, ?, ?)", (i * 10, f"k{i % 3}", doc))
for i in range(1, 401):
    con.execute("INSERT INTO notes (body) VALUES (?)", (f"note_{i:04d}_" + ("n" * 4096),))
con.commit()
con.close()
"#,
        )
        .arg(&sqlite_src)
        .status()?;
    assert!(
        py_status.success(),
        "python3 large-JSON SQLite fixture generation failed"
    );

    // 1. `compact: false` with `flush_bytes = 1 MiB`:
    //    - Must NOT compact silently inside `loader.finish()` or `checkpoint()`.
    //    - Must defer `AUTO_INCREMENT` sequences (no 2x `_sys:meta` segment doubling!).
    //    - Must preserve all 300 KiB JSON payloads, expression index queries, and sequences.
    let no_compact_path = dir.path().join("imported_nocompact.hpqldb");
    {
        let db = Database::builder()
            .unencrypted()
            .strict_indexes(false)
            .cache_bytes(0)
            .open(&no_compact_path)?;
        let stats = db.import_sqlite_native(
            &sqlite_src,
            &SqliteImportOptions {
                flush_bytes: 1024 * 1024,
                batch_rows: 16_384,
                compact: false,
            },
        )?;
        assert_eq!(stats.tables, 3);
        assert_eq!(stats.indexes, 2);
        assert_eq!(stats.triggers, 1);
        // 24 events + 400 notes + 24 audit_log rows (created by SQLite trigger during fixture build;
        // HPQL importer installs triggers AFTER bulk load so they must NOT double-fire).
        assert_eq!(stats.rows, 448);

        let segs = db.segment_count()?;
        assert!(
            segs > 1,
            "compact: false must NOT auto-compact to 1 segment (got segs={segs})"
        );
        // ~9 MiB raw data / 1 MiB flush_bytes => ~8-10 data chunks + 1 DDL + 1 final meta/trigger
        // (with 2x sequence doubling this would have been ~20+ segments).
        assert!(
            segs <= 14,
            "deferred sequences should avoid 2x _sys:meta segment doubling (got segs={segs})"
        );

        let sample = db.query_sql(
            "SELECT id, kind, json_extract(payload, '$.tag') AS tag, length(payload) AS plen FROM events WHERE json_extract(payload, '$.tag') = 't2' ORDER BY id",
            &params! {},
        )?;
        assert_eq!(sample.len(), 6);
        assert_eq!(sample.get(0).unwrap().get::<i64>("id")?, 20);
        assert!(sample.get(0).unwrap().get::<i64>("plen")? > 300_000);
    }

    // Reopen and verify deferred `AUTOINCREMENT` watermark persisted cleanly and trigger fires.
    {
        let db = Database::builder()
            .unencrypted()
            .strict_indexes(false)
            .open(&no_compact_path)?;
        db.execute_sql(
            "INSERT INTO events (kind, payload) VALUES ('post', '{\"seq\":999,\"tag\":\"post\"}')",
            &params! {},
        )?;
        let next_id: i64 = db
            .query_sql("SELECT MAX(id) AS m FROM events", &params! {})?
            .first()
            .unwrap()
            .get("m")?;
        assert_eq!(
            next_id, 241,
            "AUTOINCREMENT must resume past migrated max id 240"
        );
        let audit_cnt: i64 = db
            .query_sql("SELECT COUNT(*) AS c FROM audit_log", &params! {})?
            .first()
            .unwrap()
            .get("c")?;
        assert_eq!(
            audit_cnt, 25,
            "24 migrated audit rows + 1 new trigger firing (trigger must not double-fire during import)"
        );
    }

    // 2. `compact: true` with `flush_bytes = 1 MiB` and triggers:
    //    Must fold all bulk segments AND post-load trigger into 1 single clean segment!
    let compact_path = dir.path().join("imported_compact.hpqldb");
    {
        let db = Database::builder()
            .unencrypted()
            .strict_indexes(false)
            .cache_bytes(0)
            .open(&compact_path)?;
        let stats = db.import_sqlite_native(
            &sqlite_src,
            &SqliteImportOptions {
                flush_bytes: 1024 * 1024,
                batch_rows: 16_384,
                compact: true,
            },
        )?;
        assert_eq!(stats.rows, 448);
        let st = db.storage_stats()?;
        assert_eq!(
            st.segment_count, 1,
            "compact: true with triggers must finish in 1 clean segment (stats={st:?})"
        );
        assert_eq!(st.dead_bytes, 0);
        assert_eq!(st.wal_bytes, 0);
        assert!(!db.compact_if_needed(CompactPolicy::default())?);

        let note_cnt: i64 = db
            .query_sql("SELECT COUNT(*) AS c FROM notes", &params! {})?
            .first()
            .unwrap()
            .get("c")?;
        assert_eq!(note_cnt, 400);
        db.execute_sql(
            "INSERT INTO events (kind, payload) VALUES ('after', '{\"tag\":\"ok\"}')",
            &params! {},
        )?;
        let audit_cnt: i64 = db
            .query_sql("SELECT COUNT(*) AS c FROM audit_log", &params! {})?
            .first()
            .unwrap()
            .get("c")?;
        assert_eq!(audit_cnt, 25);
    }

    Ok(())
}

#[test]
fn embedded_sqlite_ddl_header_features_rollback_and_ro_refresh_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    use hpql_core::HpqlError;
    use hpql_storage::HeaderFeatures;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("embedded_features.hpqldb");

    let rw = Database::builder()
        .unencrypted()
        .strict_indexes(false)
        .open(&path)?;
    rw.execute_sql(
        "CREATE TABLE plain (id INTEGER PRIMARY KEY, name TEXT)",
        &params! {},
    )?;
    rw.execute_sql("INSERT INTO plain (id, name) VALUES (1, 'a')", &params! {})?;

    let read_disk_features = |p: &std::path::Path| -> HeaderFeatures {
        let raw = std::fs::read(p).unwrap();
        HeaderFeatures::decode_from_header(&raw[..4096]).unwrap()
    };

    // Plain SQLite table leaves HPQLFT01 zeroed.
    assert_eq!(read_disk_features(&path), HeaderFeatures::ZERO);

    // Rolled-back SQLite WITHOUT ROWID / COLLATE NOCASE DDL must NOT stamp HPQLFT01.
    let rb_res: Result<(), HpqlError> = rw.transaction(|tx| {
        tx.execute_sql(
            "CREATE TABLE rb (k TEXT PRIMARY KEY COLLATE NOCASE, v TEXT) WITHOUT ROWID",
            &params! {},
        )?;
        Err(HpqlError::Storage("intentional rollback".into()))
    });
    assert!(rb_res.is_err());
    assert_eq!(read_disk_features(&path), HeaderFeatures::ZERO);

    let ro = Database::builder()
        .unencrypted()
        .read_only(true)
        .strict_indexes(false)
        .open(&path)?;

    // PRAGMA user_version stamps RO_COMPAT_SCHEMA_META and refreshes cleanly on RO.
    rw.execute_sql("PRAGMA user_version = 9", &params! {})?;
    assert_eq!(
        read_disk_features(&path),
        HeaderFeatures {
            compat: 0,
            ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
            incompat: 0,
        }
    );
    assert!(ro.refresh_snapshot()?);
    let uv: i64 = ro
        .query_sql("PRAGMA user_version", &params! {})?
        .first()
        .unwrap()
        .get("user_version")?;
    assert_eq!(uv, 9);

    // Committed WITHOUT ROWID + COLLATE NOCASE stamps INCOMPAT_CATALOG_SEMANTICS | INCOMPAT_AUTH_HEADER
    // and refreshes cleanly on concurrent RO handle.
    rw.execute_sql(
        "CREATE TABLE kv (k TEXT PRIMARY KEY COLLATE NOCASE, v TEXT) WITHOUT ROWID",
        &params! {},
    )?;
    rw.execute_sql(
        "INSERT INTO kv (k, v) VALUES ('Alice', 'secret')",
        &params! {},
    )?;
    let disk_f = read_disk_features(&path);
    assert_eq!(disk_f.ro_compat, HeaderFeatures::RO_COMPAT_SCHEMA_META);
    assert_eq!(
        disk_f.incompat,
        HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS | HeaderFeatures::INCOMPAT_AUTH_HEADER
    );
    assert!(ro.refresh_snapshot()?);
    let got: String = ro
        .query_sql("SELECT v FROM kv WHERE k = 'alice'", &params! {})?
        .first()
        .unwrap()
        .get("v")?;
    assert_eq!(got, "secret");

    // Same-inode future unknown `incompat` upgrade MUST fail closed on `ro.refresh_snapshot()`.
    drop(rw);
    let mut raw = std::fs::read(&path)?;
    HeaderFeatures {
        compat: 0,
        ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
        incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
            | HeaderFeatures::INCOMPAT_AUTH_HEADER
            | 0x0000_0080,
    }
    .encode_into_header(&mut raw[..4096]);
    std::fs::write(&path, &raw)?;
    assert!(
        ro.refresh_snapshot().is_err(),
        "RO refresh_snapshot must reject unknown incompat header feature"
    );

    Ok(())
}

#[test]
fn prepared_statements_and_traverse_reject_cross_database_and_cross_engine_reuse()
-> Result<(), Box<dyn std::error::Error>> {
    let db_a = OpenOptions::new()
        .unencrypted()
        .database("tenant_a")
        .open_in_memory()?;
    let db_b = OpenOptions::new()
        .unencrypted()
        .database("tenant_b")
        .open_in_memory()?;
    let db_a2 = OpenOptions::new()
        .unencrypted()
        .database("tenant_a")
        .open_in_memory()?;

    for (db, tag) in [(&db_a, "from-a"), (&db_b, "from-b"), (&db_a2, "from-a2")] {
        db.execute(
            "TABLE items { id i64 PRIMARY KEY, val str };",
            &params! {},
        )?;
        db.execute(
            "PUT items { id: 1, val: $v };",
            &params! { "v" => tag },
        )?;
        db.execute(
            "TABLE edges { id i64 PRIMARY KEY, src i64, dst i64, INDEX idx_src (src) INCLUDE (dst) };",
            &params! {},
        )?;
        db.execute("PUT edges { id: 1, src: 1, dst: 2 };", &params! {})?;
    }

    // Cross-database PreparedTraverseI64 fails closed with PermissionDenied.
    let trav_a = db_a.prepare_traverse_i64("edges", "src", "dst", None)?;
    assert!(matches!(
        db_b.execute_traverse_i64(&trav_a, 1, None, 2, 16, 64),
        Err(hpql_embedded::Error::PermissionDenied(_))
    ));
    // Cross-engine PreparedTraverseI64 (even same logical db name!) fails closed with TransactionState.
    assert!(matches!(
        db_a2.execute_traverse_i64(&trav_a, 1, None, 2, 16, 64),
        Err(hpql_embedded::Error::TransactionState(_))
    ));

    // Cross-engine PreparedStatement (same logical db name!) fails closed instead of reading wrong schema.
    let prep_a = db_a.prepare("GET items WHERE id = $id SELECT val;")?;
    assert!(matches!(
        db_a2.query_prepared_1(&prep_a, "id", &Value::I64(1)),
        Err(hpql_embedded::Error::TransactionState(_))
    ));

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issues_66_through_71_sqlite_compat_and_bulk_tx_regressions()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Database::in_memory()?;

    // --- Issue #66: correlated outer-alias .rowid / ._rowid_ / .oid in nested subqueries ---
    db.execute_sql_batch(
        r"
        CREATE TABLE outbox (effect_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, status TEXT NOT NULL);
        INSERT INTO outbox VALUES ('e1', 't1', 'pending'), ('e2', 't1', 'pending'), ('e3', 't2', 'pending');
        CREATE TABLE int_box (id INTEGER PRIMARY KEY, grp TEXT NOT NULL);
        INSERT INTO int_box VALUES (10, 'g1'), (20, 'g1');
        CREATE TABLE wr_box (k TEXT PRIMARY KEY, grp TEXT NOT NULL) WITHOUT ROWID;
        INSERT INTO wr_box VALUES ('a', 'g1'), ('b', 'g1');
        ",
    )?;

    let pending = db.query_sql(
        "SELECT c.effect_id FROM outbox AS c
         WHERE c.status = 'pending'
           AND NOT EXISTS (
             SELECT 1 FROM outbox AS a
             WHERE a.thread_id = c.thread_id AND a.rowid < c.rowid
           )
         ORDER BY c.rowid ASC",
        &params! {},
    )?;
    let ids: Vec<String> = pending
        .iter()
        .map(|r| r.get::<String>("effect_id").unwrap())
        .collect();
    assert_eq!(ids, vec!["e1", "e3"]);

    // Also test _rowid_ and oid aliases on INTEGER PRIMARY KEY outer table.
    let int_first = db.query_sql(
        "SELECT c.id FROM int_box AS c
         WHERE NOT EXISTS (
           SELECT 1 FROM int_box AS a
           WHERE a.grp = c.grp AND a._rowid_ < c.oid
         )",
        &params! {},
    )?;
    assert_eq!(int_first.len(), 1);
    assert_eq!(int_first.first().unwrap().get::<i64>("id")?, 10);

    // WITHOUT ROWID outer table must still fail closed on correlated .rowid.
    let wr_err = db
        .query_sql(
            "SELECT c.k FROM wr_box AS c
             WHERE NOT EXISTS (SELECT 1 FROM wr_box AS a WHERE a.grp = c.grp AND a.k < c.rowid)",
            &params! {},
        )
        .unwrap_err()
        .to_string();
    assert!(
        wr_err.contains("no such column: c.rowid"),
        "expected no such column on WITHOUT ROWID correlated .rowid, got: {wr_err}"
    );

    // UPDATE ... WHERE effect_id = COALESCE((SELECT ... NOT EXISTS (... a.rowid < c.rowid)), NULL) RETURNING
    let claim_sql = "UPDATE outbox SET status = 'running'
        WHERE effect_id = COALESCE((
          SELECT c.effect_id FROM outbox AS c
          WHERE c.status = 'pending'
            AND NOT EXISTS (
              SELECT 1 FROM outbox AS a
              WHERE a.thread_id = c.thread_id AND a.rowid < c.rowid
            )
          ORDER BY c.rowid ASC LIMIT 1
        ), NULL)
        RETURNING effect_id";
    let claimed1 = db.query_sql(claim_sql, &params! {})?;
    assert_eq!(claimed1.len(), 1);
    assert_eq!(claimed1.first().unwrap().get::<String>("effect_id")?, "e1");
    let claim_prep = db.prepare_sql(claim_sql)?;
    let claimed2 = db.query_prepared_sql(&claim_prep, &params! {})?;
    assert_eq!(claimed2.len(), 1);
    assert_eq!(claimed2.first().unwrap().get::<String>("effect_id")?, "e3");

    // --- Issue #67: BulkLoader auto-normalizes hidden leading synthetic rowid on PK-less tables ---
    db.execute_sql(
        "CREATE TABLE pkless_bulk (msg TEXT NOT NULL, sev INTEGER NOT NULL)",
        &params! {},
    )?;
    let mut loader = db.bulk_loader();
    loader.push("pkless_bulk", vec![Value::Str("boot".into()), Value::I64(1)]);
    loader.push("pkless_bulk", vec![Value::Str("ready".into()), Value::I64(2)]);
    loader.finish()?;
    let pkless_rows = db.query_sql(
        "SELECT rowid, msg, sev FROM pkless_bulk ORDER BY rowid",
        &params! {},
    )?;
    assert_eq!(pkless_rows.len(), 2);
    assert_eq!(pkless_rows.get(0).unwrap().get::<i64>("rowid")?, 1);
    assert_eq!(pkless_rows.get(0).unwrap().get::<String>("msg")?, "boot");
    assert_eq!(pkless_rows.get(1).unwrap().get::<i64>("rowid")?, 2);

    // --- Issue #68: INDEXED BY existence validated before SELECT column resolution ---
    db.execute_sql(
        "CREATE TABLE nodes_68 (node_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL)",
        &params! {},
    )?;
    let idx_err = db
        .query_sql(
            "SELECT nonexistent_col FROM nodes_68 INDEXED BY sqlite_autoindex_nodes_68_99",
            &params! {},
        )
        .unwrap_err()
        .to_string();
    assert!(
        idx_err.contains("no such index: sqlite_autoindex_nodes_68_99"),
        "expected no such index before column check, got: {idx_err}"
    );

    // --- Issue #69: SQLite-dialect exact UNIQUE constraint failed messages ---
    db.execute_sql_batch(
        r"
        CREATE TABLE receipts (command_id TEXT PRIMARY KEY, payload TEXT);
        CREATE TABLE comp_pk (a TEXT NOT NULL, b TEXT NOT NULL, PRIMARY KEY (a, b));
        CREATE TABLE uq_tbl (id INTEGER PRIMARY KEY, email TEXT UNIQUE, x TEXT, y TEXT, tag TEXT, UNIQUE (x, y));
        CREATE UNIQUE INDEX uq_lower_tag ON uq_tbl (lower(tag));
        INSERT INTO receipts VALUES ('c1', 'a');
        INSERT INTO comp_pk VALUES ('p', 'q');
        INSERT INTO uq_tbl VALUES (1, 'a@ex.com', 'x1', 'y1', 'Alpha'), (2, 'b@ex.com', 'x2', 'y2', 'Beta');
        ",
    )?;
    assert_eq!(
        db.execute_sql("INSERT INTO receipts VALUES ('c1', 'b')", &params! {})
            .unwrap_err()
            .to_string(),
        "UNIQUE constraint failed: receipts.command_id"
    );
    assert_eq!(
        db.execute_sql("INSERT INTO comp_pk VALUES ('p', 'q')", &params! {})
            .unwrap_err()
            .to_string(),
        "UNIQUE constraint failed: comp_pk.a, comp_pk.b"
    );
    assert_eq!(
        db.execute_sql(
            "INSERT INTO uq_tbl VALUES (3, 'a@ex.com', 'x3', 'y3', 'Gamma')",
            &params! {}
        )
        .unwrap_err()
        .to_string(),
        "UNIQUE constraint failed: uq_tbl.email"
    );
    assert_eq!(
        db.execute_sql(
            "INSERT INTO uq_tbl VALUES (3, 'c@ex.com', 'x1', 'y1', 'Gamma')",
            &params! {}
        )
        .unwrap_err()
        .to_string(),
        "UNIQUE constraint failed: uq_tbl.x, uq_tbl.y"
    );
    assert_eq!(
        db.execute_sql(
            "INSERT INTO uq_tbl VALUES (3, 'c@ex.com', 'x3', 'y3', 'ALPHA')",
            &params! {}
        )
        .unwrap_err()
        .to_string(),
        "UNIQUE constraint failed: index 'uq_lower_tag'"
    );
    assert_eq!(
        db.execute_sql(
            "UPDATE uq_tbl SET email = 'a@ex.com' WHERE id = 2",
            &params! {}
        )
        .unwrap_err()
        .to_string(),
        "UNIQUE constraint failed: uq_tbl.email"
    );
    // Native HPQL mode preserves native error format.
    db.execute(
        "TABLE native_uq { id i64 PRIMARY KEY, v str };",
        &params! {},
    )?;
    db.execute("PUT native_uq { id: 1, v: 'a' };", &params! {})?;
    let native_err = db
        .execute("PUT native_uq { id: 1, v: 'b' };", &params! {})
        .unwrap_err()
        .to_string();
    assert!(
        native_err.contains("unique or primary key conflict"),
        "expected native conflict message, got: {native_err}"
    );

    // --- Issue #70: omitted '?' binds to NULL in SQLite mode + zeroblob(n) ---
    let p_null = db.query_sql("SELECT ? AS p", &params! {})?;
    assert_eq!(p_null.first().unwrap().get::<Option<i64>>("p")?, None);
    let p_partial = db.query_sql("SELECT ? AS a, ? AS b", &params! { "1" => "hello" })?;
    assert_eq!(p_partial.first().unwrap().get::<String>("a")?, "hello");
    assert_eq!(p_partial.first().unwrap().get::<Option<String>>("b")?, None);
    let p_where = db.query_sql("SELECT command_id FROM receipts WHERE payload = ?", &params! {})?;
    assert!(p_where.is_empty());
    let prep_q = db.prepare_sql("SELECT command_id FROM receipts WHERE command_id = ?")?;
    assert!(db.query_prepared_sql(&prep_q, &params! {})?.is_empty());
    // Native HPQL mode still rejects unbound $params.
    assert!(
        db.query("GET native_uq WHERE id = $missing SELECT v;", &params! {})
            .is_err()
    );
    // EXPLAIN QUERY PLAN with unbound '?' in uncorrelated IN subquery still picks index lookup.
    let eqp = db.query_sql(
        "EXPLAIN QUERY PLAN SELECT command_id FROM receipts
         WHERE command_id IN (SELECT command_id FROM receipts WHERE payload = ?)",
        &params! {},
    )?;
    let eqp_text: String = eqp
        .iter()
        .map(|r| r.get::<String>("detail").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        eqp_text.contains("PK_LOOKUP") || eqp_text.contains("PK_MULTI_LOOKUP"),
        "expected PK index lookup in EXPLAIN with unbound param, got: {eqp_text}"
    );
    // zeroblob(n)
    let zb = db.query_sql(
        "SELECT length(zeroblob(1024)) AS n, length(zeroblob(0)) AS z0,
                length(zeroblob(-5)) AS zn, zeroblob(NULL) AS znull,
                length(zeroblob('16')) AS zstr, zeroblob(4) AS raw",
        &params! {},
    )?;
    let zrow = zb.first().unwrap();
    assert_eq!(zrow.get::<i64>("n")?, 1024);
    assert_eq!(zrow.get::<i64>("z0")?, 0);
    assert_eq!(zrow.get::<i64>("zn")?, 0);
    assert_eq!(zrow.get::<Option<Vec<u8>>>("znull")?, None);
    assert_eq!(zrow.get::<i64>("zstr")?, 16);
    assert_eq!(zrow.get::<Vec<u8>>("raw")?, vec![0u8; 4]);
    assert!(
        db.query_sql("SELECT zeroblob(999999999999)", &params! {})
            .is_err()
    );

    // --- Issue #71: transactional bulk_insert_positional + bulk_update_by_pk in-place dedup & failure isolation ---
    db.execute(
        "TABLE bulk_71 { id i64 PRIMARY KEY, tag str, score i64, INDEX idx_tag (tag) };",
        &params! {},
    )?;
    db.write_transaction(|tx| {
        let rows: Vec<Vec<Value>> = (1..=200i64)
            .map(|i| vec![Value::I64(i), Value::Str(format!("t{}", i % 10)), Value::I64(i)])
            .collect();
        assert_eq!(tx.bulk_insert_positional("bulk_71", rows)?, 200);
        // Duplicate PK updates in one batch (last-write-wins) + out-of-order PKs + indexed column change.
        let updates = vec![
            (Value::I64(50), vec![Value::Str("first".into()), Value::I64(500)]),
            (Value::I64(10), vec![Value::Str("ten".into()), Value::I64(100)]),
            (Value::I64(50), vec![Value::Str("final".into()), Value::I64(505)]),
        ];
        assert_eq!(
            tx.bulk_update_by_pk("bulk_71", &["tag", "score"], updates)?,
            3
        );
        Ok(())
    })?;
    let r50 = db.query("GET bulk_71 WHERE id = 50 SELECT tag, score;", &params! {})?;
    assert_eq!(r50.first().unwrap().get::<String>("tag")?, "final");
    assert_eq!(r50.first().unwrap().get::<i64>("score")?, 505);
    assert!(
        db.query("GET bulk_71 WHERE tag = 'first' SELECT id;", &params! {})?
            .is_empty()
    );
    assert_eq!(
        db.query("GET bulk_71 WHERE tag = 'final' SELECT id;", &params! {})?
            .len(),
        1
    );

    // Native bulk_update_by_pk error marks tx failed so subsequent writes/commit fail closed.
    let err_tx = db.write_transaction(|tx| {
        let _ = tx.bulk_update_by_pk(
            "bulk_71",
            &["tag"],
            vec![(Value::I64(1), vec![Value::Str("ok".into())])],
        )?;
        assert!(
            tx.bulk_update_by_pk("bulk_71", &["no_such_col"], vec![(Value::I64(1), vec![Value::I64(1)])])
                .is_err()
        );
        // Subsequent statement must reject because tx.failed is set.
        assert!(tx.execute("PUT bulk_71 { id: 999, tag: 'x', score: 1 };", &params! {}).is_err());
        Ok(())
    });
    assert!(err_tx.is_err());
    assert_eq!(
        db.query("GET bulk_71 WHERE id = 1 SELECT tag;", &params! {})?
            .first()
            .unwrap()
            .get::<String>("tag")?,
        "t1"
    );

    Ok(())
}

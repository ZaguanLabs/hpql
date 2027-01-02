//! Comprehensive regression tests for GitHub issues #72–#80.

use std::process::Command;

use hpql_core::{HpqlError, Value};
use hpql_embedded::{
    Database, EncryptionKey, FtsSearchOptions, OpenOptions, QueryParams, SqliteImportOptions,
    params,
};
use tempfile::tempdir;

#[test]
fn issue_72_expr_index_json_bool_eq_int_and_in() -> Result<(), HpqlError> {
    let db = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db.execute_batch(
        r"
        TABLE t {
            id str PRIMARY KEY,
            tid str,
            p str,
            INDEX idx (tid, (json_extract(p, '$.b'))) WHERE json_valid(p) = 1
        };
        ",
    )?;
    db.execute(
        "PUT t { id: 's1', tid: 't1', p: '{\"b\":true}' }, { id: 's2', tid: 't1', p: '{\"b\":false}' }, { id: 's3', tid: 't1', p: '{\"b\":1}' };",
        &QueryParams::new(),
    )?;

    let plan = db.explain(
        "GET t WHERE tid = 't1' AND json_valid(p) = 1 AND json_extract(p, '$.b') = 1 SELECT id;",
        &QueryParams::new(),
    )?;
    assert!(plan.contains("USING idx"), "expected idx plan, got: {plan}");

    let eq_1: Vec<String> = db
        .query(
            "GET t WHERE tid = 't1' AND json_valid(p) = 1 AND json_extract(p, '$.b') = 1 ORDER BY id SELECT id;",
            &QueryParams::new(),
        )?
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(eq_1, vec!["s1", "s3"]);

    let eq_true: Vec<String> = db
        .query(
            "GET t WHERE tid = 't1' AND json_valid(p) = 1 AND json_extract(p, '$.b') = true ORDER BY id SELECT id;",
            &QueryParams::new(),
        )?
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(eq_true, vec!["s1", "s3"]);

    let eq_0: Vec<String> = db
        .query(
            "GET t WHERE tid = 't1' AND json_valid(p) = 1 AND json_extract(p, '$.b') = 0 ORDER BY id SELECT id;",
            &QueryParams::new(),
        )?
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(eq_0, vec!["s2"]);

    let in_01: Vec<String> = db
        .query(
            "GET t WHERE tid = 't1' AND json_valid(p) = 1 AND json_extract(p, '$.b') IN (0, 1) ORDER BY id SELECT id;",
            &QueryParams::new(),
        )?
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(in_01, vec!["s1", "s2", "s3"]);
    Ok(())
}

#[test]
fn issue_73_and_75_comment_autocommit_changes_and_native_rowid() -> Result<(), HpqlError> {
    let db = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db.execute_batch("TABLE kv { id str PRIMARY KEY, v str };")?;

    let out = db.execute("PUT kv { id: '1', v: 'a' };", &QueryParams::new())?;
    assert_eq!(out.affected(), 1);
    assert_eq!(db.last_changes(), 1);

    let auto_c: i64 = db
        .query(
            "GET json_each('[null]') SELECT changes() AS c;",
            &QueryParams::new(),
        )?
        .first()
        .unwrap()
        .get("c")?;
    assert_eq!(auto_c, 1);

    // Issue #75 comment: 0-row standalone UPDATE after a prior 1-row transaction must reset changes() to 0.
    db.transaction(|tx| {
        tx.execute("PUT kv { id: 'seed', v: '0' };", &QueryParams::new())?;
        Ok(())
    })?;
    let after_tx_c: i64 = db
        .query(
            "GET json_each('[null]') SELECT changes() AS c;",
            &QueryParams::new(),
        )?
        .first()
        .unwrap()
        .get("c")?;
    assert_eq!(after_tx_c, 1);

    let upd = db.prepare("UPDATE kv WHERE id = $1 SET v = $2;")?;
    let put = db.prepare(
        "PUT kv (id, v) FROM GET json_each('[null]') WHERE changes() = 0 SELECT $1, $2 ON CONFLICT (id) UPDATE { v: VALUES(v) };",
    )?;
    let p_missing = params! { "1" => "missing_key", "2" => "inserted" };
    let u_out = db.execute_prepared(&upd, &p_missing)?;
    assert_eq!(u_out.affected(), 0);
    assert_eq!(db.last_changes(), 0);
    let p_out = db.execute_prepared(&put, &p_missing)?;
    assert_eq!(p_out.affected(), 1);

    let val: String = db
        .query(
            "GET kv WHERE id = 'missing_key' SELECT v;",
            &QueryParams::new(),
        )?
        .first()
        .unwrap()
        .get("v")?;
    assert_eq!(val, "inserted");

    // Issue #73 part 2: selecting/filtering rowid on non-rowid native tables must error cleanly.
    let err = db.query("GET kv SCAN SELECT rowid, id;", &QueryParams::new());
    assert!(
        err.is_err(),
        "expected unknown-column error for rowid on str-PK native table"
    );
    let err_upd = db.execute(
        "UPDATE kv SCAN WHERE rowid = 1 SET v = 'x';",
        &QueryParams::new(),
    );
    assert!(err_upd.is_err(), "expected error on UPDATE WHERE rowid = 1");
    let err_del = db.execute("DELETE kv SCAN WHERE _rowid_ = 1;", &QueryParams::new());
    assert!(
        err_del.is_err(),
        "expected error on DELETE WHERE _rowid_ = 1"
    );

    // Integer PK native tables still support rowid alias.
    db.execute_batch("TABLE nums { id i64 PRIMARY KEY, v str }; PUT nums { id: 42, v: 'ok' };")?;
    let rid: i64 = db
        .query("GET nums WHERE id = 42 SELECT rowid;", &QueryParams::new())?
        .first()
        .unwrap()
        .get("rowid")?;
    assert_eq!(rid, 42);
    Ok(())
}

#[test]
fn issue_74_bulk_loader_generated_stored_columns() -> Result<(), HpqlError> {
    // Case 1: omitting generated stored column evaluates it & updates secondary + FTS indexes.
    let db1 = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db1.execute_batch(
        r"
        TABLE m {
            id str PRIMARY KEY,
            body str,
            g str? GENERATED ALWAYS AS (lower(body)) STORED,
            g2 str? GENERATED ALWAYS AS (g || '_tag') STORED,
            INDEX by_g (g),
            FULLTEXT INDEX ft (g WEIGHT 1) TOKENIZER trigram
        };
        ",
    )?;
    let mut l1 = db1.bulk_loader();
    l1.extend(
        "m",
        vec![
            vec![Value::Str("1".into()), Value::Str("HelloWorld".into())],
            vec![Value::Str("2".into()), Value::Str("AlphaBeta".into())],
        ],
    );
    l1.finish()?;

    let r1 = db1.query(
        "GET m WHERE g = 'helloworld' SELECT id, g, g2;",
        &QueryParams::new(),
    )?;
    assert_eq!(r1.len(), 1);
    assert_eq!(r1.first().unwrap().get::<String>("id")?, "1");
    assert_eq!(r1.first().unwrap().get::<String>("g")?, "helloworld");
    assert_eq!(r1.first().unwrap().get::<String>("g2")?, "helloworld_tag");

    let hits = db1.fts_search("m", "ft", "world", 5)?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].pk, Value::Str("1".into()));

    // Case 2: passing NULL in the generated column slot also evaluates the expression.
    let db2 = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db2.execute_batch(
        r"
        TABLE m {
            id str PRIMARY KEY,
            body str,
            g str? GENERATED ALWAYS AS (body) STORED,
            FULLTEXT INDEX ft (g WEIGHT 1) TOKENIZER trigram
        };
        ",
    )?;
    let mut l2 = db2.bulk_loader();
    l2.extend(
        "m",
        vec![vec![
            Value::Str("1".into()),
            Value::Str("hello_token".into()),
            Value::Null,
        ]],
    );
    l2.finish()?;

    let g_val: String = db2
        .query("GET m WHERE id = '1' SELECT g;", &QueryParams::new())?
        .first()
        .unwrap()
        .get("g")?;
    assert_eq!(g_val, "hello_token");
    let hits2 = db2.fts_search("m", "ft", "token", 5)?;
    assert_eq!(hits2.len(), 1);
    Ok(())
}

#[test]
fn issue_75_pk_range_scan_empty_string_exclusive_lower_bound() -> Result<(), HpqlError> {
    let db = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db.execute_batch("TABLE ob { id str PRIMARY KEY };")?;
    db.execute(
        "PUT ob { id: '' }, { id: 'a' }, { id: 'aa' }, { id: 'e1' }, { id: 'z' };",
        &QueryParams::new(),
    )?;

    let gt_empty: Vec<String> = db
        .query(
            "GET ob WHERE id > '' ORDER BY id LIMIT 10 SELECT id;",
            &QueryParams::new(),
        )?
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(gt_empty, vec!["a", "aa", "e1", "z"]);

    let scan_gt_empty: Vec<String> = db
        .query(
            "GET ob SCAN WHERE id > '' ORDER BY id LIMIT 10 SELECT id;",
            &QueryParams::new(),
        )?
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(scan_gt_empty, vec!["a", "aa", "e1", "z"]);

    let gt_a: Vec<String> = db
        .query(
            "GET ob WHERE id > 'a' ORDER BY id LIMIT 10 SELECT id;",
            &QueryParams::new(),
        )?
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(gt_a, vec!["aa", "e1", "z"]);

    let lte_a: Vec<String> = db
        .query(
            "GET ob WHERE id <= 'a' ORDER BY id LIMIT 10 SELECT id;",
            &QueryParams::new(),
        )?
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(lte_a, vec!["", "a"]);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_76_fts_join_covering_select_cols_and_bound_limit() -> Result<(), HpqlError> {
    // Part 3: Bound LIMIT $2 preserves STREAM PAGE Desc (no SORT).
    let db = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db.execute_batch(
        "TABLE items { id str PRIMARY KEY, tid str, ord i64, INDEX by_t (tid, ord, id) };",
    )?;
    for i in 0..50_i64 {
        db.execute(
            "PUT items { id: $1, tid: 't1', ord: $2 };",
            &params! { "1" => format!("id_{i:03}"), "2" => i },
        )?;
    }

    let lit_plan = db.explain(
        "GET items WHERE tid = $1 ORDER BY ord DESC, id DESC LIMIT 25 SELECT id;",
        &params! { "1" => "t1" },
    )?;
    let bound_plan = db.explain(
        "GET items WHERE tid = $1 ORDER BY ord DESC, id DESC LIMIT $2 SELECT id;",
        &params! { "1" => "t1", "2" => 25_i64 },
    )?;
    assert!(lit_plan.contains("STREAM PAGE Desc"), "lit: {lit_plan}");
    assert!(
        bound_plan.contains("STREAM PAGE Desc") && !bound_plan.contains("SORT"),
        "expected STREAM PAGE Desc without SORT for bound LIMIT $2, got:\n{bound_plan}"
    );
    let page = db.query(
        "GET items WHERE tid = $1 ORDER BY ord DESC, id DESC LIMIT $2 SELECT id;",
        &params! { "1" => "t1", "2" => 5_i64 },
    )?;
    let ids: Vec<String> = page
        .iter()
        .map(|r| r.get::<String>("id").unwrap())
        .collect();
    assert_eq!(ids, vec!["id_049", "id_048", "id_047", "id_046", "id_045"]);

    // Part 2: fts_search_rows with covering index on (message_id) INCLUDE (thread_id)
    // and narrow selectCols returns exact columns without full wide-row decoding.
    db.execute_batch(
        r"
        TABLE msgs_native {
            message_id str PRIMARY KEY,
            thread_id str,
            body str,
            INDEX cov_msg (message_id) INCLUDE (thread_id),
            FULLTEXT INDEX ft_body (body WEIGHT 1)
        };
        ",
    )?;
    let padding = "x".repeat(1500);
    let mut loader = db.bulk_loader();
    let mut batch = Vec::new();
    for i in 0..300 {
        let body = if i % 2 == 0 {
            format!("auth_token_refresh item_{i} {padding}")
        } else {
            format!("other_payload item_{i} {padding}")
        };
        batch.push(vec![
            Value::Str(format!("m{i:04}")),
            Value::Str(format!("t{:02}", i % 10)),
            Value::Str(body),
        ]);
    }
    loader.extend("msgs_native", batch);
    loader.finish()?;

    let (hits, rows) = db.fts_search_rows(
        "msgs_native",
        "ft_body",
        "auth_token_refresh",
        FtsSearchOptions::new(25),
        None,
        &QueryParams::new(),
        &["message_id", "thread_id"],
    )?;
    assert_eq!(hits.len(), 25);
    assert_eq!(rows.len(), 25);
    assert_eq!(rows.columns(), &["message_id", "thread_id"]);
    for (hit, row) in hits.iter().zip(rows.iter()) {
        assert_eq!(Value::Str(row.get::<String>("message_id")?), hit.pk);
        assert!(row.get::<String>("thread_id")?.starts_with('t'));
    }

    // Part 1: SQLite-compat FTS5 JOIN on m.rowid = s.rowid (both join orders!) with LIMIT 25.
    let sdb = OpenOptions::new().strict_indexes(false).open_in_memory()?;
    sdb.execute_sql_batch(
        r"
        CREATE TABLE msgs (message_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, body TEXT NOT NULL);
        CREATE VIRTUAL TABLE fts USING fts5(body, content='', contentless_delete=1, tokenize='trigram');
        CREATE TRIGGER msgs_ai AFTER INSERT ON msgs BEGIN
            INSERT INTO fts(rowid, body) VALUES (new.rowid, new.body);
        END;
        ",
    )?;
    sdb.transaction(|tx| {
        for i in 0..200 {
            let body = if i % 2 == 0 {
                format!("token_refresh_match {i} {padding}")
            } else {
                format!("unrelated_entry {i} {padding}")
            };
            tx.execute_sql(
                "INSERT INTO msgs (message_id, thread_id, body) VALUES (?, ?, ?)",
                &params! {
                    "1" => format!("msg_{i:04}"),
                    "2" => format!("th_{:02}", i % 5),
                    "3" => body,
                },
            )?;
        }
        Ok(())
    })?;

    let j1 = sdb.query_sql(
        "SELECT m.message_id, m.thread_id FROM fts s JOIN msgs m ON m.rowid = s.rowid WHERE fts MATCH ? LIMIT 25",
        &params! { "1" => "token_refresh" },
    )?;
    assert_eq!(j1.len(), 25);
    assert!(
        j1.first()
            .unwrap()
            .get::<String>("message_id")?
            .starts_with("msg_")
    );

    let j2 = sdb.query_sql(
        "SELECT m.message_id, m.thread_id FROM msgs m JOIN fts s ON m.rowid = s.rowid WHERE fts MATCH ? LIMIT 25",
        &params! { "1" => "token_refresh" },
    )?;
    assert_eq!(j2.len(), 25);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_77_symlink_open_and_contentless_fts5_import() -> Result<(), HpqlError> {
    let dir = tempdir().unwrap();

    // Part 1: Symlinked unencrypted + encrypted DBs (RW, RO, and post-compaction symlink preservation).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let real = dir.path().join("real.hpqldb");
        let link = dir.path().join("link.hpqldb");
        {
            let db = Database::open_unencrypted(&real)?;
            db.execute_batch("TABLE t { id i64 PRIMARY KEY, v str }; PUT t { id: 1, v: 'a' };")?;
        }
        symlink(&real, &link).unwrap();

        {
            let rw = Database::open_unencrypted(&link)?;
            rw.execute("PUT t { id: 2, v: 'b' };", &QueryParams::new())?;
            rw.compact()?;
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "compaction must preserve the symlink"
            );
        }
        {
            let ro = OpenOptions::new()
                .unencrypted()
                .read_only(true)
                .open(&link)?;
            let count: i64 = ro
                .query("GET t SCAN SELECT COUNT(*) AS c;", &QueryParams::new())?
                .first()
                .unwrap()
                .get("c")?;
            assert_eq!(count, 2);
        }

        // Encrypted DB opened through a symlink.
        let enc_real = dir.path().join("enc_real.hpqldb");
        let enc_link = dir.path().join("enc_link.hpqldb");
        let key = EncryptionKey::from_bytes([0x42; 32]);
        {
            let db = Database::open_encrypted(&enc_real, &key)?;
            db.execute_batch("TABLE s { id i64 PRIMARY KEY }; PUT s { id: 7 };")?;
        }
        symlink(&enc_real, &enc_link).unwrap();
        let ro_enc = OpenOptions::new()
            .encrypted_key(key)
            .read_only(true)
            .open(&enc_link)?;
        let id: i64 = ro_enc
            .query("GET s WHERE id = 7 SELECT id;", &QueryParams::new())?
            .first()
            .unwrap()
            .get("id")?;
        assert_eq!(id, 7);
    }

    // Part 2: import_sqlite_native populates BOTH trigger-backed AND standalone contentless FTS5.
    let sqlite_path = dir.path().join("fts_contentless.sqlite");
    let hpql_path = dir.path().join("fts_contentless.hpqldb");
    let py_status = Command::new("python3")
        .arg("-c")
        .arg(
            r#"
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.executescript("""
  CREATE TABLE msgs (message_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL);
  CREATE TABLE trigger_log (id INTEGER PRIMARY KEY AUTOINCREMENT, msg_id TEXT);
  CREATE VIRTUAL TABLE msgs_fts USING fts5(text, content='', contentless_delete=1, tokenize='trigram remove_diacritics 1');
  CREATE TRIGGER msgs_ai AFTER INSERT ON msgs BEGIN
    INSERT INTO trigger_log(msg_id) VALUES (new.message_id);
    INSERT INTO msgs_fts(rowid, text) VALUES (new.rowid, json_extract(new.payload_json, '$.text'));
  END;
  INSERT INTO msgs VALUES ('m1', '{"text":"authentication_token_refresh"}');
  INSERT INTO msgs VALUES ('m2', '{"text":"database_compaction_plan"}');
  -- Standalone contentless FTS5 with NO trigger (reconstructed from shadow _data leaf pages):
  CREATE VIRTUAL TABLE notes_fts USING fts5(body, content='', contentless_delete=1, tokenize='trigram');
  INSERT INTO notes_fts(rowid, body) VALUES (10, 'standalone_trigram_payload');
  INSERT INTO notes_fts(rowid, body) VALUES (20, 'second_entry_searchable');
""")
c.commit()
c.close()
"#,
        )
        .arg(&sqlite_path)
        .status();

    if let Ok(st) = py_status
        && st.success()
    {
        let hdb = OpenOptions::new()
            .unencrypted()
            .strict_indexes(false)
            .open(&hpql_path)?;
        let _stats = hdb.import_sqlite_native(&sqlite_path, &SqliteImportOptions::default())?;

        // Trigger-backed contentless FTS5 immediately returns matches AND does not duplicate trigger_log!
        let m_rows = hdb.query_sql(
            "SELECT m.message_id FROM msgs_fts s JOIN msgs m ON m.rowid = s.rowid WHERE msgs_fts MATCH '\"authentication_token\"'",
            &QueryParams::new(),
        )?;
        assert_eq!(m_rows.len(), 1);
        assert_eq!(m_rows.first().unwrap().get::<String>("message_id")?, "m1");

        let log_count: i64 = hdb
            .query_sql("SELECT COUNT(*) AS c FROM trigger_log", &QueryParams::new())?
            .first()
            .unwrap()
            .get("c")?;
        assert_eq!(
            log_count, 2,
            "trigger_log must not be re-fired during import"
        );

        // Standalone triggerless contentless FTS5 reconstructed from _data leaf pages also matches!
        let n_rows = hdb.query_sql(
            "SELECT rowid FROM notes_fts WHERE notes_fts MATCH 'standalone_trigram'",
            &QueryParams::new(),
        )?;
        assert_eq!(n_rows.len(), 1);
        assert_eq!(n_rows.first().unwrap().get::<i64>("rowid")?, 10);
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_78_native_ergonomics_and_explain() -> Result<(), HpqlError> {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("feat78.hpqldb");

    {
        let db = OpenOptions::new()
            .unencrypted()
            .strict_indexes(true)
            .open(&db_path)?;
        db.execute_batch(
            r"
            TABLE threads { id str PRIMARY KEY, title str, meta str };
            TABLE items {
                id str PRIMARY KEY,
                tid str,
                k1 i64,
                label str,
                INDEX by_tid (tid),
                INDEX by_k1_id (k1, id)
            };
            TABLE fifo_str {
                id str PRIMARY KEY,
                insert_seq i64 AUTO_INCREMENT,
                payload str,
                INDEX by_seq (insert_seq)
            };
            TABLE fifo_comp {
                run_id str,
                step_id str,
                insert_seq i64 AUTO_INCREMENT,
                PRIMARY KEY (run_id, step_id),
                INDEX by_run_seq (run_id, insert_seq)
            };
            ",
        )?;
        db.execute(
            r#"PUT threads { id: 't1', title: 'Main', meta: '{"user":{"name":"Alice","age":30},"tags":["a","b"]}' };"#,
            &QueryParams::new(),
        )?;
        db.execute(
            "PUT items { id: 'i1', tid: 't1', k1: 10, label: 'c' }, { id: 'i2', tid: 't1', k1: 20, label: 'a' }, { id: 'i3', tid: 't1', k1: 20, label: 'b' };",
            &QueryParams::new(),
        )?;

        // 1. EXPLAIN UPDATE / DELETE + CTE / DERIVED / TABLE_FUNC / correlated subquery expansion
        let upd_plan = db.explain(
            "UPDATE items WHERE id = 'i1' SET label = 'z';",
            &QueryParams::new(),
        )?;
        assert!(
            upd_plan.contains("ACCESS items: PK_LOOKUP") && upd_plan.contains("UPDATE items"),
            "unexpected EXPLAIN UPDATE: {upd_plan}"
        );
        assert!(
            !upd_plan.contains("DIRECT_EXEC"),
            "EXPLAIN UPDATE should not dump raw AST: {upd_plan}"
        );
        let unindexed_upd = db.explain(
            "UPDATE items WHERE label = 'a' SET k1 = 99;",
            &QueryParams::new(),
        );
        assert!(
            unindexed_upd.is_err(),
            "EXPLAIN UPDATE must enforce strictIndexes"
        );

        let del_plan = db.explain("DELETE items WHERE tid = 't1';", &QueryParams::new())?;
        assert!(
            del_plan.contains("ACCESS items: INDEX_SCAN USING by_tid")
                && del_plan.contains("DELETE items"),
            "unexpected EXPLAIN DELETE: {del_plan}"
        );
        let unindexed_del = db.explain("DELETE items WHERE label = 'a';", &QueryParams::new());
        assert!(
            unindexed_del.is_err(),
            "EXPLAIN DELETE must enforce strictIndexes"
        );

        let cte_plan = db.explain(
            "WITH c AS MATERIALIZED (GET items WHERE tid = 't1' SELECT id) GET c SELECT id;",
            &QueryParams::new(),
        )?;
        assert!(
            cte_plan.contains("CTE c")
                && cte_plan.contains("ACCESS items: INDEX_SCAN USING by_tid"),
            "EXPLAIN CTE should expand body: {cte_plan}"
        );

        let corr_plan = db.explain(
            "GET threads AS t WHERE t.id = 't1' AND EXISTS (GET items WHERE items.tid = t.id SELECT 1) SELECT t.id;",
            &QueryParams::new(),
        )?;
        assert!(
            corr_plan.contains("SUBQUERY (EXISTS):")
                && corr_plan.contains("ACCESS items: INDEX_SCAN USING by_tid"),
            "EXPLAIN should expand correlated EXISTS: {corr_plan}"
        );

        let unindexed_corr = db.explain(
            "GET threads AS t WHERE t.id = 't1' AND EXISTS (GET items WHERE items.label = t.title SELECT 1) SELECT t.id;",
            &QueryParams::new(),
        );
        assert!(
            unindexed_corr.is_err(),
            "EXPLAIN should catch unindexed correlated subquery under strictIndexes"
        );

        let tf_join_plan = db.explain(
            "GET threads AS t INNER JOIN json_each(t.meta, '$.tags') AS tag ON true WHERE t.id = 't1' SELECT tag.value;",
            &QueryParams::new(),
        )?;
        assert!(
            tf_join_plan.contains("TABLE_FUNC json_each"),
            "EXPLAIN should show TABLE_FUNC join: {tf_join_plan}"
        );

        // 2a. Native `->` and `->>` operators
        let arrow_row = db
            .query(
                "GET threads WHERE id = 't1' SELECT meta -> '$.user' ->> '$.name' AS uname, meta -> '$.user' ->> '$.age' + 5 AS age5, meta -> '$.tags' ->> 1 AS tag1;",
                &QueryParams::new(),
            )?;
        assert_eq!(arrow_row.first().unwrap().get::<String>("uname")?, "Alice");
        assert_eq!(arrow_row.first().unwrap().get::<i64>("age5")?, 35);
        assert_eq!(arrow_row.first().unwrap().get::<String>("tag1")?, "b");

        // 2b. Native `json_group_array(expr ORDER BY ...)`
        let jga: String = db
            .query(
                "GET items WHERE tid = 't1' SELECT json_group_array(label ORDER BY k1 DESC, label ASC) AS arr;",
                &QueryParams::new(),
            )?
            .first()
            .unwrap()
            .get("arr")?;
        assert_eq!(jga, r#"["a","b","c"]"#);

        // 2c. Native `json_tree` TVF
        let tree_keys: Vec<(Option<String>, String)> = db
            .query(
                r#"GET json_tree('{"a":[1,{"b":"hi"}]}') SELECT fullkey, type;"#,
                &QueryParams::new(),
            )?
            .iter()
            .map(|r| {
                (
                    r.get::<Option<String>>("fullkey").unwrap(),
                    r.get::<String>("type").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            tree_keys,
            vec![
                (Some("$".into()), "object".into()),
                (Some("$.a".into()), "array".into()),
                (Some("$.a[0]".into()), "integer".into()),
                (Some("$.a[1]".into()), "object".into()),
                (Some("$.a[1].b".into()), "text".into()),
            ]
        );

        // 2d. `json_set(...)` assigned directly into `str` column without CAST + string ops on Json
        db.execute(
            "UPDATE threads WHERE id = 't1' SET meta = json_set(meta, '$.user.role', 'admin');",
            &QueryParams::new(),
        )?;
        let role: String = db
            .query(
                "GET threads WHERE id = 't1' SELECT meta ->> '$.user.role' AS r;",
                &QueryParams::new(),
            )?
            .first()
            .unwrap()
            .get("r")?;
        assert_eq!(role, "admin");
        let lowered: String = db
            .query(
                "GET threads WHERE id = 't1' SELECT lower(json_set('{\"A\":1}', '$.B', 'HI')) AS s;",
                &QueryParams::new(),
            )?
            .first()
            .unwrap()
            .get("s")?;
        assert!(lowered.contains("\"b\":\"hi\""));

        // 3. Non-PK AUTO_INCREMENT on str PK and composite PK tables
        db.execute(
            "PUT fifo_str { id: 'a', payload: 'first' }, { id: 'b', payload: 'second' };",
            &QueryParams::new(),
        )?;
        db.execute(
            "PUT fifo_str { id: 'c', insert_seq: 10, payload: 'jump' };",
            &QueryParams::new(),
        )?;
        db.execute(
            "PUT fifo_str { id: 'd', payload: 'after_jump' };",
            &QueryParams::new(),
        )?;
        let seqs: Vec<(String, i64)> = db
            .query(
                "GET fifo_str WHERE insert_seq > 0 ORDER BY insert_seq ASC SELECT id, insert_seq;",
                &QueryParams::new(),
            )?
            .iter()
            .map(|r| {
                (
                    r.get::<String>("id").unwrap(),
                    r.get::<i64>("insert_seq").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            seqs,
            vec![
                ("a".into(), 1),
                ("b".into(), 2),
                ("c".into(), 10),
                ("d".into(), 11),
            ]
        );

        db.execute(
            "PUT fifo_comp { run_id: 'r1', step_id: 's1' }, { run_id: 'r1', step_id: 's2' };",
            &QueryParams::new(),
        )?;
        let comp_seqs: Vec<(String, i64)> = db
            .query(
                "GET fifo_comp WHERE run_id = 'r1' ORDER BY insert_seq ASC SELECT step_id, insert_seq;",
                &QueryParams::new(),
            )?
            .iter()
            .map(|r| (r.get::<String>("step_id").unwrap(), r.get::<i64>("insert_seq").unwrap()))
            .collect();
        assert_eq!(comp_seqs, vec![("s1".into(), 1), ("s2".into(), 2)]);

        // 4a. Row-valued subqueries `(k1, id) < (GET ...)` and `(k1, id) IN (GET ...)` under strictIndexes!
        let tuple_lt: Vec<String> = db
            .query(
                "GET items WHERE (k1, id) < (GET items WHERE id = 'i3' SELECT k1, id) ORDER BY k1 DESC, id DESC SELECT id;",
                &QueryParams::new(),
            )?
            .iter()
            .map(|r| r.get::<String>("id").unwrap())
            .collect();
        assert_eq!(tuple_lt, vec!["i2", "i1"]);

        let tuple_in: Vec<String> = db
            .query(
                "GET items WHERE (k1, id) IN (GET items WHERE tid = 't1' AND k1 = 20 SELECT k1, id) ORDER BY id SELECT id;",
                &QueryParams::new(),
            )?
            .iter()
            .map(|r| r.get::<String>("id").unwrap())
            .collect();
        assert_eq!(tuple_in, vec!["i2", "i3"]);

        // 4b. CREATE TEMP TABLE / TEMP TABLE works across statements and vanishes on close + reopen!
        db.execute_batch("CREATE TEMP TABLE prune_ids { id str PRIMARY KEY };")?;
        db.execute("PUT prune_ids { id: 'i1' };", &QueryParams::new())?;
        let pruned: Vec<String> = db
            .query(
                "GET items WHERE id IN (GET prune_ids SCAN SELECT id) SELECT id;",
                &QueryParams::new(),
            )?
            .iter()
            .map(|r| r.get::<String>("id").unwrap())
            .collect();
        assert_eq!(pruned, vec!["i1"]);

        // Persistent table cannot FK-reference a TEMP table.
        let bad_fk = db.execute_batch(
            "TABLE bad_ref { id str PRIMARY KEY, pid str REFERENCES prune_ids(id) };",
        );
        assert!(bad_fk.is_err());

        // 5. SHOW COLUMNS & _hpql_columns backward compatibility
        let show_cols = db.query("SHOW COLUMNS FROM threads;", &QueryParams::new())?;
        assert_eq!(show_cols.columns()[0], "column");
        assert_eq!(show_cols.columns()[1], "type");
        let sys_cols = db.query(
            "GET _hpql_columns WHERE table_name = 'threads' SELECT column_name, col_type;",
            &QueryParams::new(),
        )?;
        assert_eq!(sys_cols.columns(), &["column_name", "col_type"]);
        assert_eq!(sys_cols.len(), 3);
    }

    // Reopen persistent DB: TEMP table `prune_ids` must be gone, while non-PK sequence continues cleanly!
    {
        let db = OpenOptions::new()
            .unencrypted()
            .strict_indexes(true)
            .open(&db_path)?;
        assert!(
            db.query("GET prune_ids SCAN SELECT id;", &QueryParams::new())
                .is_err(),
            "TEMP table must be dropped automatically on close"
        );
        db.execute(
            "PUT fifo_str { id: 'e', payload: 'after_reopen' };",
            &QueryParams::new(),
        )?;
        let seq_e: i64 = db
            .query(
                "GET fifo_str WHERE id = 'e' SELECT insert_seq;",
                &QueryParams::new(),
            )?
            .first()
            .unwrap()
            .get("insert_seq")?;
        assert_eq!(seq_e, 12);
    }
    Ok(())
}

#[test]
fn issue_79_trigram_greek_and_vietnamese_folding() -> Result<(), HpqlError> {
    let db = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db.execute_batch(
        "TABLE m { id str PRIMARY KEY, body str, FULLTEXT INDEX ft (body WEIGHT 1) TOKENIZER trigram };",
    )?;
    db.execute(
        "PUT m { id: '1', body: 'Λόγος λος łódź øresund đặng ħamza ıstanbul điện' };",
        &QueryParams::new(),
    )?;

    for term in [
        "λόγος",
        "lodz",
        "oresund",
        "hamza",
        "istanbul",
        "λογος",
        "λοσ",
        "dang",
        "dien",
        "đien",
    ] {
        let hits = db.fts_search("m", "ft", term, 5)?;
        assert_eq!(hits.len(), 1, "expected trigram hit for `{term}`");
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_80_strict_indexes_bounds_json_depth_case_and_printf() -> Result<(), HpqlError> {
    let db = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db.execute_batch(
        r"
        TABLE threads { thread_id str PRIMARY KEY };
        TABLE runs {
            run_id str PRIMARY KEY,
            thread_id str,
            run_key str,
            ordinal i64,
            INDEX by_thread_ord (thread_id, ordinal)
        };
        TABLE comp_runs {
            thread_id str,
            run_key str,
            val str,
            PRIMARY KEY (thread_id, run_key)
        };
        TABLE parent { id str PRIMARY KEY, name str };
        TABLE child {
            id str PRIMARY KEY,
            parent_id str,
            thread_id str,
            INDEX by_thread (thread_id)
        };
        TABLE nums { pk i64 PRIMARY KEY AUTO_INCREMENT, v str };
        ",
    )?;

    // 1.1: >128-key json_each join against composite PK (thread_id, run_key) under strictIndexes
    let mut ids = Vec::with_capacity(150);
    let mut loader = db.bulk_loader();
    let mut comp_rows = Vec::new();
    for i in 0..150 {
        let rk = format!("rk_{i:03}");
        ids.push(format!("\"{rk}\""));
        comp_rows.push(vec![
            Value::Str("t1".into()),
            Value::Str(rk),
            Value::Str(format!("v{i}")),
        ]);
    }
    loader.extend("comp_runs", comp_rows);
    loader.finish()?;
    let ids_json = format!("[{}]", ids.join(","));
    let joined_150 = db.query(
        "GET json_each($1) AS j INNER JOIN comp_runs AS r ON r.thread_id = 't1' AND r.run_key = j.value SELECT r.run_key;",
        &params! { "1" => ids_json },
    )?;
    assert_eq!(joined_150.len(), 150);

    // 1.2: EXISTS with correlated scalar subquery on PK
    db.execute("PUT threads { thread_id: 't1' };", &QueryParams::new())?;
    db.execute(
        "PUT runs { run_id: 'r1', thread_id: 't1', run_key: 'k1', ordinal: 1 }, { run_id: 'r2', thread_id: 't1', run_key: 'k2', ordinal: 2 };",
        &QueryParams::new(),
    )?;
    let ex_rows = db.query(
        "GET threads AS t WHERE t.thread_id = $1 AND EXISTS (GET runs AS r WHERE r.run_id = (GET runs WHERE thread_id = t.thread_id ORDER BY ordinal DESC LIMIT 1 SELECT run_id) SELECT 1) SELECT t.thread_id;",
        &params! { "1" => "t1" },
    )?;
    assert_eq!(ex_rows.len(), 1);

    // 1.3: Reversed INNER JOIN on secondary index
    db.execute("PUT parent { id: 'p1', name: 'P1' };", &QueryParams::new())?;
    db.execute(
        "PUT child { id: 'c1', parent_id: 'p1', thread_id: 't1' };",
        &QueryParams::new(),
    )?;
    let rev_join = db.query(
        "GET parent INNER JOIN child ON child.parent_id = parent.id WHERE child.thread_id = $1 SELECT parent.name;",
        &params! { "1" => "t1" },
    )?;
    assert_eq!(rev_join.len(), 1);
    assert_eq!(rev_join.first().unwrap().get::<String>("name")?, "P1");

    // 1.4: MAX(pk), pk = last_insert_rowid(), pk IS $1, pk IN (), 1 = 0
    db.execute("PUT nums { v: 'first' };", &QueryParams::new())?;
    db.execute("PUT nums { v: 'second' };", &QueryParams::new())?;
    let max_pk: i64 = db
        .query("GET nums SELECT MAX(pk) AS m;", &QueryParams::new())?
        .first()
        .unwrap()
        .get("m")?;
    assert_eq!(max_pk, 2);

    let last_row = db.query(
        "GET nums WHERE pk = last_insert_rowid() SELECT v;",
        &QueryParams::new(),
    )?;
    assert_eq!(last_row.first().unwrap().get::<String>("v")?, "second");

    let is_row = db.query(
        "GET nums WHERE pk IS $1 SELECT v;",
        &params! { "1" => 1_i64 },
    )?;
    assert_eq!(is_row.first().unwrap().get::<String>("v")?, "first");

    assert_eq!(
        db.query("GET nums WHERE pk IN () SELECT pk;", &QueryParams::new())?
            .len(),
        0
    );
    assert_eq!(
        db.query("GET nums WHERE 1 = 0 SELECT pk;", &QueryParams::new())?
            .len(),
        0
    );

    // 2. Asymmetric >64 MiB row write rejection preserves previously committed readable row
    db.execute_batch(
        "TABLE big { id str PRIMARY KEY, payload str }; PUT big { id: '1', payload: 'ok' };",
    )?;
    let too_big = "x".repeat(65 * 1024 * 1024);
    let write_err = db.execute(
        "UPDATE big WHERE id = '1' SET payload = $1;",
        &params! { "1" => too_big },
    );
    assert!(
        write_err.is_err(),
        "writing >64 MiB row must fail before committing"
    );
    let still_ok: String = db
        .query(
            "GET big WHERE id = '1' SELECT payload;",
            &QueryParams::new(),
        )?
        .first()
        .unwrap()
        .get("payload")?;
    assert_eq!(still_ok, "ok");

    // 3. json_valid() and json_extract() agree on nesting depth (>128 levels)
    db.execute_batch("TABLE jdoc { id str PRIMARY KEY, payload_json str };")?;
    let deep = format!(
        "{{\"a\":{}{},\"b\":\"ok\"}}",
        "[".repeat(1001),
        "]".repeat(1001)
    );
    db.execute(
        "PUT jdoc { id: '1', payload_json: $1 };",
        &params! { "1" => deep },
    )?;
    let valid: i64 = db
        .query(
            "GET jdoc WHERE id = '1' SELECT json_valid(payload_json) AS v;",
            &QueryParams::new(),
        )?
        .first()
        .unwrap()
        .get("v")?;
    assert_eq!(valid, 0, "json_valid must reject >128 nesting depth");
    let guarded = db.query(
        "GET jdoc WHERE id = '1' AND json_valid(payload_json) = 1 AND json_extract(payload_json, '$.b') = 'ok' SELECT id;",
        &QueryParams::new(),
    )?;
    assert_eq!(guarded.len(), 0);

    // 4. Simple CASE <function_call> WHEN ... AND printf('%.*c', n, ch)
    db.execute(
        "PUT jdoc { id: '2', payload_json: '{\"x\":\"hello\"}' }, { id: '3', payload_json: '{\"x\":42}' };",
        &QueryParams::new(),
    )?;
    let c2: String = db
        .query(
            "GET jdoc WHERE id = '2' SELECT CASE json_type(payload_json, '$.x') WHEN 'text' THEN 'str' WHEN 'integer' THEN 'num' ELSE 'other' END AS kind;",
            &QueryParams::new(),
        )?
        .first()
        .unwrap()
        .get("kind")?;
    assert_eq!(c2, "str");
    let c3: String = db
        .query(
            "GET jdoc WHERE id = '3' SELECT CASE json_type(payload_json, '$.x') WHEN 'text' THEN 'str' WHEN 'integer' THEN 'num' ELSE 'other' END AS kind;",
            &QueryParams::new(),
        )?
        .first()
        .unwrap()
        .get("kind")?;
    assert_eq!(c3, "num");

    let printed: String = db
        .query(
            "GET json_each('[null]') SELECT printf('%.*c', 5, '[') AS s;",
            &QueryParams::new(),
        )?
        .first()
        .unwrap()
        .get("s")?;
    assert_eq!(printed, "[[[[[");

    Ok(())
}

#[test]
fn issue_81_put_from_get_large_batch_non_pk_auto_increment() -> Result<(), HpqlError> {
    let db = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db.execute_batch(
        "
        TABLE parent { pid str PRIMARY KEY };
        PUT parent { pid: 'p1' };
        TABLE t { id str PRIMARY KEY, seq i64 AUTO_INCREMENT, v str, INDEX by_seq (seq) };
        TABLE t_fk { id str PRIMARY KEY, seq i64 AUTO_INCREMENT, pid str REFERENCES parent(pid) };
        ",
    )?;

    // 1. Small batch (<= 256 rows) followed by > 1000 rows on non-empty table (exact #81 repro)
    db.execute(
        "WITH RECURSIVE n(i) AS (GET json_each('[null]') SELECT 1 UNION ALL GET n WHERE i < 3 SELECT i + 1) PUT t (id, v) FROM GET n SELECT 'small-' || i, '1'",
        &QueryParams::new(),
    )?;
    let big_out = db.execute(
        "WITH RECURSIVE n(i) AS (GET json_each('[null]') SELECT 1 UNION ALL GET n WHERE i < 1201 SELECT i + 1) PUT t (id, v) FROM GET n SELECT 'big-' || i, '1'",
        &QueryParams::new(),
    )?;
    assert_eq!(big_out.affected(), 1201);

    let stats = db.query(
        "GET t SCAN SELECT COUNT(*) AS c, MIN(seq) AS mn, MAX(seq) AS mx;",
        &QueryParams::new(),
    )?;
    let row = stats.first().unwrap();
    assert_eq!(row.get::<i64>("c")?, 1204);
    assert_eq!(row.get::<i64>("mn")?, 1);
    assert_eq!(row.get::<i64>("mx")?, 1204);

    // 2. Large batch inside an explicit transaction (insert_positional_fast_tx path)
    db.transaction(|tx| {
        let out = tx.execute(
            "WITH RECURSIVE n(i) AS (GET json_each('[null]') SELECT 1 UNION ALL GET n WHERE i < 301 SELECT i + 1) PUT t (id, v) FROM GET n SELECT 'tx-' || i, '2'",
            &QueryParams::new(),
        )?;
        assert_eq!(out.affected(), 301);
        assert_eq!(out.last_insert_id(), Some(1205));
        Ok(())
    })?;
    let max_after_tx: i64 = db
        .query("GET t SCAN SELECT MAX(seq) AS mx;", &QueryParams::new())?
        .first()
        .unwrap()
        .get("mx")?;
    assert_eq!(max_after_tx, 1505);

    // 3. Large batch into an initially empty table (> 1024 parallel path) + subsequent single PUT
    db.execute_batch("TABLE t_empty { id str PRIMARY KEY, seq i64 AUTO_INCREMENT, v str };")?;
    db.execute(
        "WITH RECURSIVE n(i) AS (GET json_each('[null]') SELECT 1 UNION ALL GET n WHERE i < 1201 SELECT i + 1) PUT t_empty (id, v) FROM GET n SELECT 'e-' || i, '1'",
        &QueryParams::new(),
    )?;
    db.execute("PUT t_empty { id: 'after', v: '2' };", &QueryParams::new())?;
    let after_seq: i64 = db
        .query(
            "GET t_empty WHERE id = 'after' SELECT seq;",
            &QueryParams::new(),
        )?
        .first()
        .unwrap()
        .get("seq")?;
    assert_eq!(after_seq, 1202);

    // 4. BulkLoader with FK fallback (bulk_insert_positional_in_tx path) and null auto-increment slot
    let mut loader = db.bulk_loader();
    for i in 1..=5 {
        loader.push(
            "t_fk",
            vec![
                Value::Str(format!("fk-{i}")),
                Value::Null,
                Value::Str("p1".into()),
            ],
        );
    }
    loader.finish()?;
    let fk_seqs: Vec<i64> = db
        .query(
            "GET t_fk SCAN ORDER BY seq ASC SELECT seq;",
            &QueryParams::new(),
        )?
        .iter()
        .map(|r| r.get::<i64>("seq").unwrap())
        .collect();
    assert_eq!(fk_seqs, vec![1, 2, 3, 4, 5]);
    Ok(())
}

#[test]
fn issue_82_explain_correlated_indexed_subquery_under_strict_indexes() -> Result<(), HpqlError> {
    let db = OpenOptions::new().strict_indexes(true).open_in_memory()?;
    db.execute_batch(
        "
        TABLE items {
          id str PRIMARY KEY,
          thread_id str,
          run_id str?,
          ordinal i64,
          label str?,
          INDEX by_run_ord (run_id, ordinal),
          INDEX by_thread_ord (thread_id, ordinal DESC, id DESC),
          INDEX by_ord (ordinal)
        };
        PUT items
          { id: 'i1', thread_id: 't1', run_id: 'r1', ordinal: 10, label: 'a' },
          { id: 'i2', thread_id: 't1', run_id: 'r2', ordinal: 20, label: 'b' };
        ",
    )?;

    // 1. Exact #82 repro: correlated subquery inside json_each TVF (both bound and unbound params)
    let q = "
      GET items
      WHERE thread_id = $1
        AND ordinal >= (
          GET json_each($2) AS wanted
          SELECT MIN((
            GET items
            WHERE run_id = wanted.value
            SELECT MIN(ordinal)
          ))
        )
      ORDER BY ordinal DESC
      LIMIT 5
      SELECT id
    ";
    let p = params! { "1" => "t1", "2" => r#"["r1"]"# };
    let rows = db.query(q, &p)?;
    assert_eq!(rows.len(), 2);

    let plan_bound = db.explain(q, &p)?;
    assert!(
        plan_bound.contains("ACCESS items: INDEX_SCAN USING by_run_ord"),
        "expected inner correlated subquery to use by_run_ord: {plan_bound}"
    );

    let plan_unbound = db.explain(q, &QueryParams::new())?;
    assert!(
        plan_unbound.contains("ACCESS items: INDEX_SCAN USING by_run_ord"),
        "expected unbound EXPLAIN to also succeed via by_run_ord: {plan_unbound}"
    );

    // 2. Polymorphic json_each.value compared to an i64 indexed column (`ordinal = wanted.value`)
    let plan_int = db.explain(
        "GET json_each('[10]') AS wanted SELECT (GET items WHERE ordinal = wanted.value SELECT id);",
        &QueryParams::new(),
    )?;
    assert!(
        plan_int.contains("ACCESS items: INDEX_SCAN USING by_ord"),
        "expected polymorphic json_each.value to adapt to i64 index: {plan_int}"
    );

    // 3. Correlated subquery referencing a derived source column and a CTE column
    let plan_derived = db.explain(
        "GET (GET items WHERE thread_id = 't1' SELECT run_id AS rid, ordinal AS ord) AS d SELECT (GET items WHERE run_id = d.rid SELECT id), (GET items WHERE ordinal = d.ord SELECT id);",
        &QueryParams::new(),
    )?;
    assert!(
        plan_derived.contains("ACCESS items: INDEX_SCAN USING by_run_ord")
            && plan_derived.contains("ACCESS items: INDEX_SCAN USING by_ord"),
        "expected derived outer columns to satisfy strictIndexes: {plan_derived}"
    );

    let plan_cte = db.explain(
        "WITH w AS (GET items WHERE thread_id = 't1' SELECT ordinal) GET w SELECT (GET items WHERE ordinal = w.ordinal SELECT id);",
        &QueryParams::new(),
    )?;
    assert!(
        plan_cte.contains("ACCESS items: INDEX_SCAN USING by_ord"),
        "expected CTE outer column to adapt to i64 index: {plan_cte}"
    );

    // 4. Genuinely unindexed correlated subquery must still fail EXPLAIN under strictIndexes!
    let bad = db.explain(
        "GET json_each('[\"a\"]') AS wanted SELECT (GET items WHERE label = wanted.value SELECT id);",
        &QueryParams::new(),
    );
    assert!(
        matches!(bad, Err(HpqlError::UnindexedQuery { .. })),
        "unindexed correlated subquery must still return UnindexedQuery: {bad:?}"
    );
    Ok(())
}

#[test]
fn issue_83_embedded_composite_pk_cursor_pagination() -> Result<(), HpqlError> {
    let db = OpenOptions::new().strict_indexes(false).open_in_memory()?;
    db.execute_batch("TABLE t { a str, b str, v i64, PRIMARY KEY (a, b) };")?;
    for i in 0..6i64 {
        let mut p = QueryParams::new();
        p.insert("1".into(), Value::Str("t1".into()));
        p.insert("2".into(), Value::Str(format!("i{i}")));
        p.insert("3".into(), Value::I64(i));
        db.execute("PUT t { a: $1, b: $2, v: $3 }", &p)?;
    }

    let mut pages = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..6 {
        let out = match &cursor {
            None => db.query("GET t SCAN LIMIT 2 SELECT a, b, v", &QueryParams::new())?,
            Some(c) => {
                let mut p = QueryParams::new();
                p.insert("1".into(), Value::Str(c.clone()));
                db.query("GET t SCAN AFTER $1 LIMIT 2 SELECT a, b, v", &p)?
            }
        };
        let mut vals = Vec::new();
        for row in out.iter() {
            vals.push((
                row.get::<String>("a")?,
                row.get::<String>("b")?,
                row.get::<i64>("v")?,
            ));
        }
        pages.push(vals);
        cursor = out.next_cursor().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        pages,
        vec![
            vec![("t1".into(), "i0".into(), 0), ("t1".into(), "i1".into(), 1),],
            vec![("t1".into(), "i2".into(), 2), ("t1".into(), "i3".into(), 3),],
            vec![("t1".into(), "i4".into(), 4), ("t1".into(), "i5".into(), 5),],
        ]
    );
    Ok(())
}
